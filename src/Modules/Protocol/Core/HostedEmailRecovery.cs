using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// An email recovery offer link page's CSRF token (Story 6.9b): <c>base64url(SHA-256("gatekeep-recover-csrf\0" || SHA-256(token)))</c>.
/// Its own label, so no other link's token posts a start. Derived, never stored, and compared in constant time.
/// </summary>
internal static class RecoverLinkCsrf
{
    private static ReadOnlySpan<byte> Label => "gatekeep-recover-csrf\0"u8;

    public static string Derive(string token) => LinkBoundCsrf.Derive(Label, token);

    public static bool Matches(string token, string? presented) => LinkBoundCsrf.Matches(Label, token, presented);
}

/// <summary>An email recovery cancel link page's CSRF token (Story 6.9b), as <see cref="RecoverLinkCsrf"/> with its own label.</summary>
internal static class RecoverCancelLinkCsrf
{
    private static ReadOnlySpan<byte> Label => "gatekeep-recover-cancel-csrf\0"u8;

    public static string Derive(string token) => LinkBoundCsrf.Derive(Label, token);

    public static bool Matches(string token, string? presented) => LinkBoundCsrf.Matches(Label, token, presented);
}

/// <summary>An email recovery enrol link page's CSRF token (Story 6.9b), as <see cref="RecoverLinkCsrf"/> with its own label.</summary>
internal static class RecoverEnrolLinkCsrf
{
    private static ReadOnlySpan<byte> Label => "gatekeep-recover-enrol-csrf\0"u8;

    public static string Derive(string token) => LinkBoundCsrf.Derive(Label, token);

    public static bool Matches(string token, string? presented) => LinkBoundCsrf.Matches(Label, token, presented);
}

/// <summary>
/// Hosted Login's email recovery for a Passkey-only User (Story 6.9b, FR-27). Its three link pages need no transaction and
/// write nothing, so a mail scanner or prefetch starts, cancels or spends nothing: "Recover your account", "Cancel recovery?"
/// and "Set up a new passkey". Each button posts the link back with its link-bound CSRF token after the exact-host
/// <c>Origin</c> check, and is counted before any lookup: per source under its route's own policy, then, except a cancel, per
/// Tenant; 429 past either. Every refusal, whatever
/// its cause, is the one Link expired with no "Send a new link". A Passkey enrolled here answers the fresh Recovery Codes once,
/// in a <c>no-store</c> reveal, and starts no Session: the User then signs in with it.
/// </summary>
internal static partial class LoginEndpoints
{
    private static void MapEmailRecovery(IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(ProtocolContract.RecoverPath, (RequestDelegate)RecoverPageAsync);
        endpoints.MapPost(ProtocolContract.EmailRecoveryStartPath, (RequestDelegate)EmailRecoveryStartAsync);
        endpoints.MapGet(ProtocolContract.RecoverCancelPath, (RequestDelegate)RecoverCancelPageAsync);
        endpoints.MapPost(ProtocolContract.EmailRecoveryCancelPath, (RequestDelegate)EmailRecoveryCancelAsync);
        endpoints.MapGet(ProtocolContract.RecoverEnrolPath, (RequestDelegate)RecoverEnrolPageAsync);
        endpoints.MapPost(ProtocolContract.EmailRecoveryPasskeyOptionsPath, (RequestDelegate)EmailRecoveryPasskeyOptionsAsync);
        endpoints.MapPost(ProtocolContract.EmailRecoveryPasskeyPath, (RequestDelegate)EmailRecoveryPasskeyAsync);
    }

    /// <summary>The offer link's page: "Recover your account" for a usable link, else Link expired. It writes nothing.</summary>
    private static Task RecoverPageAsync(HttpContext http) =>
        RecoveryPageAsync(http, EmailRecoveryPage.Offer, static (tenant, token) => StepResponse.EmailRecoveryOffer(tenant, RecoverLinkCsrf.Derive(token)));

    /// <summary>The cancel link's page: "Cancel recovery?" while its recovery is under way, else Link expired. It writes nothing.</summary>
    private static Task RecoverCancelPageAsync(HttpContext http) =>
        RecoveryPageAsync(
            http, EmailRecoveryPage.Cancel, static (tenant, token) => StepResponse.EmailRecoveryCancel(tenant, RecoverCancelLinkCsrf.Derive(token)));

    /// <summary>The enrol link's page: "Set up a new passkey" for a usable link, else Link expired. It writes nothing.</summary>
    private static Task RecoverEnrolPageAsync(HttpContext http) =>
        RecoveryPageAsync(
            http, EmailRecoveryPage.Enrol, static (tenant, token) => StepResponse.EmailRecoveryEnrol(tenant, RecoverEnrolLinkCsrf.Derive(token)));

    /// <summary>
    /// "Start recovery": under a lock of the offer link and its User, the link used and a recovery started, its notice and
    /// delayed ready job enqueued; "Your recovery starts in 24 hours.", alike when one was already under way.
    /// </summary>
    private static async Task EmailRecoveryStartAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await RecoveryRequestAsync(http, login, RecoverLinkCsrf.Matches, login.Services.EmailRecoveryLimits.StartSource) is not { } request)
        {
            return;
        }

        using var body = request.Body;
        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var status = await login.Services.EmailRecovery.StartAsync(scope.CreateCommandContext(), new Secret<string>(request.Token), login.Cancellation);
        if (status == EmailRecoveryStartStatus.Unusable)
        {
            await LinkUnusableAsync(login);
            return;
        }

        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.EmailRecoveryWaiting(login.Tenant.Name));
    }

    /// <summary>"Cancel recovery": a recovery still under way cancelled, its enrol link with it; "Recovery cancelled.".</summary>
    private static async Task EmailRecoveryCancelAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await RecoveryRequestAsync(http, login, RecoverCancelLinkCsrf.Matches, login.Services.EmailRecoveryLimits.CancelSource, perTenant: false) is not { } request)
        {
            return;
        }

        using var body = request.Body;
        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        if (!await login.Services.EmailRecovery.CancelAsync(scope.CreateCommandContext(), new Secret<string>(request.Token), login.Cancellation))
        {
            await LinkUnusableAsync(login);
            return;
        }

        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.EmailRecoveryCancelled(login.Tenant.Name));
    }

    /// <summary>"Create passkey": the enrol page again, with creation options whose challenge replaces any earlier one.</summary>
    private static async Task EmailRecoveryPasskeyOptionsAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await RecoveryRequestAsync(http, login, RecoverEnrolLinkCsrf.Matches, login.Services.EmailRecoveryLimits.OptionsSource) is not { } request)
        {
            return;
        }

        using var body = request.Body;
        if (login.RelyingParty() is not { } relyingParty)
        {
            await LinkUnusableAsync(login);
            return;
        }

        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var options = await login.Services.EmailRecovery.BeginPasskeyAsync(
            scope.CreateCommandContext(), new Secret<string>(request.Token), relyingParty, login.Cancellation);
        if (options is null)
        {
            await LinkUnusableAsync(login);
            return;
        }

        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            StepResponse.EmailRecoveryEnrol(login.Tenant.Name, RecoverEnrolLinkCsrf.Derive(request.Token), OptionsData(options)));
    }

    /// <summary>
    /// The created Passkey: verified against the recovery's challenge, which is spent whatever the result. Enrolled, it replaced
    /// every other credential, ended every Session and re-issued the Recovery Codes, which this answer reveals, once, with no
    /// Session started; refused, Link expired. A key custody failure answers 503 with nothing kept.
    /// </summary>
    private static async Task EmailRecoveryPasskeyAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await RecoveryRequestAsync(http, login, RecoverEnrolLinkCsrf.Matches, login.Services.EmailRecoveryLimits.PasskeySource, maxBytes: MaxPasskeyBodyBytes) is not { } request)
        {
            return;
        }

        using var body = request.Body;
        if (login.RelyingParty() is not { } relyingParty)
        {
            await LinkUnusableAsync(login);
            return;
        }

        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        EmailRecoveryEnrolResult result;
        try
        {
            result = await login.Services.EmailRecovery.FinishPasskeyAsync(
                scope.CreateCommandContext(), new Secret<string>(request.Token), relyingParty, Attestation(body.RootElement), login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            // The fresh Recovery Codes couldn't be issued: nothing is committed, the Passkey included.
            await login.CustodyFailedAsync(e);
            return;
        }

        // A refusal keeps only the spent challenge, so the same answer can't be replayed.
        await scope.CommitAsync(login.Cancellation);
        if (result is not { Enrolled: true, RecoveryCodes: { } codes })
        {
            await LinkUnusableAsync(login);
            return;
        }

        // The one response that ever holds the fresh codes, never cached.
        await login.Pages.WriteRevealAsync(
            http, new EmailRecoveryCodesReveal { Codes = codes.Use(static set => new RevealOnce<string[]>(set)) }, login.Cancellation);
    }

    /// <summary>A link page, read in a scope that is never committed: <paramref name="usable"/>'s step for a usable link, else Link expired.</summary>
    private static async Task RecoveryPageAsync(HttpContext http, EmailRecoveryPage page, Func<string, string, StepResponse> usable)
    {
        var login = Login.Of(http);
        var token = QueryToken(http);

        var open = false;
        if (token is not null)
        {
            await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
            open = await login.Services.EmailRecovery.IsUsableAsync(scope.CreateCommandContext(), new Secret<string>(token), page, login.Cancellation);
        }

        var step = open ? usable(login.Tenant.Name, token!) : StepResponse.LinkExpired(login.Tenant.Name, null, null);
        await login.Pages.WriteAsync(http, StatusCodes.Status200OK, step, login.Cancellation);
    }

    /// <summary>
    /// A link page's request, checked before anything is read: the exact-host <c>Origin</c>, a body with the link's
    /// <c>token</c>, its link-bound CSRF token, then the route's own per-source limit and, unless <paramref name="perTenant"/> is
    /// false, the shared per-Tenant one. Null once it has answered.
    /// </summary>
    private static async Task<RecoveryRequest?> RecoveryRequestAsync(
        HttpContext http,
        Login login,
        Func<string, string?, bool> csrf,
        Gatekeep.Kernel.RateLimiting.RateLimitPolicy perSource,
        bool perTenant = true,
        int maxBytes = MaxBodyBytes)
    {
        if (!await login.CheckOriginAsync())
        {
            return null;
        }

        var body = await ReadBodyAsync(http, login.Cancellation, maxBytes);
        if (body is null || Text(body, "token") is not { } token)
        {
            body?.Dispose();
            await login.InvalidRequestAsync();
            return null;
        }

        if (!csrf(token, Login.SingleHeader(http, ProtocolContract.CsrfHeader)))
        {
            body.Dispose();
            await login.RefuseChecksAsync(SignInStepResponses.CsrfMismatch);
            return null;
        }

        // Cancel counts per source alone: a flood across the Tenant never stops a User cancelling a recovery.
        var limited = perTenant
            ? await login.LimitAsync(login.Services.EmailRecoveryLimits.Tenant, perSource)
            : await login.LimitSourceAsync(perSource);
        if (limited is { } retryAfter)
        {
            body.Dispose();
            await login.AnswerLimitedAsync(retryAfter);
            return null;
        }

        return new RecoveryRequest(token, body);
    }

    /// <summary>Every refusal on email recovery's routes, whatever its cause: Link expired, with no "Send a new link".</summary>
    private static Task LinkUnusableAsync(Login login) =>
        login.AnswerAsync(StatusCodes.Status200OK, StepResponse.LinkExpired(login.Tenant.Name, null, null));

    /// <summary>A checked request's link and body; the caller disposes the body.</summary>
    private sealed record RecoveryRequest(string Token, System.Text.Json.JsonDocument Body);
}
