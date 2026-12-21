using System.Data.Common;
using System.Text.Json.Serialization;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Management.Contracts;

namespace Gatekeep.Host.Admin;

/// <summary>A Tenant settings save (Story 4.6): every member, replacing what is stored. A null clears a URL or the audience.</summary>
public sealed class SetTenantSettingsRequest
{
    /// <summary>The terms a sign-up links to: an absolute https URL with no userinfo, at most 2048 characters, or null for none.</summary>
    public string? TermsUrl { get; init; }

    /// <summary>Whether new Users skip email verification: true is refused unless the Tenant is Dev.</summary>
    public bool? EmailVerificationOff { get; init; }

    /// <summary>The identifier of one of the Tenant's APIs, other than the built-in Management API, that User tokens are for by default; or null.</summary>
    public string? DefaultAudience { get; init; }
}

/// <summary>A Tenant's settings a sign-up reads (Story 4.6).</summary>
public sealed class TenantSettingsResponse
{
    /// <summary>The terms URL, or null.</summary>
    public required string? TermsUrl { get; init; }

    /// <summary>Whether email verification is off: never true unless the Tenant is Dev now.</summary>
    public required bool EmailVerificationOff { get; init; }

    /// <summary>Whether email verification may be turned off: only in a Dev Tenant.</summary>
    public required bool EmailVerificationOffAvailable { get; init; }

    /// <summary>The default audience, an API identifier, or null.</summary>
    public required string? DefaultAudience { get; init; }
}

/// <summary>A Passkey settings save (Story 6.1): the one switch, required.</summary>
public sealed class SetTenantPasskeySettingsRequest
{
    /// <summary>Whether Hosted Login stops offering a Passkey after email verification. Required.</summary>
    public bool? PromptOff { get; init; }
}

/// <summary>A Tenant's Passkey settings (Story 6.1).</summary>
public sealed class TenantPasskeySettingsResponse
{
    /// <summary>Whether Hosted Login's Passkey offer after email verification is off: false, the offer shows, by default.</summary>
    public required bool PromptOff { get; init; }
}

/// <summary>The Factors an MFA settings save allows (Story 6.4): both required, and nothing else.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class SetTenantMfaFactorsRequest
{
    /// <summary>Whether Users may enrol and use an authenticator app (TOTP). Required.</summary>
    public required bool Totp { get; init; }

    /// <summary>Whether Users may enrol and use a roaming WebAuthn security key. Required.</summary>
    public required bool SecurityKey { get; init; }
}

/// <summary>
/// An MFA settings save (Story 6.4): the policy and the allowed Factors, both required, and from Story 6.9a whether email
/// recovery is allowed, which may be left out; nothing else.
/// </summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class SetTenantMfaSettingsRequest
{
    private readonly bool? _emailRecovery;

    /// <summary><c>never</c> or <c>always</c>. Required.</summary>
    public required string Policy { get; init; }

    /// <summary>The allowed Factors. Required.</summary>
    public required SetTenantMfaFactorsRequest Factors { get; init; }

    /// <summary>
    /// Whether Passkey-only Users may recover by email after a 24-hour delay: counts only under <c>never</c>, and is kept
    /// as stored under <c>always</c>. Optional: left out, the stored value is kept. Never null.
    /// </summary>
    public bool EmailRecovery
    {
        get => _emailRecovery ?? false;
        init => _emailRecovery = value;
    }

    /// <summary>The email recovery switch as the body gave it, or null when the body left it out.</summary>
    internal bool? EmailRecoveryGiven => _emailRecovery;
}

/// <summary>A Tenant's allowed Factors (Story 6.4).</summary>
public sealed class TenantMfaFactorsResponse
{
    /// <summary>Whether Users may enrol and use an authenticator app (TOTP): true by default.</summary>
    public required bool Totp { get; init; }

    /// <summary>Whether Users may enrol and use a roaming WebAuthn security key: true by default.</summary>
    public required bool SecurityKey { get; init; }
}

/// <summary>A Tenant's MFA settings (Story 6.4).</summary>
public sealed class TenantMfaSettingsResponse
{
    /// <summary><c>never</c>, the default, or <c>always</c>.</summary>
    public required string Policy { get; init; }

    /// <summary>The allowed Factors.</summary>
    public required TenantMfaFactorsResponse Factors { get; init; }

    /// <summary>
    /// Whether Passkey-only Users may recover by email after a 24-hour delay, as stored (Story 6.9a): false by default. It
    /// counts only while the policy is <c>never</c>.
    /// </summary>
    public required bool EmailRecovery { get; init; }
}

/// <summary>
/// A Tenant's settings a sign-up reads (Story 4.6): read with any Tenant Role and saved by Editors and Owners, in the path
/// Tenant's own scope, with Management deciding the capability again from the same grant. A save writes its state and one
/// event together, and only when a value changed.
/// </summary>
internal static class TenantSettingsApi
{
    /// <summary>The largest save body: room for a 2048-character URL with every character escaped. Anything bigger is 400 <c>tenant_settings_invalid</c>.</summary>
    public const int MaxBody = 16384;

    public static async Task GetAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        TenantSettingsResult result;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            result = await services.TenantSettings.GetAsync(
                scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path.Grant, path.TenantId, cancellationToken);
            await scope.CommitAsync(cancellationToken);
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        await AnswerAsync(context, result);
    }

    public static async Task SetAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var principal = AdminRequestChecks.Principal(context);
        var cancellationToken = context.RequestAborted;

        var body = await AdminApi.ReadJsonAsync<SetTenantSettingsRequest>(context.Request, MaxBody, cancellationToken);
        if (body is null)
        {
            await RefuseAsync(context, StatusCodes.Status400BadRequest, AdminResponses.TenantSettingsInvalid);
            return;
        }

        TenantSettingsResult result;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            result = await services.TenantSettings.SaveAsync(
                scope.CreateCommandContext(),
                principal,
                path.Grant,
                path.TenantId,
                new TenantSettingsSaveInput(body.TermsUrl, body.EmailVerificationOff, body.DefaultAudience),
                cancellationToken);

            if (result.Status == ConnectionStatus.Done)
            {
                // The settings and their event are written: a client gone now mustn't undo them.
                await scope.CommitAsync(CancellationToken.None);
            }
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        await AnswerAsync(context, result);
    }

    /// <summary>The largest Passkey settings body: one boolean member, with room to spare. Anything bigger is 400 <c>tenant_settings_invalid</c>.</summary>
    public const int MaxPasskeyBody = 1024;

    /// <summary>The path Tenant's Passkey settings (Story 6.1).</summary>
    public static async Task GetPasskeysAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        TenantPasskeySettingsResult result;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            result = await services.TenantSettings.GetPasskeysAsync(
                scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path.Grant, path.TenantId, cancellationToken);
            await scope.CommitAsync(cancellationToken);
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        await AnswerPasskeysAsync(context, result);
    }

    /// <summary>Sets the path Tenant's Passkey offer switch (Story 6.1), with its event only when it changes.</summary>
    public static async Task SetPasskeysAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var principal = AdminRequestChecks.Principal(context);
        var cancellationToken = context.RequestAborted;

        var body = await AdminApi.ReadJsonAsync<SetTenantPasskeySettingsRequest>(context.Request, MaxPasskeyBody, cancellationToken);
        if (body?.PromptOff is not { } promptOff)
        {
            await RefuseAsync(context, StatusCodes.Status400BadRequest, AdminResponses.TenantSettingsInvalid);
            return;
        }

        TenantPasskeySettingsResult result;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            result = await services.TenantSettings.SavePasskeysAsync(
                scope.CreateCommandContext(), principal, path.Grant, path.TenantId, promptOff, cancellationToken);

            if (result.Status == ConnectionStatus.Done)
            {
                // The switch and its event are written: a client gone now mustn't undo them.
                await scope.CommitAsync(CancellationToken.None);
            }
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        await AnswerPasskeysAsync(context, result);
    }

    /// <summary>The largest MFA settings body: a policy and three booleans, with room to spare. Anything bigger is 400 <c>tenant_settings_invalid</c>.</summary>
    public const int MaxMfaBody = 1024;

    /// <summary>The MFA policy's spellings (Story 6.4), as the OpenAPI document enumerates them.</summary>
    public static readonly string[] MfaPolicies = ["never", "always"];

    /// <summary>The path Tenant's MFA policy and allowed Factors (Story 6.4).</summary>
    public static async Task GetMfaAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        TenantMfaSettingsResult result;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            result = await services.TenantSettings.GetMfaAsync(
                scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path.Grant, path.TenantId, cancellationToken);
            await scope.CommitAsync(cancellationToken);
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        await AnswerMfaAsync(context, result);
    }

    /// <summary>
    /// Sets the path Tenant's MFA policy, allowed Factors (Story 6.4) and email recovery switch (Story 6.9a), with one event
    /// only when they change. A lowering, decided on the locked values, needs a fresh assertion; any other outcome uses up an
    /// unused one.
    /// </summary>
    public static async Task SetMfaAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var principal = AdminRequestChecks.Principal(context);
        var cancellationToken = context.RequestAborted;

        // Malformed is refused before anything is locked or any grant is used. A missing member fails to deserialize; a
        // JSON null policy or factors deserializes as null, so it is refused here. A JSON null emailRecovery fails to
        // deserialize; a missing one is kept as stored.
        var body = await AdminApi.ReadJsonAsync<SetTenantMfaSettingsRequest>(context.Request, MaxMfaBody, cancellationToken);
        if (body is not { Policy: { } policy, Factors: { } factors })
        {
            await RefuseAsync(context, StatusCodes.Status400BadRequest, AdminResponses.TenantSettingsInvalid);
            return;
        }

        TenantMfaSettingsResult result;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            result = await services.TenantSettings.SaveMfaAsync(
                scope.CreateCommandContext(),
                principal,
                path.Grant,
                path.TenantId,
                new TenantMfaSaveInput(policy, factors.Totp, factors.SecurityKey, body.EmailRecoveryGiven),
                gate => FreshAssertionGate.RequireAsync(context, services, gate),
                cancellationToken);

            if (result.Status == ConnectionStatus.Done)
            {
                // A grant this Session holds for this Tenant's policy was for the settings just replaced, or for a
                // change that turned out not to need it: used up now, so it can't serve a later lowering.
                if (!result.GatePassed)
                {
                    await FreshAssertionGate.DiscardAsync(context, services, CancellationToken.None);
                }

                // The settings and their event are written: a client gone now mustn't undo them.
                await scope.CommitAsync(CancellationToken.None);
            }
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        await AnswerMfaAsync(context, result);
    }

    private static async Task AnswerMfaAsync(HttpContext context, TenantMfaSettingsResult result)
    {
        switch (result.Status)
        {
            case ConnectionStatus.Done:
                var settings = result.Settings!;
                await AdminResponses.JsonAsync(
                    context,
                    new TenantMfaSettingsResponse
                    {
                        Policy = settings.Policy,
                        Factors = new TenantMfaFactorsResponse { Totp = settings.TotpAllowed, SecurityKey = settings.SecurityKeyAllowed },
                        EmailRecovery = settings.EmailRecovery,
                    },
                    cancellationToken: CancellationToken.None);
                return;

            case ConnectionStatus.FreshAssertionRequired:
                // The gate has already answered 403 fresh_assertion_required.
                return;

            case ConnectionStatus.Invalid:
                await RefuseAsync(context, StatusCodes.Status400BadRequest, AdminResponses.TenantSettingsInvalid);
                return;

            case ConnectionStatus.NotActive:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.TenantNotActive);
                return;

            default:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;
        }
    }

    private static async Task AnswerPasskeysAsync(HttpContext context, TenantPasskeySettingsResult result)
    {
        switch (result.Status)
        {
            case ConnectionStatus.Done:
                await AdminResponses.JsonAsync(
                    context, new TenantPasskeySettingsResponse { PromptOff = result.PromptOff!.Value }, cancellationToken: CancellationToken.None);
                return;

            case ConnectionStatus.NotActive:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.TenantNotActive);
                return;

            default:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;
        }
    }

    private static async Task AnswerAsync(HttpContext context, TenantSettingsResult result)
    {
        switch (result.Status)
        {
            case ConnectionStatus.Done:
                var settings = result.Settings!;
                await AdminResponses.JsonAsync(
                    context,
                    new TenantSettingsResponse
                    {
                        TermsUrl = settings.TermsUrl,
                        EmailVerificationOff = settings.EmailVerificationOff,
                        EmailVerificationOffAvailable = settings.EmailVerificationOffAvailable,
                        DefaultAudience = settings.DefaultAudience,
                    },
                    cancellationToken: CancellationToken.None);
                return;

            case ConnectionStatus.Invalid:
                LogRefusal(context, AdminResponses.TenantSettingsInvalid);
                await AdminResponses.ProblemAsync(
                    context,
                    StatusCodes.Status400BadRequest,
                    AdminResponses.TenantSettingsInvalid,
                    [.. result.Errors.Select(e => new ApiProblemError { Field = e.Field, Index = null, Reason = e.Reason, Detail = e.Detail })]);
                return;

            case ConnectionStatus.NotActive:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.TenantNotActive);
                return;

            default:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;
        }
    }

    /// <summary>A refusal, logged under its fixed code only: never a URL or an identifier.</summary>
    private static Task RefuseAsync(HttpContext context, int status, string problem)
    {
        LogRefusal(context, problem);
        return AdminResponses.ProblemAsync(context, status, problem);
    }

    private static void LogRefusal(HttpContext context, string problem) =>
        context.RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger("Gatekeep.Host.Admin")
            .LogInformation("A Tenant settings request was refused with {Problem}, trace {TraceId}.", problem, AdminResponses.TraceId(context));
}
