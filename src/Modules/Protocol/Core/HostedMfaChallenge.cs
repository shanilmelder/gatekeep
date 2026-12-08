using System.Text.Json;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.RateLimiting;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Microsoft.AspNetCore.Http;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// Hosted Login's MFA challenge (Story 6.7a, FR-25, AD-29): after the first factor under an MFA policy of Always, "Enter your
/// code" takes the User's authenticator app code, which starts the Session the challenge held back. From Story 6.7b, "Use your
/// security key" and "Use your passkey" take a second factor's assertion limited to the User's own credentials of that kind, and
/// "Try another method" opens "Choose another method", listing only the methods the User holds and the Tenant allows. Each
/// request passes the exact-host <c>Origin</c> and the transaction's CSRF token first, and a request for another step, or a stale
/// step version, gets the current step with nothing written. The Relying Party is the resolved Tenant's, never a request header's.
/// </summary>
internal static partial class LoginEndpoints
{
    /// <summary>
    /// "Verify" at "Enter your code": the right, unused code (the current step or one either side, above the factor's last used
    /// one) sets the Session cookie, rotating a Session the browser presented, and answers the redirect; a wrong or reused code
    /// answers the step again with <see cref="MfaTotpErrors.Incorrect"/>, alike, and is then counted under <see cref="TotpLimits"/>,
    /// past either limit 429. The transaction's <see cref="MfaChallenge.MaxFailures"/>th wrong code retires the challenge: it and
    /// every later code answer <see cref="MfaTotpErrors.AttemptsExhausted"/>, the later ones unchecked, and the User signs in
    /// again. A source or Tenant already past a limit gets 429 for any code before it is checked. Input that isn't
    /// six digits gets <see cref="MfaTotpErrors.Incorrect"/> with nothing written or counted.
    /// </summary>
    private static async Task MfaTotpAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (StepVersion(body) is not { } stepVersion || Text(body, "code") is not { } typed)
        {
            await login.InvalidRequestAsync();
            return;
        }

        var code = new Secret<string>(typed);
        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        if (stepVersion != transaction.StepVersion || transaction.MfaStep != SignInSteps.MfaTotp)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // A source or Tenant already past the limit gets 429 for any code, right or wrong, before it is checked, so the limit
        // tells nothing about the code. Only a wrong code is counted, after the check.
        if (await login.OverLimitAsync(login.Services.TotpLimits.Tenant, login.Services.TotpLimits.Source) is { } over)
        {
            await login.AnswerLimitedAsync(over);
            return;
        }

        MfaChallengeResult result;
        try
        {
            result = await login.Services.MfaChallenge.VerifyTotpAsync(
                context, transaction, code, SignInCookies.Read(http, ProtocolContract.SessionCookie), login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            // The seed couldn't be read. Nothing is committed.
            await login.CustodyFailedAsync(e);
            return;
        }

        switch (result.Status)
        {
            // A User blocked or deleted meanwhile, or a disabled Connection, keeps nothing and answers what a sign-in would.
            case MfaChallengeStatus.Blocked:
                await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
                return;
            case MfaChallengeStatus.Unavailable:
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
                return;
            case MfaChallengeStatus.Incorrect or MfaChallengeStatus.Exhausted:
            {
                // A wrong or reused code's event and the transaction's count of it are kept, its step unchanged; the last one the
                // challenge takes retires it. Only then is it counted under the limits, in its own scope.
                var error = result.Status == MfaChallengeStatus.Exhausted ? MfaTotpErrors.AttemptsExhausted : MfaTotpErrors.Incorrect;
                var again = await login.CurrentAsync(context, transaction, binding, error);
                await scope.CommitAsync(login.Cancellation);
                if (result.Counted
                    && await login.LimitAsync(login.Services.TotpLimits.Tenant, login.Services.TotpLimits.Source) is { } retryAfter)
                {
                    await login.AnswerLimitedAsync(retryAfter);
                    return;
                }

                await login.AnswerAsync(StatusCodes.Status200OK, again);
                return;
            }
        }

        await scope.CommitAsync(login.Cancellation);
        var now = login.Services.Time.GetUtcNow();

        // The challenge started (or rotated) the Session it held back; its cookie is set with this answer.
        if (result.Session is { } session)
        {
            SignInCookies.SetSession(http, session.Token, session.AbsoluteExpiresAt, now);
        }

        await login.AnswerAsync(
            StatusCodes.Status200OK,
            StepResponse.Redirect(
                login.Tenant.Name,
                result.StepVersion,
                SignInStepResponses.ExpiresIn(result.ExpiresAt, now),
                SignInStepResponses.ResumeLocation(transaction.Parameters)));
    }

    /// <summary>
    /// "Try another method" (<c>method</c> null or absent) or a row at "Choose another method" (Story 6.7b), from any MFA step:
    /// the picker, or the chosen method's challenge. A method the User doesn't hold, or the Tenant doesn't allow, is 400
    /// <see cref="MfaChoiceErrors.MethodUnavailable"/> with nothing written. The challenge's failures so far stand.
    /// </summary>
    private static async Task MfaChooseAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (StepVersion(body) is not { } stepVersion || !TryMethod(body!, out var method))
        {
            await login.InvalidRequestAsync();
            return;
        }

        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        if (stepVersion != transaction.StepVersion || transaction.MfaStep is null)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var chosen = await login.Services.MfaChallenge.ChooseAsync(context, transaction, method, login.Cancellation);
        if (chosen.Status == MfaChoiceStatus.Unavailable)
        {
            // Never a method it wouldn't list: nothing is kept.
            await login.AnswerAsync(
                StatusCodes.Status400BadRequest, StepResponse.GenericError(login.Tenant.Name, MfaChoiceErrors.MethodUnavailable, login.TraceId));
            return;
        }

        var next = await login.CurrentAsync(
            context, transaction with { CompletedSteps = Moved(transaction.CompletedSteps, method), StepVersion = chosen.StepVersion, ExpiresAt = chosen.ExpiresAt }, binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>"Use security key" (Story 6.7b): the step again, with a second factor's request options for the User's security keys.</summary>
    private static Task MfaSecurityKeyOptionsAsync(HttpContext http) => MfaWebAuthnOptionsAsync(http, SignInSteps.MfaSecurityKey);

    /// <summary>"Use passkey" (Story 6.7b): the step again, with a second factor's request options for the User's Passkeys.</summary>
    private static Task MfaPasskeyOptionsAsync(HttpContext http) => MfaWebAuthnOptionsAsync(http, SignInSteps.MfaPasskey);

    /// <summary>The security key's assertion at the MFA challenge (Story 6.7b).</summary>
    private static Task MfaSecurityKeyAsync(HttpContext http) => MfaWebAuthnAsync(http, SignInSteps.MfaSecurityKey);

    /// <summary>The Passkey's assertion at the MFA challenge (Story 6.7b).</summary>
    private static Task MfaPasskeyAsync(HttpContext http) => MfaWebAuthnAsync(http, SignInSteps.MfaPasskey);

    /// <summary>
    /// A WebAuthn challenge's options (Story 6.7b): a fresh challenge, replacing any earlier one, and request options listing only
    /// the User's own credentials of the step's kind. Not rate limited, as Passkey sign-in's options aren't. With none of that kind
    /// left, the step again with its failed error, nothing written.
    /// </summary>
    private static async Task MfaWebAuthnOptionsAsync(HttpContext http, string step)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (StepVersion(body) is not { } stepVersion)
        {
            await login.InvalidRequestAsync();
            return;
        }

        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        if (stepVersion != transaction.StepVersion || transaction.MfaStep != step || login.RelyingParty() is not { } relyingParty)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        if (await login.Services.MfaChallenge.BeginWebAuthnAsync(context, transaction, relyingParty, login.Cancellation) is not { } options)
        {
            await login.AnswerCurrentAsync(context, transaction, binding, FailedError(step));
            return;
        }

        var current = await login.CurrentAsync(context, transaction, binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            current with { Data = current.Data is MfaWebAuthnData data ? data with { Options = RequestOptionsData(options) } : current.Data });
    }

    /// <summary>
    /// A WebAuthn challenge's assertion (Story 6.7b): verified as a second factor's against the stored challenge, which is
    /// consumed first. The User's own credential of the step's kind, verified, sets the Session cookie, rotating a Session the
    /// browser presented, and answers the redirect. A refused one answers the step again with its failed error, and is then
    /// counted under the step's limits (<see cref="MfaSecurityKeyLimits"/> or <see cref="MfaPasskeyLimits"/>), past either 429; the
    /// transaction's <see cref="MfaChallenge.MaxFailures"/>th failure, across methods, retires the challenge, and it and every
    /// later answer get the exhausted error. A source or Tenant already past a limit gets 429 before anything is verified. An
    /// assertion with no live challenge, or a credential that isn't one, gets the failed error with nothing counted.
    /// </summary>
    private static async Task MfaWebAuthnAsync(HttpContext http, string step)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation, MaxPasskeyBodyBytes);
        if (StepVersion(body) is not { } stepVersion)
        {
            await login.InvalidRequestAsync();
            return;
        }

        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        if (stepVersion != transaction.StepVersion || transaction.MfaStep != step || login.RelyingParty() is not { } relyingParty)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // A source or Tenant already past the limit gets 429 before anything is verified; only a refused assertion is counted.
        var (tenantLimit, sourceLimit) = Limits(login, step);
        if (await login.OverLimitAsync(tenantLimit, sourceLimit) is { } over)
        {
            await login.AnswerLimitedAsync(over);
            return;
        }

        var result = await login.Services.MfaChallenge.FinishWebAuthnAsync(
            context,
            transaction,
            relyingParty,
            Assertion(body!.RootElement),
            SignInCookies.Read(http, ProtocolContract.SessionCookie),
            login.Cancellation);

        switch (result.Status)
        {
            // A User blocked or deleted meanwhile, or a disabled Connection, keeps nothing and answers what a sign-in would.
            case MfaChallengeStatus.Blocked:
                await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
                return;
            case MfaChallengeStatus.Unavailable:
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
                return;
            case MfaChallengeStatus.Incorrect or MfaChallengeStatus.Exhausted:
            {
                // The challenge's consumption, a refusal's event and the transaction's count of it are kept, its step unchanged;
                // the last one the challenge takes retires it. Only then is it counted under the limits, in its own scope.
                var error = result.Status == MfaChallengeStatus.Exhausted ? MfaSecurityKeyErrors.AttemptsExhausted : FailedError(step);
                var again = await login.CurrentAsync(context, transaction with { StepVersion = result.StepVersion }, binding, error);
                await scope.CommitAsync(login.Cancellation);
                if (result.Counted && await login.LimitAsync(tenantLimit, sourceLimit) is { } retryAfter)
                {
                    await login.AnswerLimitedAsync(retryAfter);
                    return;
                }

                await login.AnswerAsync(StatusCodes.Status200OK, again);
                return;
            }
        }

        await scope.CommitAsync(login.Cancellation);
        var now = login.Services.Time.GetUtcNow();

        // The challenge started (or rotated) the Session it held back; its cookie is set with this answer.
        if (result.Session is { } session)
        {
            SignInCookies.SetSession(http, session.Token, session.AbsoluteExpiresAt, now);
        }

        await login.AnswerAsync(
            StatusCodes.Status200OK,
            StepResponse.Redirect(
                login.Tenant.Name,
                result.StepVersion,
                SignInStepResponses.ExpiresIn(result.ExpiresAt, now),
                SignInStepResponses.ResumeLocation(transaction.Parameters)));
    }

    /// <summary>The failed error a WebAuthn challenge's step shows (Story 6.7b).</summary>
    private static string FailedError(string step) =>
        step == SignInSteps.MfaPasskey ? MfaPasskeyErrors.Failed : MfaSecurityKeyErrors.Failed;

    /// <summary>The limits a WebAuthn challenge's step counts its refusals under (Story 6.7b).</summary>
    private static (RateLimitPolicy Tenant, RateLimitPolicy Source) Limits(Login login, string step) =>
        step == SignInSteps.MfaPasskey
            ? (login.Services.MfaPasskeyLimits.Tenant, login.Services.MfaPasskeyLimits.Source)
            : (login.Services.MfaSecurityKeyLimits.Tenant, login.Services.MfaSecurityKeyLimits.Source);

    /// <summary>The body's <c>method</c>: a string, or null when it is null or absent. Any other value isn't one.</summary>
    private static bool TryMethod(JsonDocument body, out string? method)
    {
        method = null;
        if (!body.RootElement.TryGetProperty("method", out var element) || element.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (element.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        method = element.GetString();
        return true;
    }

    /// <summary>The steps after a choice: the picker's, or the chosen method's, moved to the end, as the choice records it.</summary>
    private static IReadOnlyList<string> Moved(IReadOnlyList<string> steps, string? method)
    {
        var step = MfaMethods.StepOf(method) ?? SignInSteps.MfaChoice;
        return [.. steps.Where(s => !string.Equals(s, step, StringComparison.Ordinal)), step];
    }
}
