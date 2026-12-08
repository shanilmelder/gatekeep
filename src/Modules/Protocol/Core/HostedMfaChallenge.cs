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
/// "Try another method" opens "Choose another method", listing only the methods the User holds and the Tenant allows; from Story
/// 6.8a with "Recovery code" last while the User holds an unused one, which "Use a recovery code" takes once. Each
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

        if (await AnswerMovedAsync(login, scope, context, binding, result.Status))
        {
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
    /// "Verify" at "Use a recovery code" (Story 6.8a): one of the User's confirmed, unused Recovery Codes, normalized, is used in
    /// place of the second factor. It sets the Session cookie, rotating a Session the browser presented, ends the User's other
    /// Sessions, enqueues the security notice and answers the redirect, all in one command. A wrong, used, another User's or
    /// another Tenant's code answers the step again with <see cref="MfaRecoveryCodeErrors.Invalid"/>, alike, and is then counted
    /// under <see cref="RecoveryCodeLimits"/>, past either limit 429; the transaction's <see cref="MfaChallenge.MaxFailures"/>th
    /// failure, across methods, retires the challenge. A source or Tenant already past a limit gets 429 for any code before it is
    /// checked. Input that isn't a code gets <see cref="MfaRecoveryCodeErrors.Invalid"/> with nothing written or counted. A
    /// custody failure is 503 with nothing kept, the code unused.
    /// </summary>
    private static async Task MfaRecoveryCodeAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || transaction.MfaStep != SignInSteps.MfaRecoveryCode)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // A source or Tenant already past the limit gets 429 for any code, right or wrong, before it is checked, so the limit
        // tells nothing about the code. Only a refused code is counted, after the check.
        var limits = login.Services.RecoveryCodeLimits;
        if (await login.OverLimitAsync(limits.Tenant, limits.Source) is { } over)
        {
            await login.AnswerLimitedAsync(over);
            return;
        }

        MfaChallengeResult result;
        try
        {
            result = await login.Services.MfaChallenge.VerifyRecoveryCodeAsync(
                context, transaction, code, SignInCookies.Read(http, ProtocolContract.SessionCookie), login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            // The code's HMAC couldn't be computed. Nothing is committed, so the code stays unused.
            await login.CustodyFailedAsync(e);
            return;
        }

        if (await AnswerMovedAsync(login, scope, context, binding, result.Status))
        {
            return;
        }

        switch (result.Status)
        {
            // A User blocked or deleted meanwhile, or a disabled Connection, keeps nothing, the code unused, and answers what a
            // sign-in would.
            case MfaChallengeStatus.Blocked:
                await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
                return;
            case MfaChallengeStatus.Unavailable:
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
                return;
            case MfaChallengeStatus.Incorrect or MfaChallengeStatus.Exhausted:
            {
                // A refused code's event and the transaction's count of it are kept, its step unchanged; the last one the
                // challenge takes retires it. Only then is it counted under the limits, in its own scope.
                var error = result.Status == MfaChallengeStatus.Exhausted ? MfaRecoveryCodeErrors.AttemptsExhausted : MfaRecoveryCodeErrors.Invalid;
                var again = await login.CurrentAsync(context, transaction, binding, error);
                await scope.CommitAsync(login.Cancellation);
                if (result.Counted && await login.LimitAsync(limits.Tenant, limits.Source) is { } retryAfter)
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

        // The code started (or rotated) the Session the challenge held back; its cookie is set with this answer.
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
        switch (chosen.Status)
        {
            case MfaChoiceStatus.Unavailable:
                // Never a method it wouldn't list: nothing is kept.
                await login.AnswerAsync(
                    StatusCodes.Status400BadRequest, StepResponse.GenericError(login.Tenant.Name, MfaChoiceErrors.MethodUnavailable, login.TraceId));
                return;
            case MfaChoiceStatus.Exhausted:
                // A retired challenge moves nowhere: the step again, with its exhausted error.
                await login.AnswerCurrentAsync(context, transaction, binding);
                return;
            case MfaChoiceStatus.NoMethods:
                await AnswerMovedAsync(login, scope, context, binding, MfaChallengeStatus.NoMethods);
                return;
            case MfaChoiceStatus.NotAtStep:
                await AnswerMovedAsync(login, scope, context, binding, MfaChallengeStatus.NotAtStep);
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
    /// the User's own credentials of the step's kind. Not rate limited, as Passkey sign-in's options aren't. A retired challenge
    /// answers the step with its exhausted error, nothing written. With the step's method no longer held and allowed, the
    /// picker; with no method left at all, the transaction is refused.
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

        var begun = await login.Services.MfaChallenge.BeginWebAuthnAsync(context, transaction, relyingParty, login.Cancellation);
        switch (begun.Status)
        {
            case MfaOptionsStatus.Exhausted:
                // A retired challenge asks for nothing more: the step again, with its exhausted error, nothing written.
                await login.AnswerCurrentAsync(context, transaction, binding);
                return;
            case MfaOptionsStatus.Withdrawn:
                await AnswerMovedAsync(login, scope, context, binding, MfaChallengeStatus.Withdrawn);
                return;
            case MfaOptionsStatus.NoMethods:
                await AnswerMovedAsync(login, scope, context, binding, MfaChallengeStatus.NoMethods);
                return;
            case MfaOptionsStatus.NotAtStep:
                await AnswerMovedAsync(login, scope, context, binding, MfaChallengeStatus.NotAtStep);
                return;
        }

        var options = begun.Options ?? throw new InvalidOperationException("Issued options carry their request options.");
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

        if (await AnswerMovedAsync(login, scope, context, binding, result.Status))
        {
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

    /// <summary>
    /// A request the challenge didn't take (Story 6.7b), answered; false for any other status. Its method went: the move to the
    /// picker is kept and the picker answered. No method left: the transaction is refused, its cookie cleared, so the User signs
    /// in again. Moved off the step meanwhile: nothing is kept, and the step it stands at now is answered.
    /// </summary>
    private static async Task<bool> AnswerMovedAsync(
        Login login, TenantScope scope, CommandContext context, Secret<string> binding, MfaChallengeStatus status)
    {
        switch (status)
        {
            case MfaChallengeStatus.Withdrawn:
            {
                var picker = await login.HeldCurrentAsync(context, binding);
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(StatusCodes.Status200OK, picker);
                return true;
            }

            case MfaChallengeStatus.NoMethods:
                await login.RefuseAsync(scope, StatusCodes.Status400BadRequest, SignInStepResponses.InvalidTransaction, page: false);
                return true;
            case MfaChallengeStatus.NotAtStep:
            {
                // Not committed: disposing the scope first undoes anything this request wrote (a code consumed, a Session
                // started), so the step answered is read from committed state in a fresh scope, which writes nothing.
                await scope.DisposeAsync();
                await using var fresh = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
                var current = await login.HeldCurrentAsync(fresh.CreateCommandContext(), binding);
                await login.AnswerAsync(StatusCodes.Status200OK, current);
                return true;
            }

            default:
                return false;
        }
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
