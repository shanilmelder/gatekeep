using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Microsoft.AspNetCore.Http;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// Hosted Login's MFA challenge (Story 6.7a, FR-25, AD-29): after the first factor under an MFA policy of Always, "Enter your
/// code" takes the User's authenticator app code, which starts the Session the challenge held back. The request passes the
/// exact-host <c>Origin</c> and the transaction's CSRF token first, and a request for another step, or a stale step version,
/// gets the current step with nothing written.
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

        if (stepVersion != transaction.StepVersion || !transaction.MfaPending || !transaction.HasPassed(SignInSteps.MfaTotp))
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
}
