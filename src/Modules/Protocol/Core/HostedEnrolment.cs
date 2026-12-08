using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Microsoft.AspNetCore.Http;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// Hosted Login's first-Factor enrolment (Story 6.5a): "Confirm it's your email" checks the emailed code, "Send a new code"
/// sends another, and "Secure your account" chooses the method, whose enrolment then starts the Session. No Session exists
/// before it. Each request passes the exact-host <c>Origin</c> and the transaction's CSRF token first, and a request for another
/// step, or a stale step version, gets the current step with nothing written. No answer ever holds a code.
/// </summary>
internal static partial class LoginEndpoints
{
    /// <summary>
    /// "Continue" at "Confirm it's your email": the right code answers "Secure your account"; a wrong one the step again with
    /// <see cref="EnrolmentCodeErrors.Incorrect"/> and the attempts left, the fifth <see cref="EnrolmentCodeErrors.AttemptsExhausted"/>,
    /// and an expired or spent one <see cref="EnrolmentCodeErrors.Expired"/>. A wrong code is kept, then counted under
    /// <see cref="EmailCodeLimits"/>, and past either limit the answer is 429. A source or Tenant already past a limit gets 429
    /// before any check. Input that isn't six digits gets <see cref="EnrolmentCodeErrors.Incorrect"/> with nothing counted.
    /// </summary>
    private static async Task EnrolmentCodeAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !transaction.EnrolmentCodePending)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // A source or Tenant already past the limit gets 429 for any code, right or wrong, before it is checked, so the limit
        // tells nothing about the code. Only a wrong code is counted, after the check.
        if (await login.OverLimitAsync(login.Services.EmailCodeLimits.Tenant, login.Services.EmailCodeLimits.Source) is { } over)
        {
            await login.AnswerLimitedAsync(over);
            return;
        }

        EnrolmentCodeResult result;
        try
        {
            result = await login.Services.Enrolment.VerifyCodeAsync(context, transaction, code, login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            await login.CustodyFailedAsync(e);
            return;
        }

        var now = login.Services.Time.GetUtcNow();
        if (result.Status == EmailCodeStatus.Verified)
        {
            // Story 6.5b: the methods the Tenant allows, read before the command ends.
            var methods = await login.Services.Enrolment.MethodsAsync(context, login.Cancellation);
            await scope.CommitAsync(login.Cancellation);
            await login.AnswerAsync(
                StatusCodes.Status200OK,
                StepResponse.EnrolmentChoice(
                    login.Tenant.Name,
                    result.StepVersion,
                    SignInStepResponses.ExpiresIn(result.ExpiresAt, now),
                    SignInCsrf.Derive(binding),
                    methods));
            return;
        }

        var (error, attemptsLeft) = result.Status switch
        {
            EmailCodeStatus.Incorrect => (EnrolmentCodeErrors.Incorrect, (int?)result.AttemptsLeft),
            EmailCodeStatus.Exhausted => (EnrolmentCodeErrors.AttemptsExhausted, null),
            _ => (EnrolmentCodeErrors.Expired, null),
        };

        // The step is built first; then the code's attempt is kept, and only then is a wrong code counted, in its own scope.
        var again = await login.CurrentAsync(context, transaction, binding, error, attemptsLeft: attemptsLeft);
        await scope.CommitAsync(login.Cancellation);
        if (result.Status != EmailCodeStatus.Expired && result.Counted
            && await login.LimitAsync(login.Services.EmailCodeLimits.Tenant, login.Services.EmailCodeLimits.Source) is { } retryAfter)
        {
            await login.AnswerLimitedAsync(retryAfter);
            return;
        }

        await login.AnswerAsync(StatusCodes.Status200OK, again);
    }

    /// <summary>
    /// "Send a new code" at "Confirm it's your email": a new code, which spends the earlier one and keeps its attempts, by the
    /// email job, within the email's per-recipient limit. It counts under <see cref="EmailCodeLimits"/>, and past them sends
    /// nothing; either way it answers the step again, marked as sent. Once the User's attempts are used up it sends nothing and
    /// answers <see cref="EnrolmentCodeErrors.AttemptsExhausted"/>.
    /// </summary>
    private static async Task EnrolmentCodeResendAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !transaction.EnrolmentCodePending)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var sent = true;
        if (await login.LimitAsync(login.Services.EmailCodeLimits.Tenant, login.Services.EmailCodeLimits.Source) is null)
        {
            try
            {
                sent = await login.Services.Enrolment.ResendCodeAsync(context, transaction, login.Cancellation);
            }
            catch (KeyCustodyException e)
            {
                await login.CustodyFailedAsync(e);
                return;
            }
        }

        // Used up: nothing was issued, sent or logged, and the step says so.
        var next = sent
            ? await login.CurrentAsync(context, transaction, binding, resent: true)
            : await login.CurrentAsync(context, transaction, binding, EnrolmentCodeErrors.AttemptsExhausted);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>
    /// A method chosen at "Secure your account": for <see cref="EnrolmentMethods.Passkey"/>, the required Passkey offer, with no
    /// "Not now"; from Story 6.5b, for <see cref="EnrolmentMethods.Totp"/>, "Scan with your app", its seed held as ciphertext; from
    /// Story 6.6, for <see cref="EnrolmentMethods.SecurityKey"/>, "Use your security key". A method not listed, TOTP or a security
    /// key included when the Tenant disallows it, gets the current step, writing nothing.
    /// </summary>
    private static async Task EnrolmentChooseAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (StepVersion(body) is not { } stepVersion || Text(body, "method") is not { } method)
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

        if (stepVersion != transaction.StepVersion || !transaction.EnrolmentChoicePending)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        MovedSignIn? moved;
        try
        {
            moved = await login.Services.Enrolment.ChooseAsync(context, transaction, method, login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            // Story 6.5b: the seed couldn't be encrypted. Nothing is committed.
            await login.CustodyFailedAsync(e);
            return;
        }

        if (moved is null)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        await scope.CommitAsync(login.Cancellation);
        var expiresIn = SignInStepResponses.ExpiresIn(moved.ExpiresAt, login.Services.Time.GetUtcNow());
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            method switch
            {
                EnrolmentMethods.Totp => StepResponse.EnrolmentTotp(login.Tenant.Name, moved.StepVersion, expiresIn, SignInCsrf.Derive(binding)),
                EnrolmentMethods.SecurityKey =>
                    StepResponse.EnrolmentSecurityKey(login.Tenant.Name, moved.StepVersion, expiresIn, SignInCsrf.Derive(binding)),
                _ => StepResponse.Passkey(login.Tenant.Name, moved.StepVersion, expiresIn, SignInCsrf.Derive(binding), required: true),
            });
    }
}
