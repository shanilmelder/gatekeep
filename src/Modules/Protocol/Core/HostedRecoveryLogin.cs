using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Microsoft.AspNetCore.Http;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// Login's "Use a recovery code" (Story 6.8b, FR-27, NFR-20): from Login, an email and one of a Passkey-only User's saved
/// Recovery Codes take the place of sign-in, and the required Passkey creation (Story 6.5a's) follows, with no Session until it
/// is done. Any other address gets exactly a wrong code's answer, and no code is used. Each request passes the exact-host
/// <c>Origin</c> and the transaction's CSRF token first, and a request for another step, or a stale step version, gets the
/// current step with nothing written.
/// </summary>
internal static partial class LoginEndpoints
{
    /// <summary>
    /// "Use a recovery code" at Login: the email-and-code screen, for a transaction at Login only while the database Connection
    /// is enabled for its Application (Login is Generic error otherwise). Anything else gets the current step, unchanged.
    /// </summary>
    private static async Task RecoveryLoginStartAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion
            || transaction.CompletedSteps.Count != 0
            || transaction.EnrollingUserId is not null
            || transaction.MfaUserId is not null
            || login.RelyingParty() is null
            || !(await login.Services.SignUp.ReadPolicyAsync(context, transaction.ApplicationId, login.Cancellation)).PasswordEnabled)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var moved = await login.Services.RecoveryLogin.StartAsync(context, transaction, login.Cancellation);
        var next = await login.CurrentAsync(
            context,
            transaction with { CompletedSteps = [SignInSteps.RecoveryLogin], StepVersion = moved.StepVersion, ExpiresAt = moved.ExpiresAt },
            binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>Back at "Use a recovery code": Login again, the email as Login had it.</summary>
    private static async Task RecoveryLoginBackAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !transaction.RecoveryLoginPending)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var moved = await login.Services.RecoveryLogin.BackAsync(context, transaction, login.Cancellation);
        var next = await login.CurrentAsync(
            context, transaction with { CompletedSteps = [], StepVersion = moved.StepVersion, ExpiresAt = moved.ExpiresAt }, binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>
    /// "No codes? Recover by email" at "Use a recovery code" (Story 6.9b): Forgot password, the email typed carried as its
    /// identifier, as the Password step's "Forgot password?" reaches it. Only while the step shows the link: the Tenant's email
    /// recovery effective and the database Connection enabled. A stale version, another step, or the link not offered gets the
    /// current step, unchanged. Nothing is looked up for the address, so the answer is the same whoever typed it.
    /// </summary>
    private static async Task RecoveryLoginResetAsync(HttpContext http)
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

        var email = Text(body, "email");
        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        if (stepVersion != transaction.StepVersion
            || !transaction.RecoveryLoginPending
            || !await SignInStepResponses.EmailRecoveryAsync(login.Services.Tenants, context, transaction, login.Cancellation)
            || !(await login.Services.SignUp.ReadPolicyAsync(context, transaction.ApplicationId, login.Cancellation)).PasswordEnabled)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var moved = await login.Services.RecoveryLogin.ResetAsync(context, transaction, email, login.Cancellation);
        var identifier = AuthenticationContract.TryNormalizeEmail(email, out var normalized) ? normalized : null;
        var next = await login.CurrentAsync(
            context,
            transaction with
            {
                CompletedSteps = [SignInSteps.Identifier, SignInSteps.Reset],
                Identifier = identifier,
                StepVersion = moved.StepVersion,
                ExpiresAt = moved.ExpiresAt,
            },
            binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>
    /// "Continue" at "Use a recovery code": a source or Tenant already past <see cref="RecoveryLoginLimits"/> gets 429 before any
    /// lookup. A Passkey-only User's confirmed, unused code is used, every Session of the User ends, the security notice is
    /// enqueued and the answer is the required Passkey creation, with no Session or cookie, all in one command. Every refusal
    /// (a wrong or used code, any other address, a User blocked meanwhile, or input that isn't an address and a code) answers
    /// the screen again with <see cref="RecoveryLoginErrors.Invalid"/>, alike, keeps only
    /// <c>authentication.recovery_login.failed</c>, and is then counted under the limits, past either 429. A custody failure is
    /// 503 with nothing kept, for every well-formed input alike.
    /// </summary>
    private static async Task RecoveryLoginAsync(HttpContext http)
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

        // A missing email or code is malformed input, refused as a wrong code is: recovery_code_invalid, its event, counted.
        var email = Text(body, "email") ?? string.Empty;
        var code = new Secret<string>(Text(body, "code") ?? string.Empty);
        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        // A stale version, another step, no WebAuthn to create the new Passkey with, or no enabled database Connection (Generic
        // error, as Login): the current step, unchanged, nothing looked up or used.
        if (stepVersion != transaction.StepVersion
            || !transaction.RecoveryLoginPending
            || login.RelyingParty() is null
            || !(await login.Services.SignUp.ReadPolicyAsync(context, transaction.ApplicationId, login.Cancellation)).PasswordEnabled)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // A source or Tenant already past a limit gets 429 for any input before anything is looked up, so the limit tells nothing
        // about the address or the code.
        var limits = login.Services.RecoveryLoginLimits;
        if (await login.OverLimitAsync(limits.Tenant, limits.Source) is { } over)
        {
            await login.AnswerLimitedAsync(over);
            return;
        }

        RecoveryLoginResult result;
        try
        {
            result = await login.Services.RecoveryLogin.UseCodeAsync(context, transaction, email, code, login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            // The code's HMAC couldn't be computed. Nothing is committed, so no code is used.
            await login.CustodyFailedAsync(e);
            return;
        }

        if (result.Status == RecoveryLoginStatus.Invalid)
        {
            // The step is built first; then the request's work is undone and only the refusal's event kept, the same for every
            // cause. Only then is it counted, in its own scope, every refusal alike, so the count tells no account apart.
            var again = await login.CurrentAsync(context, transaction, binding, RecoveryLoginErrors.Invalid);
            await FailureContext.CommitAfterRollbackAsync(scope, login.Services.RecoveryLogin.RecordFailureAsync);
            if (await login.LimitAsync(limits.Tenant, limits.Source) is { } retryAfter)
            {
                await login.AnswerLimitedAsync(retryAfter);
                return;
            }

            await login.AnswerAsync(StatusCodes.Status200OK, again);
            return;
        }

        // The User is held for the required Passkey creation, with no Session: no cookie is set.
        var next = await login.HeldCurrentAsync(context, binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }
}
