using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Microsoft.AspNetCore.Http;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// Hosted Login's security key enrolment (Story 6.6, FR-26, AD-24): "Use security key" asks for a security key's creation options,
/// and the browser's credential is verified and stored as a security key, which starts the Session the enrolment held back. Each
/// request passes the exact-host <c>Origin</c> and the transaction's CSRF token first, and a request for another step, or a stale
/// step version, gets the current step with nothing written. The Relying Party is the resolved Tenant's, never a request header's.
/// Once the Tenant disallows security keys, neither request stores anything and the answer is the Factor choice again. Neither
/// is rate limited, as the Passkey offer's requests aren't.
/// </summary>
internal static partial class LoginEndpoints
{
    /// <summary>"Use security key": the step again, with fresh creation options whose challenge replaces any earlier one.</summary>
    private static async Task EnrolmentSecurityKeyOptionsAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !transaction.EnrolmentSecurityKeyPending || login.RelyingParty() is not { } relyingParty)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // The Tenant disallowed security keys since the choice: no options, and the choice again, the challenge dropped.
        if (await login.Services.Enrolment.WithdrawDisallowedAsync(context, transaction, login.Cancellation) is { } withdrawn)
        {
            await AnswerChoiceAgainAsync(login, scope, context, binding, withdrawn.StepVersion, withdrawn.ExpiresAt);
            return;
        }

        // The User is gone: no account to sign in, as a sign-in would answer. Nothing was written.
        if (await login.Services.SecurityKeyEnrolment.BeginAsync(context, transaction, relyingParty, login.Cancellation) is not { } options)
        {
            await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
            return;
        }

        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            StepResponse.EnrolmentSecurityKey(
                login.Tenant.Name,
                transaction.StepVersion,
                SignInStepResponses.ExpiresIn(transaction.ExpiresAt, login.Services.Time.GetUtcNow()),
                SignInCsrf.Derive(binding),
                options: OptionsData(options)));
    }

    /// <summary>
    /// The registered key: verified against the stored challenge, which is consumed whatever the result. Stored as a security key,
    /// it completes the enrolment, sets the Session cookie and answers "Save your recovery codes" for a first enrolment, else the
    /// redirect. A key already set up answers the step again with <see cref="SecurityKeyErrors.Registered"/>, and every other refusal
    /// with <see cref="SecurityKeyErrors.Failed"/>.
    /// </summary>
    private static async Task EnrolmentSecurityKeyAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !transaction.EnrolmentSecurityKeyPending || login.RelyingParty() is not { } relyingParty)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        SecurityKeyEnrolmentResult result;
        try
        {
            result = await login.Services.SecurityKeyEnrolment.FinishAsync(
                context, transaction, relyingParty, Attestation(body!.RootElement), login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            // The first Recovery Codes couldn't be issued. Nothing is committed, the key included.
            await login.CustodyFailedAsync(e);
            return;
        }

        var now = login.Services.Time.GetUtcNow();
        switch (result.Status)
        {
            // A User blocked or deleted meanwhile, or a disabled Connection, keeps nothing, the challenge's clearing included, and
            // answers what a sign-in would.
            case SecurityKeyEnrolmentStatus.Blocked:
                await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
                return;
            case SecurityKeyEnrolmentStatus.Unavailable:
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
                return;

            // The Tenant disallowed security keys since the choice: nothing stored, and the choice again, as for a disallowed method.
            case SecurityKeyEnrolmentStatus.Disallowed:
                await AnswerChoiceAgainAsync(login, scope, context, binding, result.StepVersion, result.ExpiresAt);
                return;

            // Only the challenge's consumption is kept; the step stands with its error.
            case SecurityKeyEnrolmentStatus.AlreadyRegistered:
            case SecurityKeyEnrolmentStatus.Failed:
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(
                    StatusCodes.Status200OK,
                    StepResponse.EnrolmentSecurityKey(
                        login.Tenant.Name,
                        result.StepVersion,
                        SignInStepResponses.ExpiresIn(result.ExpiresAt, now),
                        SignInCsrf.Derive(binding),
                        result.Status == SecurityKeyEnrolmentStatus.AlreadyRegistered ? SecurityKeyErrors.Registered : SecurityKeyErrors.Failed));
                return;
        }

        await scope.CommitAsync(login.Cancellation);

        // The enrolled key started the Session the enrolment held back; its cookie is set with this answer.
        if (result.Session is { } session)
        {
            SignInCookies.SetSession(http, session.Token, session.AbsoluteExpiresAt, now);
        }

        // Story 6.2: a first enrolment's Recovery Codes are shown before the redirect. The step holds none of them.
        var expiresIn = SignInStepResponses.ExpiresIn(result.ExpiresAt, now);
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            result.RecoveryCodesOffered
                ? StepResponse.RecoveryCodes(login.Tenant.Name, result.StepVersion, expiresIn, SignInCsrf.Derive(binding))
                : StepResponse.Redirect(login.Tenant.Name, result.StepVersion, expiresIn, SignInStepResponses.ResumeLocation(transaction.Parameters)));
    }
}
