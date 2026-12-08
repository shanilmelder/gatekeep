using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Microsoft.AspNetCore.Http;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// Hosted Login's authenticator app enrolment (Story 6.5b, FR-26, AD-24): "Scan with your app" asks for its setup, and "Verify
/// &amp; continue" confirms a code, which stores the factor and starts the Session the enrolment held back. The step itself holds no
/// seed: the setup key, <c>otpauth</c> URI and QR are decrypted only for the reveal's answer, a <see cref="TotpSetupReveal"/> sent
/// <c>no-store</c>. Each request passes the exact-host <c>Origin</c> and the transaction's CSRF token first, and a request for
/// another step, or a stale step version, gets the current step with nothing written.
/// </summary>
internal static partial class LoginEndpoints
{
    /// <summary>The held seed's setup, decrypted now, or the current step when the transaction isn't at "Scan with your app".</summary>
    private static async Task EnrolmentTotpRevealAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !transaction.EnrolmentTotpPending)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // The Tenant disallowed TOTP since the choice: no setup, and the choice again, its seed dropped.
        if (await login.Services.Enrolment.WithdrawDisallowedAsync(context, transaction, login.Cancellation) is { } withdrawn)
        {
            await AnswerChoiceAgainAsync(login, scope, context, binding, withdrawn.StepVersion, withdrawn.ExpiresAt);
            return;
        }

        TotpSetup? setup;
        try
        {
            setup = await login.Services.Enrolment.RevealTotpAsync(context, transaction, login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            await login.CustodyFailedAsync(e);
            return;
        }

        // The User is gone: no account to sign in, as a sign-in would answer.
        if (setup is null)
        {
            await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
            return;
        }

        // Nothing was written: the read ends here. The one kind of response that ever holds the seed, never cached.
        await scope.CommitAsync(login.Cancellation);
        var (key, uri, qr) = setup.SetupKey.Use(value =>
        {
            var otpauth = OtpauthUri(login.Tenant.Name, setup.Account, value);
            return (value, otpauth, TotpSetupQrRenderer.Render(otpauth));
        });
        await login.Pages.WriteRevealAsync(
            http,
            new TotpSetupReveal
            {
                SetupKey = new RevealOnce<string>(key),
                OtpauthUri = new RevealOnce<string>(uri),
                Qr = new RevealOnce<TotpSetupQr>(qr),
            },
            login.Cancellation);
    }

    /// <summary>
    /// "Verify &amp; continue" at "Scan with your app": the right code (the current step or one either side) stores the factor,
    /// completes the enrolment, sets the Session cookie and answers "Save your recovery codes" for a first enrolment, else the
    /// redirect; a wrong one answers the step again with <see cref="EnrolmentTotpErrors.Incorrect"/>, the seed kept, and is then
    /// counted under <see cref="TotpLimits"/>, past either limit 429. A source or Tenant already past a limit gets 429 for any code
    /// before it is checked. Input that isn't six digits gets <see cref="EnrolmentTotpErrors.Incorrect"/> with nothing counted.
    /// </summary>
    private static async Task EnrolmentTotpConfirmAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !transaction.EnrolmentTotpPending)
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

        TotpEnrolmentResult result;
        try
        {
            result = await login.Services.Enrolment.ConfirmTotpAsync(context, transaction, code, login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            // The seed couldn't be read, or the first Recovery Codes couldn't be issued. Nothing is committed, the factor included.
            await login.CustodyFailedAsync(e);
            return;
        }

        switch (result.Status)
        {
            // A User blocked or deleted meanwhile, or a disabled Connection, keeps nothing and answers what a sign-in would.
            case TotpEnrolmentStatus.Blocked:
                await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
                return;
            case TotpEnrolmentStatus.Unavailable:
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
                return;

            // The Tenant disallowed TOTP since the choice: nothing stored, and the choice again, as for a disallowed method.
            case TotpEnrolmentStatus.Disallowed:
                await AnswerChoiceAgainAsync(login, scope, context, binding, result.StepVersion, result.ExpiresAt);
                return;

            // The User gained an authenticator app in another transaction: this one can't complete. Nothing is kept, and it is
            // refused as invalid_transaction, so the User starts over.
            case TotpEnrolmentStatus.Superseded:
                await login.RefuseAsync(scope, StatusCodes.Status400BadRequest, SignInStepResponses.InvalidTransaction, page: false);
                return;
            case TotpEnrolmentStatus.Incorrect:
            {
                // Nothing was written; the seed stands. Only then is a wrong code counted, in its own scope.
                var again = await login.CurrentAsync(context, transaction, binding, EnrolmentTotpErrors.Incorrect);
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

        // The enrolled factor started the Session the enrolment held back; its cookie is set with this answer.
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

    /// <summary>
    /// The Factor choice again, at the transaction's moved version, with the methods the Tenant allows now: after a chosen method
    /// the Tenant disallowed since, an authenticator app (Story 6.5b) or a security key (Story 6.6).
    /// </summary>
    private static async Task AnswerChoiceAgainAsync(
        Login login, TenantScope scope, CommandContext context, Secret<string> binding, int stepVersion, DateTimeOffset expiresAt)
    {
        var methods = await login.Services.Enrolment.MethodsAsync(context, login.Cancellation);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            StepResponse.EnrolmentChoice(
                login.Tenant.Name,
                stepVersion,
                SignInStepResponses.ExpiresIn(expiresAt, login.Services.Time.GetUtcNow()),
                SignInCsrf.Derive(binding),
                methods));
    }

    /// <summary>
    /// The Key URI an authenticator app scans: <c>otpauth://totp/{issuer}:{account}?secret=…&amp;issuer={issuer}&amp;digits=6&amp;period=30</c>,
    /// the issuer the Tenant's display name and each part URL-encoded. With no account the label is the issuer alone.
    /// </summary>
    private static string OtpauthUri(string issuer, string? account, string setupKey)
    {
        var encodedIssuer = Uri.EscapeDataString(issuer);
        var label = string.IsNullOrEmpty(account) ? encodedIssuer : $"{encodedIssuer}:{Uri.EscapeDataString(account)}";
        var digits = Gatekeep.Kernel.Limits.SecurityLimits.TotpDigits.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var period = ((int)Gatekeep.Kernel.Limits.SecurityLimits.TotpStep.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return $"otpauth://totp/{label}?secret={setupKey}&issuer={encodedIssuer}&digits={digits}&period={period}";
    }
}
