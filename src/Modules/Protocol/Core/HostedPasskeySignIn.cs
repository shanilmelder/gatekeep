using System.Buffers.Text;
using System.Text.Json;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Microsoft.AspNetCore.Http;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// Passkey sign-in at Hosted Login's Login step (Story 6.3, FR-21): the card asks for request options, alike for every caller,
/// and the browser's assertion is verified against the stored challenge, which is consumed whatever the result. A verified one
/// starts a Session and answers the redirect, with no further step. A refused one answers Login with
/// <see cref="PasskeyErrors.Failed"/>, identical for an unknown credential and a known one that failed (NFR-20), and is
/// counted per source and per Tenant afterwards, in its own committed scope; a failure past either limit answers 429. A valid
/// assertion is never counted. Each request passes the exact-host <c>Origin</c> and the transaction's CSRF token first, and
/// a request at another step, or with a stale step version, gets the current step with nothing written. The Relying Party is
/// the resolved Tenant's, never a request header's.
/// </summary>
internal static partial class LoginEndpoints
{
    /// <summary>Login again, with fresh request options whose challenge replaces any earlier one. Not rate limited.</summary>
    private static async Task PasskeySignInOptionsAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || transaction.CompletedSteps.Count != 0 || login.RelyingParty() is not { } relyingParty)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // Only while Login itself shows: with no Connection enabled for the Application it is Generic error, and so is this.
        var current = await login.CurrentAsync(context, transaction, binding);
        if (current.Data is not LoginData data)
        {
            await login.AnswerAsync(StatusCodes.Status200OK, current);
            return;
        }

        var options = await login.Services.PasskeySignIn.BeginAsync(context, transaction, relyingParty, login.Cancellation);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, current with { Data = data with { PasskeyOptions = RequestOptionsData(options) } });
    }

    /// <summary>
    /// The browser's assertion: verified against the stored challenge, consumed whatever the result. Verified, it answers the
    /// redirect; refused, Login again with <see cref="PasskeyErrors.Failed"/>, alike for every refusal, or 429 past a limit.
    /// </summary>
    private static async Task PasskeySignInAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || transaction.CompletedSteps.Count != 0 || login.RelyingParty() is not { } relyingParty)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var result = await login.Services.PasskeySignIn.FinishAsync(
            context,
            transaction,
            relyingParty,
            Assertion(body!.RootElement),
            SignInCookies.Read(http, ProtocolContract.SessionCookie),
            login.Cancellation);
        var now = login.Services.Time.GetUtcNow();

        switch (result.Status)
        {
            case PasskeySignInStatus.Authenticated when result.Session is { } session:
                await scope.CommitAsync(login.Cancellation);
                SignInCookies.SetSession(http, session.Token, session.AbsoluteExpiresAt, login.Services.Time.GetUtcNow());
                await login.AnswerAsync(
                    StatusCodes.Status200OK,
                    StepResponse.Redirect(
                        login.Tenant.Name,
                        result.StepVersion,
                        SignInStepResponses.ExpiresIn(result.ExpiresAt, now),
                        SignInStepResponses.ResumeLocation(transaction.Parameters)));
                return;

            case PasskeySignInStatus.Blocked:
                // Story 5.4: only after a verified assertion. The challenge stays consumed; no Session or step.
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
                return;

            case PasskeySignInStatus.Unavailable:
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
                return;

            default:
            {
                // The step is built first, alike for every refusal; then the challenge's clearing (and an attributed refusal's
                // event) is kept, and only then is the failure counted, in its own committed scope.
                var failed = await login.CurrentAsync(context, transaction with { StepVersion = result.StepVersion }, binding, PasskeyErrors.Failed);
                await scope.CommitAsync(login.Cancellation);
                if (await login.LimitAsync(login.Services.PasskeySignInLimits.Tenant, login.Services.PasskeySignInLimits.Source) is { } retryAfter)
                {
                    await login.AnswerLimitedAsync(retryAfter);
                    return;
                }

                await login.AnswerAsync(StatusCodes.Status200OK, failed);
                return;
            }
        }
    }

    /// <summary>The request options in WebAuthn's JSON form, the challenge base64url with no padding.</summary>
    private static PasskeyRequestOptionsData RequestOptionsData(WebAuthnRequestOptions options) =>
        new(
            Base64Url.EncodeToString(options.Challenge),
            options.RpId,
            options.TimeoutMilliseconds,
            options.UserVerification,
            [.. options.AllowCredentials.Select(c => new PasskeyCredentialData(c.Type, Base64Url.EncodeToString(c.Id), c.Transports))]);

    /// <summary>
    /// The body's <c>credential</c>, the browser's assertion response in WebAuthn's JSON form, or null when it isn't one: a
    /// <c>public-key</c> credential whose <c>id</c> is its <c>rawId</c>, with base64url client data, authenticator data and
    /// signature. An absent or null user handle reaches the ceremony, which refuses it; one that isn't base64url is malformed.
    /// </summary>
    private static WebAuthnAssertion? Assertion(JsonElement body)
    {
        if (!body.TryGetProperty("credential", out var credential) || credential.ValueKind != JsonValueKind.Object
            || ElementText(credential, "type") != "public-key"
            || ElementText(credential, "id") is not { } id
            || DecodeBase64Url(ElementText(credential, "rawId")) is not { Length: > 0 } rawId
            || id != Base64Url.EncodeToString(rawId)
            || !credential.TryGetProperty("response", out var response) || response.ValueKind != JsonValueKind.Object
            || DecodeBase64Url(ElementText(response, "clientDataJSON")) is not { Length: > 0 } clientData
            || DecodeBase64Url(ElementText(response, "authenticatorData")) is not { Length: > 0 } authenticatorData
            || DecodeBase64Url(ElementText(response, "signature")) is not { Length: > 0 } signature)
        {
            return null;
        }

        byte[]? userHandle = null;
        if (ElementText(response, "userHandle") is { } encoded && (userHandle = DecodeBase64Url(encoded)) is null)
        {
            return null;
        }

        return new WebAuthnAssertion(rawId, clientData, authenticatorData, signature, userHandle);
    }
}
