using System.Buffers.Text;
using System.Text.Json;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Microsoft.AspNetCore.Http;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// Hosted Login's Passkey offer (Story 6.1): "Create passkey" asks for creation options, the browser's credential is
/// verified and stored, and "Not now" resolves the offer. From Story 6.2, a created Passkey that issued the User's first
/// Recovery Codes answers "Save your recovery codes", and a key custody failure while issuing them answers 503 with nothing kept. Each request passes the exact-host <c>Origin</c> and the
/// transaction's CSRF token first, and a request for another step, or a stale step version, gets the current step with
/// nothing written. The Relying Party is the resolved Tenant's, never a request header's. From Story 6.5a, an enrolment's
/// offer is required: it has no "Not now", and the created Passkey starts the Session, whose cookie its answer sets.
/// </summary>
internal static partial class LoginEndpoints
{
    /// <summary>The largest Passkey body read: 64 KiB, ample for an attestation with no attestation statement.</summary>
    private const int MaxPasskeyBodyBytes = 64 * 1024;

    /// <summary>"Create passkey": the offer again, with fresh creation options whose challenge replaces any earlier one.</summary>
    private static async Task PasskeyOptionsAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !transaction.PasskeyOfferPending || login.RelyingParty() is not { } relyingParty)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // A Session ended or a User gone meanwhile: nothing to register to, so the offer says it didn't work.
        if (await login.Services.PasskeyOffer.BeginAsync(context, transaction, relyingParty, login.Cancellation) is not { } options)
        {
            await login.AnswerCurrentAsync(context, transaction, binding, PasskeyErrors.Failed);
            return;
        }

        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            StepResponse.Passkey(
                login.Tenant.Name,
                transaction.StepVersion,
                SignInStepResponses.ExpiresIn(transaction.ExpiresAt, login.Services.Time.GetUtcNow()),
                SignInCsrf.Derive(binding),
                options: OptionsData(options),
                required: transaction.PasskeyRequired));
    }

    /// <summary>
    /// The created credential: verified against the stored challenge, which is consumed whatever the result. Stored, it
    /// answers the redirect; refused, the offer again with <see cref="PasskeyErrors.Failed"/>, alike for every refusal.
    /// </summary>
    private static async Task PasskeyCreateAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !transaction.PasskeyOfferPending || login.RelyingParty() is not { } relyingParty)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        PasskeyOfferResult result;
        try
        {
            result = await login.Services.PasskeyOffer.FinishAsync(
                context, transaction, relyingParty, Attestation(body!.RootElement), login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            // Story 6.2: the first Passkey's Recovery Codes couldn't be issued. Nothing is committed, the Passkey included.
            await login.CustodyFailedAsync(e);
            return;
        }

        // Story 6.5a: an enrolment whose User was blocked or deleted, or whose Connection was disabled, keeps nothing, the
        // challenge's clearing included, and answers what a sign-in would.
        if (result.Status == PasskeyOfferStatus.Blocked)
        {
            await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
            return;
        }

        if (result.Status == PasskeyOfferStatus.Unavailable)
        {
            await login.AnswerAsync(
                StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
            return;
        }

        await scope.CommitAsync(login.Cancellation);

        var now = login.Services.Time.GetUtcNow();
        if (result.Status != PasskeyOfferStatus.Created)
        {
            await login.AnswerAsync(
                StatusCodes.Status200OK,
                StepResponse.Passkey(
                    login.Tenant.Name,
                    result.StepVersion,
                    SignInStepResponses.ExpiresIn(result.ExpiresAt, now),
                    SignInCsrf.Derive(binding),
                    PasskeyErrors.Failed,
                    required: transaction.PasskeyRequired));
            return;
        }

        // Story 6.5a: an enrolment's Passkey started the Session it held back; its cookie is set with this answer.
        if (result.Session is { } session)
        {
            SignInCookies.SetSession(http, session.Token, session.AbsoluteExpiresAt, now);
        }

        // Story 6.2: a first Passkey's Recovery Codes are shown before the redirect. The step holds none of them.
        var expiresIn = SignInStepResponses.ExpiresIn(result.ExpiresAt, now);
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            result.RecoveryCodesOffered
                ? StepResponse.RecoveryCodes(login.Tenant.Name, result.StepVersion, expiresIn, SignInCsrf.Derive(binding))
                : StepResponse.Redirect(login.Tenant.Name, result.StepVersion, expiresIn, SignInStepResponses.ResumeLocation(transaction.Parameters)));
    }

    /// <summary>"Not now": the offer resolved, and the redirect that resumes the authorization request.</summary>
    private static async Task PasskeySkipAsync(HttpContext http)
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

        // Story 6.5a: an enrolment's offer is required, so it has no "Not now".
        if (stepVersion != transaction.StepVersion || !transaction.PasskeyOfferPending || transaction.PasskeyRequired)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var moved = await login.Services.PasskeyOffer.SkipAsync(context, transaction, login.Cancellation);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            StepResponse.Redirect(
                login.Tenant.Name,
                moved.StepVersion,
                SignInStepResponses.ExpiresIn(moved.ExpiresAt, login.Services.Time.GetUtcNow()),
                SignInStepResponses.ResumeLocation(transaction.Parameters)));
    }

    /// <summary>
    /// The creation options in WebAuthn's JSON form, every binary value base64url with no padding; from Story 6.6 a security key's
    /// as well, with its <c>authenticatorAttachment</c>.
    /// </summary>
    private static PasskeyCreationOptionsData OptionsData(WebAuthnCreationOptions options) =>
        new(
            new PasskeyRelyingPartyData(options.RelyingParty.Id, options.RelyingParty.Name),
            new PasskeyUserData(Base64Url.EncodeToString(options.User.Handle), options.User.Name, options.User.DisplayName),
            Base64Url.EncodeToString(options.Challenge),
            [.. options.PublicKeyParameters.Select(p => new PasskeyPublicKeyParameterData(p.Type, p.Algorithm))],
            options.TimeoutMilliseconds,
            options.Attestation,
            new PasskeyAuthenticatorSelectionData(options.ResidentKey, options.UserVerification, options.AuthenticatorAttachment),
            [.. options.ExcludeCredentials.Select(c => new PasskeyCredentialData(c.Type, Base64Url.EncodeToString(c.Id), c.Transports))]);

    /// <summary>
    /// The body's <c>credential</c>, the browser's attestation response in WebAuthn's JSON form, or null when it isn't one:
    /// a <c>public-key</c> credential whose <c>id</c> is its <c>rawId</c>, with base64url client data and attestation object.
    /// </summary>
    private static WebAuthnAttestation? Attestation(JsonElement body)
    {
        if (!body.TryGetProperty("credential", out var credential) || credential.ValueKind != JsonValueKind.Object
            || ElementText(credential, "type") != "public-key"
            || ElementText(credential, "id") is not { } id
            || DecodeBase64Url(ElementText(credential, "rawId")) is not { Length: > 0 } rawId
            || id != Base64Url.EncodeToString(rawId)
            || !credential.TryGetProperty("response", out var response) || response.ValueKind != JsonValueKind.Object
            || DecodeBase64Url(ElementText(response, "clientDataJSON")) is not { Length: > 0 } clientData
            || DecodeBase64Url(ElementText(response, "attestationObject")) is not { Length: > 0 } attestationObject)
        {
            return null;
        }

        var transports = response.TryGetProperty("transports", out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().Where(t => t.ValueKind == JsonValueKind.String).Select(t => t.GetString()!).ToList()
            : [];
        return new WebAuthnAttestation(rawId, clientData, attestationObject, transports);
    }

    private static string? ElementText(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static byte[]? DecodeBase64Url(string? value)
    {
        if (value is null)
        {
            return null;
        }

        try
        {
            return Base64Url.DecodeFromChars(value);
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
