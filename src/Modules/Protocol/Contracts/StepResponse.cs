using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Gatekeep.Kernel.Secrets;
using Microsoft.AspNetCore.Http;

namespace Gatekeep.Modules.Protocol.Contracts;

/// <summary>
/// One Hosted Login step, as its page embeds it and the client renders it (AD-21, Story 4.1):
/// <c>{step, stepVersion, expiresInSeconds, data, csrfToken}</c>. <see cref="Step"/> is a snake_case step
/// name, the client's only key to its screen, and <see cref="Data"/> that screen's props. A new step is a
/// new data record and a factory here; the page writer serializes any of them unchanged.
/// </summary>
public sealed record StepResponse(string Step, int StepVersion, int? ExpiresInSeconds, object Data, string? CsrfToken)
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        // The page writer makes the JSON safe inside its script element; nothing else is escaped here.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>
    /// Generic error (FR-33): the Tenant's name, the error's code and the request's trace ID, and nothing
    /// else, since the request it answers isn't trusted. It never expires and holds no CSRF token.
    /// </summary>
    public static StepResponse GenericError(string tenant, string code, string traceId) =>
        new(StepNames.GenericError, 1, null, new GenericErrorData(tenant, code, traceId), null);

    /// <summary>
    /// Login (Story 4.2): the identifier step, at <paramref name="stepVersion"/>, with its remaining life and the
    /// transaction's CSRF token. <paramref name="email"/> is the email kept from an earlier attempt, if any, and
    /// <paramref name="error"/> a field error's code, such as <see cref="LoginErrors.EmailInvalid"/>, or (Story 6.3)
    /// <see cref="PasskeyErrors.Failed"/> after a refused Passkey sign-in, which the card shows as a Banner. From Story 6.3,
    /// <paramref name="passkeyOptions"/> are Passkey sign-in's request options when this answers a request for them, else null.
    /// </summary>
    public static StepResponse Login(
        string tenant,
        int stepVersion,
        int expiresInSeconds,
        string csrfToken,
        string? email,
        string? error = null,
        bool signupEnabled = false,
        PasskeyRequestOptionsData? passkeyOptions = null) =>
        new(StepNames.Login, stepVersion, expiresInSeconds, new LoginData(tenant, email, error, signupEnabled, passkeyOptions), csrfToken);

    /// <summary>
    /// Signup (Story 4.7): the email carried from Login, the password policy the strength meter checks in the browser, and a
    /// field error: <see cref="SignupErrors.EmailInvalid"/>, <see cref="SignupErrors.TermsRequired"/> (Story 4.8), or
    /// <see cref="SignupErrors.PasswordRule"/> with each failing rule's code in <paramref name="rules"/>. From Story 4.8,
    /// <paramref name="termsUrl"/> is the Tenant's terms URL, or null; with one, Signup asks the User to accept it.
    /// </summary>
    public static StepResponse Signup(
        string tenant,
        int stepVersion,
        int expiresInSeconds,
        string csrfToken,
        string? email,
        SignupPolicyData policy,
        string? error = null,
        IReadOnlyList<string>? rules = null,
        string? termsUrl = null) =>
        new(StepNames.Signup, stepVersion, expiresInSeconds, new SignupData(tenant, email, policy, error, rules ?? [], termsUrl), csrfToken);

    /// <summary>
    /// The Password step (Story 4.9): the email recorded at Login, shown in the identifier chip and held in the form's
    /// read-only <c>username</c> field, and the error <see cref="PasswordErrors.Incorrect"/> after a failed submit, alike
    /// for every account.
    /// </summary>
    public static StepResponse Password(string tenant, int stepVersion, int expiresInSeconds, string csrfToken, string? email, string? error = null) =>
        new(StepNames.Password, stepVersion, expiresInSeconds, new PasswordData(tenant, email, error), csrfToken);

    /// <summary>
    /// Login's "Use a recovery code" (Story 6.8b): the email to fill in, if any, and the error
    /// <see cref="RecoveryLoginErrors.Invalid"/> after a refused code, alike for every address and cause. It never holds a code,
    /// nor says whether the address has an account. From Story 6.9b, <paramref name="emailRecovery"/> shows "No codes? Recover by
    /// email": the Tenant's email recovery is effective, which says nothing of any User.
    /// </summary>
    public static StepResponse RecoveryLogin(
        string tenant, int stepVersion, int expiresInSeconds, string csrfToken, string? email, string? error = null, bool emailRecovery = false) =>
        new(StepNames.RecoveryLogin, stepVersion, expiresInSeconds, new RecoveryLoginData(tenant, email, error, emailRecovery), csrfToken);

    /// <summary>
    /// Email verification required (Story 4.7): the address the link went to, whether this answers "Resend email", and the
    /// error <see cref="VerifyEmailErrors.NotVerifiedYet"/> for "I've verified, continue" before the link was used.
    /// </summary>
    public static StepResponse VerifyEmail(
        string tenant, int stepVersion, int expiresInSeconds, string csrfToken, string? email, bool resent = false, string? error = null) =>
        new(StepNames.VerifyEmail, stepVersion, expiresInSeconds, new VerifyEmailData(tenant, email, resent, error), csrfToken);

    /// <summary>
    /// Email verified (Story 4.7): <see cref="EmailVerifiedContinuations.App"/> with the resume <paramref name="location"/>
    /// when the link was opened in the browser that signed up and its Session started, else
    /// <see cref="EmailVerifiedContinuations.Close"/> with none. It needs no CSRF token.
    /// </summary>
    public static StepResponse EmailVerified(string tenant, string? location) =>
        new(
            StepNames.EmailVerified,
            1,
            null,
            new EmailVerifiedData(tenant, location is null ? EmailVerifiedContinuations.Close : EmailVerifiedContinuations.App, location),
            null);

    /// <summary>
    /// Link expired (Story 4.7): "This link has expired or was already used.", for a malformed, foreign, unknown, expired or
    /// used link. <paramref name="token"/> is the link's own value, kept only when it has a link's shape, which "Send a new
    /// link" posts back with <paramref name="csrfToken"/>, the link-bound token; without one there is nothing to send.
    /// <paramref name="purpose"/> (Story 4.11) is <see cref="LinkPurposes.Verification"/> or <see cref="LinkPurposes.Reset"/>,
    /// which says where "Send a new link" posts.
    /// </summary>
    public static StepResponse LinkExpired(string tenant, string? token, string? csrfToken, string purpose = LinkPurposes.Verification) =>
        new(StepNames.LinkExpired, 1, null, new LinkExpiredData(tenant, token, purpose), token is null ? null : csrfToken);

    /// <summary>The neutral "If an account exists for that email, we've sent a link." (Story 4.7), the same whatever was sent.</summary>
    public static StepResponse LinkSent(string tenant) =>
        new(StepNames.LinkSent, 1, null, new LinkSentData(tenant, Back: false), null);

    /// <summary>
    /// The neutral confirmation after a reset request (Story 4.11), the same for every address, on the sign-in transaction:
    /// its step version, life and CSRF token, so "Back to login" can post. Only those differ between two answers.
    /// </summary>
    public static StepResponse ResetLinkSent(string tenant, int stepVersion, int expiresInSeconds, string csrfToken) =>
        new(StepNames.LinkSent, stepVersion, expiresInSeconds, new LinkSentData(tenant, Back: true), csrfToken);

    /// <summary>
    /// Forgot password (Story 4.11): the email carried from the Password step, and the error
    /// <see cref="ForgotPasswordErrors.EmailInvalid"/> for an address that isn't one.
    /// </summary>
    public static StepResponse ForgotPassword(string tenant, int stepVersion, int expiresInSeconds, string csrfToken, string? email, string? error = null) =>
        new(StepNames.ForgotPassword, stepVersion, expiresInSeconds, new ForgotPasswordData(tenant, email, error), csrfToken);

    /// <summary>
    /// Reset password (Story 4.11): a usable reset link's page, with the policy the strength meter checks, and an error:
    /// <see cref="ResetPasswordErrors.PasswordMismatch"/>, or <see cref="ResetPasswordErrors.PasswordRule"/> with each
    /// failing rule in <paramref name="rules"/>. <paramref name="csrfToken"/> is the reset-link-bound token, and
    /// <paramref name="email"/> the link User's, for password managers' username field. It holds no link: the page keeps the
    /// one in its address.
    /// </summary>
    public static StepResponse ResetPassword(
        string tenant, string csrfToken, SignupPolicyData policy, string? email, string? error = null, IReadOnlyList<string>? rules = null) =>
        new(StepNames.ResetPassword, 1, null, new ResetPasswordData(tenant, email, policy, error, rules ?? []), csrfToken);

    /// <summary>
    /// Set your password (Story 5.3): a usable account setup link's page, with the Tenant's database Connection policy the
    /// strength meter checks, the link User's email, shown, and an error: <see cref="ResetPasswordErrors.PasswordMismatch"/>,
    /// or <see cref="ResetPasswordErrors.PasswordRule"/> with each failing rule in <paramref name="rules"/>. Reset password's
    /// props, and like it <paramref name="csrfToken"/> is the reset-link-bound token and it holds no link.
    /// </summary>
    public static StepResponse SetPassword(
        string tenant, string csrfToken, SignupPolicyData policy, string? email, string? error = null, IReadOnlyList<string>? rules = null) =>
        new(StepNames.SetPassword, 1, null, new ResetPasswordData(tenant, email, policy, error, rules ?? []), csrfToken);

    /// <summary>
    /// Password changed (Story 4.11): <see cref="PasswordChangedContinuations.Login"/> when this browser's sign-in went back
    /// to Login, so "Log in" goes there; otherwise <see cref="PasswordChangedContinuations.Close"/>. No CSRF token. With
    /// <paramref name="setup"/> (Story 5.3) it is an account setup's: "Password set" and "You can now sign in.".
    /// </summary>
    public static StepResponse PasswordChanged(string tenant, bool login, bool setup = false) =>
        new(
            StepNames.PasswordChanged,
            1,
            null,
            new PasswordChangedData(tenant, login ? PasswordChangedContinuations.Login : PasswordChangedContinuations.Close, setup),
            null);

    /// <summary>
    /// Blocked account (Story 5.4): an Admin blocked the User, shown only after the correct password. No action, no
    /// transaction step and no CSRF token: only an Admin's Unblock ends it.
    /// </summary>
    public static StepResponse Blocked(string tenant) =>
        new(StepNames.Blocked, 1, null, new BlockedData(tenant), null);

    /// <summary>
    /// The logout confirmation (Story 4.13): "Log out of {Tenant}?", for a browser with a live Session. It carries the
    /// end-session request's own parameters, which "Log out" posts back so the redirect is decided again, and the
    /// Session-bound logout CSRF token. It has no transaction, so no version or life.
    /// </summary>
    public static StepResponse Logout(string tenant, string csrfToken, LogoutData parameters) =>
        new(StepNames.Logout, 1, null, parameters with { Tenant = tenant }, csrfToken);

    /// <summary>
    /// A completed logout (Story 4.13): <paramref name="redirectTo"/> is the Application's registered logout URL, with
    /// <c>state</c>, that the client opens at once with a top-level GET, decided on the server for this request; with
    /// none, "You're logged out." with no action. No CSRF token.
    /// </summary>
    public static StepResponse LoggedOut(string tenant, string? redirectTo) =>
        new(StepNames.LoggedOut, 1, null, new LoggedOutData(tenant, redirectTo), null);

    /// <summary>
    /// The Passkey offer (Story 6.1): "Create a passkey" after a sign-up's verified email, at <paramref name="stepVersion"/>
    /// with the transaction's CSRF token. <paramref name="options"/> are the creation options when this answers a request
    /// for them, else null, and <paramref name="error"/> <see cref="PasskeyErrors.Failed"/> after a refused registration. With
    /// <paramref name="required"/> (Story 6.5a) it is an enrolment's, with no "Not now".
    /// </summary>
    public static StepResponse Passkey(
        string tenant,
        int stepVersion,
        int expiresInSeconds,
        string csrfToken,
        string? error = null,
        PasskeyCreationOptionsData? options = null,
        bool required = false) =>
        new(StepNames.Passkey, stepVersion, expiresInSeconds, new PasskeyData(tenant, error, options, required), csrfToken);

    /// <summary>
    /// "Confirm it's your email" (Story 6.5a): the code check before a first-Factor enrolment at sign-in, at
    /// <paramref name="stepVersion"/> with the transaction's CSRF token. <paramref name="email"/> is the address the code went
    /// to, <paramref name="resent"/> whether this answers "Send a new code", and <paramref name="error"/> one of
    /// <see cref="EnrolmentCodeErrors"/>, with <paramref name="attemptsLeft"/> for <see cref="EnrolmentCodeErrors.Incorrect"/>.
    /// It never holds the code.
    /// </summary>
    public static StepResponse EnrolmentCode(
        string tenant,
        int stepVersion,
        int expiresInSeconds,
        string csrfToken,
        string? email,
        string? error = null,
        int? attemptsLeft = null,
        bool resent = false) =>
        new(StepNames.EnrolmentCode, stepVersion, expiresInSeconds, new EnrolmentCodeData(tenant, email, error, attemptsLeft, resent), csrfToken);

    /// <summary>
    /// "Secure your account" (Story 6.5a): the methods the User can enrol, at <paramref name="stepVersion"/> with the
    /// transaction's CSRF token. Shown even with one method, so later Factors only add rows.
    /// </summary>
    public static StepResponse EnrolmentChoice(string tenant, int stepVersion, int expiresInSeconds, string csrfToken, IReadOnlyList<string> methods) =>
        new(StepNames.EnrolmentChoice, stepVersion, expiresInSeconds, new EnrolmentChoiceData(tenant, methods), csrfToken);

    /// <summary>
    /// "Scan with your app" (Story 6.5b): an authenticator app's enrolment, at <paramref name="stepVersion"/> with the transaction's
    /// CSRF token. It holds no seed, setup key or QR: the client asks for them at <see cref="ProtocolContract.EnrolmentTotpPath"/>.
    /// <paramref name="error"/> is <see cref="EnrolmentTotpErrors.Incorrect"/> after a wrong code; the seed stands.
    /// </summary>
    public static StepResponse EnrolmentTotp(string tenant, int stepVersion, int expiresInSeconds, string csrfToken, string? error = null) =>
        new(StepNames.EnrolmentTotp, stepVersion, expiresInSeconds, new EnrolmentTotpData(tenant, error), csrfToken);

    /// <summary>
    /// "Enter your code" (Story 6.7a): sign-in's authenticator app challenge after the first factor under Always, at
    /// <paramref name="stepVersion"/> with the transaction's CSRF token. <paramref name="error"/> is <see cref="MfaTotpErrors.Incorrect"/>
    /// after a wrong, reused or malformed code, alike, and <see cref="MfaTotpErrors.AttemptsExhausted"/> once the challenge is retired.
    /// From Story 6.7b, <paramref name="otherMethods"/> shows "Try another method": the User holds two or more methods.
    /// </summary>
    public static StepResponse MfaTotp(
        string tenant, int stepVersion, int expiresInSeconds, string csrfToken, string? error = null, bool otherMethods = false) =>
        new(StepNames.MfaTotp, stepVersion, expiresInSeconds, new MfaTotpData(tenant, error, otherMethods), csrfToken);

    /// <summary>
    /// "Use your security key" at the MFA challenge (Story 6.7b), at <paramref name="stepVersion"/> with the transaction's CSRF
    /// token. <paramref name="options"/> are a second factor's request options when this answers a request for them, else null;
    /// <paramref name="error"/> is <see cref="MfaSecurityKeyErrors.Failed"/> after a refused assertion, or
    /// <see cref="MfaSecurityKeyErrors.AttemptsExhausted"/> once the challenge is retired; <paramref name="otherMethods"/> shows
    /// "Try another method".
    /// </summary>
    public static StepResponse MfaSecurityKey(
        string tenant,
        int stepVersion,
        int expiresInSeconds,
        string csrfToken,
        string? error = null,
        bool otherMethods = false,
        PasskeyRequestOptionsData? options = null) =>
        new(StepNames.MfaSecurityKey, stepVersion, expiresInSeconds, new MfaWebAuthnData(tenant, error, otherMethods, options), csrfToken);

    /// <summary>
    /// "Use your passkey" at the MFA challenge (Story 6.7b), as <see cref="MfaSecurityKey"/>, its error
    /// <see cref="MfaPasskeyErrors.Failed"/> or <see cref="MfaPasskeyErrors.AttemptsExhausted"/>.
    /// </summary>
    public static StepResponse MfaPasskey(
        string tenant,
        int stepVersion,
        int expiresInSeconds,
        string csrfToken,
        string? error = null,
        bool otherMethods = false,
        PasskeyRequestOptionsData? options = null) =>
        new(StepNames.MfaPasskey, stepVersion, expiresInSeconds, new MfaWebAuthnData(tenant, error, otherMethods, options), csrfToken);

    /// <summary>
    /// "Choose another method" (Story 6.7b): the methods the held User may pass the challenge with, strongest first, at
    /// <paramref name="stepVersion"/> with the transaction's CSRF token. Never a method the User doesn't hold or the Tenant disallows.
    /// </summary>
    public static StepResponse MfaChoice(string tenant, int stepVersion, int expiresInSeconds, string csrfToken, IReadOnlyList<string> methods) =>
        new(StepNames.MfaChoice, stepVersion, expiresInSeconds, new MfaChoiceData(tenant, methods), csrfToken);

    /// <summary>
    /// "Use a recovery code" at the MFA challenge (Story 6.8a), reached from "Choose another method", at
    /// <paramref name="stepVersion"/> with the transaction's CSRF token. <paramref name="error"/> is
    /// <see cref="MfaRecoveryCodeErrors.Invalid"/> after a wrong, used or malformed code, alike, and
    /// <see cref="MfaRecoveryCodeErrors.AttemptsExhausted"/> once the challenge is retired; <paramref name="otherMethods"/> shows
    /// "Try another method". It never holds a code, nor how many remain.
    /// </summary>
    public static StepResponse MfaRecoveryCode(
        string tenant, int stepVersion, int expiresInSeconds, string csrfToken, string? error = null, bool otherMethods = false) =>
        new(StepNames.MfaRecoveryCode, stepVersion, expiresInSeconds, new MfaRecoveryCodeData(tenant, error, otherMethods), csrfToken);

    /// <summary>
    /// "Use your security key" (Story 6.6): a security key's enrolment, at <paramref name="stepVersion"/> with the transaction's
    /// CSRF token. <paramref name="options"/> are its creation options when this answers a request for them, else null, and
    /// <paramref name="error"/> one of <see cref="SecurityKeyErrors"/> after a refused registration.
    /// </summary>
    public static StepResponse EnrolmentSecurityKey(
        string tenant, int stepVersion, int expiresInSeconds, string csrfToken, string? error = null, PasskeyCreationOptionsData? options = null) =>
        new(StepNames.EnrolmentSecurityKey, stepVersion, expiresInSeconds, new EnrolmentSecurityKeyData(tenant, error, options), csrfToken);

    /// <summary>
    /// "Save your recovery codes" (Story 6.2): after a first enrolment issued the User's Recovery Codes, at
    /// <paramref name="stepVersion"/> with the transaction's CSRF token. It holds no code: the client asks for them at
    /// <see cref="ProtocolContract.RecoveryCodesPath"/>. <paramref name="error"/> is <see cref="RecoveryCodesErrors.Unsaved"/>
    /// after Continue without "I've saved these codes".
    /// </summary>
    public static StepResponse RecoveryCodes(string tenant, int stepVersion, int expiresInSeconds, string csrfToken, string? error = null) =>
        new(StepNames.RecoveryCodes, stepVersion, expiresInSeconds, new RecoveryCodesData(tenant, error), csrfToken);

    /// <summary>
    /// "Recover your account" (Story 6.9b): a usable email recovery offer link's page, with "Start recovery".
    /// <paramref name="csrfToken"/> is the offer-link-bound token. It holds no link: the page keeps the one in its address.
    /// </summary>
    public static StepResponse EmailRecoveryOffer(string tenant, string csrfToken) =>
        new(StepNames.EmailRecoveryOffer, 1, null, new EmailRecoveryData(tenant), csrfToken);

    /// <summary>
    /// "Your recovery starts in 24 hours." (Story 6.9b): after "Start recovery", alike whether it started one or one was already
    /// under way. No action and no CSRF token.
    /// </summary>
    public static StepResponse EmailRecoveryWaiting(string tenant) =>
        new(StepNames.EmailRecoveryWaiting, 1, null, new EmailRecoveryData(tenant), null);

    /// <summary>
    /// "Cancel recovery?" (Story 6.9b): a usable cancel link's page, with "Cancel recovery". <paramref name="csrfToken"/> is the
    /// cancel-link-bound token. It holds no link.
    /// </summary>
    public static StepResponse EmailRecoveryCancel(string tenant, string csrfToken) =>
        new(StepNames.EmailRecoveryCancel, 1, null, new EmailRecoveryData(tenant), csrfToken);

    /// <summary>"Recovery cancelled. Your account hasn't changed." (Story 6.9b): no action and no CSRF token.</summary>
    public static StepResponse EmailRecoveryCancelled(string tenant) =>
        new(StepNames.EmailRecoveryCancelled, 1, null, new EmailRecoveryData(tenant), null);

    /// <summary>
    /// "Set up a new passkey" (Story 6.9b): a usable enrol link's page, with "Create passkey". <paramref name="csrfToken"/> is the
    /// enrol-link-bound token, and <paramref name="options"/> the creation options when this answers a request for them, else
    /// null. It holds no link.
    /// </summary>
    public static StepResponse EmailRecoveryEnrol(string tenant, string csrfToken, PasskeyCreationOptionsData? options = null) =>
        new(StepNames.EmailRecoveryEnrol, 1, null, new EmailRecoveryEnrolData(tenant, options), csrfToken);

    /// <summary>
    /// A redirect (Story 4.2): the client follows <paramref name="location"/>, a same-origin path, with a top-level
    /// GET. It leaves the step and needs no CSRF token.
    /// </summary>
    public static StepResponse Redirect(string tenant, int stepVersion, int? expiresInSeconds, string location) =>
        new(StepNames.Redirect, stepVersion, expiresInSeconds, new RedirectData(tenant, location), null);

    /// <summary>The step as JSON, with camelCase names and every field present, nulls included.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, Json);
}

/// <summary>The Hosted Login step names (snake_case) the client maps to screens.</summary>
public static class StepNames
{
    public const string GenericError = "generic_error";

    /// <summary>Login's identifier step (Story 4.2).</summary>
    public const string Login = "login";

    /// <summary>A step that leaves Hosted Login by a top-level GET (Story 4.2).</summary>
    public const string Redirect = "redirect";

    /// <summary>The Password step, after Login's email (Story 4.9).</summary>
    public const string Password = "password";

    /// <summary>Signup: email, password and the strength meter (Story 4.7).</summary>
    public const string Signup = "signup";

    /// <summary>Email verification required, after a sign-up (Story 4.7).</summary>
    public const string VerifyEmail = "verify_email";

    /// <summary>A verification link was used (Story 4.7).</summary>
    public const string EmailVerified = "email_verified";

    /// <summary>A verification link that can't be used (Story 4.7).</summary>
    public const string LinkExpired = "link_expired";

    /// <summary>The neutral confirmation after "Send a new link" (Story 4.7), or after a reset request (Story 4.11).</summary>
    public const string LinkSent = "link_sent";

    /// <summary>Forgot password, after the Password step's "Forgot password?" (Story 4.11).</summary>
    public const string ForgotPassword = "forgot_password";

    /// <summary>A usable reset link's page: the new password and its confirmation (Story 4.11).</summary>
    public const string ResetPassword = "reset_password";

    /// <summary>A completed reset (Story 4.11), or a completed account setup (Story 5.3).</summary>
    public const string PasswordChanged = "password_changed";

    /// <summary>A usable account setup link's page (Story 5.3): Reset password's screen with its setup copy.</summary>
    public const string SetPassword = "set_password";

    /// <summary>Blocked account, after the correct password of a User an Admin blocked (Story 5.4).</summary>
    public const string Blocked = "blocked";

    /// <summary>The logout confirmation, "Log out of {Tenant}?" (Story 4.13).</summary>
    public const string Logout = "logout";

    /// <summary>A completed logout, back to the Application or "You're logged out." (Story 4.13).</summary>
    public const string LoggedOut = "logged_out";

    /// <summary>The Passkey offer, "Create a passkey", after a sign-up's verified email (Story 6.1).</summary>
    public const string Passkey = "passkey";

    /// <summary>"Save your recovery codes", after a first enrolment (Story 6.2).</summary>
    public const string RecoveryCodes = "recovery_codes";

    /// <summary>"Confirm it's your email", the email code before a first-Factor enrolment at sign-in (Story 6.5a).</summary>
    public const string EnrolmentCode = "enrolment_code";

    /// <summary>"Secure your account", the method choice of a first-Factor enrolment (Story 6.5a).</summary>
    public const string EnrolmentChoice = "enrolment_choice";

    /// <summary>"Scan with your app", an authenticator app's enrolment after "Secure your account" (Story 6.5b).</summary>
    public const string EnrolmentTotp = "enrolment_totp";

    /// <summary>"Use your security key", a security key's enrolment after "Secure your account" (Story 6.6).</summary>
    public const string EnrolmentSecurityKey = "enrolment_security_key";

    /// <summary>"Enter your code", sign-in's authenticator app challenge after the first factor under Always (Story 6.7a).</summary>
    public const string MfaTotp = "mfa_totp";

    /// <summary>"Use your security key", sign-in's security key challenge after the first factor under Always (Story 6.7b).</summary>
    public const string MfaSecurityKey = "mfa_security_key";

    /// <summary>"Use your passkey", sign-in's Passkey challenge after the first factor under Always (Story 6.7b).</summary>
    public const string MfaPasskey = "mfa_passkey";

    /// <summary>"Choose another method", the MFA challenge's method picker (Story 6.7b).</summary>
    public const string MfaChoice = "mfa_choice";

    /// <summary>"Use a recovery code", a Recovery Code in place of the second factor at the MFA challenge (Story 6.8a).</summary>
    public const string MfaRecoveryCode = "mfa_recovery_code";

    /// <summary>"Use a recovery code" at Login (Story 6.8b): an email and a Recovery Code, for a Passkey-only account.</summary>
    public const string RecoveryLogin = "recovery_login";

    /// <summary>"Recover your account", an email recovery offer link's page (Story 6.9b).</summary>
    public const string EmailRecoveryOffer = "email_recovery_offer";

    /// <summary>"Your recovery starts in 24 hours.", after "Start recovery" (Story 6.9b).</summary>
    public const string EmailRecoveryWaiting = "email_recovery_waiting";

    /// <summary>"Cancel recovery?", an email recovery cancel link's page (Story 6.9b).</summary>
    public const string EmailRecoveryCancel = "email_recovery_cancel";

    /// <summary>"Recovery cancelled. Your account hasn't changed.", after "Cancel recovery" (Story 6.9b).</summary>
    public const string EmailRecoveryCancelled = "email_recovery_cancelled";

    /// <summary>"Set up a new passkey", an email recovery enrol link's page (Story 6.9b).</summary>
    public const string EmailRecoveryEnrol = "email_recovery_enrol";
}

/// <summary>The codes a Login field error is sent as; the client shows the catalogue's text for each.</summary>
public static class LoginErrors
{
    /// <summary>"Enter a valid email address."</summary>
    public const string EmailInvalid = "email_invalid";
}

/// <summary>The codes a Signup field error is sent as (Story 4.7); the client shows the catalogue's text for each.</summary>
public static class SignupErrors
{
    /// <summary>"Enter a valid email address."</summary>
    public const string EmailInvalid = LoginErrors.EmailInvalid;

    /// <summary>The password failed the policy: the step's <c>rules</c> name each failing rule.</summary>
    public const string PasswordRule = "password_rule";

    /// <summary>"Accept the terms to continue." (Story 4.8): the Tenant set terms and the sign-up didn't accept them.</summary>
    public const string TermsRequired = "terms_required";
}

/// <summary>The code Login's "Use a recovery code" error is sent as (Story 6.8b).</summary>
public static class RecoveryLoginErrors
{
    /// <summary>
    /// "That code isn't valid.": a wrong or used code, an address that isn't a Passkey-only account's, or input that isn't an
    /// address and a code, alike.
    /// </summary>
    public const string Invalid = MfaRecoveryCodeErrors.Invalid;
}

/// <summary>The code the Password step's error is sent as (Story 4.9).</summary>
public static class PasswordErrors
{
    /// <summary>"Incorrect email or password.", the same for an unknown account, no password and a wrong one.</summary>
    public const string Incorrect = "incorrect";
}

/// <summary>The code Forgot password's error is sent as (Story 4.11).</summary>
public static class ForgotPasswordErrors
{
    /// <summary>"Enter a valid email address."</summary>
    public const string EmailInvalid = LoginErrors.EmailInvalid;
}

/// <summary>The codes Reset password's errors are sent as (Story 4.11).</summary>
public static class ResetPasswordErrors
{
    /// <summary>"Passwords don't match.", under the confirmation.</summary>
    public const string PasswordMismatch = "password_mismatch";

    /// <summary>The new password failed the policy: the step's <c>rules</c> name each failing rule.</summary>
    public const string PasswordRule = SignupErrors.PasswordRule;
}

/// <summary>Which link a Link expired page is for (Story 4.11), so its "Send a new link" posts to the right place.</summary>
public static class LinkPurposes
{
    /// <summary>An email verification link (Story 4.7).</summary>
    public const string Verification = "verification";

    /// <summary>A password reset link (Story 4.11).</summary>
    public const string Reset = "reset";
}

/// <summary>Where Password changed goes on (Story 4.11).</summary>
public static class PasswordChangedContinuations
{
    /// <summary>"Log in", a top-level GET to Login: this browser's sign-in went back there with the email kept.</summary>
    public const string Login = "login";

    /// <summary>"You can close this page.", with no action: any other browser.</summary>
    public const string Close = "close";
}

/// <summary>The code Email verification required's error is sent as (Story 4.7).</summary>
public static class VerifyEmailErrors
{
    /// <summary>"We haven't seen that yet. Check your inbox."</summary>
    public const string NotVerifiedYet = "not_verified_yet";
}

/// <summary>The code the Passkey offer's error (Story 6.1), and from Story 6.3 a refused Passkey sign-in's at Login, is sent as.</summary>
public static class PasskeyErrors
{
    /// <summary>"That passkey didn't work. Try again or use another method.", alike for every refusal.</summary>
    public const string Failed = "passkey_failed";
}

/// <summary>The codes "Use your security key"'s errors are sent as (Story 6.6).</summary>
public static class SecurityKeyErrors
{
    /// <summary>"This key is already set up.": the key holds a credential the registration excluded, or the Tenant holds its ID.</summary>
    public const string Registered = "security_key_registered";

    /// <summary>"That key didn't work. Try again.": any other refusal, an expired or missing challenge included.</summary>
    public const string Failed = "security_key_failed";
}

/// <summary>The codes "Confirm it's your email"'s errors are sent as (Story 6.5a).</summary>
public static class EnrolmentCodeErrors
{
    /// <summary>"That code is incorrect. {n} attempts left.", with the step's <c>attemptsLeft</c>.</summary>
    public const string Incorrect = "code_incorrect";

    /// <summary>"This code has expired. Request a new one."</summary>
    public const string Expired = "code_expired";

    /// <summary>"Too many attempts. Try again later, or use another method."</summary>
    public const string AttemptsExhausted = "code_attempts_exhausted";
}

/// <summary>The errors "Scan with your app" shows (Story 6.5b).</summary>
public static class EnrolmentTotpErrors
{
    /// <summary>"That code is incorrect.": a wrong code, or input that isn't six digits. The seed, QR and setup key stand.</summary>
    public const string Incorrect = EnrolmentCodeErrors.Incorrect;
}

/// <summary>The errors "Enter your code" shows (Story 6.7a).</summary>
public static class MfaTotpErrors
{
    /// <summary>"That code is incorrect.": a wrong code, one already used, or input that isn't six digits, alike.</summary>
    public const string Incorrect = EnrolmentCodeErrors.Incorrect;

    /// <summary>
    /// "Too many attempts. Try again later, or use another method.": the transaction's challenge took its last wrong code, and no
    /// code completes it now. The User signs in again.
    /// </summary>
    public const string AttemptsExhausted = EnrolmentCodeErrors.AttemptsExhausted;
}

/// <summary>The errors "Use your security key" at the MFA challenge shows (Story 6.7b).</summary>
public static class MfaSecurityKeyErrors
{
    /// <summary>"That key didn't work. Try again.": any refused assertion, an expired or missing challenge included.</summary>
    public const string Failed = SecurityKeyErrors.Failed;

    /// <summary>"Too many attempts. Try again later, or use another method.": the challenge took its last failure.</summary>
    public const string AttemptsExhausted = EnrolmentCodeErrors.AttemptsExhausted;
}

/// <summary>The errors "Use your passkey" at the MFA challenge shows (Story 6.7b).</summary>
public static class MfaPasskeyErrors
{
    /// <summary>"That passkey didn't work. Try again or use another method.": any refused assertion.</summary>
    public const string Failed = PasskeyErrors.Failed;

    /// <summary>"Too many attempts. Try again later, or use another method.": the challenge took its last failure.</summary>
    public const string AttemptsExhausted = EnrolmentCodeErrors.AttemptsExhausted;
}

/// <summary>The errors "Use a recovery code" at the MFA challenge shows (Story 6.8a).</summary>
public static class MfaRecoveryCodeErrors
{
    /// <summary>
    /// "That code isn't valid.": a wrong code, one already used, another User's or another Tenant's, or input that isn't a code,
    /// alike.
    /// </summary>
    public const string Invalid = "recovery_code_invalid";

    /// <summary>"Too many attempts. Try again later, or use another method.": the challenge took its last failure.</summary>
    public const string AttemptsExhausted = EnrolmentCodeErrors.AttemptsExhausted;
}

/// <summary>The code "Choose another method"'s refusal is sent as (Story 6.7b), with 400.</summary>
public static class MfaChoiceErrors
{
    /// <summary>A method the User doesn't hold, or the Tenant doesn't allow: nothing was written.</summary>
    public const string MethodUnavailable = "method_unavailable";
}

/// <summary>The code "Save your recovery codes"'s error is sent as (Story 6.2).</summary>
public static class RecoveryCodesErrors
{
    /// <summary>"Confirm you've saved your codes.": Continue without "I've saved these codes somewhere safe".</summary>
    public const string Unsaved = "recovery_codes_unsaved";
}

/// <summary>Where Email verified's page goes on (Story 4.7).</summary>
public static class EmailVerifiedContinuations
{
    /// <summary>Continue, a top-level GET back to the authorization request: the link was opened in the browser that signed up.</summary>
    public const string App = "app";

    /// <summary>"You can close this page.", with no action: any other browser.</summary>
    public const string Close = "close";
}

/// <summary>
/// Login's props (Story 4.2): the Tenant's display name, the email to fill in, if kept, a field error's code, and whether
/// the "Sign up" link shows (Story 4.7): only while the database Connection is enabled with sign-up on. From Story 6.3,
/// Passkey sign-in's request options in the answer to their own request, else null.
/// </summary>
public sealed record LoginData(string Tenant, string? Email, string? Error, bool SignupEnabled = false, PasskeyRequestOptionsData? PasskeyOptions = null);

/// <summary>
/// Passkey sign-in's request options for <c>navigator.credentials.get</c> (Story 6.3), in WebAuthn's JSON form: the challenge
/// base64url with no padding, the resolved Tenant's RP ID, user verification required and no credential listed, alike for
/// every caller. Login carries them only in the answer to their own request, never in a page. From Story 6.7b also the MFA
/// challenge's, which list the held User's credentials of one kind and ask user verification only of a Passkey.
/// </summary>
public sealed record PasskeyRequestOptionsData(string Challenge, string RpId, long Timeout, string UserVerification, IReadOnlyList<PasskeyCredentialData> AllowCredentials);

/// <summary>The password policy the strength meter checks in the browser (Story 4.7): the minimum length and the strength.</summary>
public sealed record SignupPolicyData(int MinLength, string Strength);

/// <summary>
/// Signup's props (Story 4.7): the email carried from Login, the policy, a field error's code and the failing rules' codes;
/// from Story 4.8 the Tenant's terms URL, or null, which shows the terms row.
/// </summary>
public sealed record SignupData(string Tenant, string? Email, SignupPolicyData Policy, string? Error, IReadOnlyList<string> Rules, string? TermsUrl = null);

/// <summary>The Password step's props (Story 4.9): the email recorded at Login and an error's code, or null.</summary>
public sealed record PasswordData(string Tenant, string? Email, string? Error);

/// <summary>
/// Login's "Use a recovery code" props (Story 6.8b): the email to fill in, if kept, and an error's code, or null. Never a code,
/// nor anything about the account. From Story 6.9b, whether "No codes? Recover by email" shows: the Tenant's setting only.
/// </summary>
public sealed record RecoveryLoginData(string Tenant, string? Email, string? Error, bool EmailRecovery = false);

/// <summary>An email recovery page's props (Story 6.9b): the Tenant's display name only. Never a link, nor anything about the account.</summary>
public sealed record EmailRecoveryData(string Tenant);

/// <summary>
/// "Set up a new passkey"'s props (Story 6.9b): the Tenant's display name and the creation options when the step answers a
/// request for them, else null.
/// </summary>
public sealed record EmailRecoveryEnrolData(string Tenant, PasskeyCreationOptionsData? Options = null);

/// <summary>Email verification required's props (Story 4.7): the address, whether the email was just sent again, and an error's code.</summary>
public sealed record VerifyEmailData(string Tenant, string? Email, bool Resent, string? Error);

/// <summary>Email verified's props (Story 4.7): <c>app</c> with the resume location, or <c>close</c> with none.</summary>
public sealed record EmailVerifiedData(string Tenant, string ContinueTo, string? Location);

/// <summary>
/// Link expired's props (Story 4.7): the link's own value, for "Send a new link", when it had a link's shape, and (Story
/// 4.11) which link it is, one of <see cref="LinkPurposes"/>.
/// </summary>
public sealed record LinkExpiredData(string Tenant, string? Token, string Purpose = LinkPurposes.Verification);

/// <summary>The neutral link confirmation's props (Story 4.7): from Story 4.11, whether "Back to login" shows.</summary>
public sealed record LinkSentData(string Tenant, bool Back = false);

/// <summary>Forgot password's props (Story 4.11): the email to fill in and an error's code, or null.</summary>
public sealed record ForgotPasswordData(string Tenant, string? Email, string? Error);

/// <summary>Reset password's props (Story 4.11): the link User's email, the policy, an error's code and the failing rules' codes. No link.</summary>
public sealed record ResetPasswordData(string Tenant, string? Email, SignupPolicyData Policy, string? Error, IReadOnlyList<string> Rules);

/// <summary>Password changed's props (Story 4.11): <c>login</c> or <c>close</c>, and (Story 5.3) whether it ends an account setup.</summary>
public sealed record PasswordChangedData(string Tenant, string ContinueTo, bool Setup = false);

/// <summary>
/// The logout confirmation's props (Story 4.13): the Tenant's display name and the end-session request's own
/// <c>id_token_hint</c>, <c>post_logout_redirect_uri</c>, <c>state</c> and <c>client_id</c>, each as sent or null, which
/// "Log out" posts back unchanged. None is trusted: the server decides the redirect from them again.
/// </summary>
public sealed record LogoutData(string Tenant, string? IdTokenHint, string? PostLogoutRedirectUri, string? State, string? ClientId);

/// <summary>A completed logout's props (Story 4.13): the redirect target the server decided, or null for "You're logged out.".</summary>
public sealed record LoggedOutData(string Tenant, string? RedirectTo);

/// <summary>Blocked account's props (Story 5.4): the Tenant's display name only.</summary>
public sealed record BlockedData(string Tenant);

/// <summary>
/// The Passkey offer's props (Story 6.1): the Tenant's display name, an error's code, or null, and the creation options when
/// the step answers a request for them, else null. From Story 6.5a, <see cref="Required"/> when it is an enrolment's, with no
/// "Not now".
/// </summary>
public sealed record PasskeyData(string Tenant, string? Error, PasskeyCreationOptionsData? Options = null, bool Required = false);

/// <summary>
/// "Confirm it's your email"'s props (Story 6.5a): the address the code went to, an error's code, the attempts left after a
/// wrong code, or null, and whether the code was just sent again. Never the code.
/// </summary>
public sealed record EnrolmentCodeData(string Tenant, string? Email, string? Error, int? AttemptsLeft, bool Resent);

/// <summary>"Secure your account"'s props (Story 6.5a): the methods the User can enrol, such as <c>passkey</c>.</summary>
public sealed record EnrolmentChoiceData(string Tenant, IReadOnlyList<string> Methods);

/// <summary>"Scan with your app"'s props (Story 6.5b): the Tenant's display name and an error's code, or null. Never the seed.</summary>
public sealed record EnrolmentTotpData(string Tenant, string? Error);

/// <summary>
/// "Enter your code"'s props (Story 6.7a): the Tenant's display name and an error's code, or null. Never a code or seed. From
/// Story 6.7b, whether "Try another method" shows.
/// </summary>
public sealed record MfaTotpData(string Tenant, string? Error, bool OtherMethods = false);

/// <summary>
/// "Use your security key"'s and "Use your passkey"'s props at the MFA challenge (Story 6.7b): the Tenant's display name, an
/// error's code, or null, whether "Try another method" shows, and a second factor's request options when the step answers a
/// request for them, else null.
/// </summary>
public sealed record MfaWebAuthnData(string Tenant, string? Error, bool OtherMethods, PasskeyRequestOptionsData? Options = null);

/// <summary>"Choose another method"'s props (Story 6.7b): the held User's methods, strongest first, such as <c>passkey</c>.</summary>
public sealed record MfaChoiceData(string Tenant, IReadOnlyList<string> Methods);

/// <summary>
/// "Use a recovery code"'s props at the MFA challenge (Story 6.8a): the Tenant's display name, an error's code, or null, and
/// whether "Try another method" shows. Never a code, nor how many remain.
/// </summary>
public sealed record MfaRecoveryCodeData(string Tenant, string? Error, bool OtherMethods);

/// <summary>
/// "Use your security key"'s props (Story 6.6): the Tenant's display name, an error's code, or null, and the creation options when
/// the step answers a request for them, else null.
/// </summary>
public sealed record EnrolmentSecurityKeyData(string Tenant, string? Error, PasskeyCreationOptionsData? Options = null);

/// <summary>
/// The creation options for <c>navigator.credentials.create</c> (Story 6.1), in WebAuthn's JSON form: every binary value
/// base64url with no padding. The RP is the resolved Tenant's; attestation is always <c>none</c>; a Passkey's user verification
/// is required, and (Story 6.6) a security key's discouraged; the User's existing credentials are excluded.
/// </summary>
public sealed record PasskeyCreationOptionsData(
    PasskeyRelyingPartyData Rp,
    PasskeyUserData User,
    string Challenge,
    IReadOnlyList<PasskeyPublicKeyParameterData> PubKeyCredParams,
    long Timeout,
    string Attestation,
    PasskeyAuthenticatorSelectionData AuthenticatorSelection,
    IReadOnlyList<PasskeyCredentialData> ExcludeCredentials);

/// <summary>The Relying Party: the Tenant's RP ID and name.</summary>
public sealed record PasskeyRelyingPartyData(string Id, string Name);

/// <summary>The account: the User's opaque 16-byte handle, base64url, never an internal ID, and what the authenticator shows.</summary>
public sealed record PasskeyUserData(string Id, string Name, string DisplayName);

/// <summary>An allowed algorithm: ES256 (-7) or RS256 (-257).</summary>
public sealed record PasskeyPublicKeyParameterData(string Type, int Alg);

/// <summary>
/// A Passkey's selection: a resident key and user verification required, and no attachment (null). From Story 6.6, a security
/// key's: both discouraged, and <c>authenticatorAttachment</c> <c>cross-platform</c>.
/// </summary>
public sealed record PasskeyAuthenticatorSelectionData(string ResidentKey, string UserVerification, string? AuthenticatorAttachment = null);

/// <summary>An existing credential the authenticator mustn't hold: its base64url ID and the transports it reported.</summary>
public sealed record PasskeyCredentialData(string Type, string Id, IReadOnlyList<string> Transports);

/// <summary>"Save your recovery codes"'s props (Story 6.2): the Tenant's display name and an error's code, or null. Never a code.</summary>
public sealed record RecoveryCodesData(string Tenant, string? Error);

/// <summary>
/// A response that reveals a secret once (AD-24), written alone by <see cref="IStepPages.WriteRevealAsync"/>: 200,
/// <c>application/json</c> and <c>no-store</c>, never embedded in a page.
/// </summary>
public interface IStepReveal
{
    /// <summary>The response as JSON, with camelCase names.</summary>
    string ToJson();
}

/// <summary>
/// The pending Recovery Codes, revealed (Story 6.2, AD-24): <c>{codes}</c>, each <c>XXXX-XXXX</c>, in order, in the one kind of
/// response that ever holds them, sent <c>no-store</c>. It is never embedded in a page, and once the User confirms them no
/// response holds them again.
/// </summary>
public sealed class RecoveryCodesReveal : IStepReveal
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public required RevealOnce<string[]> Codes { get; init; }

    /// <summary>The response as JSON, with camelCase names.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, Json);
}

/// <summary>
/// The fresh Recovery Codes a Passkey enrolled through email recovery issued (Story 6.9b, AD-24): <c>{codes}</c>, each
/// <c>XXXX-XXXX</c>, in order, in the one response that ever holds them, the answer to the Passkey itself, sent <c>no-store</c>.
/// They are confirmed as they are issued, so no later response holds them again.
/// </summary>
public sealed class EmailRecoveryCodesReveal : IStepReveal
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public required RevealOnce<string[]> Codes { get; init; }

    /// <summary>The response as JSON, with camelCase names.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, Json);
}

/// <summary>
/// An authenticator app's setup QR (Story 6.5b), rendered on the server: the side of its square <c>viewBox</c> in modules, the
/// quiet zone included, and one SVG path <c>d</c> of every dark module. The client draws it dark on <c>#fff</c>.
/// </summary>
public sealed record TotpSetupQr(int Size, string Path);

/// <summary>
/// An authenticator app's setup, revealed (Story 6.5b, AD-24): <c>{setupKey, otpauthUri, qr}</c>, the held seed as its Base32 setup
/// key, the <c>otpauth://totp/</c> URI an app scans, and that URI's QR, in the one kind of response that ever holds them, sent
/// <c>no-store</c>. It is never embedded in a page. The same seed answers every request until the code confirms it.
/// </summary>
public sealed class TotpSetupReveal : IStepReveal
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public required RevealOnce<string> SetupKey { get; init; }

    public required RevealOnce<string> OtpauthUri { get; init; }

    public required RevealOnce<TotpSetupQr> Qr { get; init; }

    /// <summary>The response as JSON, with camelCase names.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, Json);
}

/// <summary>A redirect's props (Story 4.2): the Tenant's display name and the same-origin path the client goes to.</summary>
public sealed record RedirectData(string Tenant, string Location);

/// <summary>Generic error's props: the Tenant's display name, the error code and the trace ID.</summary>
public sealed record GenericErrorData(string Tenant, string Code, string TraceId);

/// <summary>
/// The host's Hosted Login step pages (AD-21, Story 4.1), the port Protocol shows a step through: the
/// built bundle's page with the step embedded as JSON and the Tenant's theme linked in <c>head</c>, sent
/// <c>no-store</c> with the host's AD-21 headers. Host.Hosted registers it with <c>AddGatekeepProtocol</c>.
/// </summary>
public interface IStepPages
{
    /// <summary>The request's trace ID, as the host reports it everywhere else.</summary>
    string TraceId(HttpContext http);

    /// <summary>Writes <paramref name="step"/>'s page as the whole response, with <paramref name="statusCode"/>.</summary>
    Task WriteAsync(HttpContext http, int statusCode, StepResponse step, CancellationToken cancellationToken);

    /// <summary>
    /// Writes <paramref name="step"/> alone, as Hosted Login's API answers (Story 4.2): <c>application/json</c>,
    /// <c>no-store</c> and the same AD-21 headers, with <paramref name="statusCode"/>.
    /// </summary>
    Task WriteJsonAsync(HttpContext http, int statusCode, StepResponse step, CancellationToken cancellationToken);

    /// <summary>
    /// Writes a revealed secret alone, the Recovery Codes (Story 6.2) or (Story 6.5b) an authenticator app's setup, as Hosted
    /// Login's API answers: 200, <c>application/json</c>, <c>no-store</c> and the same AD-21 headers.
    /// </summary>
    Task WriteRevealAsync(HttpContext http, IStepReveal reveal, CancellationToken cancellationToken);
}
