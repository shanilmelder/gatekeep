using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Adapters;
using Gatekeep.Modules.Protocol.Core;
using Gatekeep.Modules.Tenancy.Contracts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Server;

namespace Gatekeep.Modules.Protocol.Contracts;

/// <summary>
/// Each Tenant's own OpenID Provider on Host.Hosted (Stories 2.3, 2.5, 2.9, 2.10 and 2.11, AD-8, AD-9): OpenIddict
/// 7.7.2, wrapped per Tenant. It serves discovery, JWKS, the authorization endpoint (the code flow with
/// S256 PKCE only), the token endpoint (Client Credentials, the authorization code grant and its
/// rotating refresh tokens), userinfo, revocation and (Story 4.13) RP-Initiated Logout's end-session endpoint.
/// </summary>
public static class ProtocolContract
{
    public const string ConfigurationPath = "/.well-known/openid-configuration";

    public const string JsonWebKeySetPath = "/.well-known/jwks";

    public const string TokenPath = "/connect/token";

    /// <summary>The authorization endpoint (Story 2.9): the code flow with S256 PKCE, and nothing else.</summary>
    public const string AuthorizePath = "/connect/authorize";

    /// <summary>
    /// The userinfo endpoint (Story 2.11, OIDC Core §5.3): GET or POST with this Tenant's access token as a
    /// bearer in the <c>Authorization</c> header only. It answers exactly <c>{"sub": "usr_…"}</c>.
    /// </summary>
    public const string UserinfoPath = "/connect/userinfo";

    /// <summary>
    /// The revocation endpoint (Story 2.11, RFC 7009): a client ends its own refresh token's Token Family.
    /// Access and ID tokens aren't revocable (AD-13) and get <c>unsupported_token_type</c>.
    /// </summary>
    public const string RevocationPath = "/connect/revoke";

    /// <summary>
    /// The end-session endpoint (Story 4.13, OpenID Connect RP-Initiated Logout 1.0): GET or POST with optional
    /// <c>id_token_hint</c>, <c>post_logout_redirect_uri</c>, <c>state</c> and <c>client_id</c>. With a live Session cookie it
    /// shows "Log out of {Tenant}?"; otherwise the logout is already complete. It never answers an error.
    /// </summary>
    public const string EndSessionPath = "/connect/endsession";

    /// <summary>
    /// "Log out" at the logout confirmation (Story 4.13): <c>{idTokenHint, postLogoutRedirectUri, state, clientId}</c> with the
    /// Session-bound logout CSRF token, answered with <c>logged_out</c> and its redirect target, or none.
    /// </summary>
    public const string LogoutPath = "/login/api/logout";

    /// <summary>Hosted Login's step page (Story 4.2): the current step of the browser's sign-in transaction.</summary>
    public const string LoginPath = "/login";

    /// <summary>Login's identifier step (Story 4.2): <c>{stepVersion, email}</c>, answered with a step.</summary>
    public const string LoginIdentifierPath = "/login/api/identifier";

    /// <summary>"Keep going" (Story 4.2): slides the sign-in transaction's life, answered with the current step.</summary>
    public const string LoginExtendPath = "/login/api/transaction/extend";

    /// <summary>"Sign up" at Login (Story 4.7): <c>{stepVersion, email}</c>, answered with Signup when sign-up is open.</summary>
    public const string SignupOpenPath = "/login/api/signup/open";

    /// <summary>"Already have an account? Log in" at Signup (Story 4.7): <c>{stepVersion}</c>, answered with Login, the email kept.</summary>
    public const string SignupBackPath = "/login/api/signup/back";

    /// <summary>"Create account" (Story 4.7): <c>{stepVersion, email, password}</c>, answered with Email verification required.</summary>
    public const string SignupPath = "/login/api/signup";

    /// <summary>"Resend email" (Story 4.7): <c>{stepVersion}</c>, answered with Email verification required, resent.</summary>
    public const string VerificationResendPath = "/login/api/verification/resend";

    /// <summary>"I've verified, continue" (Story 4.7): <c>{stepVersion}</c>, answered with the redirect once the email is verified.</summary>
    public const string VerificationContinuePath = "/login/api/verification/continue";

    /// <summary>
    /// The verification link's page (Story 4.7): <c>GET /login/verify-email?token=</c>, Email verified or Link expired. It is
    /// the email template's <c>login/verify-email</c>, under the Tenant's email link base.
    /// </summary>
    public const string VerifyEmailPath = "/login/verify-email";

    /// <summary>"Send a new link" (Story 4.7): <c>{token}</c> with the link-bound CSRF token, always answered with the neutral confirmation.</summary>
    public const string VerificationNewLinkPath = "/login/api/verification/new-link";

    /// <summary>"Log in" at the Password step (Story 4.9): <c>{stepVersion, password}</c>, answered with the redirect or the step again.</summary>
    public const string PasswordPath = "/login/api/password";

    /// <summary>The identifier chip's "Edit" at the Password step (Story 4.9): <c>{stepVersion}</c>, answered with Login, the email kept.</summary>
    public const string PasswordBackPath = "/login/api/password/back";

    /// <summary>"Forgot password?" at the Password step (Story 4.11): <c>{stepVersion}</c>, answered with Forgot password, the email kept.</summary>
    public const string ResetOpenPath = "/login/api/reset/open";

    /// <summary>
    /// "Send reset link" at Forgot password (Story 4.11): <c>{stepVersion, email}</c>, answered with the neutral confirmation
    /// for every address.
    /// </summary>
    public const string ResetPath = "/login/api/reset";

    /// <summary>"Back to login" at Forgot password or its confirmation (Story 4.11): <c>{stepVersion}</c>, answered with Login, the email kept.</summary>
    public const string ResetBackPath = "/login/api/reset/back";

    /// <summary>
    /// The reset link's page (Story 4.11): <c>GET /login/reset-password?token=</c>, Reset password or Link expired. It is the
    /// email template's <c>login/reset-password</c>, under the Tenant's email link base.
    /// </summary>
    public const string ResetPasswordPath = "/login/reset-password";

    /// <summary>
    /// "Reset password" (Story 4.11): <c>{token, password, confirm}</c> with the reset-link CSRF token, answered with Password
    /// changed, or Reset password naming what failed.
    /// </summary>
    public const string ResetCompletePath = "/login/api/reset/complete";

    /// <summary>A reset link's "Send a new link" (Story 4.11): <c>{token}</c> with the reset-link CSRF token, always answered with the neutral confirmation.</summary>
    public const string ResetNewLinkPath = "/login/api/reset/new-link";

    /// <summary>
    /// "Set password" (Story 5.3): <c>{token, password, confirm}</c> from an Admin's account setup link, opened at
    /// <see cref="VerifyEmailPath"/>, with the reset-link CSRF token, answered with Password changed in its setup copy, or
    /// Set your password naming what failed.
    /// </summary>
    public const string SetupCompletePath = "/login/api/setup/complete";

    /// <summary>
    /// "Create passkey" at the Passkey offer (Story 6.1): <c>{stepVersion}</c>, answered with the offer carrying fresh creation
    /// options, whose challenge replaces any earlier one.
    /// </summary>
    public const string PasskeyOptionsPath = "/login/api/passkey/options";

    /// <summary>
    /// The created credential at the Passkey offer (Story 6.1): <c>{stepVersion, credential}</c>, the browser's attestation
    /// response, answered with the redirect, or the offer again with its error.
    /// </summary>
    public const string PasskeyPath = "/login/api/passkey";

    /// <summary>"Not now" at the Passkey offer (Story 6.1): <c>{stepVersion}</c>, answered with the redirect.</summary>
    public const string PasskeySkipPath = "/login/api/passkey/skip";

    /// <summary>
    /// "Save your recovery codes" asks for its codes (Story 6.2): <c>{stepVersion}</c>, answered with <c>{codes}</c>, the pending
    /// set decrypted now, shown this once per request and never embedded in a page; or the current step when none is pending.
    /// </summary>
    public const string RecoveryCodesPath = "/login/api/recovery-codes";

    /// <summary>
    /// "Continue" at "Save your recovery codes" (Story 6.2): <c>{stepVersion, saved}</c>, answered with the redirect once
    /// <c>saved</c> is true, else the step again with its error.
    /// </summary>
    public const string RecoveryCodesConfirmPath = "/login/api/recovery-codes/confirm";

    /// <summary>
    /// Passkey sign-in's request options at Login (Story 6.3): <c>{stepVersion}</c>, answered with Login carrying fresh request
    /// options, alike for every caller: the Tenant's RP ID, no credential listed and user verification required. Its challenge
    /// replaces any earlier one. It isn't rate limited.
    /// </summary>
    public const string PasskeySignInOptionsPath = "/login/api/passkey-signin/options";

    /// <summary>
    /// Passkey sign-in at Login (Story 6.3): <c>{stepVersion, credential}</c>, the browser's assertion response, answered with
    /// the redirect, or Login again with <c>passkey_failed</c>, alike for an unknown credential and a known one that failed.
    /// </summary>
    public const string PasskeySignInPath = "/login/api/passkey-signin";

    /// <summary>
    /// "Continue" at "Confirm it's your email" (Story 6.5a): <c>{stepVersion, code}</c>, answered with "Secure your account" for
    /// the right code, else the step again with its error. Wrong codes count under <see cref="EmailCodeLimits"/>.
    /// </summary>
    public const string EnrolmentCodePath = "/login/api/enrolment/email-code";

    /// <summary>
    /// "Send a new code" at "Confirm it's your email" (Story 6.5a): <c>{stepVersion}</c>, answered with the step again, alike
    /// whatever any limit did.
    /// </summary>
    public const string EnrolmentCodeResendPath = "/login/api/enrolment/email-code/resend";

    /// <summary>
    /// A method chosen at "Secure your account" (Story 6.5a): <c>{stepVersion, method}</c>, answered with that method's
    /// enrolment: for <c>passkey</c>, the Passkey offer with <c>required</c> and no "Not now"; from Story 6.5b, for <c>totp</c>
    /// when the Tenant allows it, "Scan with your app"; from Story 6.6, for <c>security_key</c> when the Tenant allows it, "Use
    /// your security key".
    /// </summary>
    public const string EnrolmentChoosePath = "/login/api/enrolment/choose";

    /// <summary>
    /// "Scan with your app" asks for its setup (Story 6.5b): <c>{stepVersion}</c>, answered with <c>{setupKey, otpauthUri, qr}</c>,
    /// the held seed decrypted now, in the one kind of response that holds it, never embedded in a page; or the current step.
    /// </summary>
    public const string EnrolmentTotpPath = "/login/api/enrolment/totp";

    /// <summary>
    /// "Verify &amp; continue" at "Scan with your app" (Story 6.5b): <c>{stepVersion, code}</c>, answered with "Save your recovery
    /// codes" or the redirect once the code is right, its Session cookie set, else the step again with <c>code_incorrect</c>.
    /// Wrong codes count under <see cref="TotpLimits"/>.
    /// </summary>
    public const string EnrolmentTotpConfirmPath = "/login/api/enrolment/totp/confirm";

    /// <summary>
    /// "Use security key" asks for its creation options (Story 6.6): <c>{stepVersion}</c>, answered with "Use your security key"
    /// carrying a security key's options (cross-platform, no resident key, user verification discouraged), whose challenge
    /// replaces any earlier one; or the current step. It isn't rate limited, as the Passkey offer's isn't.
    /// </summary>
    public const string EnrolmentSecurityKeyOptionsPath = "/login/api/enrolment/security-key/options";

    /// <summary>
    /// The registered key at "Use your security key" (Story 6.6): <c>{stepVersion, credential}</c>, the browser's attestation
    /// response as <see cref="PasskeyPath"/> takes it, answered with "Save your recovery codes" or the redirect, its Session
    /// cookie set, else the step again with <c>security_key_registered</c> or <c>security_key_failed</c>.
    /// </summary>
    public const string EnrolmentSecurityKeyPath = "/login/api/enrolment/security-key";

    /// <summary>
    /// "Verify" at "Enter your code", sign-in's authenticator app challenge (Story 6.7a): <c>{stepVersion, code}</c>, answered with
    /// the redirect once the code is right and unused, its Session cookie set, else the step again with <c>code_incorrect</c>.
    /// Wrong codes count under <see cref="TotpLimits"/>, as an enrolment's do.
    /// </summary>
    public const string MfaTotpPath = "/login/api/mfa/totp";

    /// <summary>
    /// "Try another method" (<c>method</c> null) or a row at "Choose another method" (Story 6.7b): <c>{stepVersion, method}</c>
    /// from any MFA step, answered with "Choose another method" or the chosen method's challenge. A method the User doesn't hold,
    /// or the Tenant doesn't allow, is 400 <c>method_unavailable</c> with nothing written.
    /// </summary>
    public const string MfaChoosePath = "/login/api/mfa/choose";

    /// <summary>
    /// "Use security key" at the MFA challenge (Story 6.7b): <c>{stepVersion}</c>, answered with "Use your security key" carrying
    /// a second factor's request options (the User's security keys in <c>allowCredentials</c>, user verification discouraged),
    /// whose challenge replaces any earlier one; or the current step. It isn't rate limited.
    /// </summary>
    public const string MfaSecurityKeyOptionsPath = "/login/api/mfa/security-key/options";

    /// <summary>
    /// The security key's assertion at the MFA challenge (Story 6.7b): <c>{stepVersion, credential}</c>, the browser's assertion
    /// response as <see cref="PasskeySignInPath"/> takes it, answered with the redirect, its Session cookie set, else the step
    /// again with <c>security_key_failed</c>. Refusals count under <see cref="MfaSecurityKeyLimits"/>.
    /// </summary>
    public const string MfaSecurityKeyPath = "/login/api/mfa/security-key";

    /// <summary>
    /// "Use passkey" at the MFA challenge (Story 6.7b): <c>{stepVersion}</c>, answered with "Use your passkey" carrying a second
    /// factor's request options (the User's Passkeys in <c>allowCredentials</c>, user verification required); or the current step.
    /// </summary>
    public const string MfaPasskeyOptionsPath = "/login/api/mfa/passkey/options";

    /// <summary>
    /// The Passkey's assertion at the MFA challenge (Story 6.7b): <c>{stepVersion, credential}</c>, answered with the redirect,
    /// its Session cookie set, else the step again with <c>passkey_failed</c>. Refusals count under <see cref="MfaPasskeyLimits"/>.
    /// </summary>
    public const string MfaPasskeyPath = "/login/api/mfa/passkey";

    /// <summary>
    /// "Verify" at "Use a recovery code" (Story 6.8a): <c>{stepVersion, code}</c>, answered with the redirect once one of the
    /// User's confirmed, unused Recovery Codes is used, its Session cookie set, else the step again with
    /// <c>recovery_code_invalid</c>. Refused codes count under <see cref="RecoveryCodeLimits"/>.
    /// </summary>
    public const string MfaRecoveryCodePath = "/login/api/mfa/recovery-code";

    /// <summary>"Use a recovery code" at Login (Story 6.8b): <c>{stepVersion}</c>, answered with the email-and-code screen.</summary>
    public const string RecoveryLoginStartPath = "/login/api/recovery-login/start";

    /// <summary>
    /// "Continue" at Login's "Use a recovery code" (Story 6.8b): <c>{stepVersion, email, code}</c>, answered with the required
    /// Passkey creation once a Passkey-only User's code is used, with no Session or cookie, else the screen again with
    /// <c>recovery_code_invalid</c>, alike for every other address. Refused codes count under <see cref="RecoveryLoginLimits"/>.
    /// </summary>
    public const string RecoveryLoginPath = "/login/api/recovery-login";

    /// <summary>Back at Login's "Use a recovery code" (Story 6.8b): <c>{stepVersion}</c>, answered with Login.</summary>
    public const string RecoveryLoginBackPath = "/login/api/recovery-login/back";

    /// <summary>
    /// "No codes? Recover by email" at Login's "Use a recovery code" (Story 6.9b): <c>{stepVersion, email}</c>, answered with
    /// Forgot password carrying the email typed, only while the Tenant offers email recovery; else the current step, unchanged.
    /// Nothing is looked up for the address.
    /// </summary>
    public const string RecoveryLoginResetPath = "/login/api/recovery-login/reset";

    /// <summary>
    /// The email recovery offer page (Story 6.9b): <c>?token=</c>, the link Forgot password emails a Passkey-only User where the
    /// Tenant allows email recovery. A GET only shows "Recover your account" and its "Start recovery" button; it writes nothing.
    /// </summary>
    public const string RecoverPath = "/login/recover";

    /// <summary>
    /// "Start recovery" (Story 6.9b): <c>{token}</c> with the link-bound CSRF token, answered with "Your recovery starts in 24
    /// hours." once the offer link is used and a recovery waits out its delay, else Link expired. Counts under
    /// <see cref="EmailRecoveryLimits"/>.
    /// </summary>
    public const string EmailRecoveryStartPath = "/login/api/email-recovery/start";

    /// <summary>The email recovery cancel page (Story 6.9b): <c>?token=</c>, the start notice's link. A GET writes nothing.</summary>
    public const string RecoverCancelPath = "/login/recover/cancel";

    /// <summary>
    /// "Cancel recovery" (Story 6.9b): <c>{token}</c> with the link-bound CSRF token, answered with "Recovery cancelled." once the
    /// recovery is cancelled, else Link expired. Counts under <see cref="EmailRecoveryLimits"/>.
    /// </summary>
    public const string EmailRecoveryCancelPath = "/login/api/email-recovery/cancel";

    /// <summary>The email recovery enrol page (Story 6.9b): <c>?token=</c>, the ready email's single-use link. A GET writes nothing.</summary>
    public const string RecoverEnrolPath = "/login/recover/enrol";

    /// <summary>
    /// "Create passkey" on the enrol page (Story 6.9b): <c>{token}</c> with the link-bound CSRF token, answered with WebAuthn
    /// creation options whose challenge the recovery holds, else Link expired. Counts under <see cref="EmailRecoveryLimits"/>.
    /// </summary>
    public const string EmailRecoveryPasskeyOptionsPath = "/login/api/email-recovery/passkey/options";

    /// <summary>
    /// The created Passkey (Story 6.9b): <c>{token, credential}</c> with the link-bound CSRF token, answered with the User's fresh
    /// Recovery Codes, shown once, after which the page says to sign in; else Link expired. No Session is started. Counts under
    /// <see cref="EmailRecoveryLimits"/>.
    /// </summary>
    public const string EmailRecoveryPasskeyPath = "/login/api/email-recovery/passkey";

    /// <summary>The cookie binding a sign-in transaction to the browser (Story 4.2): host-only, Secure, HttpOnly, SameSite=Lax.</summary>
    public const string TransactionCookie = "__Host-gk_txn";

    /// <summary>The User Session cookie (Story 4.2): host-only, Secure, HttpOnly, SameSite=Lax, until the Session's absolute expiry.</summary>
    public const string SessionCookie = "__Host-gk_session";

    /// <summary>The header every Hosted Login state-changing request carries its CSRF token in (Story 4.2).</summary>
    public const string CsrfHeader = "X-Gatekeep-CSRF";

    /// <summary>The authorization parameter a completed sign-in resumes the request with (Story 4.2). It never reaches the client.</summary>
    public const string ResumeParameter = "gk_resume";

    /// <summary>The <c>kid</c> of the global signing credential, which is inert: no Tenant's JWKS or token carries it.</summary>
    public const string InertSigningKeyId = InertCredentials.SigningKeyId;

    /// <summary>The <c>kid</c> of the global encryption credential, which is inert as well.</summary>
    public const string InertEncryptionKeyId = InertCredentials.EncryptionKeyId;

    /// <summary>
    /// Registers the OpenIddict server, its stores and the Tenant runtimes. Its global options hold only
    /// inert credentials, which throw on any use; the first Gatekeep handler swaps in the request's Tenant
    /// options, built from the same options pipeline, with that Tenant's stored issuer, its Signing
    /// Keys through Transit and its unwrapped token protection key, read in a short read-only Tenant
    /// scope as <c>gk_hosted</c> through <paramref name="hostedConnectionString"/>, read on first use.
    /// The authorization and token endpoints run as <c>gk_hosted</c> too, in one transaction per request.
    /// Key custody is the host's <c>IKeyCustody</c>, and audit the host's <c>IAuditAppender</c>. The token
    /// request limits are <see cref="TokenRequestLimits"/>'s, unless the host registered its own first.
    /// The authorization endpoint completes a sign-in through <see cref="IAuthorizationSignIn"/>, Protocol's own
    /// (Story 4.2). The step after Login's email is the host's <c>ICredentialStep</c> when it registered one (only
    /// tests do), Authentication's release default otherwise, which authenticates no one, so the Password step follows
    /// (Story 4.9), counted under <see cref="SignInLimits"/> and hashing through the gate sign-up shares.
    /// <paramref name="stepPages"/> builds the host's Hosted Login step pages (AD-21, Story 4.1), which the
    /// authorization endpoint shows Generic error through for a request it can't send back to any client, and
    /// Hosted Login's <c>/login</c> surface its steps through. Sign-up (Story 4.7) enqueues its verification email through the
    /// host's <c>IJobEnqueuer</c>, which the host must register, and hashes within <see cref="PasswordHashLimits"/>, the
    /// defaults unless the host registered its own first. Password reset (Story 4.11) counts under
    /// <see cref="PasswordResetLimits"/> and hashes through the same gate. The Passkey offer (Story 6.1) verifies its
    /// ceremonies through the host's <c>IWebAuthnVerifier</c>, which the host must register. Recovery Codes (Story 6.2) are
    /// issued, shown and confirmed through the host's <c>IKeyCustody</c>, when it registered one; without it, issuing them fails
    /// with 503 and nothing is kept.
    /// <para>
    /// Every code flow needs S256 PKCE (FR-13). <paramref name="conformanceTenant"/>, the Tenant Subdomain
    /// <c>GATEKEEP_CONFORMANCE_TENANT</c> names (Story 4.14, AD-25), relaxes one rule for that one Tenant: while its label,
    /// read on each request, is Dev, an authorization request may leave out <c>code_challenge</c> (and its method), each such
    /// request writing <see cref="ProtocolEvents.ConformancePkceRelaxed"/> to its Log, and a code issued without a challenge
    /// is redeemed without a verifier. Null is off, and every Tenant gets exactly the responses it gets without it.
    /// </para>
    /// </summary>
    public static IServiceCollection AddGatekeepProtocol(
        this IServiceCollection services,
        Func<IServiceProvider, string> hostedConnectionString,
        Func<IServiceProvider, IStepPages> stepPages,
        string? conformanceTenant = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(hostedConnectionString);
        ArgumentNullException.ThrowIfNull(stepPages);

        services.AddSingleton<ITenantKeyReader>(provider => new TenantKeyReader(() => hostedConnectionString(provider)));

        // One listening connection, as gk_hosted, started on the first Tenant request (Story 2.4).
        services.AddSingleton<ITenantKeyChanges>(provider => new SigningKeyChangeListener(
            () => hostedConnectionString(provider),
            provider.GetService<Microsoft.Extensions.Logging.ILogger<SigningKeyChangeListener>>()));
        services.AddSingleton<IStepPages>(stepPages);

        // Story 4.2: the one sign-in, over the bound sign-in transaction and the Session cookie.
        services.AddSingleton<IAuthorizationSignIn, HostedAuthorizationSignIn>();
        services.AddSingleton(new ConformanceTenant(string.IsNullOrEmpty(conformanceTenant) ? null : conformanceTenant));
        ProtocolServer.Add(services, hostedConnectionString);
        return services;
    }

    /// <summary>
    /// Runs OpenIddict on the request, after Tenant resolution and before routing, then the authorization
    /// endpoint's passthrough, which completes a validated authorization request, and (Story 4.13) the end-session
    /// endpoint's, which shows the logout confirmation or the completed logout. A path OpenIddict doesn't serve passes
    /// through to whatever follows.
    /// </summary>
    public static IApplicationBuilder UseGatekeepProtocol(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.UseAuthentication();
        app.Use(AuthorizePassthrough.InvokeAsync);
        return app.Use(EndSessionPassthrough.InvokeAsync);
    }

    /// <summary>
    /// Hosted Login's sign-in surface (Story 4.2), after routing, on the resolved Tenant only: <c>GET /login</c>,
    /// the step page of the transaction the <c>__Host-gk_txn</c> cookie binds, and the state-changing API
    /// requests, <c>POST /login/api/identifier</c>, <c>POST /login/api/transaction/extend</c> and Story 4.7's sign-up and
    /// verification requests, each checked for an exact-host <c>Origin</c> and the transaction's CSRF token before anything
    /// is read or written; and Story 4.7's verification link page, <c>GET /login/verify-email</c>, whose "Send a new link"
    /// is checked for the <c>Origin</c> and a CSRF token bound to the link; and Story 4.11's reset requests, its link's page
    /// <c>GET /login/reset-password</c>, and Reset password and "Send a new link", checked for the <c>Origin</c> and a CSRF
    /// token bound to the reset link.
    /// </summary>
    public static IEndpointRouteBuilder MapGatekeepLogin(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        LoginEndpoints.Map(endpoints);
        return endpoints;
    }
}

/// <summary>
/// The sign-in seam of the authorization endpoint (Stories 2.9 and 4.2, AD-8, AD-12). For a validated
/// authorization request it decides, in the request's own Tenant context, whether the request completes now,
/// goes to Hosted Login, or is refused, setting or clearing the request's sign-in cookies as it does:
/// <list type="bullet">
/// <item>A resume (<c>gk_resume</c>) completes with the Session of the transaction its <c>__Host-gk_txn</c>
/// cookie binds, when that transaction is this Application's, authenticated and not completed; its Session
/// counts as fresh. Any other resume is refused.</item>
/// <item>Otherwise a live <c>__Host-gk_session</c> fresh enough for <c>prompt=login</c> and <c>max_age</c>
/// completes the request at once, its idle expiry touched.</item>
/// <item>Otherwise a new transaction starts, bound to this browser, Tenant and Application, and the request
/// goes to Login.</item>
/// </list>
/// Its one implementation in <c>src</c> is Protocol's own, registered by <see cref="ProtocolContract.AddGatekeepProtocol"/>.
/// </summary>
public interface IAuthorizationSignIn
{
    /// <summary>What <paramref name="request"/>, validated on <paramref name="http"/>, comes to.</summary>
    /// <exception cref="ArgumentException">The request's parameters can't be kept. Nothing is written.</exception>
    ValueTask<AuthorizationSignInOutcome> SignInAsync(
        CommandContext context,
        AuthorizationSignInRequest request,
        HttpContext http,
        CancellationToken cancellationToken);
}

/// <summary>
/// A validated authorization request, as the sign-in seam sees it (Story 4.2): its Application, the parameters a
/// transaction keeps, the freshness <c>prompt=login</c> and <c>max_age</c> demand (Story 2.11), whether that
/// freshness is compared exactly (<c>prompt=login</c>), and whether it is a resume.
/// </summary>
public sealed record AuthorizationSignInRequest(
    Guid ApplicationId,
    IReadOnlyDictionary<string, string> Parameters,
    DateTimeOffset? AuthenticatedSince,
    bool ExactFreshness,
    bool Resume);

/// <summary>What an authorization request's sign-in came to (Story 4.2).</summary>
public enum AuthorizationSignInKind
{
    /// <summary>The User is signed in: a code is issued for <see cref="AuthorizationSignInOutcome.Result"/>.</summary>
    Completed,

    /// <summary>A new transaction began, and the request goes to Login, keeping that transaction.</summary>
    Login,

    /// <summary>The resume's transaction is refused: Generic error <c>invalid_transaction</c>, keeping only the refusal's event.</summary>
    Refused,
}

/// <summary>An authorization request's sign-in outcome, with the completed authentication's result.</summary>
public sealed record AuthorizationSignInOutcome(AuthorizationSignInKind Kind, AuthenticationResult? Result = null);

/// <summary>
/// A Tenant's OpenIddict options, as its requests use them: a copy of the Deployment's options
/// with that Tenant's issuer and credentials. A copy is kept for at most five seconds and never
/// when building it failed.
/// </summary>
public interface ITenantServerOptions
{
    /// <exception cref="Gatekeep.Kernel.Secrets.KeyCustodyException">Key custody failed.</exception>
    /// <exception cref="TimeoutException">Key custody or the database didn't answer in time.</exception>
    /// <exception cref="InvalidOperationException">The Tenant's stored issuer or keys can't be served.</exception>
    ValueTask<OpenIddictServerOptions> GetAsync(ResolvedTenant tenant, CancellationToken cancellationToken);
}

/// <summary>
/// The limits a Tenant's token endpoint counts every request under, before its client is
/// authenticated (Story 2.5, AD-14): per Tenant and per source. The defaults are Authentication's
/// policies, from the §5.2 limits; a host registers its own only to test them.
/// </summary>
public sealed record TokenRequestLimits(Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant, Gatekeep.Kernel.RateLimiting.RateLimitPolicy Source);

/// <summary>
/// The limits Hosted Login's sign-up counts under (Story 4.8, NFR-6): Create account per Tenant and per source, and the
/// verification emails asked for ("Resend email" and "Send a new link" together) per Tenant and per source. None is keyed
/// by an email address, so a limit can't reveal an account. The one exception anywhere is
/// <see cref="PasswordResetLimits.Recipient"/>, which is safe because it is counted for every address alike before any lookup. The defaults are <see cref="Default"/>, from
/// <c>SecurityLimits</c>; a host registers its own only to test them.
/// </summary>
public sealed record SignUpLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy SignUpTenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy SignUpSource,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy SendTenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy SendSource)
{
    /// <summary>Create account per Tenant: <c>signup.attempt.tenant</c>, 600 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SignUpTenantPolicy = new(
        "signup.attempt.tenant", Gatekeep.Kernel.Limits.SecurityLimits.SignUpTenantAttempts, Gatekeep.Kernel.Limits.SecurityLimits.SignUpWindow);

    /// <summary>Create account per source: <c>signup.attempt.source</c>, 10 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SignUpSourcePolicy = new(
        "signup.attempt.source", Gatekeep.Kernel.Limits.SecurityLimits.SignUpSourceAttempts, Gatekeep.Kernel.Limits.SecurityLimits.SignUpWindow);

    /// <summary>Resend and "Send a new link" per Tenant: <c>verification.send.tenant</c>, 600 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SendTenantPolicy = new(
        "verification.send.tenant", Gatekeep.Kernel.Limits.SecurityLimits.VerificationSendTenantAttempts, Gatekeep.Kernel.Limits.SecurityLimits.SignUpWindow);

    /// <summary>Resend and "Send a new link" per source: <c>verification.send.source</c>, 10 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SendSourcePolicy = new(
        "verification.send.source", Gatekeep.Kernel.Limits.SecurityLimits.VerificationSendSourceAttempts, Gatekeep.Kernel.Limits.SecurityLimits.SignUpWindow);

    public static SignUpLimits Default { get; } = new(SignUpTenantPolicy, SignUpSourcePolicy, SendTenantPolicy, SendSourcePolicy);
}

/// <summary>
/// The limits Hosted Login's password submits count under (Story 4.9, NFR-6): per Tenant and per source, the source first.
/// Neither is keyed by an email address, so a limit can't reveal an account (the one exception anywhere is
/// <see cref="PasswordResetLimits.Recipient"/>, counted for every address alike before any lookup). Continue and Edit aren't counted. The defaults
/// are <see cref="Default"/>, from <c>SecurityLimits</c>; a host registers its own only to test them.
/// </summary>
public sealed record SignInLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Source)
{
    /// <summary>Password submits per Tenant: <c>signin.attempt.tenant</c>, 1,200 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy TenantPolicy = new(
        "signin.attempt.tenant", Gatekeep.Kernel.Limits.SecurityLimits.SignInTenantAttempts, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    /// <summary>Password submits per source: <c>signin.attempt.source</c>, 30 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SourcePolicy = new(
        "signin.attempt.source", Gatekeep.Kernel.Limits.SecurityLimits.SignInSourceAttempts, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    public static SignInLimits Default { get; } = new(TenantPolicy, SourcePolicy);
}

/// <summary>
/// The limits Hosted Login's failed Passkey sign-ins count under (Story 6.3, FR-28): per source, then per Tenant, the source
/// first, each counted only after an assertion failed, in its own committed scope. A valid assertion is never counted or
/// checked, so a failed-attempt limit never blocks a valid Passkey; a failure arriving past either limit answers 429. Neither
/// is keyed by an account or a credential. The options request isn't counted. The defaults are <see cref="Default"/>, from
/// <c>SecurityLimits</c>; a host registers its own only to test them.
/// </summary>
public sealed record PasskeySignInLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Source)
{
    /// <summary>Failed Passkey sign-ins per Tenant: <c>signin.passkey.tenant</c>, 1,200 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy TenantPolicy = new(
        "signin.passkey.tenant", Gatekeep.Kernel.Limits.SecurityLimits.PasskeySignInTenantFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    /// <summary>Failed Passkey sign-ins per source: <c>signin.passkey.source</c>, 30 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SourcePolicy = new(
        "signin.passkey.source", Gatekeep.Kernel.Limits.SecurityLimits.PasskeySignInSourceFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    public static PasskeySignInLimits Default { get; } = new(TenantPolicy, SourcePolicy);
}

/// <summary>
/// The limits Hosted Login's wrong enrolment email codes count under (Story 6.5a, NFR-6), counted after the check, per source
/// then per Tenant, never by account; past either the answer is 429. "Send a new code" counts under them too, and past them it
/// sends nothing but answers alike. The code's own 5 attempts bound each code. The defaults are <see cref="Default"/>, from
/// <c>SecurityLimits</c>; a host registers its own only to test them.
/// </summary>
public sealed record EmailCodeLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Source)
{
    /// <summary>Wrong email codes per Tenant: <c>signin.email_code.tenant</c>, 1,200 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy TenantPolicy = new(
        "signin.email_code.tenant", Gatekeep.Kernel.Limits.SecurityLimits.EmailCodeTenantFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    /// <summary>Wrong email codes per source: <c>signin.email_code.source</c>, 30 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SourcePolicy = new(
        "signin.email_code.source", Gatekeep.Kernel.Limits.SecurityLimits.EmailCodeSourceFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    public static EmailCodeLimits Default { get; } = new(TenantPolicy, SourcePolicy);
}

/// <summary>
/// The limits Hosted Login's wrong authenticator app codes count under (Story 6.5b, NFR-6), counted after the check, per source
/// then per Tenant, never by account; past either the answer is 429, and a source or Tenant already past one gets 429 for any
/// code before it is checked. Input that isn't six digits counts nothing. The defaults are <see cref="Default"/>, from
/// <c>SecurityLimits</c>; a host registers its own only to test them.
/// </summary>
public sealed record TotpLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Source)
{
    /// <summary>Wrong TOTP codes per Tenant: <c>signin.totp.tenant</c>, 1,200 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy TenantPolicy = new(
        "signin.totp.tenant", Gatekeep.Kernel.Limits.SecurityLimits.TotpTenantFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    /// <summary>Wrong TOTP codes per source: <c>signin.totp.source</c>, 30 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SourcePolicy = new(
        "signin.totp.source", Gatekeep.Kernel.Limits.SecurityLimits.TotpSourceFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    public static TotpLimits Default { get; } = new(TenantPolicy, SourcePolicy);
}

/// <summary>
/// The limits Hosted Login's refused security key assertions at the MFA challenge count under (Story 6.7b, NFR-6), modelled on
/// <see cref="TotpLimits"/>: counted after the assertion was refused, per source then per Tenant, never by account; past either
/// the answer is 429, and a source or Tenant already past one gets 429 before any assertion is verified. An assertion with no
/// live challenge, or a body that isn't one, counts nothing. The defaults are <see cref="Default"/>, from <c>SecurityLimits</c>;
/// a host registers its own only to test them.
/// </summary>
public sealed record MfaSecurityKeyLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Source)
{
    /// <summary>Refused security key assertions per Tenant: <c>signin.mfa_security_key.tenant</c>, 1,200 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy TenantPolicy = new(
        "signin.mfa_security_key.tenant", Gatekeep.Kernel.Limits.SecurityLimits.MfaSecurityKeyTenantFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    /// <summary>Refused security key assertions per source: <c>signin.mfa_security_key.source</c>, 30 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SourcePolicy = new(
        "signin.mfa_security_key.source", Gatekeep.Kernel.Limits.SecurityLimits.MfaSecurityKeySourceFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    public static MfaSecurityKeyLimits Default { get; } = new(TenantPolicy, SourcePolicy);
}

/// <summary>
/// The limits Hosted Login's refused Passkey assertions at the MFA challenge count under (Story 6.7b, NFR-6), as
/// <see cref="MfaSecurityKeyLimits"/> are counted. The defaults are <see cref="Default"/>, from <c>SecurityLimits</c>; a host
/// registers its own only to test them.
/// </summary>
public sealed record MfaPasskeyLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Source)
{
    /// <summary>Refused Passkey assertions per Tenant: <c>signin.mfa_passkey.tenant</c>, 1,200 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy TenantPolicy = new(
        "signin.mfa_passkey.tenant", Gatekeep.Kernel.Limits.SecurityLimits.MfaPasskeyTenantFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    /// <summary>Refused Passkey assertions per source: <c>signin.mfa_passkey.source</c>, 30 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SourcePolicy = new(
        "signin.mfa_passkey.source", Gatekeep.Kernel.Limits.SecurityLimits.MfaPasskeySourceFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    public static MfaPasskeyLimits Default { get; } = new(TenantPolicy, SourcePolicy);
}

/// <summary>
/// The limits Hosted Login's refused Recovery Codes at the MFA challenge count under (Story 6.8a, NFR-6), modelled on
/// <see cref="TotpLimits"/>: counted after the code was checked and refused, per source then per Tenant, never by account; past
/// either the answer is 429, and a source or Tenant already past one gets 429 for any code before it is checked. Input that
/// isn't a code counts nothing. The defaults are <see cref="Default"/>, from <c>SecurityLimits</c>; a host registers its own only
/// to test them.
/// </summary>
public sealed record RecoveryCodeLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Source)
{
    /// <summary>Refused Recovery Codes per Tenant: <c>signin.recovery_code.tenant</c>, 1,200 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy TenantPolicy = new(
        "signin.recovery_code.tenant", Gatekeep.Kernel.Limits.SecurityLimits.RecoveryCodeTenantFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    /// <summary>Refused Recovery Codes per source: <c>signin.recovery_code.source</c>, 30 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SourcePolicy = new(
        "signin.recovery_code.source", Gatekeep.Kernel.Limits.SecurityLimits.RecoveryCodeSourceFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    public static RecoveryCodeLimits Default { get; } = new(TenantPolicy, SourcePolicy);
}

/// <summary>
/// The limits Login's refused Recovery Codes count under (Story 6.8b, NFR-6), modelled on <see cref="SignInLimits"/>: per
/// source then per Tenant, never by account. Every refusal is counted, whatever its cause, input that isn't an address and a
/// code included, so the count tells no account apart; past either the answer is 429, and a source or Tenant already past one
/// gets 429 before any lookup. The defaults are <see cref="Default"/>, from <c>SecurityLimits</c>; a host registers its own only
/// to test them.
/// </summary>
public sealed record RecoveryLoginLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Source)
{
    /// <summary>Refused Recovery Codes from Login per Tenant: <c>signin.recovery_login.tenant</c>, 300 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy TenantPolicy = new(
        "signin.recovery_login.tenant", Gatekeep.Kernel.Limits.SecurityLimits.RecoveryLoginTenantFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    /// <summary>Refused Recovery Codes from Login per source: <c>signin.recovery_login.source</c>, 10 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SourcePolicy = new(
        "signin.recovery_login.source", Gatekeep.Kernel.Limits.SecurityLimits.RecoveryLoginSourceFailures, Gatekeep.Kernel.Limits.SecurityLimits.SignInWindow);

    public static RecoveryLoginLimits Default { get; } = new(TenantPolicy, SourcePolicy);
}

/// <summary>
/// The limits email recovery's link requests count under (Story 6.9b, NFR-6), never by account, link or address. Start, cancel,
/// the enrol page's options and its Passkey each count per source under a policy of their own, so one route's requests never
/// use up another's; start, options and Passkey then count per Tenant too, under one shared policy, as
/// <see cref="RecoveryLoginLimits"/>. Cancel counts per source only: a flood across the Tenant can't stop a User cancelling a
/// recovery someone else started. Every request is counted before any lookup, so the count tells no link or account apart;
/// past a limit the answer is 429. The defaults are <see cref="Default"/>, from <c>SecurityLimits</c>; a host registers its own
/// only to test them.
/// </summary>
public sealed record EmailRecoveryLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy StartSource,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy CancelSource,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy OptionsSource,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy PasskeySource)
{
    /// <summary>Start, options and Passkey requests per Tenant: <c>recovery.email_recovery.tenant</c>, 300 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy TenantPolicy = new(
        "recovery.email_recovery.tenant", Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoveryTenantAttempts, Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoveryWindow);

    /// <summary>"Start recovery" requests per source: <c>recovery.email_recovery_start.source</c>, 10 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy StartSourcePolicy = new(
        "recovery.email_recovery_start.source", Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoverySourceAttempts, Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoveryWindow);

    /// <summary>"Cancel recovery" requests per source: <c>recovery.email_recovery_cancel.source</c>, 10 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy CancelSourcePolicy = new(
        "recovery.email_recovery_cancel.source", Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoverySourceAttempts, Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoveryWindow);

    /// <summary>"Create passkey" options requests per source: <c>recovery.email_recovery_options.source</c>, 10 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy OptionsSourcePolicy = new(
        "recovery.email_recovery_options.source", Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoverySourceAttempts, Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoveryWindow);

    /// <summary>Created Passkeys per source: <c>recovery.email_recovery_passkey.source</c>, 10 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy PasskeySourcePolicy = new(
        "recovery.email_recovery_passkey.source", Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoverySourceAttempts, Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoveryWindow);

    public static EmailRecoveryLimits Default { get; } = new(TenantPolicy, StartSourcePolicy, CancelSourcePolicy, OptionsSourcePolicy, PasskeySourcePolicy);
}

/// <summary>
/// The limits Hosted Login's password reset requests count under (Story 4.11, NFR-6): "Send reset link" and a reset link's
/// "Send a new link" together, per source, then per Tenant, then per recipient. <see cref="Recipient"/> is the one limit
/// keyed by an email address (<c>recipient:</c> and the address, lower-cased), and it is safe: it is counted for every
/// address alike, known or unknown, before any lookup, and past it the answer stays the neutral confirmation, so it can't
/// reveal an account. Past the source or Tenant limit the answer is 429. The defaults are <see cref="Default"/>, from
/// <c>SecurityLimits</c>; a host registers its own only to test them.
/// </summary>
public sealed record PasswordResetLimits(
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Tenant,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Source,
    Gatekeep.Kernel.RateLimiting.RateLimitPolicy Recipient)
{
    /// <summary>Reset requests per Tenant: <c>reset.request.tenant</c>, 600 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy TenantPolicy = new(
        "reset.request.tenant", Gatekeep.Kernel.Limits.SecurityLimits.PasswordResetTenantAttempts, Gatekeep.Kernel.Limits.SecurityLimits.PasswordResetWindow);

    /// <summary>Reset requests per source: <c>reset.request.source</c>, 10 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy SourcePolicy = new(
        "reset.request.source", Gatekeep.Kernel.Limits.SecurityLimits.PasswordResetSourceAttempts, Gatekeep.Kernel.Limits.SecurityLimits.PasswordResetWindow);

    /// <summary>Reset requests per recipient address: <c>reset.request.recipient</c>, 3 per 15 minutes.</summary>
    public static readonly Gatekeep.Kernel.RateLimiting.RateLimitPolicy RecipientPolicy = new(
        "reset.request.recipient", Gatekeep.Kernel.Limits.SecurityLimits.PasswordResetRecipientAttempts, Gatekeep.Kernel.Limits.SecurityLimits.PasswordResetWindow);

    public static PasswordResetLimits Default { get; } = new(TenantPolicy, SourcePolicy, RecipientPolicy);
}
