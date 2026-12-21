using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.RateLimiting;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// The two Hosted Login cookies (Story 4.2, AD-12): <c>__Host-gk_txn</c>, a sign-in transaction's binding, and
/// <c>__Host-gk_session</c>, a User Session's identifier. Both are <c>Secure; HttpOnly; SameSite=Lax; Path=/</c>
/// with no <c>Domain</c>, so the browser keeps them to the one Tenant host that set them. The transaction
/// cookie lives for the browser session; the Session cookie until the Session's absolute expiry. A refused or
/// ended cookie is cleared with <c>Max-Age=0</c>. A presented value without an opaque value's shape is ignored.
/// </summary>
internal static class SignInCookies
{
    private const string Attributes = "Path=/; Secure; HttpOnly; SameSite=Lax";

    /// <summary>The well-formed value of the request's cookie <paramref name="name"/>, or null.</summary>
    public static Secret<string>? Read(HttpContext http, string name) =>
        http.Request.Cookies.TryGetValue(name, out var value) && OpaqueValues.IsWellFormed(value) ? new Secret<string>(value!) : null;

    public static void SetTransaction(HttpContext http, Secret<string> binding) =>
        Append(http, binding.Use(static v => $"{ProtocolContract.TransactionCookie}={v}; {Attributes}"));

    /// <summary>Sets the Session cookie until <paramref name="absoluteExpiresAt"/>, the Session's absolute expiry.</summary>
    public static void SetSession(HttpContext http, Secret<string> token, DateTimeOffset absoluteExpiresAt, DateTimeOffset now)
    {
        var maxAge = Math.Max(0L, (long)Math.Floor((absoluteExpiresAt - now).TotalSeconds));
        Append(http, token.Use(v => string.Create(
            CultureInfo.InvariantCulture, $"{ProtocolContract.SessionCookie}={v}; {Attributes}; Max-Age={maxAge}")));
    }

    public static void Clear(HttpContext http, string name) =>
        Append(http, $"{name}=; {Attributes}; Max-Age=0");

    private static void Append(HttpContext http, string cookie) =>
        http.Response.Headers.Append(HeaderNames.SetCookie, cookie);
}

/// <summary>
/// Hosted Login's CSRF token (Story 4.2, NFR-4): <c>base64url(SHA-256("gatekeep-signin-csrf\0" || binding))</c>, the
/// binding being the <c>__Host-gk_txn</c> value's ASCII text. Derived, never stored, the same for every step of
/// one transaction, and compared in constant time. <c>SameSite</c> is never relied on in its place.
/// </summary>
internal static class SignInCsrf
{
    private static ReadOnlySpan<byte> Label => "gatekeep-signin-csrf\0"u8;

    public static string Derive(Secret<string> binding) => binding.Use(Derive);

    public static bool Matches(Secret<string> binding, string? presented)
    {
        if (string.IsNullOrEmpty(presented))
        {
            return false;
        }

        var expected = Encoding.ASCII.GetBytes(Derive(binding));
        return CryptographicOperations.FixedTimeEquals(expected, Encoding.UTF8.GetBytes(presented));
    }

    private static string Derive(string binding)
    {
        var value = Encoding.ASCII.GetBytes(binding);
        var input = new byte[Label.Length + value.Length];
        try
        {
            Label.CopyTo(input);
            value.CopyTo(input.AsSpan(Label.Length));
            return Base64Url.EncodeToString(SHA256.HashData(input));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(value);
        }
    }
}

/// <summary>
/// "Send a new link"'s CSRF token (Story 4.7): <c>base64url(SHA-256("gatekeep-link-csrf\0" || SHA-256(token)))</c>, the
/// inner hash being what the link is stored as. A link's page has no transaction, so its token is bound to the link:
/// only someone holding the link can post it. Derived, never stored, and compared in constant time.
/// </summary>
internal static class LinkCsrf
{
    private static ReadOnlySpan<byte> Label => "gatekeep-link-csrf\0"u8;

    public static string Derive(string token) => LinkBoundCsrf.Derive(Label, token);

    public static bool Matches(string token, string? presented) => LinkBoundCsrf.Matches(Label, token, presented);
}

/// <summary>
/// A reset link page's CSRF token (Story 4.11): <c>base64url(SHA-256("gatekeep-reset-csrf\0" || SHA-256(token)))</c>, the
/// inner hash being what the link is stored as. Its own label, so a verification link's token never posts a reset. Derived,
/// never stored, and compared in constant time.
/// </summary>
internal static class ResetLinkCsrf
{
    private static ReadOnlySpan<byte> Label => "gatekeep-reset-csrf\0"u8;

    public static string Derive(string token) => LinkBoundCsrf.Derive(Label, token);

    public static bool Matches(string token, string? presented) => LinkBoundCsrf.Matches(Label, token, presented);
}

/// <summary>A CSRF token bound to a link: <c>base64url(SHA-256(label || SHA-256(token)))</c> (Stories 4.7 and 4.11).</summary>
internal static class LinkBoundCsrf
{
    public static string Derive(ReadOnlySpan<byte> label, string token)
    {
        var hash = IdentityContract.VerificationLinkHash(token);
        var input = new byte[label.Length + hash.Length];
        try
        {
            label.CopyTo(input);
            hash.CopyTo(input.AsSpan(label.Length));
            return Base64Url.EncodeToString(SHA256.HashData(input));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    public static bool Matches(ReadOnlySpan<byte> label, string token, string? presented) =>
        !string.IsNullOrEmpty(presented)
        && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Derive(label, token)), Encoding.UTF8.GetBytes(presented));
}

/// <summary>The steps a sign-in transaction stands at, as Hosted Login shows them (Stories 4.2 and 4.7).</summary>
internal static class SignInStepResponses
{
    /// <summary>A transaction that can't be used: none, completed, another Application's or not at the step needed.</summary>
    public const string InvalidTransaction = "invalid_transaction";

    /// <summary>
    /// No database Connection is enabled after Login's email (Stories 4.2 and 4.9), no hashing slot came free in time for a
    /// sign-up or sign-in (Stories 4.7 and 4.9), or a sign-up, resend or password submit was rate limited (Stories 4.8 and
    /// 4.9, with 429).
    /// </summary>
    public const string TemporarilyUnavailable = "temporarily_unavailable";

    public const string OriginMismatch = "origin_mismatch";

    public const string CsrfMismatch = "csrf_mismatch";

    /// <summary>A Hosted Login API request with no body Protocol can read.</summary>
    public const string InvalidRequest = "invalid_request";

    /// <summary>
    /// The transaction's current step, from the steps it records as passed: (Story 6.7a) while an MFA challenge holds its User,
    /// "Enter your code", or (Story 6.7b) the latest MFA step it recorded: "Use your security key", "Use your passkey" or "Choose
    /// another method" with <paramref name="methods"/>, each challenge with "Try another method" when there are two or more;
    /// (Story 6.5a) while an enrolment holds its User,
    /// "Confirm it's your email" with <paramref name="attemptsLeft"/>, then "Secure your account" with <paramref name="methods"/>
    /// (Story 6.5b: the Tenant's, else the Passkey alone), then (Story 6.5b) "Scan with your app" or (Story 6.6) "Use your security
    /// key"; (Story 6.1) the Passkey offer
    /// while it is pending, required for an enrolment;
    /// (Story 6.2) "Save your recovery codes" while a first enrolment's codes are unconfirmed; (Story 6.8b) Login's "Use a recovery
    /// code" until a code is used, with (Story 6.9b) "No codes? Recover by email" when <paramref name="emailRecovery"/>;
    /// once authenticated, the redirect that resumes the authorization request; once a sign-up or an unverified User's sign-in is registered, Email verification
    /// required; at Signup, Signup with <paramref name="policy"/>; after a reset request, the neutral confirmation with "Back
    /// to login", and at Forgot password, Forgot password (Story 4.11); past Login's email, the Password step while the database
    /// Connection is enabled (Story 4.9), else Generic error <c>temporarily_unavailable</c>, the same for every identifier;
    /// otherwise Login, its "Sign up" link shown while <paramref name="policy"/> is open, or (Story 4.12) Generic error
    /// <c>temporarily_unavailable</c> when no Connection is enabled for the transaction's Application and
    /// <paramref name="credentialStep"/> is false. <paramref name="policy"/> is the Application's own (Story 4.12).
    /// </summary>
    public static StepResponse Current(
        ResolvedTenant tenant,
        SignInTransaction transaction,
        Secret<string> binding,
        DateTimeOffset now,
        string traceId,
        SignupPolicy policy,
        string? error = null,
        string? email = null,
        IReadOnlyList<string>? rules = null,
        bool resent = false,
        bool credentialStep = false,
        int? attemptsLeft = null,
        IReadOnlyList<string>? methods = null,
        bool emailRecovery = false)
    {
        var expiresIn = ExpiresIn(transaction.ExpiresAt, now);

        // Story 6.7a: a second-factor challenge holds its User with no Session: its step until passed, never the redirect. Story
        // 6.7b: the latest MFA step recorded, a challenge or the picker, which lists the User's methods; "Try another method"
        // shows only with two or more. A User left with no method sees no step to pass (nor an empty picker): the transaction
        // can't be used. A retired challenge shows its exhausted error on every step.
        if (transaction.MfaPending)
        {
            if (methods is not { Count: > 0 })
            {
                return StepResponse.GenericError(tenant.Name, InvalidTransaction, traceId);
            }

            var otherMethods = methods.Count > 1;
            error ??= transaction.MfaExhausted ? MfaTotpErrors.AttemptsExhausted : null;
            return transaction.MfaStep switch
            {
                SignInSteps.MfaChoice => StepResponse.MfaChoice(tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), methods),
                SignInSteps.MfaSecurityKey => StepResponse.MfaSecurityKey(
                    tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), error, otherMethods),
                SignInSteps.MfaPasskey => StepResponse.MfaPasskey(
                    tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), error, otherMethods),
                SignInSteps.MfaTotp => StepResponse.MfaTotp(tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), error, otherMethods),
                SignInSteps.MfaRecoveryCode => StepResponse.MfaRecoveryCode(
                    tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), error, otherMethods),
                _ => StepResponse.GenericError(tenant.Name, InvalidTransaction, traceId),
            };
        }

        // Story 6.5a: an enrolment holds its User with no Session: the email code, then the method choice, then the method's
        // enrolment, a required Passkey offer.
        if (transaction.EnrolmentCodePending)
        {
            return StepResponse.EnrolmentCode(
                tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), transaction.Identifier, error, attemptsLeft, resent);
        }

        if (transaction.EnrolmentChoicePending)
        {
            return StepResponse.EnrolmentChoice(
                tenant.Name,
                transaction.StepVersion,
                expiresIn,
                SignInCsrf.Derive(binding),
                methods ?? EnrolmentMethods.Available(totpAllowed: false, securityKeyAllowed: false));
        }

        // Story 6.5b: an authenticator app chosen, "Scan with your app" until a correct code. Never the seed here.
        if (transaction.EnrolmentTotpPending)
        {
            return StepResponse.EnrolmentTotp(tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), error);
        }

        // Story 6.6: a security key chosen, "Use your security key" until a key is registered. Never its options here.
        if (transaction.EnrolmentSecurityKeyPending)
        {
            return StepResponse.EnrolmentSecurityKey(tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), error);
        }

        // Story 6.1: a verified sign-up stands at the Passkey offer until it is resolved, never at the redirect.
        if (transaction.PasskeyOfferPending)
        {
            return StepResponse.Passkey(
                tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), error, required: transaction.PasskeyRequired);
        }

        // Story 6.2: a first enrolment's Recovery Codes stand until the User confirms them, never the redirect. No code here.
        if (transaction.RecoveryCodesPending)
        {
            return StepResponse.RecoveryCodes(tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), error);
        }

        if (transaction.HasPassed(SignInSteps.Authenticated))
        {
            return StepResponse.Redirect(tenant.Name, transaction.StepVersion, expiresIn, ResumeLocation(transaction.Parameters));
        }

        if (transaction.HasPassed(SignInSteps.Registered))
        {
            return StepResponse.VerifyEmail(tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), transaction.Identifier, resent, error);
        }

        if (transaction.HasPassed(SignInSteps.Signup))
        {
            return StepResponse.Signup(
                tenant.Name,
                transaction.StepVersion,
                expiresIn,
                SignInCsrf.Derive(binding),
                email ?? transaction.Identifier,
                new SignupPolicyData(policy.MinLength, policy.Strength),
                error,
                rules,
                policy.TermsUrl);
        }

        // Story 4.11: the neutral confirmation, alike for every address, then Forgot password.
        if (transaction.HasPassed(SignInSteps.ResetSent))
        {
            return StepResponse.ResetLinkSent(tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding));
        }

        if (transaction.HasPassed(SignInSteps.Reset))
        {
            return StepResponse.ForgotPassword(tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), email ?? transaction.Identifier, error);
        }

        // Story 6.8b: Login's "Use a recovery code", until a Passkey-only User's code holds them for the required Passkey; Generic
        // error, as Login, with no database Connection enabled. It carries no stored identifier, so an answer never replaces the
        // address the User typed there; the page keeps the one Login had.
        if (transaction.RecoveryLoginPending)
        {
            return policy.PasswordEnabled
                ? StepResponse.RecoveryLogin(tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), email, error, emailRecovery)
                : StepResponse.GenericError(tenant.Name, TemporarilyUnavailable, traceId);
        }

        if (transaction.HasPassed(SignInSteps.Identifier))
        {
            return policy.PasswordEnabled
                ? StepResponse.Password(tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), transaction.Identifier, error)
                : StepResponse.GenericError(tenant.Name, TemporarilyUnavailable, traceId);
        }

        // Story 4.12: with no Connection enabled for the Application, nothing can sign in, so Login is Generic error, the same for
        // every identifier, unless the host's own credential step (only the tests') can.
        if (!policy.PasswordEnabled && !credentialStep)
        {
            return StepResponse.GenericError(tenant.Name, TemporarilyUnavailable, traceId);
        }

        return StepResponse.Login(
            tenant.Name, transaction.StepVersion, expiresIn, SignInCsrf.Derive(binding), email ?? transaction.Identifier, error, policy.Enabled);
    }

    /// <summary>
    /// Whether Login's "Use a recovery code" shows "No codes? Recover by email" (Story 6.9b): only while it is the step, and the
    /// Tenant's email recovery is effective (MFA policy Never and allowed). It reveals only the Tenant's setting, never a User's.
    /// Nothing is read at any other step.
    /// </summary>
    public static async Task<bool> EmailRecoveryAsync(
        Gatekeep.Modules.Tenancy.Contracts.ITenants tenants, CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        if (!transaction.RecoveryLoginPending || context.TenantId is not { } tenantId)
        {
            return false;
        }

        return await tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken) is { EmailRecoveryEffective: true };
    }

    /// <summary>
    /// The methods "Secure your account" lists for <paramref name="transaction"/> (Story 6.5b), read from the Tenant's MFA settings
    /// in <paramref name="context"/>; or (Story 6.7b) while an MFA challenge holds its User, the methods that User holds and the
    /// Tenant allows, which "Choose another method" lists and "Try another method" counts; otherwise null, so nothing is read.
    /// </summary>
    public static async Task<IReadOnlyList<string>?> MethodsAsync(
        IEnrolment enrolment, IMfaChallenge mfa, CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken) =>
        transaction.MfaPending ? await mfa.MethodsAsync(context, transaction, cancellationToken)
        : transaction.EnrolmentChoicePending ? await enrolment.MethodsAsync(context, cancellationToken)
        : null;

    /// <summary>The whole seconds left before <paramref name="expiresAt"/>, never below zero.</summary>
    public static int ExpiresIn(DateTimeOffset expiresAt, DateTimeOffset now) =>
        (int)Math.Clamp(Math.Floor((expiresAt - now).TotalSeconds), 0, int.MaxValue);

    /// <summary>
    /// Where a completed authentication resumes its authorization request (Story 4.2): the authorization endpoint
    /// with the parameters the transaction kept and <c>gk_resume=1</c>, a same-origin path the client opens with a
    /// top-level GET.
    /// </summary>
    public static string ResumeLocation(IReadOnlyDictionary<string, string> parameters)
    {
        var query = parameters
            .Where(p => !string.Equals(p.Key, ProtocolContract.ResumeParameter, StringComparison.Ordinal))
            .Select(p => new KeyValuePair<string, string?>(p.Key, p.Value))
            .Append(new KeyValuePair<string, string?>(ProtocolContract.ResumeParameter, "1"));
        return ProtocolContract.AuthorizePath + QueryString.Create(query);
    }
}


/// <summary>
/// Protocol's sign-in (Story 4.2, AD-12), the one <see cref="IAuthorizationSignIn"/>: a resume completes with its
/// bound, authenticated transaction's Session; otherwise a live, fresh enough Session cookie completes the request
/// at once; otherwise a transaction begins, bound to the browser by <c>__Host-gk_txn</c>, and the request goes to Login.
/// </summary>
internal sealed class HostedAuthorizationSignIn(TokenEndpointServices services) : IAuthorizationSignIn
{
    public async ValueTask<AuthorizationSignInOutcome> SignInAsync(
        CommandContext context,
        AuthorizationSignInRequest request,
        HttpContext http,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(http);

        if (request.Resume)
        {
            return await ResumeAsync(context, request, http, cancellationToken);
        }

        // A reusable Session: live, fresh enough for prompt=login and max_age, and (Story 4.12) started through a Connection
        // enabled for this Application, or through none. Story 6.7a: a Session whose authentication included no second factor
        // (amr "mfa") only for a User the MFA challenge wouldn't hold. Its idle expiry is touched, unaudited. Otherwise Login, as
        // prompt=login asks: the Session isn't revoked, and the new sign-in rotates it.
        if (SignInCookies.Read(http, ProtocolContract.SessionCookie) is { } presented
            && await services.Sessions.FindLiveAsync(context, presented, cancellationToken) is { } live
            && AuthorizeEndpoint.IsFreshEnough(live.AuthTime, request.AuthenticatedSince, request.ExactFreshness)
            && (live.ConnectionId is not { } connectionId
                || await services.Directory.IsConnectionEnabledForApplicationAsync(context, request.ApplicationId, connectionId, cancellationToken))
            && await SatisfiesMfaPolicyAsync(context, live.UserId, live.Amr, cancellationToken)
            && await services.Sessions.TouchAsync(context, live.SessionId, cancellationToken))
        {
            return new AuthorizationSignInOutcome(
                AuthorizationSignInKind.Completed, new AuthenticationResult(live.SessionId, live.UserId, live.Amr, live.AuthTime));
        }

        var started = await services.Authentication.BeginAsync(
            context, new SignInRequest(request.ApplicationId, request.Parameters), cancellationToken);
        SignInCookies.SetTransaction(http, started.Binding);
        return new AuthorizationSignInOutcome(AuthorizationSignInKind.Login);
    }

    /// <summary>
    /// Whether <paramref name="userId"/>'s Session, authenticated by <paramref name="amr"/>, may be reused under the context
    /// Tenant's MFA policy (Story 6.7a): when its methods include a second factor (<see cref="MfaAmr"/>), as a challenge, an
    /// enrolment or a Passkey sign-in records, or when the MFA challenge wouldn't hold the User (under Never, or under Always
    /// for a User holding no method the Tenant allows; from Story 6.7b a Passkey or security key holder is held too), the same
    /// question sign-in asks. Never with no Tenant.
    /// </summary>
    private async Task<bool> SatisfiesMfaPolicyAsync(
        CommandContext context, Guid userId, IReadOnlyList<string> amr, CancellationToken cancellationToken) =>
        context.TenantId is not null
        && (amr.Contains(MfaAmr, StringComparer.Ordinal)
            || !await services.MfaChallenge.ChallengesAsync(context, userId, cancellationToken));

    /// <summary>The RFC 8176 method a Session's authentication records when it included a second factor.</summary>
    private const string MfaAmr = "mfa";

    /// <summary>
    /// A resume: the cookie's transaction must be this Application's, authenticated, unexpired and not completed, the
    /// request's kept parameters exactly the ones it stored (so no redirect URI, PKCE challenge or state can be swapped
    /// in by a cross-site GET carrying the cookie), and its Session live. It completes, so it can't be presented again, and its cookie is cleared. Its Session counts
    /// as fresh, whatever <c>prompt=login</c> or <c>max_age</c> demand: the User has just authenticated for this request.
    /// </summary>
    private async ValueTask<AuthorizationSignInOutcome> ResumeAsync(
        CommandContext context, AuthorizationSignInRequest request, HttpContext http, CancellationToken cancellationToken)
    {
        var refused = new AuthorizationSignInOutcome(AuthorizationSignInKind.Refused);
        var binding = SignInCookies.Read(http, ProtocolContract.TransactionCookie);
        var transaction = binding is null ? null : await services.Authentication.FindAsync(context, binding, cancellationToken);

        // Story 6.1: a resume can't skip the Passkey offer, nor (Story 6.2) unconfirmed Recovery Codes, nor (Story 6.5a) a
        // pending enrolment, nor (Story 6.7a) a pending MFA challenge, which have no Session. The transaction stays bound, and the
        // browser goes back to Login, which shows the step until it is done.
        if (transaction is { CompletedAt: null }
            && (transaction.EnrolmentPending || transaction.MfaPending || transaction.PasskeyOfferPending || transaction.RecoveryCodesPending)
            && transaction.ApplicationId == request.ApplicationId
            && !transaction.IsExpiredAt(services.Time.GetUtcNow()))
        {
            return new AuthorizationSignInOutcome(AuthorizationSignInKind.Login);
        }

        SignInCookies.Clear(http, ProtocolContract.TransactionCookie);

        if (transaction is null
            || transaction.EnrolmentPending
            || transaction.MfaPending
            || transaction.PasskeyOfferPending
            || transaction.RecoveryCodesPending
            || transaction.CompletedAt is not null
            || transaction.ApplicationId != request.ApplicationId
            || !SameParameters(transaction.Parameters, request.Parameters)
            || !transaction.HasPassed(SignInSteps.Authenticated)
            || transaction.IsExpiredAt(services.Time.GetUtcNow())
            || transaction.AuthenticatedSessionId is not { } sessionId
            || await services.Sessions.FindLiveAsync(context, sessionId, cancellationToken) is not { } session
            // Story 4.12: as a reused Session, its Connection must still be enabled for the Application, or it records none.
            || (session.ConnectionId is { } connectionId
                && !await services.Directory.IsConnectionEnabledForApplicationAsync(context, request.ApplicationId, connectionId, cancellationToken)))
        {
            return refused;
        }

        await services.Authentication.CompleteAsync(context, transaction.Id, request.ApplicationId, cancellationToken);
        return new AuthorizationSignInOutcome(
            AuthorizationSignInKind.Completed, new AuthenticationResult(session.SessionId, session.UserId, session.Amr, session.AuthTime));
    }

    /// <summary>Whether the resumed request keeps exactly the parameters the transaction stored, <c>gk_resume</c> aside.</summary>
    private static bool SameParameters(IReadOnlyDictionary<string, string> stored, IReadOnlyDictionary<string, string> requested)
    {
        var resumed = requested.Where(p => !string.Equals(p.Key, ProtocolContract.ResumeParameter, StringComparison.Ordinal)).ToList();
        return resumed.Count == stored.Count
            && resumed.All(p => stored.TryGetValue(p.Key, out var value) && string.Equals(value, p.Value, StringComparison.Ordinal));
    }
}


/// <summary>
/// Hosted Login's sign-in surface (Stories 4.2 and 4.7, FR-47, NFR-4), each request in one Tenant scope as <c>gk_hosted</c>:
/// <list type="bullet">
/// <item><c>GET /login</c>: the step page of the transaction <c>__Host-gk_txn</c> binds, its life slid. An expired,
/// uncompleted one within an hour restarts at Login with its email kept, under a new cookie.</item>
/// <item><c>POST /login/api/identifier</c>, <c>/login/api/transaction/extend</c>, and Story 4.7's sign-up requests
/// (<c>/login/api/signup/open</c>, <c>/login/api/signup/back</c>, <c>/login/api/signup</c>,
/// <c>/login/api/verification/resend</c> and <c>/login/api/verification/continue</c>), and Story 4.9's Password step
/// (<c>/login/api/password</c> and <c>/login/api/password/back</c>): an exact-host <c>Origin</c>, then the
/// transaction's CSRF token, are checked before anything is read or written, and each answers a JSON step. A stale
/// <c>stepVersion</c>, or a transaction not at the step a request needs, gets the current step, writing nothing.</item>
/// <item><c>GET /login/verify-email?token=</c> (Story 4.7): the verification link's page, Email verified or Link expired;
/// and <c>POST /login/api/verification/new-link</c>, its "Send a new link", checked for the exact-host <c>Origin</c> and
/// the link-bound CSRF token, always answered with the neutral confirmation.</item>
/// <item>Story 4.11's reset: <c>/login/api/reset/open</c>, <c>/login/api/reset</c> and <c>/login/api/reset/back</c> on the
/// transaction, checked as above; <c>GET /login/reset-password?token=</c>, the reset link's page, Reset password or Link
/// expired; and <c>POST /login/api/reset/complete</c> and <c>/login/api/reset/new-link</c>, checked for the exact-host
/// <c>Origin</c> and the reset-link-bound CSRF token.</item>
/// <item>Story 5.3's account setup: <c>GET /login/verify-email?token=</c> with an Admin's account setup link is Set your
/// password or Link expired, writing nothing; and <c>POST /login/api/setup/complete</c>, checked for the exact-host
/// <c>Origin</c> and the reset-link-bound CSRF token.</item>
/// <item>Story 4.13's <c>POST /login/api/logout</c>, checked for the exact-host <c>Origin</c> and the logout CSRF token bound to
/// the Session cookie (<see cref="LogoutCsrf"/>), and the end-session page it confirms.</item>
/// </list>
/// A transaction that is missing, completed or too long expired is refused: Generic error <c>invalid_transaction</c>,
/// 400, its cookie cleared, and nothing written but <c>authentication.signin_transaction.refused</c>, as a wrong
/// Origin or CSRF token is (403 <c>origin_mismatch</c> or <c>csrf_mismatch</c>).
/// </summary>
internal static partial class LoginEndpoints
{
    /// <summary>The largest API body read: 4 KiB, ample for a 254-character email.</summary>
    private const int MaxBodyBytes = 4 * 1024;

    /// <summary>
    /// The largest Create account or password body read (Stories 4.7 and 4.9): 16 KiB, room for a 254-character email and a password past the
    /// 256-code-point limit written entirely in <c>\uXXXX</c> escapes (12 bytes a code point, as a surrogate pair), so a
    /// too-long password is named by its rule rather than refused as an unreadable body.
    /// </summary>
    private const int MaxSignupBodyBytes = 16 * 1024;

    /// <summary>The largest Reset password body read (Story 4.11): two such passwords and a link, 32 KiB.</summary>
    private const int MaxResetBodyBytes = 32 * 1024;

    public static void Map(IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(ProtocolContract.LoginPath, (RequestDelegate)PageAsync);
        endpoints.MapPost(ProtocolContract.LoginIdentifierPath, (RequestDelegate)IdentifierAsync);
        endpoints.MapPost(ProtocolContract.LoginExtendPath, (RequestDelegate)ExtendAsync);

        // Story 4.9: password sign-in.
        endpoints.MapPost(ProtocolContract.PasswordPath, (RequestDelegate)PasswordAsync);
        endpoints.MapPost(ProtocolContract.PasswordBackPath, (RequestDelegate)PasswordBackAsync);

        // Story 4.7: sign-up and email verification.
        endpoints.MapPost(ProtocolContract.SignupOpenPath, (RequestDelegate)SignupOpenAsync);
        endpoints.MapPost(ProtocolContract.SignupBackPath, (RequestDelegate)SignupBackAsync);
        endpoints.MapPost(ProtocolContract.SignupPath, (RequestDelegate)SignupAsync);
        endpoints.MapPost(ProtocolContract.VerificationResendPath, (RequestDelegate)ResendAsync);
        endpoints.MapPost(ProtocolContract.VerificationContinuePath, (RequestDelegate)ContinueAsync);
        endpoints.MapGet(ProtocolContract.VerifyEmailPath, (RequestDelegate)VerifyEmailPageAsync);
        endpoints.MapPost(ProtocolContract.VerificationNewLinkPath, (RequestDelegate)NewLinkAsync);

        // Story 4.11: password reset.
        endpoints.MapPost(ProtocolContract.ResetOpenPath, (RequestDelegate)ResetOpenAsync);
        endpoints.MapPost(ProtocolContract.ResetPath, (RequestDelegate)ResetRequestAsync);
        endpoints.MapPost(ProtocolContract.ResetBackPath, (RequestDelegate)ResetBackAsync);
        endpoints.MapGet(ProtocolContract.ResetPasswordPath, (RequestDelegate)ResetPasswordPageAsync);
        endpoints.MapPost(ProtocolContract.ResetCompletePath, (RequestDelegate)ResetCompleteAsync);
        endpoints.MapPost(ProtocolContract.ResetNewLinkPath, (RequestDelegate)ResetNewLinkAsync);

        // Story 5.3: an Admin-created User's first password, from the account setup link the verify-email page opens.
        endpoints.MapPost(ProtocolContract.SetupCompletePath, (RequestDelegate)SetupCompleteAsync);

        // Story 6.1: the Passkey offer after a sign-up's verified email.
        endpoints.MapPost(ProtocolContract.PasskeyOptionsPath, (RequestDelegate)PasskeyOptionsAsync);
        endpoints.MapPost(ProtocolContract.PasskeyPath, (RequestDelegate)PasskeyCreateAsync);
        endpoints.MapPost(ProtocolContract.PasskeySkipPath, (RequestDelegate)PasskeySkipAsync);

        // Story 6.3: Passkey sign-in at Login.
        endpoints.MapPost(ProtocolContract.PasskeySignInOptionsPath, (RequestDelegate)PasskeySignInOptionsAsync);
        endpoints.MapPost(ProtocolContract.PasskeySignInPath, (RequestDelegate)PasskeySignInAsync);

        // Story 6.2: "Save your recovery codes" after a first enrolment.
        endpoints.MapPost(ProtocolContract.RecoveryCodesPath, (RequestDelegate)RecoveryCodesRevealAsync);
        endpoints.MapPost(ProtocolContract.RecoveryCodesConfirmPath, (RequestDelegate)RecoveryCodesConfirmAsync);

        // Story 6.5a: a first-Factor enrolment's email code and method choice.
        endpoints.MapPost(ProtocolContract.EnrolmentCodePath, (RequestDelegate)EnrolmentCodeAsync);
        endpoints.MapPost(ProtocolContract.EnrolmentCodeResendPath, (RequestDelegate)EnrolmentCodeResendAsync);
        endpoints.MapPost(ProtocolContract.EnrolmentChoosePath, (RequestDelegate)EnrolmentChooseAsync);

        // Story 6.5b: an authenticator app's setup and its confirming code.
        endpoints.MapPost(ProtocolContract.EnrolmentTotpPath, (RequestDelegate)EnrolmentTotpRevealAsync);
        endpoints.MapPost(ProtocolContract.EnrolmentTotpConfirmPath, (RequestDelegate)EnrolmentTotpConfirmAsync);

        // Story 6.6: a security key's creation options and its registration.
        endpoints.MapPost(ProtocolContract.EnrolmentSecurityKeyOptionsPath, (RequestDelegate)EnrolmentSecurityKeyOptionsAsync);
        endpoints.MapPost(ProtocolContract.EnrolmentSecurityKeyPath, (RequestDelegate)EnrolmentSecurityKeyAsync);

        // Story 6.7a: sign-in's authenticator app challenge.
        endpoints.MapPost(ProtocolContract.MfaTotpPath, (RequestDelegate)MfaTotpAsync);

        // Story 6.7b: "Try another method" and its picker, and the security key and Passkey challenges.
        endpoints.MapPost(ProtocolContract.MfaChoosePath, (RequestDelegate)MfaChooseAsync);
        endpoints.MapPost(ProtocolContract.MfaSecurityKeyOptionsPath, (RequestDelegate)MfaSecurityKeyOptionsAsync);
        endpoints.MapPost(ProtocolContract.MfaSecurityKeyPath, (RequestDelegate)MfaSecurityKeyAsync);
        endpoints.MapPost(ProtocolContract.MfaPasskeyOptionsPath, (RequestDelegate)MfaPasskeyOptionsAsync);
        endpoints.MapPost(ProtocolContract.MfaPasskeyPath, (RequestDelegate)MfaPasskeyAsync);

        // Story 6.8a: a Recovery Code in place of the second factor, reached from the picker.
        endpoints.MapPost(ProtocolContract.MfaRecoveryCodePath, (RequestDelegate)MfaRecoveryCodeAsync);

        // Story 6.8b: "Use a recovery code" at Login, for a Passkey-only account, and its Back.
        endpoints.MapPost(ProtocolContract.RecoveryLoginStartPath, (RequestDelegate)RecoveryLoginStartAsync);
        endpoints.MapPost(ProtocolContract.RecoveryLoginPath, (RequestDelegate)RecoveryLoginAsync);
        endpoints.MapPost(ProtocolContract.RecoveryLoginBackPath, (RequestDelegate)RecoveryLoginBackAsync);

        // Story 6.9b: its "No codes? Recover by email", straight to Forgot password with the email typed.
        endpoints.MapPost(ProtocolContract.RecoveryLoginResetPath, (RequestDelegate)RecoveryLoginResetAsync);

        // Story 6.9b: a Passkey-only User's recovery by email, its three link pages and their buttons.
        MapEmailRecovery(endpoints);

        // Story 4.13: the logout confirmation's "Log out". The end-session page itself is OpenIddict's endpoint, through its
        // passthrough (EndSessionPassthrough).
        endpoints.MapPost(ProtocolContract.LogoutPath, (RequestDelegate)LogoutAsync);
    }

    /// <summary>"Forgot password?" at the Password step (Story 4.11): Forgot password, the email carried.</summary>
    private static async Task ResetOpenAsync(HttpContext http)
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

        // With the database Connection's password sign-in disabled, there is no reset: the current step, unchanged.
        if (stepVersion != transaction.StepVersion || !IsAt(transaction, SignInSteps.Identifier)
            || !(await login.Services.SignUp.ReadPolicyAsync(context, transaction.ApplicationId, login.Cancellation)).PasswordEnabled)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var moved = await login.Services.PasswordReset.OpenAsync(context, transaction, login.Cancellation);
        var next = await login.CurrentAsync(
            context,
            transaction with { CompletedSteps = [SignInSteps.Identifier, SignInSteps.Reset], StepVersion = moved.StepVersion, ExpiresAt = moved.ExpiresAt },
            binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>
    /// "Send reset link" (Story 4.11): counted per source, then per Tenant (429 past either), then the email is checked, and
    /// a valid one counted per recipient, before any lookup. With the database Connection disabled it answers the current
    /// step, unchanged. Every valid address gets the same neutral confirmation, with "Back to login": a
    /// link and email only for a User holding an active password, an equal discarded encryption for any other, and nothing
    /// at all past the recipient's limit.
    /// </summary>
    private static async Task ResetRequestAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (StepVersion(body) is not { } stepVersion || Text(body, "email") is not { } input)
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

        if (stepVersion != transaction.StepVersion || !IsAt(transaction, SignInSteps.Identifier, SignInSteps.Reset)
            || !(await login.Services.SignUp.ReadPolicyAsync(context, transaction.ApplicationId, login.Cancellation)).PasswordEnabled)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var limits = login.Services.PasswordResetLimits;
        if (await login.LimitAsync(limits.Tenant, limits.Source) is { } retryAfter)
        {
            await login.AnswerLimitedAsync(retryAfter);
            return;
        }

        if (!AuthenticationContract.TryNormalizeEmail(input, out var email))
        {
            await login.AnswerCurrentAsync(context, transaction, binding, ForgotPasswordErrors.EmailInvalid, input.Trim());
            return;
        }

        // Counted for every valid address alike, known or not, before any lookup, so it can't reveal an account.
        var recipientAllowed = await login.LimitRecipientAsync(limits.Recipient, email);

        var moved = await login.Services.PasswordReset.RequestAsync(context, transaction, email, recipientAllowed, login.Cancellation);
        var next = await login.CurrentAsync(
            context,
            transaction with
            {
                Identifier = email,
                CompletedSteps = [SignInSteps.Identifier, SignInSteps.Reset, SignInSteps.ResetSent],
                StepVersion = moved.StepVersion,
                ExpiresAt = moved.ExpiresAt,
            },
            binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>"Back to login" at Forgot password or its confirmation (Story 4.11): Login, the email kept.</summary>
    private static async Task ResetBackAsync(HttpContext http)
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
            || !(IsAt(transaction, SignInSteps.Identifier, SignInSteps.Reset)
                || IsAt(transaction, SignInSteps.Identifier, SignInSteps.Reset, SignInSteps.ResetSent)))
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var moved = await login.Services.PasswordReset.BackAsync(context, transaction, login.Cancellation);
        var next = await login.CurrentAsync(
            context, transaction with { CompletedSteps = [], StepVersion = moved.StepVersion, ExpiresAt = moved.ExpiresAt }, binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>
    /// The reset link's page (Story 4.11), needing no transaction: Reset password for a usable link, with the reset-link CSRF
    /// token; Link expired for a malformed, foreign, unknown, expired, used or superseded one, or one whose credential is no
    /// longer active. It writes nothing.
    /// </summary>
    private static async Task ResetPasswordPageAsync(HttpContext http)
    {
        var login = Login.Of(http);
        var token = QueryToken(http);

        ResetLinkState? state = null;
        if (token is not null)
        {
            await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
            state = await login.Services.PasswordReset.OpenLinkAsync(scope.CreateCommandContext(), new Secret<string>(token), login.Cancellation);
        }

        var step = state is { Usable: true } usable
            ? StepResponse.ResetPassword(
                login.Tenant.Name, ResetLinkCsrf.Derive(token!), new SignupPolicyData(usable.MinLength, usable.Strength), usable.Email)
            : ResetLinkExpired(login.Tenant.Name, token);
        await login.Pages.WriteAsync(http, StatusCodes.Status200OK, step, login.Cancellation);
    }

    /// <summary>
    /// "Reset password" (Story 4.11): the exact-host <c>Origin</c>, then the reset-link CSRF token, are checked before
    /// anything is read. A stale link gets Link expired; a mismatched confirmation or a failing rule Reset password naming
    /// it; a full hashing budget Generic error <c>temporarily_unavailable</c>, all writing nothing. A completed reset gets
    /// Password changed, with "Log in" when this browser's sign-in went back to Login, and starts no Session.
    /// </summary>
    private static async Task ResetCompleteAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (!await login.CheckOriginAsync())
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation, MaxResetBodyBytes);
        if (Text(body, "token") is not { } token || Text(body, "password") is not { } typed || Text(body, "confirm") is not { } confirmed)
        {
            await login.InvalidRequestAsync();
            return;
        }

        if (!ResetLinkCsrf.Matches(token, Login.SingleHeader(http, ProtocolContract.CsrfHeader)))
        {
            await login.RefuseChecksAsync(SignInStepResponses.CsrfMismatch);
            return;
        }

        // Counted per source, then per Tenant, before any lookup or hash, as a reset request is.
        if (await login.LimitAsync(login.Services.PasswordResetLimits.Tenant, login.Services.PasswordResetLimits.Source) is { } retryAfter)
        {
            await login.AnswerLimitedAsync(retryAfter);
            return;
        }

        var binding = SignInCookies.Read(http, ProtocolContract.TransactionCookie);
        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        var link = new Secret<string>(token);

        // The browser's transaction is locked before the link and its User, as every other Hosted Login request locks them.
        var transaction = binding is null ? null : await login.Services.Authentication.FindAsync(context, binding, login.Cancellation);
        var state = await login.Services.PasswordReset.OpenLinkAsync(context, link, login.Cancellation);
        var result = await login.Services.PasswordReset.CompleteAsync(
            context, link, new Secret<string>(typed), new Secret<string>(confirmed), transaction, login.Cancellation);
        var policy = new SignupPolicyData(state.MinLength, state.Strength);
        var csrf = ResetLinkCsrf.Derive(token);

        switch (result.Status)
        {
            case PasswordResetStatus.Reset:
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.PasswordChanged(login.Tenant.Name, result.ContinueToLogin));
                return;

            case PasswordResetStatus.Mismatch:
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.ResetPassword(login.Tenant.Name, csrf, policy, state.Email, ResetPasswordErrors.PasswordMismatch));
                return;

            case PasswordResetStatus.RuleFailed:
                await login.AnswerAsync(
                    StatusCodes.Status200OK,
                    StepResponse.ResetPassword(login.Tenant.Name, csrf, policy, state.Email, ResetPasswordErrors.PasswordRule, result.FailedRules));
                return;

            case PasswordResetStatus.Unavailable:
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
                return;

            default:
                await login.AnswerAsync(StatusCodes.Status200OK, ResetLinkExpired(login.Tenant.Name, token));
                return;
        }
    }

    /// <summary>
    /// A reset link's "Send a new link" (Story 4.11): the exact-host <c>Origin</c>, then the reset-link CSRF token, are
    /// checked, then it is counted as a reset request per source and per Tenant, before any lookup, and per recipient, by the
    /// link User's email, before any link is issued. It always answers the neutral confirmation; a new link goes out only
    /// when the link's row exists unused, its User still holds an active password and the database Connection is enabled.
    /// </summary>
    private static async Task ResetNewLinkAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (!await login.CheckOriginAsync())
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (Text(body, "token") is not { } token)
        {
            await login.InvalidRequestAsync();
            return;
        }

        if (!ResetLinkCsrf.Matches(token, Login.SingleHeader(http, ProtocolContract.CsrfHeader)))
        {
            await login.RefuseChecksAsync(SignInStepResponses.CsrfMismatch);
            return;
        }

        // Past a limit nothing is sent, and the answer stays the neutral confirmation.
        var limits = login.Services.PasswordResetLimits;
        if (await login.LimitAsync(limits.Tenant, limits.Source) is not null)
        {
            await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.LinkSent(login.Tenant.Name));
            return;
        }

        await using (var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation))
        {
            await login.Services.PasswordReset.SendNewLinkAsync(
                scope.CreateCommandContext(), new Secret<string>(token), email => login.LimitRecipientAsync(limits.Recipient, email), login.Cancellation);
            await scope.CommitAsync(login.Cancellation);
        }

        await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.LinkSent(login.Tenant.Name));
    }

    /// <summary>
    /// "Set password" (Story 5.3), in Reset password's order: the exact-host <c>Origin</c>, the body's size, then the
    /// reset-link CSRF token, are checked before anything is read, and it is counted as a reset per source and per Tenant.
    /// A stale link gets Link expired; a mismatched confirmation or a failing rule Set your password naming it; a full
    /// hashing budget Generic error <c>temporarily_unavailable</c>, all writing nothing. A completed setup gets Password
    /// changed in its setup copy, and starts no Session, revokes nothing and sends nothing.
    /// </summary>
    private static async Task SetupCompleteAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (!await login.CheckOriginAsync())
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation, MaxResetBodyBytes);
        if (Text(body, "token") is not { } token || Text(body, "password") is not { } typed || Text(body, "confirm") is not { } confirmed)
        {
            await login.InvalidRequestAsync();
            return;
        }

        if (!ResetLinkCsrf.Matches(token, Login.SingleHeader(http, ProtocolContract.CsrfHeader)))
        {
            await login.RefuseChecksAsync(SignInStepResponses.CsrfMismatch);
            return;
        }

        // Counted per source, then per Tenant, before any lookup or hash, as a reset is.
        if (await login.LimitAsync(login.Services.PasswordResetLimits.Tenant, login.Services.PasswordResetLimits.Source) is { } retryAfter)
        {
            await login.AnswerLimitedAsync(retryAfter);
            return;
        }

        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        var link = new Secret<string>(token);

        var state = await login.Services.AccountSetup.OpenLinkAsync(context, link, login.Cancellation);
        var result = await login.Services.AccountSetup.CompleteAsync(
            context, link, new Secret<string>(typed), new Secret<string>(confirmed), login.Cancellation);
        var policy = new SignupPolicyData(state.MinLength, state.Strength);
        var csrf = ResetLinkCsrf.Derive(token);

        switch (result.Status)
        {
            case AccountSetupStatus.Set:
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.PasswordChanged(login.Tenant.Name, login: false, setup: true));
                return;

            case AccountSetupStatus.Mismatch:
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.SetPassword(login.Tenant.Name, csrf, policy, state.Email, ResetPasswordErrors.PasswordMismatch));
                return;

            case AccountSetupStatus.RuleFailed:
                await login.AnswerAsync(
                    StatusCodes.Status200OK,
                    StepResponse.SetPassword(login.Tenant.Name, csrf, policy, state.Email, ResetPasswordErrors.PasswordRule, result.FailedRules));
                return;

            case AccountSetupStatus.Unavailable:
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
                return;

            default:
                await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.LinkExpired(login.Tenant.Name, null, null));
                return;
        }
    }

    /// <summary>A reset link's Link expired (Story 4.11): the token kept only when it has a link's shape, with its reset-link CSRF token.</summary>
    private static StepResponse ResetLinkExpired(string tenant, string? token)
    {
        var kept = IdentityContract.IsVerificationLinkShaped(token) ? token : null;
        return StepResponse.LinkExpired(tenant, kept, kept is null ? null : ResetLinkCsrf.Derive(kept), LinkPurposes.Reset);
    }

    private static async Task PageAsync(HttpContext http)
    {
        var login = Login.Of(http);
        var binding = SignInCookies.Read(http, ProtocolContract.TransactionCookie);

        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        var transaction = binding is null ? null : await login.Services.Authentication.FindAsync(context, binding, login.Cancellation);
        var now = login.Services.Time.GetUtcNow();

        if (binding is null || transaction is null || transaction.CompletedAt is not null
            || transaction.ExpiresAt <= now - SecurityLimits.SignInRestartRetention)
        {
            await login.RefuseAsync(scope, StatusCodes.Status400BadRequest, SignInStepResponses.InvalidTransaction, page: true);
            return;
        }

        var policy = await login.Services.SignUp.ReadPolicyAsync(context, transaction.ApplicationId, login.Cancellation);

        // Expired before it completed: a new transaction for the same request, with the email kept.
        if (transaction.IsExpiredAt(now))
        {
            var restarted = await login.Services.Authentication.RestartAsync(context, transaction, login.Cancellation);
            await scope.CommitAsync(login.Cancellation);
            SignInCookies.SetTransaction(http, restarted.Binding);

            // Story 4.12: with no Connection enabled for the Application, the restart is Generic error, as Login is.
            var step = !policy.PasswordEnabled && !login.Services.CredentialStepOffered
                ? StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId)
                : StepResponse.Login(
                    login.Tenant.Name,
                    1,
                    SignInStepResponses.ExpiresIn(now + SecurityLimits.SignInTransactionLifetime, now),
                    SignInCsrf.Derive(restarted.Binding),
                    transaction.Identifier,
                    signupEnabled: policy.Enabled);
            await login.Pages.WriteAsync(http, StatusCodes.Status200OK, step, login.Cancellation);
            return;
        }

        var expiresAt = await login.Services.Authentication.ExtendAsync(context, transaction.Id, login.Cancellation);
        var methods = await SignInStepResponses.MethodsAsync(login.Services.Enrolment, login.Services.MfaChallenge, context, transaction, login.Cancellation);
        var emailRecovery = await SignInStepResponses.EmailRecoveryAsync(login.Services.Tenants, context, transaction, login.Cancellation);
        await scope.CommitAsync(login.Cancellation);

        var current = SignInStepResponses.Current(
            login.Tenant, transaction with { ExpiresAt = expiresAt }, binding, now, login.TraceId, policy, credentialStep: login.Services.CredentialStepOffered, methods: methods, emailRecovery: emailRecovery);
        await login.Pages.WriteAsync(http, StatusCodes.Status200OK, current, login.Cancellation);
    }

    private static async Task IdentifierAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (StepVersion(body) is not { } stepVersion || Text(body, "email") is not { } input)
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

        // A stale step version, or a transaction already past Login: the current step, and nothing written.
        if (stepVersion != transaction.StepVersion || transaction.CompletedSteps.Count != 0)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        if (!AuthenticationContract.TryNormalizeEmail(input, out var email))
        {
            await login.AnswerCurrentAsync(context, transaction, binding, LoginErrors.EmailInvalid, input.Trim());
            return;
        }

        var now = login.Services.Time.GetUtcNow();
        var identified = await login.Services.Authentication.IdentifyAsync(
            context, transaction, email, SignInCookies.Read(http, ProtocolContract.SessionCookie), login.Cancellation);

        StepResponse next;
        if (identified.Session is { } session)
        {
            await scope.CommitAsync(login.Cancellation);
            SignInCookies.SetSession(http, session.Token, session.AbsoluteExpiresAt, login.Services.Time.GetUtcNow());
            next = StepResponse.Redirect(
                login.Tenant.Name,
                identified.StepVersion,
                SignInStepResponses.ExpiresIn(identified.ExpiresAt, now),
                SignInStepResponses.ResumeLocation(transaction.Parameters));
        }
        else
        {
            // Story 4.9: the Password step, or Generic error with no enabled database Connection, alike for every identifier:
            // no account is looked up here.
            next = await login.CurrentAsync(
                context,
                transaction with
                {
                    Identifier = email,
                    CompletedSteps = [SignInSteps.Identifier],
                    StepVersion = identified.StepVersion,
                    ExpiresAt = identified.ExpiresAt,
                },
                binding);
            await scope.CommitAsync(login.Cancellation);
        }

        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    private static async Task ExtendAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        var policy = await login.Services.SignUp.ReadPolicyAsync(context, transaction.ApplicationId, login.Cancellation);
        var expiresAt = await login.Services.Authentication.ExtendAsync(context, transaction.Id, login.Cancellation);
        var methods = await SignInStepResponses.MethodsAsync(login.Services.Enrolment, login.Services.MfaChallenge, context, transaction, login.Cancellation);
        var emailRecovery = await SignInStepResponses.EmailRecoveryAsync(login.Services.Tenants, context, transaction, login.Cancellation);
        await scope.CommitAsync(login.Cancellation);

        var now = login.Services.Time.GetUtcNow();
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            SignInStepResponses.Current(
                login.Tenant, transaction with { ExpiresAt = expiresAt }, binding, now, login.TraceId, policy, credentialStep: login.Services.CredentialStepOffered, methods: methods, emailRecovery: emailRecovery));
    }

    /// <summary>"Sign up" at Login (Story 4.7): Signup while sign-up is open; otherwise the current Login step, unchanged.</summary>
    private static async Task SignupOpenAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (StepVersion(body) is not { } stepVersion || Text(body, "email") is not { } input)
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

        if (stepVersion != transaction.StepVersion || transaction.CompletedSteps.Count != 0
            || await login.Services.SignUp.OpenAsync(context, transaction, input, login.Cancellation) is not { } moved)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var opened = transaction with
        {
            CompletedSteps = [SignInSteps.Signup],
            StepVersion = moved.StepVersion,
            ExpiresAt = moved.ExpiresAt,
            Identifier = AuthenticationContract.TryNormalizeEmail(input, out var email) ? email : transaction.Identifier,
        };
        var next = await login.CurrentAsync(context, opened, binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>"Already have an account? Log in" (Story 4.7): back to Login, the email kept.</summary>
    private static async Task SignupBackAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !IsAt(transaction, SignInSteps.Signup))
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var moved = await login.Services.SignUp.BackAsync(context, transaction, login.Cancellation);
        var next = await login.CurrentAsync(
            context, transaction with { CompletedSteps = [], StepVersion = moved.StepVersion, ExpiresAt = moved.ExpiresAt }, binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>
    /// "Create account" (Story 4.7): Email verification required, alike for every address. A failing password gets Signup
    /// naming each rule, and a full hashing budget the generic <c>temporarily_unavailable</c>, both writing nothing. Sign-up
    /// closed meanwhile gets Login. A Dev Tenant with verification off gets the redirect, with its Session.
    /// </summary>
    private static async Task SignupAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation, MaxSignupBodyBytes);
        if (StepVersion(body) is not { } stepVersion || Text(body, "email") is not { } input || Text(body, "password") is not { } typed)
        {
            await login.InvalidRequestAsync();
            return;
        }

        // Story 4.8: a missing or non-boolean acceptTerms is not acceptance.
        var acceptTerms = Flag(body, "acceptTerms");

        var password = new Secret<string>(typed);
        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        if (stepVersion != transaction.StepVersion || !IsAt(transaction, SignInSteps.Signup))
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // Story 4.8: counted per Tenant and per source, never by address, before any hash or lookup.
        if (await login.LimitAsync(login.Services.SignUpLimits.SignUpTenant, login.Services.SignUpLimits.SignUpSource) is { } retryAfter)
        {
            await login.AnswerLimitedAsync(retryAfter);
            return;
        }

        if (!AuthenticationContract.TryNormalizeEmail(input, out var email))
        {
            await login.AnswerCurrentAsync(context, transaction, binding, SignupErrors.EmailInvalid, input.Trim());
            return;
        }

        SignUpResult result;
        try
        {
            result = await login.Services.SignUp.SignUpAsync(
                context, transaction, email, password, acceptTerms, SignInCookies.Read(http, ProtocolContract.SessionCookie), login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            // Story 6.5a: an enrolment's email code couldn't be issued. Nothing is committed.
            await login.CustodyFailedAsync(e);
            return;
        }

        var now = login.Services.Time.GetUtcNow();

        switch (result.Status)
        {
            case SignUpStatus.RuleFailed:
                // Nothing was written: the scope is undone with the request.
                await login.AnswerCurrentAsync(context, transaction, binding, SignupErrors.PasswordRule, email, result.FailedRules);
                return;

            case SignUpStatus.TermsRequired:
                // Story 4.8: refused before the rules and the hash; nothing was written.
                await login.AnswerCurrentAsync(context, transaction, binding, SignupErrors.TermsRequired, email);
                return;

            case SignUpStatus.Unavailable:
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
                return;

            case SignUpStatus.Disabled:
            {
                var next = await login.CurrentAsync(
                    context, transaction with { CompletedSteps = [], StepVersion = result.StepVersion, ExpiresAt = result.ExpiresAt }, binding);
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(StatusCodes.Status200OK, next);
                return;
            }

            case SignUpStatus.EnrolmentRequired:
                // Story 6.5a: the Tenant's MFA policy sends the User to enrol a first Factor, with no Session or cookie. With
                // verification off nothing proved the email, so its code check comes first.
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(
                    StatusCodes.Status200OK,
                    StepResponse.EnrolmentCode(
                        login.Tenant.Name,
                        result.StepVersion,
                        SignInStepResponses.ExpiresIn(result.ExpiresAt, now),
                        SignInCsrf.Derive(binding),
                        email));
                return;

            case SignUpStatus.MfaRequired:
            {
                // Story 6.7a: the Tenant's MFA policy sends the User to a second-factor challenge, with no Session or cookie. Story
                // 6.7b: its first step is the strongest method the User holds.
                var challenge = await login.HeldCurrentAsync(context, binding);
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(StatusCodes.Status200OK, challenge);
                return;
            }

            case SignUpStatus.Authenticated when result.Session is { } session:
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

            default:
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(
                    StatusCodes.Status200OK,
                    StepResponse.VerifyEmail(
                        login.Tenant.Name, result.StepVersion, SignInStepResponses.ExpiresIn(result.ExpiresAt, now), SignInCsrf.Derive(binding), email));
                return;
        }
    }

    /// <summary>
    /// "Log in" at the Password step (Story 4.9): counted per source then per Tenant before any lookup or hash, then one
    /// Argon2id verification, whatever the account. The correct password of a verified User gets the redirect, with its
    /// Session; of an unverified one, Email verification required; of a blocked one (Story 5.4), Blocked account, writing
    /// nothing. Anything else gets the Password step with
    /// <c>incorrect</c>, alike for every account, writing nothing but the counters and <c>authentication.signin.failed</c>,
    /// kept through its own scope. A full hashing budget, or no enabled database Connection, gets Generic error
    /// <c>temporarily_unavailable</c>, writing nothing.
    /// </summary>
    private static async Task PasswordAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation, MaxSignupBodyBytes);
        if (StepVersion(body) is not { } stepVersion || Text(body, "password") is not { } typed)
        {
            await login.InvalidRequestAsync();
            return;
        }

        var password = new Secret<string>(typed);
        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        if (stepVersion != transaction.StepVersion || !IsAt(transaction, SignInSteps.Identifier))
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // Counted per source, then per Tenant, never by account, before any lookup or hash.
        if (await login.LimitAsync(login.Services.SignInLimits.Tenant, login.Services.SignInLimits.Source) is { } retryAfter)
        {
            await login.AnswerLimitedAsync(retryAfter);
            return;
        }

        SignInResult result;
        try
        {
            result = await login.Services.SignIn.SignInAsync(
                context, transaction, password, SignInCookies.Read(http, ProtocolContract.SessionCookie), login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            // Story 6.5a: an enrolment's email code couldn't be issued. Nothing is committed.
            await login.CustodyFailedAsync(e);
            return;
        }

        var now = login.Services.Time.GetUtcNow();

        switch (result.Status)
        {
            case SignInStatus.EnrolmentRequired:
                // Story 6.5a: the Tenant's MFA policy sends the User to enrol a first Factor, with no Session or cookie. The
                // email code went out by the email job; the step never holds it.
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(
                    StatusCodes.Status200OK,
                    StepResponse.EnrolmentCode(
                        login.Tenant.Name,
                        result.StepVersion,
                        SignInStepResponses.ExpiresIn(result.ExpiresAt, now),
                        SignInCsrf.Derive(binding),
                        transaction.Identifier));
                return;

            case SignInStatus.MfaRequired:
            {
                // Story 6.7a: the Tenant's MFA policy sends the User to a second-factor challenge, with no Session or cookie. Story
                // 6.7b: its first step is the strongest method the User holds.
                var challenge = await login.HeldCurrentAsync(context, binding);
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(StatusCodes.Status200OK, challenge);
                return;
            }

            case SignInStatus.Authenticated when result.Session is { } session:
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

            case SignInStatus.VerificationRequired:
                await scope.CommitAsync(login.Cancellation);
                await login.AnswerAsync(
                    StatusCodes.Status200OK,
                    StepResponse.VerifyEmail(
                        login.Tenant.Name,
                        result.StepVersion,
                        SignInStepResponses.ExpiresIn(result.ExpiresAt, now),
                        SignInCsrf.Derive(binding),
                        transaction.Identifier));
                return;

            case SignInStatus.Blocked:
                // Story 5.4: only after the correct password. Nothing was written: the scope is undone with the request, and
                // the transaction stays at the Password step.
                await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
                return;

            case SignInStatus.Incorrect:
            {
                // The step is built first; then the request's work is undone and only the failure's event kept.
                var incorrect = await login.CurrentAsync(context, transaction, binding, PasswordErrors.Incorrect);
                var failedUser = result.FailedUserId;
                await FailureContext.CommitAfterRollbackAsync(
                    scope, (failure, cancellation) => login.Services.SignIn.RecordFailureAsync(failure, failedUser, cancellation));
                await login.AnswerAsync(StatusCodes.Status200OK, incorrect);
                return;
            }

            default:
                // Nothing was hashed or written: the scope is undone with the request.
                await login.AnswerAsync(
                    StatusCodes.Status200OK, StepResponse.GenericError(login.Tenant.Name, SignInStepResponses.TemporarilyUnavailable, login.TraceId));
                return;
        }
    }

    /// <summary>The identifier chip's "Edit" (Story 4.9): back to Login, the email kept, so Continue works again.</summary>
    private static async Task PasswordBackAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !IsAt(transaction, SignInSteps.Identifier))
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var moved = await login.Services.SignIn.BackAsync(context, transaction, login.Cancellation);
        var next = await login.CurrentAsync(
            context, transaction with { CompletedSteps = [], StepVersion = moved.StepVersion, ExpiresAt = moved.ExpiresAt }, binding);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>"Resend email" (Story 4.7): Email verification required, resent, whatever was sent.</summary>
    private static async Task ResendAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !IsRegistered(transaction))
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // Story 4.8: counted per Tenant and per source with "Send a new link", before any lookup.
        if (await login.LimitAsync(login.Services.SignUpLimits.SendTenant, login.Services.SignUpLimits.SendSource) is { } retryAfter)
        {
            await login.AnswerLimitedAsync(retryAfter);
            return;
        }

        var expiresAt = await login.Services.SignUp.ResendAsync(context, transaction, login.Cancellation);
        var next = await login.CurrentAsync(context, transaction with { ExpiresAt = expiresAt }, binding, resent: true);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(StatusCodes.Status200OK, next);
    }

    /// <summary>"I've verified — continue" (Story 4.7): the redirect, with its Session, once the email is verified; else <c>not_verified_yet</c>.</summary>
    private static async Task ContinueAsync(HttpContext http)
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

        if (stepVersion != transaction.StepVersion || !IsRegistered(transaction))
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        var continued = await login.Services.SignUp.ContinueAsync(
            context, transaction, SignInCookies.Read(http, ProtocolContract.SessionCookie), login.Cancellation);
        if (continued.Blocked)
        {
            // Story 5.4: an Admin blocked the User after it signed up. No Session; nothing is kept.
            await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.Blocked(login.Tenant.Name));
            return;
        }

        if (continued.EnrolmentRequired)
        {
            // Story 6.5a: the Tenant's MFA policy sends the User to enrol a first Factor, with no Session or cookie. Story 6.5b:
            // with the methods the Tenant allows.
            var methods = await login.Services.Enrolment.MethodsAsync(context, login.Cancellation);
            await scope.CommitAsync(login.Cancellation);
            await login.AnswerAsync(
                StatusCodes.Status200OK,
                StepResponse.EnrolmentChoice(
                    login.Tenant.Name,
                    continued.StepVersion,
                    SignInStepResponses.ExpiresIn(continued.ExpiresAt, login.Services.Time.GetUtcNow()),
                    SignInCsrf.Derive(binding),
                    methods));
            return;
        }

        if (continued.MfaRequired)
        {
            // Story 6.7a: the Tenant's MFA policy sends the User to a second-factor challenge, with no Session or cookie. Story
            // 6.7b: its first step is the strongest method the User holds.
            var challenge = await login.HeldCurrentAsync(context, binding);
            await scope.CommitAsync(login.Cancellation);
            await login.AnswerAsync(StatusCodes.Status200OK, challenge);
            return;
        }

        if (continued.Session is not { } session)
        {
            await login.AnswerCurrentAsync(context, transaction, binding, VerifyEmailErrors.NotVerifiedYet);
            return;
        }

        await scope.CommitAsync(login.Cancellation);
        var now = login.Services.Time.GetUtcNow();
        SignInCookies.SetSession(http, session.Token, session.AbsoluteExpiresAt, now);
        var expiresIn = SignInStepResponses.ExpiresIn(continued.ExpiresAt, now);

        // Story 6.1: a verified email is offered a Passkey before the redirect, unless the Tenant turned the offer off.
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            continued.PasskeyOffered
                ? StepResponse.Passkey(login.Tenant.Name, continued.StepVersion, expiresIn, SignInCsrf.Derive(binding))
                : StepResponse.Redirect(login.Tenant.Name, continued.StepVersion, expiresIn, SignInStepResponses.ResumeLocation(transaction.Parameters)));
    }

    /// <summary>
    /// The verification link's page (Story 4.7): the link is used once. Opened in the browser whose live transaction signed
    /// up for it, its Session starts and Email verified continues to the Application; anywhere else Email verified says the
    /// page can be closed. A malformed, foreign, unknown, expired or used link gets Link expired, with nothing changed and
    /// no transaction touched.
    /// </summary>
    private static async Task VerifyEmailPageAsync(HttpContext http)
    {
        var login = Login.Of(http);
        var token = QueryToken(http);

        if (token is null)
        {
            await login.Pages.WriteAsync(http, StatusCodes.Status200OK, StepResponse.LinkExpired(login.Tenant.Name, null, null), login.Cancellation);
            return;
        }

        var binding = SignInCookies.Read(http, ProtocolContract.TransactionCookie);
        LinkVerification verification;
        SignInTransaction? transaction;
        await using (var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation))
        {
            var context = scope.CreateCommandContext();

            // Story 5.3: an Admin's account setup link comes by the verification email, so it opens here. It writes nothing:
            // Set your password for a usable one, else Link expired with nothing to send again, since only an Admin sends one.
            var setup = await login.Services.AccountSetup.OpenLinkAsync(context, new Secret<string>(token), login.Cancellation);
            if (setup.Found)
            {
                var page = setup.Usable
                    ? StepResponse.SetPassword(
                        login.Tenant.Name, ResetLinkCsrf.Derive(token), new SignupPolicyData(setup.MinLength, setup.Strength), setup.Email)
                    : StepResponse.LinkExpired(login.Tenant.Name, null, null);
                await login.Pages.WriteAsync(http, StatusCodes.Status200OK, page, login.Cancellation);
                return;
            }

            transaction = binding is null ? null : await login.Services.Authentication.FindAsync(context, binding, login.Cancellation);
            verification = await login.Services.SignUp.VerifyLinkAsync(
                context, new Secret<string>(token), transaction, SignInCookies.Read(http, ProtocolContract.SessionCookie), login.Cancellation);
            if (verification.Verified)
            {
                await scope.CommitAsync(login.Cancellation);
            }
        }

        StepResponse step;
        if (!verification.Verified)
        {
            // Only a value with a link's shape is kept for "Send a new link"; it is the page's own link.
            var kept = IdentityContract.IsVerificationLinkShaped(token) ? token : null;
            step = StepResponse.LinkExpired(login.Tenant.Name, kept, kept is null ? null : LinkCsrf.Derive(kept));
        }
        else if (verification.Blocked)
        {
            // Story 5.4: the email is verified, but an Admin blocked the User: no Session, Blocked account.
            step = StepResponse.Blocked(login.Tenant.Name);
        }
        else if ((verification.EnrolmentRequired || verification.MfaRequired) && transaction is not null)
        {
            // Story 6.5a: no Session yet. Continue goes to Login, which shows "Secure your account", or (Story 6.7a) the MFA challenge.
            step = StepResponse.EmailVerified(login.Tenant.Name, ProtocolContract.LoginPath);
        }
        else if (verification.Session is { } session && transaction is not null)
        {
            SignInCookies.SetSession(http, session.Token, session.AbsoluteExpiresAt, login.Services.Time.GetUtcNow());

            // Story 6.1: Continue goes to Login, which shows the Passkey offer, when the authentication recorded one.
            step = StepResponse.EmailVerified(
                login.Tenant.Name,
                verification.PasskeyOffered ? ProtocolContract.LoginPath : SignInStepResponses.ResumeLocation(transaction.Parameters));
        }
        else
        {
            step = StepResponse.EmailVerified(login.Tenant.Name, null);
        }

        await login.Pages.WriteAsync(http, StatusCodes.Status200OK, step, login.Cancellation);
    }

    /// <summary>
    /// "Send a new link" (Story 4.7): the exact-host <c>Origin</c>, then the link-bound CSRF token, are checked before anything
    /// is looked up. It always answers the neutral confirmation; a new link goes out only when the link's row exists and its
    /// User is still unverified.
    /// </summary>
    private static async Task NewLinkAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (!await login.CheckOriginAsync())
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (Text(body, "token") is not { } token)
        {
            await login.InvalidRequestAsync();
            return;
        }

        if (!LinkCsrf.Matches(token, Login.SingleHeader(http, ProtocolContract.CsrfHeader)))
        {
            await login.RefuseChecksAsync(SignInStepResponses.CsrfMismatch);
            return;
        }

        // Story 4.8: counted with "Resend email", before any lookup. Past a limit nothing is sent, and the answer stays the
        // neutral confirmation.
        if (await login.LimitAsync(login.Services.SignUpLimits.SendTenant, login.Services.SignUpLimits.SendSource) is not null)
        {
            await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.LinkSent(login.Tenant.Name));
            return;
        }

        await using (var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation))
        {
            await login.Services.SignUp.SendNewLinkAsync(scope.CreateCommandContext(), new Secret<string>(token), login.Cancellation);
            await scope.CommitAsync(login.Cancellation);
        }

        await login.AnswerAsync(StatusCodes.Status200OK, StepResponse.LinkSent(login.Tenant.Name));
    }

    /// <summary>
    /// The request's one non-empty <c>token</c> query value, or null. A method of its own, so no <c>StringValues</c> is held
    /// across an await: an async method's state machine would keep it as a field.
    /// </summary>
    private static string? QueryToken(HttpContext http)
    {
        var values = http.Request.Query["token"];
        return values.Count == 1 && !string.IsNullOrEmpty(values[0]) ? values[0] : null;
    }

    /// <summary>Whether the transaction has passed exactly <paramref name="steps"/>, in order.</summary>
    private static bool IsAt(SignInTransaction transaction, params string[] steps) =>
        transaction.CompletedSteps.SequenceEqual(steps, StringComparer.Ordinal);

    /// <summary>
    /// Whether the transaction stands at Email verification required: after a sign-up (Story 4.7), or after an unverified
    /// User's correct password (Story 4.9).
    /// </summary>
    private static bool IsRegistered(SignInTransaction transaction) =>
        IsAt(transaction, SignInSteps.Signup, SignInSteps.Registered) || IsAt(transaction, SignInSteps.Identifier, SignInSteps.Registered);

    /// <summary>The body's whole-number <c>stepVersion</c>, or null when there is none.</summary>
    private static int? StepVersion(JsonDocument? body) =>
        body is not null
        && body.RootElement.TryGetProperty("stepVersion", out var element)
        && element.ValueKind == JsonValueKind.Number
        && element.TryGetInt32(out var version)
            ? version
            : null;

    /// <summary>Whether the body's <paramref name="name"/> is the JSON <c>true</c>; anything else, or nothing, is false.</summary>
    private static bool Flag(JsonDocument? body, string name) =>
        body is not null && body.RootElement.TryGetProperty(name, out var element) && element.ValueKind == JsonValueKind.True;

    /// <summary>The body's string <paramref name="name"/>, or null when there is none.</summary>
    private static string? Text(JsonDocument? body, string name) =>
        body is not null && body.RootElement.TryGetProperty(name, out var element) && element.ValueKind == JsonValueKind.String
            ? element.GetString()
            : null;

    /// <summary>The request body as JSON, or null when it is missing, too large or not a JSON object.</summary>
    private static async Task<JsonDocument?> ReadBodyAsync(HttpContext http, CancellationToken cancellationToken, int maxBytes = MaxBodyBytes)
    {
        if (http.Request.ContentLength > maxBytes)
        {
            return null;
        }

        var buffer = new byte[maxBytes + 1];
        var read = 0;
        while (read < buffer.Length)
        {
            var count = await http.Request.Body.ReadAsync(buffer.AsMemory(read), cancellationToken);
            if (count == 0)
            {
                break;
            }

            read += count;
        }

        if (read == 0 || read > maxBytes)
        {
            return null;
        }

        try
        {
            var document = JsonDocument.Parse(buffer.AsMemory(0, read));
            if (document.RootElement.ValueKind == JsonValueKind.Object)
            {
                return document;
            }

            document.Dispose();
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>One Hosted Login request: its resolved Tenant, Protocol's services and the host's step pages.</summary>
    private sealed record Login(HttpContext Http, ResolvedTenant Tenant, TokenEndpointServices Services, IStepPages Pages)
    {
        public CancellationToken Cancellation => Http.RequestAborted;

        public string TraceId => Pages.TraceId(Http);

        public static Login Of(HttpContext http) => new(
            http,
            http.Features.Get<ResolvedTenant>() ?? throw new InvalidOperationException("Hosted Login runs only on a resolved Tenant."),
            http.RequestServices.GetRequiredService<TokenEndpointServices>(),
            http.RequestServices.GetRequiredService<IStepPages>());

        /// <summary>
        /// A state-changing request's checks, before anything is read or written: the <c>Origin</c> must be exactly the
        /// Tenant's issuer origin (scheme, host and port), then <c>X-Gatekeep-CSRF</c> the token derived from the
        /// request's <c>__Host-gk_txn</c>. The binding when both pass; otherwise the request is refused with 403.
        /// </summary>
        public async Task<Secret<string>?> CheckAsync()
        {
            if (!await CheckOriginAsync())
            {
                return null;
            }

            var binding = SignInCookies.Read(Http, ProtocolContract.TransactionCookie);
            if (binding is null || !SignInCsrf.Matches(binding, SingleHeader(Http, ProtocolContract.CsrfHeader)))
            {
                await RefuseChecksAsync(SignInStepResponses.CsrfMismatch);
                return null;
            }

            return binding;
        }

        /// <summary>The exact-host <c>Origin</c> check alone; a request that fails it is refused with 403 <c>origin_mismatch</c>.</summary>
        public async Task<bool> CheckOriginAsync()
        {
            if (ExpectedOrigin(Tenant) is not { } expected || !string.Equals(SingleHeader(Http, "Origin"), expected, StringComparison.Ordinal))
            {
                await RefuseChecksAsync(SignInStepResponses.OriginMismatch);
                return false;
            }

            return true;
        }

        /// <summary>
        /// The binding's transaction when it can still move on: unexpired and uncompleted. A missing, completed or too long
        /// expired one is refused; an expired one gets the redirect to <c>/login</c>, which restarts it, with nothing written.
        /// </summary>
        public async Task<SignInTransaction?> UsableAsync(TenantScope scope, Secret<string> binding)
        {
            var transaction = await Services.Authentication.FindAsync(scope.CreateCommandContext(), binding, Cancellation);
            var now = Services.Time.GetUtcNow();
            if (transaction is null || transaction.CompletedAt is not null || transaction.ExpiresAt <= now - SecurityLimits.SignInRestartRetention)
            {
                await RefuseAsync(scope, StatusCodes.Status400BadRequest, SignInStepResponses.InvalidTransaction, page: false);
                return null;
            }

            if (transaction.IsExpiredAt(now))
            {
                await AnswerAsync(StatusCodes.Status200OK, StepResponse.Redirect(Tenant.Name, transaction.StepVersion, 0, ProtocolContract.LoginPath));
                return null;
            }

            return transaction;
        }

        /// <summary>The transaction's current step, with the Tenant's sign-up policy read in <paramref name="context"/>.</summary>
        public async Task<StepResponse> CurrentAsync(
            CommandContext context,
            SignInTransaction transaction,
            Secret<string> binding,
            string? error = null,
            string? email = null,
            IReadOnlyList<string>? rules = null,
            bool resent = false,
            int? attemptsLeft = null)
        {
            var policy = await Services.SignUp.ReadPolicyAsync(context, transaction.ApplicationId, Cancellation);
            var methods = await SignInStepResponses.MethodsAsync(Services.Enrolment, Services.MfaChallenge, context, transaction, Cancellation);
            var emailRecovery = await SignInStepResponses.EmailRecoveryAsync(Services.Tenants, context, transaction, Cancellation);
            return SignInStepResponses.Current(
                Tenant, transaction, binding, Services.Time.GetUtcNow(), TraceId, policy, error, email, rules, resent, Services.CredentialStepOffered, attemptsLeft, methods, emailRecovery);
        }

        /// <summary>
        /// The current step of the binding's transaction as it stands now in <paramref name="context"/>, read again after a command
        /// moved it (Story 6.7b: an MFA challenge's first step, with its methods).
        /// </summary>
        public async Task<StepResponse> HeldCurrentAsync(CommandContext context, Secret<string> binding)
        {
            var transaction = await Services.Authentication.FindAsync(context, binding, Cancellation)
                ?? throw new InvalidOperationException("The sign-in transaction moved on is gone.");
            return await CurrentAsync(context, transaction, binding);
        }

        /// <summary>Answers the transaction's current step, writing nothing.</summary>
        public async Task AnswerCurrentAsync(
            CommandContext context,
            SignInTransaction transaction,
            Secret<string> binding,
            string? error = null,
            string? email = null,
            IReadOnlyList<string>? rules = null) =>
            await AnswerAsync(StatusCodes.Status200OK, await CurrentAsync(context, transaction, binding, error, email, rules));

        /// <summary>
        /// Counts this request under <paramref name="perSource"/> (the request's source), then, only when the source is
        /// allowed, under <paramref name="perTenant"/> (subject <see cref="AuthenticationContract.TenantSubject"/>), in their
        /// own short committed scope (Story 4.8, AD-14). Null when both allow it; otherwise how long until both would, the
        /// larger wait. No subject here involves an email address; the one limit that does is
        /// <see cref="LimitRecipientAsync"/> (Story 4.11), safe because it is counted for every address alike before any lookup.
        /// </summary>
        public async Task<TimeSpan?> LimitAsync(RateLimitPolicy perTenant, RateLimitPolicy perSource)
        {
            var source = TokenEndpoint.Source(Http);
            RateLimitDecision tenantDecision;
            RateLimitDecision sourceDecision;
            await using (var scope = await TenantScope.BeginAsync(Services.Database.Source, Tenant.TenantId, Cancellation))
            {
                var count = scope.CreateCommandContext();

                // The source first: a source already past its limit isn't counted against the Tenant, so one source alone
                // can't use up the Tenant's limit for everyone else.
                sourceDecision = await Services.Limiter.AttemptAsync(count, perSource, source, Cancellation);
                tenantDecision = sourceDecision.Allowed
                    ? await Services.Limiter.AttemptAsync(count, perTenant, AuthenticationContract.TenantSubject, Cancellation)
                    : RateLimitDecision.Allow;
                await scope.CommitAsync(Cancellation);
            }

            if (tenantDecision.Allowed && sourceDecision.Allowed)
            {
                return null;
            }

            var policy = tenantDecision.Allowed ? perSource : perTenant;
            Services.Logger?.LogInformation("A Hosted Login request was refused under {Policy}.", policy.Code);
            return TimeSpan.FromTicks(Math.Max(tenantDecision.RetryAfter.Ticks, sourceDecision.RetryAfter.Ticks));
        }

        /// <summary>
        /// Counts this request under <paramref name="perSource"/> alone (Story 6.9b), in its own short committed scope, for a
        /// request no flood across the Tenant may refuse. Null when it allows it; otherwise how long until it would.
        /// </summary>
        public async Task<TimeSpan?> LimitSourceAsync(RateLimitPolicy perSource)
        {
            var source = TokenEndpoint.Source(Http);
            RateLimitDecision decision;
            await using (var scope = await TenantScope.BeginAsync(Services.Database.Source, Tenant.TenantId, Cancellation))
            {
                decision = await Services.Limiter.AttemptAsync(scope.CreateCommandContext(), perSource, source, Cancellation);
                await scope.CommitAsync(Cancellation);
            }

            if (decision.Allowed)
            {
                return null;
            }

            Services.Logger?.LogInformation("A Hosted Login request was refused under {Policy}.", perSource.Code);
            return decision.RetryAfter;
        }

        /// <summary>
        /// Whether this request would be refused under <paramref name="perSource"/> or <paramref name="perTenant"/> (Story 6.5a),
        /// counting nothing: the attempt is counted as <see cref="LimitAsync"/> counts it, in its own scope, which is then rolled
        /// back. Null when both would allow it; otherwise how long until both would.
        /// </summary>
        public async Task<TimeSpan?> OverLimitAsync(RateLimitPolicy perTenant, RateLimitPolicy perSource)
        {
            var source = TokenEndpoint.Source(Http);
            RateLimitDecision tenantDecision;
            RateLimitDecision sourceDecision;
            await using (var scope = await TenantScope.BeginAsync(Services.Database.Source, Tenant.TenantId, Cancellation))
            {
                var count = scope.CreateCommandContext();
                sourceDecision = await Services.Limiter.AttemptAsync(count, perSource, source, Cancellation);
                tenantDecision = sourceDecision.Allowed
                    ? await Services.Limiter.AttemptAsync(count, perTenant, AuthenticationContract.TenantSubject, Cancellation)
                    : RateLimitDecision.Allow;

                // Not committed: disposing the scope rolls the trial count back.
            }

            if (tenantDecision.Allowed && sourceDecision.Allowed)
            {
                return null;
            }

            var policy = tenantDecision.Allowed ? perSource : perTenant;
            Services.Logger?.LogInformation("A Hosted Login request was refused under {Policy}.", policy.Code);
            return TimeSpan.FromTicks(Math.Max(tenantDecision.RetryAfter.Ticks, sourceDecision.RetryAfter.Ticks));
        }

        /// <summary>
        /// Counts a reset request under <paramref name="perRecipient"/> (Story 4.11), subject <c>recipient:</c> and
        /// <paramref name="email"/> lower-cased, in its own short committed scope. It is the one limit keyed by an email
        /// address, and safe: it is counted for every address alike, known or not, before any lookup, and past it the
        /// answer stays the neutral confirmation. Whether it allows the request.
        /// </summary>
        public async Task<bool> LimitRecipientAsync(RateLimitPolicy perRecipient, string email)
        {
            RateLimitDecision decision;
            await using (var scope = await TenantScope.BeginAsync(Services.Database.Source, Tenant.TenantId, Cancellation))
            {
                decision = await Services.Limiter.AttemptAsync(
                    scope.CreateCommandContext(), perRecipient, "recipient:" + email.ToLowerInvariant(), Cancellation);
                await scope.CommitAsync(Cancellation);
            }

            if (!decision.Allowed)
            {
                Services.Logger?.LogInformation("A Hosted Login request was refused under {Policy}.", perRecipient.Code);
            }

            return decision.Allowed;
        }

        /// <summary>
        /// A rate-limited sign-up, resend (Story 4.8) or password submit (Story 4.9): 429 with <c>Retry-After</c> in whole seconds, at least 1, and Generic
        /// error <c>temporarily_unavailable</c>, the same for every address.
        /// </summary>
        public Task AnswerLimitedAsync(TimeSpan retryAfter)
        {
            Http.Response.Headers.RetryAfter = Math.Max(1, (long)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
            return AnswerAsync(
                StatusCodes.Status429TooManyRequests, StepResponse.GenericError(Tenant.Name, SignInStepResponses.TemporarilyUnavailable, TraceId));
        }

        /// <summary>
        /// Key custody failed or didn't answer (Story 6.2): 503 Generic error <c>temporarily_unavailable</c>, with nothing kept,
        /// since the caller never commits. Only the operation and the kind of failure are logged.
        /// </summary>
        public Task CustodyFailedAsync(KeyCustodyException failure)
        {
            Services.Logger?.LogWarning("Key custody failed for a Hosted Login request on {Operation} with {Failure}.", failure.Operation, failure.Failure);
            return AnswerAsync(
                StatusCodes.Status503ServiceUnavailable, StepResponse.GenericError(Tenant.Name, SignInStepResponses.TemporarilyUnavailable, TraceId));
        }

        /// <summary>A body Protocol can't read: 400 Generic error <c>invalid_request</c>, nothing read or written.</summary>
        public Task InvalidRequestAsync() =>
            AnswerAsync(StatusCodes.Status400BadRequest, StepResponse.GenericError(Tenant.Name, SignInStepResponses.InvalidRequest, TraceId));

        /// <summary>
        /// Refuses the transaction: its work undone, the refusal's event kept through a fresh scope, its cookie cleared,
        /// and Generic error with <paramref name="code"/>, as a page or as JSON.
        /// </summary>
        public async Task RefuseAsync(TenantScope scope, int statusCode, string code, bool page)
        {
            await FailureContext.CommitAfterRollbackAsync(scope, Services.Authentication.RefuseAsync);
            SignInCookies.Clear(Http, ProtocolContract.TransactionCookie);
            var step = StepResponse.GenericError(Tenant.Name, code, TraceId);
            if (page)
            {
                await Pages.WriteAsync(Http, statusCode, step, Cancellation);
            }
            else
            {
                await AnswerAsync(statusCode, step);
            }
        }

        public Task AnswerAsync(int statusCode, StepResponse step) => Pages.WriteJsonAsync(Http, statusCode, step, Cancellation);

        /// <summary>A failed Origin or CSRF check: nothing was read, and only the refusal's event is written, through a fresh scope.</summary>
        public async Task RefuseChecksAsync(string code)
        {
            Services.Logger?.LogInformation("A Hosted Login request was refused: {Code}.", code);
            await using (var scope = await TenantScope.BeginAsync(Services.Database.Source, Tenant.TenantId, Cancellation))
            {
                await FailureContext.CommitAfterRollbackAsync(scope, Services.Authentication.RefuseAsync);
            }

            await AnswerAsync(StatusCodes.Status403Forbidden, StepResponse.GenericError(Tenant.Name, code, TraceId));
        }

        /// <summary>The request's one value of header <paramref name="name"/>, or null for none or several.</summary>
        public static string? SingleHeader(HttpContext http, string name)
        {
            var values = http.Request.Headers[name];
            return values.Count == 1 ? values[0] : null;
        }

        /// <summary>
        /// The Relying Party a Passkey is registered to (Story 6.1): the resolved Tenant's RP ID and name, and its Hosted Login
        /// origin, from its stored issuer only, never a request header. Null when the issuer has no origin.
        /// </summary>
        public WebAuthnRelyingParty? RelyingParty() =>
            ExpectedOrigin(Tenant) is { } origin ? new WebAuthnRelyingParty(Tenant.RpId, Tenant.Name, origin) : null;

        /// <summary>The Tenant's issuer origin, scheme, host and port, from its stored issuer only, never the request.</summary>
        private static string? ExpectedOrigin(ResolvedTenant tenant) =>
            Uri.TryCreate(tenant.Issuer, UriKind.Absolute, out var issuer) ? issuer.GetLeftPart(UriPartial.Authority) : null;
    }
}
