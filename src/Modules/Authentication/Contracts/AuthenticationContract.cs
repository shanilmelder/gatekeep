using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.RateLimiting;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Core;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Sessions.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>What a composition root uses to wire Authentication.</summary>
public static class AuthenticationContract
{
    /// <summary>
    /// Token requests per Tenant (Story 2.5, PRD §5.2): 1200 in a fixed minute at one Tenant's token
    /// endpoint, under the one subject <see cref="TenantSubject"/>, counted before the client is authenticated.
    /// </summary>
    public static readonly RateLimitPolicy TokenRequestTenantPolicy = new(
        "authentication.token_request.tenant",
        SecurityLimits.TokenRequestTenantAttempts,
        SecurityLimits.TokenRequestWindow);

    /// <summary>
    /// Token requests per source (Story 2.5, PRD §5.2): 60 in a fixed minute from one IPv4 address or
    /// IPv6 /64 at one Tenant's token endpoint, counted with the Tenant's.
    /// </summary>
    public static readonly RateLimitPolicy TokenRequestSourcePolicy = new(
        "authentication.token_request.source",
        SecurityLimits.TokenRequestSourceAttempts,
        SecurityLimits.TokenRequestWindow);

    /// <summary>
    /// Unauthenticated cross-Tenant mismatches per source (Story 2.5, AD-9): every one is counted in the
    /// probed Tenant's counters, for an hour. It only measures; the mismatch is refused alike either way.
    /// </summary>
    public static readonly RateLimitPolicy CrossTenantMismatchPolicy = new(
        "authentication.cross_tenant.mismatch",
        SecurityLimits.CrossTenantMismatchCountedAttempts,
        SecurityLimits.CrossTenantMismatchLogWindow);

    /// <summary>
    /// Which unauthenticated cross-Tenant mismatches reach the probed Tenant's Log (Story 2.5, AD-9): the
    /// first per source per hour. Every later one in that hour is refused alike but only counted.
    /// </summary>
    public static readonly RateLimitPolicy CrossTenantMismatchLogPolicy = new(
        "authentication.cross_tenant.logged",
        1,
        SecurityLimits.CrossTenantMismatchLogWindow);

    /// <summary>The fixed subject a per-Tenant limit is counted under.</summary>
    public const string TenantSubject = "tenant";

    /// <summary>
    /// Sign-in over the Kernel audit port. <paramref name="time"/> sets every expiry. Sessions are issued through
    /// Sessions' own <c>ISessions</c>, and the step after Login's email is <paramref name="credentialStep"/>'s:
    /// <see cref="NoCredentialStep"/>, which offers none, unless one is given (only the tests give one, Story 4.2).
    /// </summary>
    public static IAuthentication CreateAuthentication(IAuditAppender audit, TimeProvider time, ICredentialStep? credentialStep = null) =>
        new AuthenticationService(audit, time, SessionsContract.CreateSessions(audit, time), credentialStep ?? NoCredentialStep);

    /// <summary>
    /// Sign-up and email verification through Hosted Login (Story 4.7) over the Kernel audit port. <paramref name="time"/>
    /// sets every expiry. The verification email is enqueued through <paramref name="enqueuer"/>, the host's, whose custody
    /// encrypts the link under the Tenant's <c>payload</c> key. Every Argon2id hash passes <paramref name="gate"/>, the one
    /// gate the host keeps (<see cref="CreatePasswordHashGate"/>) and shares with <see cref="CreateSignIn"/> (Story 4.9).
    /// Sessions are issued through Sessions' own <c>ISessions</c>. From Story 6.5a, under an MFA policy of Always a User with no
    /// Passkey or Factor is held for enrolment instead of a Session.
    /// </summary>
    public static ISignUp CreateSignUp(
        IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IPasswordHashGate gate, IKeyCustody? custody = null) =>
        new SignUpService(
            audit,
            time,
            SessionsContract.CreateSessions(audit, time),
            IdentityContract.CreateIdentity(audit, time),
            DirectoryContract.CreateDirectory(audit, time),
            TenancyContract.CreateTenants(audit),
            enqueuer,
            gate ?? throw new ArgumentNullException(nameof(gate)),
            CreateEnrolmentGate(audit, time, enqueuer, custody),
            CreateMfaChallengeGate(audit));

    /// <summary>
    /// Password sign-in through Hosted Login (Story 4.9) over the Kernel audit port. <paramref name="time"/> sets every
    /// expiry. Every verification and rehash passes <paramref name="gate"/>, the same gate sign-up holds, so both share one
    /// hashing budget. An unverified User's new verification email is enqueued through <paramref name="enqueuer"/>, the
    /// host's. Sessions are issued through Sessions' own <c>ISessions</c>. From Story 6.5a, under an MFA policy of Always a User
    /// with no Passkey or Factor is held for enrolment instead, and an email code, HMAC'd through <paramref name="custody"/>, the
    /// host's, goes out through the same enqueuer; with no custody that issue fails and nothing is kept.
    /// </summary>
    public static ISignIn CreateSignIn(
        IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IPasswordHashGate gate, IKeyCustody? custody = null)
    {
        // The dummy hash an unknown account is verified against starts building now, not in a request's hashing slot.
        SignInService.WarmDummyHash();
        return new SignInService(
            audit,
            time,
            SessionsContract.CreateSessions(audit, time),
            IdentityContract.CreateIdentity(audit, time),
            DirectoryContract.CreateDirectory(audit, time),
            TenancyContract.CreateTenants(audit),
            enqueuer,
            gate ?? throw new ArgumentNullException(nameof(gate)),
            CreateEnrolmentGate(audit, time, enqueuer, custody),
            CreateMfaChallengeGate(audit));
    }

    /// <summary>
    /// One-time email codes (Story 6.5a) over the Kernel audit port: HMACs under the Tenant's <c>hmac</c> key through
    /// <paramref name="custody"/>, the host's, and expiries by <paramref name="time"/>. With no custody every issue and check fails
    /// with <see cref="KeyCustodyException"/> and nothing is kept. Story 14.6 reuses it.
    /// </summary>
    public static IEmailCodes CreateEmailCodes(IAuditAppender audit, TimeProvider time, IKeyCustody? custody) =>
        new EmailCodes(audit ?? throw new ArgumentNullException(nameof(audit)), time ?? throw new ArgumentNullException(nameof(time)), custody);

    /// <summary>
    /// A first-Factor enrolment's email code check and method choice at Hosted Login (Story 6.5a) over the Kernel audit port. Codes
    /// are HMAC'd through <paramref name="custody"/>, the host's, and a new one goes out through <paramref name="enqueuer"/>. From
    /// Story 6.5b, an authenticator app's enrolment: its seed encrypted and decrypted under the Tenant's <c>totp</c> key through the
    /// same custody, the factor stored by Identity, and the enrolment completed by the path a Passkey's completes by.
    /// </summary>
    public static IEnrolment CreateEnrolment(IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IKeyCustody? custody) =>
        new EnrolmentService(
            time,
            CreateEmailCodes(audit, time, custody),
            CreateEnrolmentGate(audit, time, enqueuer, custody),
            TenancyContract.CreateTenants(audit),
            IdentityContract.CreatePasskeys(audit),
            IdentityContract.CreateTotpFactors(audit, custody),
            CreateEnrolmentCompletion(audit, time, enqueuer, custody));

    /// <summary>
    /// A WebAuthn security key as a first Factor at Hosted Login (Story 6.6) over the Kernel audit port: a second factor's
    /// registration verified by <paramref name="verifier"/>, the host's stateless WebAuthn adapter, the challenge expiring by
    /// <paramref name="time"/>, the key stored by Identity as a security key, and the enrolment completed by the path a Passkey's
    /// and an authenticator app's complete by: its notice through <paramref name="enqueuer"/>, and a first enrolment's Recovery
    /// Codes through <paramref name="custody"/>, the host's.
    /// </summary>
    public static ISecurityKeyEnrolment CreateSecurityKeyEnrolment(
        IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IWebAuthnVerifier verifier, IKeyCustody? custody) =>
        new SecurityKeyEnrolmentService(
            time,
            IdentityContract.CreatePasskeys(audit),
            verifier ?? throw new ArgumentNullException(nameof(verifier)),
            CreateEnrolment(audit, time, enqueuer, custody),
            CreateEnrolmentCompletion(audit, time, enqueuer, custody));

    /// <summary>The one completion a new second method finishes by (Stories 6.1, 6.5a, 6.5b and 6.6).</summary>
    private static EnrolmentCompletion CreateEnrolmentCompletion(IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IKeyCustody? custody) =>
        new(
            audit,
            time,
            SessionsContract.CreateSessions(audit, time),
            enqueuer ?? throw new ArgumentNullException(nameof(enqueuer)),
            IdentityContract.CreateRecoveryCodes(audit, custody),
            custody,
            IdentityContract.CreateIdentity(audit, time),
            DirectoryContract.CreateDirectory(audit, time));

    /// <summary>
    /// Sign-in's MFA challenge at Hosted Login (Story 6.7a) over the Kernel audit port: the stored seed decrypted under the
    /// Tenant's <c>totp</c> key through <paramref name="custody"/>, the host's, only for the check; from Story 6.7b the method
    /// picker and the security key and Passkey challenges, each a second factor's assertion verified by
    /// <paramref name="verifier"/>, the host's stateless WebAuthn adapter; the Session started or rotated through Sessions' own
    /// <c>ISessions</c>, after the User's hold and the database Connection are checked. From Story 6.8a, a Recovery Code in place
    /// of the second factor, found by its HMAC under the Tenant's <c>hmac</c> key through the same custody; its use ends the
    /// User's other Sessions and enqueues the security notice through <paramref name="enqueuer"/>.
    /// </summary>
    public static IMfaChallenge CreateMfaChallenge(
        IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IKeyCustody? custody, IWebAuthnVerifier verifier) =>
        new MfaChallengeService(
            audit ?? throw new ArgumentNullException(nameof(audit)),
            time ?? throw new ArgumentNullException(nameof(time)),
            SessionsContract.CreateSessions(audit, time),
            IdentityContract.CreatePasskeys(audit),
            IdentityContract.CreateTotpFactors(audit, custody),
            verifier ?? throw new ArgumentNullException(nameof(verifier)),
            CreateEnrolmentCompletion(audit, time, enqueuer, custody),
            CreateMfaChallengeGate(audit),
            IdentityContract.CreateRecoveryCodes(audit, custody),
            enqueuer ?? throw new ArgumentNullException(nameof(enqueuer)));

    /// <summary>
    /// Story 6.7a's gate, from Story 6.7b for every method: whether the Tenant's policy sends a User holding an allowed method to
    /// its challenge, and which step comes first. From Story 6.8a it lists a User's unused Recovery Codes too, which it only reads.
    /// </summary>
    private static MfaChallengeGate CreateMfaChallengeGate(IAuditAppender audit) =>
        new(TenancyContract.CreateTenants(audit), IdentityContract.CreatePasskeys(audit), IdentityContract.CreateRecoveryCodes(audit, custody: null));

    private static EnrolmentGate CreateEnrolmentGate(IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IKeyCustody? custody) =>
        new(
            audit,
            TenancyContract.CreateTenants(audit),
            IdentityContract.CreatePasskeys(audit),
            CreateEmailCodes(audit, time, custody),
            enqueuer ?? throw new ArgumentNullException(nameof(enqueuer)));

    /// <summary>
    /// Password reset through Hosted Login (Story 4.11) over the Kernel audit port. <paramref name="time"/> sets every
    /// expiry. The reset email and security notice are enqueued through <paramref name="enqueuer"/>, the host's, whose
    /// custody encrypts the link; an unknown address's request has it encrypt a discarded one. Every hash passes
    /// <paramref name="gate"/>, the gate sign-up and sign-in share. Access ends through Sessions' own <c>ISessions</c>. From
    /// Story 6.9b, a Passkey-only User whose Tenant allows email recovery is sent its offer instead, through the same enqueuer.
    /// </summary>
    public static IPasswordReset CreatePasswordReset(IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IPasswordHashGate gate) =>
        new PasswordResetService(
            audit,
            time,
            SessionsContract.CreateSessions(audit, time),
            IdentityContract.CreateIdentity(audit, time),
            DirectoryContract.CreateDirectory(audit, time),
            enqueuer,
            gate ?? throw new ArgumentNullException(nameof(gate)),
            IdentityContract.CreateEmailRecoveries(time),
            TenancyContract.CreateTenants(audit));

    /// <summary>
    /// A Passkey-only User's recovery by email (Story 6.9b, FR-27) over the Kernel audit port: its links and row kept by
    /// Identity, every expiry by <paramref name="time"/>, the notices and the delayed ready job, which carries the enrol email,
    /// enqueued through <paramref name="enqueuer"/>, the host's, whose custody encrypts each link; the new Passkey verified by
    /// <paramref name="verifier"/>, the host's stateless WebAuthn adapter; access ended through Sessions' own <c>ISessions</c>;
    /// and the fresh Recovery Codes HMAC'd through <paramref name="custody"/>, the host's. With no custody, completing a
    /// recovery throws <see cref="KeyCustodyException"/> and nothing is kept. No Session is ever started.
    /// </summary>
    public static IEmailRecovery CreateEmailRecovery(
        IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IWebAuthnVerifier verifier, IKeyCustody? custody) =>
        new EmailRecoveryService(
            audit ?? throw new ArgumentNullException(nameof(audit)),
            time ?? throw new ArgumentNullException(nameof(time)),
            SessionsContract.CreateSessions(audit, time),
            IdentityContract.CreateEmailRecoveries(time),
            IdentityContract.CreatePasskeys(audit),
            IdentityContract.CreateRecoveryCodes(audit, custody),
            TenancyContract.CreateTenants(audit),
            verifier ?? throw new ArgumentNullException(nameof(verifier)),
            enqueuer ?? throw new ArgumentNullException(nameof(enqueuer)));

    /// <summary>
    /// The email recovery ready job's run (Story 6.9b), as <c>gk_worker</c> in the job's Tenant scope: the recovery
    /// <paramref name="recoveryId"/> locked and read again. Only for a pending, due one, run within the enrol link's lifetime of
    /// its due time, whose User may still recover at the address it started under, in a Tenant still allowing it, is
    /// <paramref name="send"/> called, in the same transaction, to send the enrol email the job carries; delivered (true), the
    /// recovery is marked ready (<see cref="EmailRecoveryReadyStatus.Sent"/>), else it ends
    /// (<see cref="EmailRecoveryReadyStatus.Undelivered"/>). Any other pending one ends with nothing sent, and anything else is
    /// left alone, so a second run does nothing. It writes no audit event.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the recovery isn't due yet by <paramref name="time"/>.</exception>
    public static Task<EmailRecoveryReadyStatus> RunEmailRecoveryReadyAsync(
        CommandContext context,
        Guid recoveryId,
        IAuditAppender audit,
        TimeProvider time,
        Func<CancellationToken, Task<bool>> send,
        CancellationToken cancellationToken) =>
        EmailRecoveryService.ReadyAsync(
            context,
            recoveryId,
            IdentityContract.CreateEmailRecoveries(time ?? throw new ArgumentNullException(nameof(time))),
            TenancyContract.CreateTenants(audit ?? throw new ArgumentNullException(nameof(audit))),
            time,
            send,
            cancellationToken);

    /// <summary>
    /// Hosted Login's Passkey offer after a sign-up's verified email (Story 6.1) over the Kernel audit port. Ceremonies are
    /// verified by <paramref name="verifier"/>, the host's stateless WebAuthn adapter; the challenge expires by
    /// <paramref name="time"/>. The security notice is enqueued through <paramref name="enqueuer"/>, and access ends
    /// through Sessions' own <c>ISessions</c>; the Passkey is stored by Identity. From Story 6.2 a User's first Passkey issues
    /// their Recovery Codes through <paramref name="custody"/>, the host's: HMACs under the Tenant's <c>hmac</c> key, and the
    /// pending set encrypted under its <c>totp</c> key. With no custody, that issue fails and nothing is kept. From Story 6.5a an
    /// enrolment's required offer registers to the User the transaction holds and starts its Session, through Identity's hold and
    /// the database Connection Directory names.
    /// </summary>
    public static IPasskeyOffer CreatePasskeyOffer(
        IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IWebAuthnVerifier verifier, IKeyCustody? custody) =>
        new PasskeyOfferService(
            time,
            SessionsContract.CreateSessions(audit, time),
            IdentityContract.CreatePasskeys(audit),
            verifier ?? throw new ArgumentNullException(nameof(verifier)),
            CreateEnrolmentCompletion(audit, time, enqueuer, custody));

    /// <summary>
    /// Passkey sign-in at Hosted Login's Login step (Story 6.3) over the Kernel audit port. Assertions are verified by
    /// <paramref name="verifier"/>, the host's stateless WebAuthn adapter; the challenge and the transaction expire by
    /// <paramref name="time"/>. The Passkey and its User are read and locked by Identity, and the Session is started through
    /// Sessions' own <c>ISessions</c>.
    /// </summary>
    public static IPasskeySignIn CreatePasskeySignIn(IAuditAppender audit, TimeProvider time, IWebAuthnVerifier verifier) =>
        new PasskeySignInService(
            audit,
            time,
            SessionsContract.CreateSessions(audit, time),
            IdentityContract.CreateIdentity(audit, time),
            IdentityContract.CreatePasskeys(audit),
            DirectoryContract.CreateDirectory(audit, time),
            verifier ?? throw new ArgumentNullException(nameof(verifier)));

    /// <summary>
    /// Login's "Use a recovery code" (Story 6.8b) over the Kernel audit port: a Passkey-only User found by Identity, the code
    /// looked up by its HMAC under the Tenant's <c>hmac</c> key through <paramref name="custody"/>, the host's, and its use ending
    /// the User's every Session through Sessions' own <c>ISessions</c> and enqueuing the security notice through
    /// <paramref name="enqueuer"/>. <paramref name="time"/> slides the transaction's life. With no custody, a well-formed code
    /// throws <see cref="KeyCustodyException"/> and nothing is kept.
    /// </summary>
    public static IRecoveryLogin CreateRecoveryLogin(IAuditAppender audit, TimeProvider time, IJobEnqueuer enqueuer, IKeyCustody? custody) =>
        new RecoveryLoginService(
            audit ?? throw new ArgumentNullException(nameof(audit)),
            time ?? throw new ArgumentNullException(nameof(time)),
            SessionsContract.CreateSessions(audit, time),
            IdentityContract.CreatePasskeys(audit),
            IdentityContract.CreateRecoveryCodes(audit, custody),
            enqueuer ?? throw new ArgumentNullException(nameof(enqueuer)));

    /// <summary>
    /// "Save your recovery codes" after a first enrolment (Story 6.2) over the Kernel audit port: the pending set decrypted
    /// through <paramref name="custody"/>, the host's, at the moment it is shown, and the User's confirmation, which Identity
    /// records with its event. <paramref name="time"/> slides the transaction's life.
    /// </summary>
    public static IRecoveryCodeOffer CreateRecoveryCodeOffer(IAuditAppender audit, TimeProvider time, IKeyCustody? custody) =>
        new RecoveryCodeOfferService(
            time,
            SessionsContract.CreateSessions(audit, time),
            IdentityContract.CreateRecoveryCodes(audit, custody),
            custody);

    /// <summary>
    /// An Admin-created User's first password through Hosted Login (Story 5.3) over the Kernel audit port, from the account
    /// setup link an Admin's Send verification emailed. <paramref name="time"/> decides a link's expiry. Every hash passes
    /// <paramref name="gate"/>, the gate sign-up, sign-in and reset share. It never starts a Session and sends nothing.
    /// </summary>
    public static IAccountSetup CreateAccountSetup(IAuditAppender audit, TimeProvider time, IPasswordHashGate gate) =>
        new AccountSetupService(
            time,
            IdentityContract.CreateIdentity(audit, time),
            DirectoryContract.CreateDirectory(audit, time),
            gate ?? throw new ArgumentNullException(nameof(gate)));

    /// <summary>
    /// A hashing gate sized by <paramref name="limits"/>, timing its waits by <paramref name="time"/> (Story 4.7): the one a
    /// host keeps and hands to both <see cref="CreateSignUp"/> and <see cref="CreateSignIn"/> (Story 4.9). Tests check the
    /// budget through it too.
    /// </summary>
    public static IPasswordHashGate CreatePasswordHashGate(PasswordHashLimits limits, TimeProvider? time = null) => new PasswordHashGate(limits, time);

    /// <summary>
    /// The rules <paramref name="password"/> fails under <paramref name="policy"/> for a User with <paramref name="email"/>
    /// (Story 4.7, FR-18), each by its <see cref="PasswordRuleCodes"/> code, in that order; empty when it passes. The history
    /// rule compares it with <paramref name="history"/>, the User's newest earlier Argon2id hashes, as many as the policy's
    /// history count, each by a full verification; with none it never fails.
    /// </summary>
    public static async Task<IReadOnlyList<string>> CheckPasswordAsync(
        Secret<string> password, PasswordPolicy policy, string? email, IReadOnlyList<string>? history = null)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(policy);

        var failed = password.Use(value => PasswordRules.Check(value, policy, email));
        var compared = (history ?? []).Take(policy.HistoryCount).ToList();
        if (compared.Count != 0 && await PasswordRules.IsReusedAsync(password, compared))
        {
            failed.Add(PasswordRuleCodes.History);
        }

        return failed;
    }

    /// <summary>
    /// A new Argon2id PHC string for <paramref name="password"/> (Story 4.7, NFR-2):
    /// <c>$argon2id$v=19$m=…,t=…,p=…$salt$hash</c>, with a fresh salt and <see cref="SecurityLimits"/>' parameters.
    /// </summary>
    public static Task<string> HashPasswordAsync(Secret<string> password) => PasswordHasher.HashAsync(password);

    /// <summary>Whether <paramref name="password"/> matches <paramref name="phc"/>, verified with the parameters the string holds.</summary>
    public static Task<bool> VerifyPasswordAsync(Secret<string> password, string phc) => PasswordHasher.VerifyAsync(password, phc);

    /// <summary>The Argon2id memory (KiB), iterations and parallelism <paramref name="phc"/> holds, or null when it isn't one this reads.</summary>
    public static (int MemoryKiB, int Iterations, int Parallelism)? PasswordHashParameters(string phc) =>
        PasswordHasher.ParametersOf(phc) is { } parameters ? (parameters.MemoryKiB, parameters.Iterations, parameters.Parallelism) : null;

    /// <summary>
    /// The release build's credential step (Story 4.2): it authenticates no one at Continue, so a sign-in past Login's
    /// email goes on to the Password step (Story 4.9). It is the only credential step in <c>src</c>.
    /// </summary>
    public static ICredentialStep NoCredentialStep { get; } = new NoCredentialStep();

    /// <summary>
    /// Login's email as a sign-in records it (Story 4.2): the input trimmed, when that is a valid address of at
    /// most 254 characters: one <c>@</c> with a local part and a dotted domain, and no whitespace or control
    /// character. False otherwise, and Login shows "Enter a valid email address." with nothing written.
    /// </summary>
    public static bool TryNormalizeEmail(string? input, out string email)
    {
        email = string.Empty;
        var trimmed = input?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length > SecurityLimits.MaxEmailLength
            || trimmed.Any(static c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            return false;
        }

        var at = trimmed.LastIndexOf('@');
        if (at <= 0 || at != trimmed.IndexOf('@') || at == trimmed.Length - 1)
        {
            return false;
        }

        var domain = trimmed[(at + 1)..];
        if (!domain.Contains('.', StringComparison.Ordinal) || domain.StartsWith('.') || domain.EndsWith('.')
            || domain.Contains("..", StringComparison.Ordinal)
            || !System.Net.Mail.MailAddress.TryCreate(trimmed, out var parsed)
            || !string.Equals(parsed.Address, trimmed, StringComparison.Ordinal))
        {
            return false;
        }

        email = trimmed;
        return true;
    }

    /// <summary>
    /// The Kernel <see cref="IRateLimiter"/> for Tenant attempts, such as token requests (AD-14, Story
    /// 2.5). It counts in <c>tenant_attempt</c>, keyed by the context's Tenant, and serves a Tenant scope
    /// only: in a Deployment one it throws <see cref="InvalidOperationException"/> and writes nothing.
    /// It runs as <c>gk_hosted</c>, and as <c>gk_worker</c> for the email send job's per-recipient limit (Story 4.5): the
    /// only roles that count there.
    /// </summary>
    public static IRateLimiter CreateAttemptLimiter() => new TenantAttemptLimiter();

    /// <summary>
    /// Authentication's Tenant purge (Story 1.29, AD-30): deletes the context Tenant's
    /// <c>signin_transaction</c> and <c>tenant_attempt</c> rows, and from Story 6.5a its <c>email_code</c> rows.
    /// </summary>
    public static ITenantPurge TenantPurge { get; } = new AuthenticationPurge();

    /// <summary>
    /// Authentication's purge of deleted Applications (Story 3.5, AD-30): deletes the context Tenant's
    /// <c>signin_transaction</c> rows of <paramref name="applicationIds"/>. Directory names the deleted Applications; an
    /// empty list deletes nothing. A second run deletes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    public static Task PurgeApplicationsAsync(CommandContext context, IReadOnlyCollection<Guid> applicationIds, CancellationToken cancellationToken) =>
        AuthenticationPurge.PurgeApplicationsAsync(context, applicationIds, cancellationToken);

    /// <summary>
    /// Authentication's purge of deleted Users (Story 5.5, AD-30): deletes the context Tenant's <c>signin_transaction</c>
    /// rows whose sign-up made one of <paramref name="userIds"/> or whose enrolment holds one (Story 6.5a), with those Users'
    /// <c>email_code</c> rows, that authenticated one of <paramref name="sessionIds"/>
    /// (the Users' Sessions, which Sessions names before its purge removes them), or whose identifier is one of
    /// <paramref name="emails"/>, case-insensitively. Identity names the deleted Users and their emails; empty lists delete
    /// nothing. A second run deletes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    public static Task PurgeUsersAsync(
        CommandContext context,
        IReadOnlyCollection<Guid> userIds,
        IReadOnlyCollection<Guid> sessionIds,
        IReadOnlyCollection<string> emails,
        CancellationToken cancellationToken) =>
        AuthenticationPurge.PurgeUsersAsync(context, userIds, sessionIds, emails, cancellationToken);

    /// <summary>
    /// Authentication's purge of expired state (Story 4.3, FR-8, AD-12): deletes the context Tenant's
    /// <c>signin_transaction</c> rows whose <c>expires_at</c> is at least <see cref="SecurityLimits.SignInRestartRetention"/>
    /// before <paramref name="now"/>, completed or not, with the email each kept, and (Story 6.5a) the <c>email_code</c> rows as
    /// long past their expiry. A second run deletes nothing.
    /// </summary>
    /// <returns>How many transactions it deleted.</returns>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    public static Task<int> PurgeExpiredStateAsync(CommandContext context, DateTimeOffset now, CancellationToken cancellationToken) =>
        AuthenticationExpiredStatePurge.PurgeAsync(context, now, cancellationToken);
}
