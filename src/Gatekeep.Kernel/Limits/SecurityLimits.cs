namespace Gatekeep.Kernel.Limits;

/// <summary>
/// The one file of security limits (spine "Limits" rule, PRD §5.2). Every lifetime a
/// module applies comes from here, never from a literal. Later stories add the rest of
/// §5.2 as they first use it.
/// </summary>
public static class SecurityLimits
{
    /// <summary>A sign-in transaction's sliding lifetime: 30 minutes (AD-12, per EXPERIENCE).</summary>
    public static readonly TimeSpan SignInTransactionLifetime = TimeSpan.FromMinutes(30);

    /// <summary>
    /// How long before a sign-in transaction expires Hosted Login warns, with "Keep going": 2 minutes
    /// (Story 4.2, UX-DR33). The client's <c>EXPIRY_WARNING_SECONDS</c> is this value.
    /// </summary>
    public static readonly TimeSpan SignInExpiryWarning = TimeSpan.FromMinutes(2);

    /// <summary>
    /// How long an expired, uncompleted sign-in transaction can still restart at Login with its email kept:
    /// 1 hour (Story 4.2, AD-12). Past it the transaction is refused like an unknown one, and Story 4.3 purges it.
    /// </summary>
    public static readonly TimeSpan SignInRestartRetention = TimeSpan.FromHours(1);

    /// <summary>
    /// The random bytes in an opaque browser value, a sign-in transaction binding or a User Session identifier:
    /// 32, so 256 bits (AD-12, NFR-3). Only the SHA-256 of its base64url text is stored.
    /// </summary>
    public const int OpaqueValueBytes = 32;

    /// <summary>The longest email address a sign-in records: 254 characters (Story 4.2, RFC 5321's path limit), as the table checks.</summary>
    public const int MaxEmailLength = 254;

    /// <summary>The default User Session idle lifetime: 3 days (PRD §5.2, AD-12).</summary>
    public static readonly TimeSpan UserSessionIdleDefault = TimeSpan.FromDays(3);

    /// <summary>The default User Session absolute lifetime: 7 days (PRD §5.2, AD-12).</summary>
    public static readonly TimeSpan UserSessionAbsoluteDefault = TimeSpan.FromDays(7);

    /// <summary>An Admin Session's idle lifetime, slid by each authenticated request: 30 minutes (PRD §5.2).</summary>
    public static readonly TimeSpan AdminSessionIdle = TimeSpan.FromMinutes(30);

    /// <summary>An Admin Session's absolute lifetime, which no request extends: 8 hours (PRD §5.2).</summary>
    public static readonly TimeSpan AdminSessionAbsolute = TimeSpan.FromHours(8);

    /// <summary>
    /// Bootstrap claims one client may make in <see cref="BootstrapClaimWindow"/>: 5 (Story 1.21).
    /// Every claim is counted, before its token is compared, whatever its outcome.
    /// </summary>
    public const int BootstrapClaimAttempts = 5;

    /// <summary>The fixed window bootstrap claims are counted in: 15 minutes (Story 1.21).</summary>
    public static readonly TimeSpan BootstrapClaimWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Credential registration attempts one Admin Session may make in
    /// <see cref="CredentialRegistrationWindow"/>: 10 (Story 1.22). Each begin and each finish counts.
    /// </summary>
    public const int CredentialRegistrationAttempts = 10;

    /// <summary>The fixed window credential registration attempts are counted in: 15 minutes (Story 1.22).</summary>
    public static readonly TimeSpan CredentialRegistrationWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// How long a WebAuthn challenge may be answered: 5 minutes. A registration's (Story 1.22) and
    /// an Admin sign-in's (Story 1.23).
    /// </summary>
    public static readonly TimeSpan WebAuthnChallengeLifetime = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Admin sign-in begins one client may make in <see cref="AdminSignInWindow"/>: 20 (Story 1.23).
    /// Each is counted before it runs.
    /// </summary>
    public const int AdminSignInBeginAttempts = 20;

    /// <summary>
    /// Admin sign-in completes one client may make in <see cref="AdminSignInWindow"/>: 10 (Story 1.23).
    /// Every complete is counted before it runs, a success too, so a failed one can't be undone.
    /// </summary>
    public const int AdminSignInCompleteAttempts = 10;

    /// <summary>The fixed window Admin sign-in begins and completes are counted in: 15 minutes (Story 1.23).</summary>
    public static readonly TimeSpan AdminSignInWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Capability refusals one Admin may have audited in <see cref="AdminAccessDeniedAuditWindow"/>:
    /// 30 (Story 1.24, AD-9's capped rejected events). Every refusal is counted; past the limit it
    /// is still refused alike, but only logged, so one Admin can't flood the Deployment chain.
    /// </summary>
    public const int AdminAccessDeniedAuditAttempts = 30;

    /// <summary>The fixed window audited capability refusals are counted in: 15 minutes (Story 1.24).</summary>
    public static readonly TimeSpan AdminAccessDeniedAuditWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// How long a verified fresh WebAuthn assertion may confirm its one sensitive action: 5 minutes
    /// (PRD §5.2, "Recent authentication"; Story 1.26). The first request it matches uses it up.
    /// </summary>
    public static readonly TimeSpan RecentAuthentication = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Fresh-assertion ceremony calls one Admin Session may make in <see cref="FreshAssertionWindow"/>:
    /// 10 (Story 1.26). Each begin and each complete counts, before it runs.
    /// </summary>
    public const int FreshAssertionAttempts = 10;

    /// <summary>The fixed window fresh-assertion calls are counted in: 15 minutes (Story 1.26).</summary>
    public static readonly TimeSpan FreshAssertionWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Admin Recovery Code redemptions one client may make in <see cref="AdminRecoveryCodeWindow"/>:
    /// 5 (Story 1.26, PRD §5.2). Each is counted before the code is read, whatever its outcome.
    /// </summary>
    public const int AdminRecoveryCodeAttempts = 5;

    /// <summary>The fixed window Admin Recovery Code redemptions are counted in: 15 minutes (Story 1.26).</summary>
    public static readonly TimeSpan AdminRecoveryCodeWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Admin Recovery Code redemptions the whole Deployment may take in <see cref="AdminRecoveryCodeWindow"/>:
    /// 50 (Story 1.26), whatever client sends them, so many clients together can't guess for long.
    /// </summary>
    public const int AdminRecoveryCodeDeploymentAttempts = 50;

    /// <summary>
    /// How long a <c>gatekeep recover-admin</c> enrolment can be redeemed: 15 minutes from its issue
    /// (Story 1.32, AD-31, PRD §5.2). It is single use, and <c>admin_enrolment</c> refuses any other expiry.
    /// </summary>
    public static readonly TimeSpan AdminEnrolmentLifetime = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Enrolment redemptions one client may make in <see cref="AdminEnrolmentWindow"/>: 5 (Story 1.32).
    /// Each is counted before the value is looked up, whatever its outcome.
    /// </summary>
    public const int AdminEnrolmentAttempts = 5;

    /// <summary>
    /// Enrolment redemptions the whole Deployment may take in <see cref="AdminEnrolmentWindow"/>: 50
    /// (Story 1.32), whatever client sends them.
    /// </summary>
    public const int AdminEnrolmentDeploymentAttempts = 50;

    /// <summary>The fixed window enrolment redemptions are counted in: 15 minutes (Story 1.32).</summary>
    public static readonly TimeSpan AdminEnrolmentWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// The most WebAuthn credentials one Admin may hold: 10 (Story 1.26). It bounds the exclude list
    /// and Your credentials, and the database refuses an 11th.
    /// </summary>
    public const int MaxAdminCredentials = 10;

    /// <summary>
    /// How long Host.Hosted keeps a Tenant's built OpenIddict runtime: 5 seconds at most (AD-11's JWKS
    /// exception, Story 2.3). Its unwrapped token protection key lives no longer than that either.
    /// </summary>
    public static readonly TimeSpan TenantRuntimeLifetime = TimeSpan.FromSeconds(5);

    /// <summary>How long a relying party may cache a Tenant's JWKS: 15 minutes, as <c>max-age=900</c> (AD-11).</summary>
    public static readonly TimeSpan JwksMaxAge = TimeSpan.FromMinutes(15);

    /// <summary>How long one key custody call on the Hosted request path may take: 5 seconds (Story 2.3).</summary>
    public static readonly TimeSpan KeyCustodyCallTimeout = TimeSpan.FromSeconds(5);

    /// <summary>
    /// The longest a Signing or Management key may exist: 180 days (PRD §5.2, AD-11, Story 2.4). Not
    /// configurable in v1. A key's age counts from its row's <c>created_at</c>, not from its promotion.
    /// </summary>
    public static readonly TimeSpan SigningKeyMaxAge = TimeSpan.FromDays(180);

    /// <summary>
    /// How long before <see cref="SigningKeyMaxAge"/> the daily rotation replaces a <c>current</c> key:
    /// 30 days (AD-11). A key is due once it is 150 days old.
    /// </summary>
    public static readonly TimeSpan SigningKeyRotationMargin = TimeSpan.FromDays(30);

    /// <summary>
    /// How long a <c>next</c> Signing Key must have been published in JWKS before a routine rotation
    /// promotes it: 15 minutes (AD-11), so relying parties have it before it signs.
    /// </summary>
    public static readonly TimeSpan SigningKeyPublicationBeforePromotion = TimeSpan.FromMinutes(15);

    /// <summary>
    /// The hard lifetime of the longest-lived token a Signing Key signs, the access and ID tokens:
    /// 1 hour (PRD §5.2). Their configurable default is shorter.
    /// </summary>
    public static readonly TimeSpan HardSignedTokenLifetime = TimeSpan.FromHours(1);

    /// <summary>
    /// How long a <c>previous</c> key stays published after its rotation before it retires:
    /// <see cref="HardSignedTokenLifetime"/> plus 15 minutes (AD-11), so every token it signed has expired.
    /// </summary>
    public static readonly TimeSpan SigningKeyRetirementDelay = HardSignedTokenLifetime + TimeSpan.FromMinutes(15);

    /// <summary>
    /// How old a <c>sig-</c> or <c>mgmt-</c> Transit key that no row names must be before the orphan
    /// sweep deletes it: 24 hours (AD-11), far past any provisioning or rotation still in flight.
    /// </summary>
    public static readonly TimeSpan OrphanKeyGrace = TimeSpan.FromHours(24);

    /// <summary>
    /// The default lifetime of an access token: 15 minutes (PRD §5.2, Story 2.5), never more than
    /// <see cref="HardSignedTokenLifetime"/>. A Client Credentials token carries it as <c>expires_in</c> 900.
    /// From Story 3.4 each Application sets its own within the hard limit, starting from this.
    /// </summary>
    public static readonly TimeSpan DefaultAccessTokenLifetime = TimeSpan.FromMinutes(15);

    /// <summary>
    /// The default lifetime of an ID token: 15 minutes (PRD §5.2, Story 2.9), the same as an access
    /// token's, never more than <see cref="HardSignedTokenLifetime"/>. From Story 3.4 each Application sets
    /// its own within the hard limit, starting from this.
    /// </summary>
    public static readonly TimeSpan DefaultIdentityTokenLifetime = TimeSpan.FromMinutes(15);

    /// <summary>
    /// How long an authorization code can be redeemed after it is issued: 60 seconds (PRD §5.2,
    /// Story 2.9). It is single-use within that time, and bound to its client, redirect URI and Tenant.
    /// </summary>
    public static readonly TimeSpan AuthorizationCodeLifetime = TimeSpan.FromSeconds(60);

    /// <summary>
    /// The default absolute lifetime of a Token Family's refresh tokens: 30 days from the family's
    /// authorization, made by its code flow (PRD §5.2, AD-13, Story 2.10). No refresh token of the
    /// family outlives it, however often it rotates. Never more than <see cref="HardRefreshTokenAbsoluteLifetime"/>;
    /// from Story 3.4 each Application sets its own within that, starting from this.
    /// </summary>
    public static readonly TimeSpan RefreshTokenAbsoluteLifetime = TimeSpan.FromDays(30);

    /// <summary>The hard maximum of <see cref="RefreshTokenAbsoluteLifetime"/>: 90 days (PRD §5.2).</summary>
    public static readonly TimeSpan HardRefreshTokenAbsoluteLifetime = TimeSpan.FromDays(90);

    /// <summary>
    /// The default inactivity lifetime of a refresh token: 7 days from its issue (PRD §5.2, Story 2.10).
    /// Each use rotates it, so a family left unused that long ends. Never more than
    /// <see cref="HardRefreshTokenInactivityLifetime"/>; from Story 3.4 each Application sets its own within that,
    /// starting from this.
    /// </summary>
    public static readonly TimeSpan RefreshTokenInactivityLifetime = TimeSpan.FromDays(7);

    /// <summary>The hard maximum of <see cref="RefreshTokenInactivityLifetime"/>: 30 days (PRD §5.2).</summary>
    public static readonly TimeSpan HardRefreshTokenInactivityLifetime = TimeSpan.FromDays(30);

    /// <summary>
    /// Token requests one Tenant's token endpoint takes in <see cref="TokenRequestWindow"/>: 1200, from
    /// every source together (PRD §5.2, AD-14, Story 2.5). Each is counted before its client is
    /// authenticated, so past it every request is a 429 until the window ends.
    /// </summary>
    public const int TokenRequestTenantAttempts = 1200;

    /// <summary>
    /// Token requests one source (an IPv4 address, or an IPv6 /64) may send one Tenant's token endpoint
    /// in <see cref="TokenRequestWindow"/>: 60 (PRD §5.2, AD-14, Story 2.5), counted like the Tenant's.
    /// </summary>
    public const int TokenRequestSourceAttempts = 60;

    /// <summary>The fixed window token requests are counted in: 1 minute (PRD §5.2, Story 2.5).</summary>
    public static readonly TimeSpan TokenRequestWindow = TimeSpan.FromMinutes(1);

    /// <summary>
    /// How often one source's unauthenticated cross-Tenant mismatches reach the probed Tenant's Log: once
    /// per hour at most (PRD §5.2, AD-9, Story 2.5). Every mismatch is still counted, and an authenticated
    /// cross-Tenant attempt is always written.
    /// </summary>
    public static readonly TimeSpan CrossTenantMismatchLogWindow = TimeSpan.FromHours(1);

    /// <summary>
    /// The unauthenticated cross-Tenant mismatches one source's counter records in
    /// <see cref="CrossTenantMismatchLogWindow"/> before it stops growing: 10,000 (Story 2.5). It only
    /// measures: a mismatch past it is refused exactly alike.
    /// </summary>
    public const int CrossTenantMismatchCountedAttempts = 10_000;

    /// <summary>
    /// How long a rotated-out client secret keeps working beside its replacement by default: 24 hours
    /// (PRD §5.2). Epic 3 rotates; Story 2.5 adds only the <c>expires_at</c> it ends by.
    /// </summary>
    public static readonly TimeSpan ClientSecretOverlap = TimeSpan.FromHours(24);

    /// <summary>The longest a rotated-out client secret may overlap its replacement: 7 days (PRD §5.2).</summary>
    public static readonly TimeSpan HardClientSecretOverlap = TimeSpan.FromDays(7);

    /// <summary>
    /// The most live client secrets one Application holds: 2, its current secret and one rotated-out
    /// secret still in its overlap (Story 3.3). A rotation while an old secret overlaps is refused, so
    /// overlaps never pile up.
    /// </summary>
    public const int MaxLiveClientSecrets = 2;

    /// <summary>The longest API name, after trimming: 200 characters (Story 3.6), as the table checks.</summary>
    public const int MaxApiNameLength = 200;

    /// <summary>The longest API identifier, the audience its tokens will name: 255 characters (Story 3.6), as the table checks.</summary>
    public const int MaxApiIdentifierLength = 255;

    /// <summary>The most Permissions one API holds: 200 (Story 3.6). Another is refused until one is removed.</summary>
    public const int MaxPermissionsPerApi = 200;

    /// <summary>The most Permissions one Role holds: 100 (Story 5.6). Another is refused until one is removed.</summary>
    public const int MaxPermissionsPerRole = 100;

    /// <summary>The most Roles one User holds: 50 (Story 5.7). Another is refused until one is removed.</summary>
    public const int MaxRolesPerUser = 50;

    /// <summary>The longest Role name, after trimming: 100 characters (Story 5.6), as the table checks.</summary>
    public const int MaxRoleNameLength = 100;

    /// <summary>The longest Role description, after trimming: 200 characters (Story 5.6), as the table checks. It may be empty.</summary>
    public const int MaxRoleDescriptionLength = 200;

    /// <summary>The longest Permission description: 200 characters (Story 3.6), as the table checks. It may be empty.</summary>
    public const int MaxPermissionDescriptionLength = 200;

    /// <summary>The longest email provider secret, a password, API key or token: 4096 characters (Story 4.4). It has no NUL.</summary>
    public const int MaxEmailProviderSecretLength = 4096;

    /// <summary>
    /// The longest Transit ciphertext an email provider secret is stored as (Story 4.4), as the table checks: room for
    /// <see cref="MaxEmailProviderSecretLength"/> characters of four UTF-8 bytes each, base64, with Transit's prefix.
    /// </summary>
    public const int MaxEmailProviderCiphertextLength = 24576;

    /// <summary>
    /// The longest Transit ciphertext a sign-in's pending Recovery Codes are stored as (Story 6.2), as the table checks: 8 codes
    /// of 8 characters and their separators, with the nonce and tag, base64, and Transit's prefix, fit well under it.
    /// </summary>
    public const int MaxRecoveryCodesCiphertextLength = 1024;

    /// <summary>The longest stored email provider settings object, as JSON text (Story 4.4), as the table checks.</summary>
    public const int MaxEmailProviderSettingsLength = 8192;

    /// <summary>The longest From name an email provider sends with (Story 4.4), as the table checks.</summary>
    public const int MaxEmailFromNameLength = 128;

    /// <summary>
    /// The most emails one recipient is sent in <see cref="EmailPerRecipientWindow"/>: 5 (Story 4.5, AD-14), counted per
    /// User. One past it is held back: dropped and logged, never delayed, so a flood is never delivered later.
    /// </summary>
    public const int EmailPerRecipientLimit = 5;

    /// <summary>The fixed window emails per recipient are counted in: 15 minutes (Story 4.5).</summary>
    public static readonly TimeSpan EmailPerRecipientWindow = TimeSpan.FromMinutes(15);

    /// <summary>How long one send may take, connecting included, before it is retried: 30 seconds (Story 4.5).</summary>
    public static readonly TimeSpan EmailSendTimeout = TimeSpan.FromSeconds(30);

    /// <summary>The longest email template subject a Tenant may store (Story 4.5), as the table checks.</summary>
    public const int MaxEmailTemplateSubjectLength = 200;

    /// <summary>The longest email template body a Tenant may store (Story 4.5), as the table checks.</summary>
    public const int MaxEmailTemplateBodyLength = 10_000;

    /// <summary>
    /// The shortest minimum length a database Connection's password policy may set: 12 characters (Story 4.6, FR-18).
    /// A lower one is refused with "Minimum is 12 characters.", and the table checks it too.
    /// </summary>
    public const int PasswordMinimumLengthFloor = 12;

    /// <summary>The longest minimum length a database Connection's password policy may set: 64 characters (Story 4.6), as the table checks.</summary>
    public const int PasswordMinimumLengthCeiling = 64;

    /// <summary>The most earlier passwords a database Connection's history rule may refuse to reuse: 24 (Story 4.6). 0 turns the rule off.</summary>
    public const int PasswordHistoryMaximum = 24;

    /// <summary>The longest terms URL a Tenant's sign-up links to: 2048 characters (Story 4.6), as the table checks.</summary>
    public const int MaxTermsUrlLength = 2048;

    /// <summary>
    /// The longest password a sign-up accepts: 256 code points (Story 4.7). A longer one is refused with the rule
    /// <c>too_long</c> before it is hashed.
    /// </summary>
    public const int PasswordMaximumLength = 256;

    /// <summary>
    /// Sign-ups one Tenant's Hosted Login takes in <see cref="SignUpWindow"/>: 600, from every source together (Story 4.8,
    /// NFR-6), high enough for a launch spike and below the token endpoint's. Each is counted before any hash or lookup,
    /// so past it every sign-up is a 429 until the window ends, whatever its address.
    /// </summary>
    public const int SignUpTenantAttempts = 600;

    /// <summary>
    /// Sign-ups one source (an IPv4 address, or an IPv6 /64) may send one Tenant's Hosted Login in
    /// <see cref="SignUpWindow"/>: 10 (Story 4.8, NFR-6), counted like the Tenant's.
    /// </summary>
    public const int SignUpSourceAttempts = 10;

    /// <summary>
    /// Verification emails asked for ("Resend email" and "Send a new link" together) at one Tenant's Hosted Login in
    /// <see cref="SignUpWindow"/>: 600, from every source together (Story 4.8, NFR-6).
    /// </summary>
    public const int VerificationSendTenantAttempts = 600;

    /// <summary>
    /// Verification emails one source may ask one Tenant's Hosted Login for in <see cref="SignUpWindow"/>: 10 (Story 4.8,
    /// NFR-6), counted like the Tenant's.
    /// </summary>
    public const int VerificationSendSourceAttempts = 10;

    /// <summary>The fixed window sign-ups and verification sends are counted in: 15 minutes (Story 4.8).</summary>
    public static readonly TimeSpan SignUpWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Password submits one Tenant's Hosted Login takes in <see cref="SignInWindow"/>: 1,200, from every source together
    /// (Story 4.9, NFR-6), twice the sign-up limit and equal to the token endpoint's. Each is counted before any lookup or
    /// hash, so past it every password submit is a 429 until the window ends, whatever its account.
    /// </summary>
    public const int SignInTenantAttempts = 1200;

    /// <summary>
    /// Password submits one source (an IPv4 address, or an IPv6 /64) may send one Tenant's Hosted Login in
    /// <see cref="SignInWindow"/>: 30 (Story 4.9, NFR-6), three times the sign-up limit, counted like the Tenant's and never
    /// by account. Per-account backoff is Epic 10's.
    /// </summary>
    public const int SignInSourceAttempts = 30;

    /// <summary>The fixed window password submits are counted in: 15 minutes (Story 4.9).</summary>
    public static readonly TimeSpan SignInWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Failed Passkey sign-ins one Tenant's Hosted Login counts in <see cref="SignInWindow"/> before it answers 429: 1,200,
    /// from every source together (Story 6.3, FR-28). Only failures are counted, after verification, so a valid Passkey is
    /// never checked against this limit nor blocked by it.
    /// </summary>
    public const int PasskeySignInTenantFailures = 1200;

    /// <summary>
    /// Failed Passkey sign-ins one source (an IPv4 address, or an IPv6 /64) may make at one Tenant's Hosted Login in
    /// <see cref="SignInWindow"/> before it answers 429: 30 (Story 6.3, FR-28), counted like the Tenant's, only after a
    /// failure, and never by account.
    /// </summary>
    public const int PasskeySignInSourceFailures = 30;

    /// <summary>How many digits an email code has: 6 (Story 6.5a, PRD §5.2), drawn uniformly from a CSPRNG.</summary>
    public const int EmailCodeDigits = 6;

    /// <summary>How long an email code works: 10 minutes (Story 6.5a, PRD §5.2). It works once, and only its HMAC is stored.</summary>
    public static readonly TimeSpan EmailCodeLifetime = TimeSpan.FromMinutes(10);

    /// <summary>
    /// How many wrong attempts spend an email code: 5 (Story 6.5a, PRD §5.2). A new code for the same purpose and transaction
    /// keeps the count, so asking for another doesn't reset it.
    /// </summary>
    public const int EmailCodeAttempts = 5;

    /// <summary>
    /// Wrong email codes one Tenant's Hosted Login counts in <see cref="SignInWindow"/> before it answers 429: 1,200, from every
    /// source together (Story 6.5a, FR-28), counted only after a code was checked and found wrong.
    /// </summary>
    public const int EmailCodeTenantFailures = 1200;

    /// <summary>
    /// Wrong email codes one source (an IPv4 address, or an IPv6 /64) may send one Tenant's Hosted Login in
    /// <see cref="SignInWindow"/> before it answers 429: 30 (Story 6.5a, FR-28), counted like the Tenant's and never by account.
    /// </summary>
    public const int EmailCodeSourceFailures = 30;

    /// <summary>How many random bytes a TOTP seed has: 20, 160 bits, as RFC 4226 recommends (Story 6.5b), from a CSPRNG.</summary>
    public const int TotpSeedBytes = 20;

    /// <summary>How many digits a TOTP code has: 6 (Story 6.5b, RFC 6238).</summary>
    public const int TotpDigits = 6;

    /// <summary>How long one TOTP time step lasts: 30 seconds (Story 6.5b, RFC 6238).</summary>
    public static readonly TimeSpan TotpStep = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How many time steps either side of the current one a TOTP code is still accepted for: 1 (Story 6.5b), for clock drift.
    /// A step at or below the factor's last used one is never accepted.
    /// </summary>
    public const int TotpWindowSteps = 1;

    /// <summary>
    /// The longest Transit ciphertext a TOTP seed is stored as (Story 6.5b), as the tables check: 20 bytes with the nonce and tag,
    /// base64, and Transit's prefix, fit well under it.
    /// </summary>
    public const int MaxTotpSeedCiphertextLength = 1024;

    /// <summary>
    /// Wrong TOTP codes one Tenant's Hosted Login counts in <see cref="SignInWindow"/> before it answers 429: 1,200, from every
    /// source together (Story 6.5b, FR-28), counted only after a code was checked and found wrong.
    /// </summary>
    public const int TotpTenantFailures = 1200;

    /// <summary>
    /// Wrong TOTP codes one source (an IPv4 address, or an IPv6 /64) may send one Tenant's Hosted Login in
    /// <see cref="SignInWindow"/> before it answers 429: 30 (Story 6.5b, FR-28), counted like the Tenant's and never by account.
    /// </summary>
    public const int TotpSourceFailures = 30;

    /// <summary>
    /// Failed security key assertions at the MFA challenge one Tenant's Hosted Login counts in <see cref="SignInWindow"/> before
    /// it answers 429: 1,200, from every source together (Story 6.7b, FR-28), counted only after an assertion was refused.
    /// </summary>
    public const int MfaSecurityKeyTenantFailures = 1200;

    /// <summary>
    /// Failed security key assertions at the MFA challenge one source may send one Tenant's Hosted Login in
    /// <see cref="SignInWindow"/> before it answers 429: 30 (Story 6.7b, FR-28), never counted by account.
    /// </summary>
    public const int MfaSecurityKeySourceFailures = 30;

    /// <summary>
    /// Failed Passkey assertions at the MFA challenge one Tenant's Hosted Login counts in <see cref="SignInWindow"/> before it
    /// answers 429: 1,200, from every source together (Story 6.7b, FR-28), counted only after an assertion was refused.
    /// </summary>
    public const int MfaPasskeyTenantFailures = 1200;

    /// <summary>
    /// Failed Passkey assertions at the MFA challenge one source may send one Tenant's Hosted Login in
    /// <see cref="SignInWindow"/> before it answers 429: 30 (Story 6.7b, FR-28), never counted by account.
    /// </summary>
    public const int MfaPasskeySourceFailures = 30;

    /// <summary>
    /// Refused Recovery Codes at the MFA challenge one Tenant's Hosted Login counts in <see cref="SignInWindow"/> before it answers
    /// 429: 1,200, from every source together (Story 6.8a, FR-28), counted only after a code was checked and refused.
    /// </summary>
    public const int RecoveryCodeTenantFailures = 1200;

    /// <summary>
    /// Refused Recovery Codes at the MFA challenge one source may send one Tenant's Hosted Login in <see cref="SignInWindow"/>
    /// before it answers 429: 30 (Story 6.8a, FR-28), never counted by account.
    /// </summary>
    public const int RecoveryCodeSourceFailures = 30;

    /// <summary>
    /// Refused Recovery Codes from Login one Tenant's Hosted Login counts in <see cref="SignInWindow"/> before it answers 429: 300,
    /// from every source together (Story 6.8b, FR-28). Every refusal counts, whatever its cause, so the count tells no account
    /// apart.
    /// </summary>
    public const int RecoveryLoginTenantFailures = 300;

    /// <summary>
    /// Refused Recovery Codes from Login one source may send one Tenant's Hosted Login in <see cref="SignInWindow"/> before it
    /// answers 429: 10 (Story 6.8b, FR-28), tighter than at the MFA challenge, as the email-and-code form needs no first factor;
    /// never counted by account.
    /// </summary>
    public const int RecoveryLoginSourceFailures = 10;

    /// <summary>
    /// How long an email verification link works: 24 hours (Story 4.7), as the PRD's credential enrolment link (§5.2,
    /// A-18). It works once, and only its SHA-256 is stored.
    /// </summary>
    public static readonly TimeSpan EmailVerificationLinkLifetime = TimeSpan.FromHours(24);

    /// <summary>
    /// How long a password reset link works: 30 minutes (Story 4.11, PRD §5.2). It works once, only its SHA-256 is stored,
    /// and a newer reset link for the same User, or a password change, supersedes it.
    /// </summary>
    public static readonly TimeSpan PasswordResetLinkLifetime = TimeSpan.FromMinutes(30);

    /// <summary>
    /// Password reset requests ("Send reset link" and a reset link's "Send a new link" together) one Tenant's Hosted Login
    /// takes in <see cref="PasswordResetWindow"/>: 600, from every source together (Story 4.11, NFR-6), as sign-up's.
    /// </summary>
    public const int PasswordResetTenantAttempts = 600;

    /// <summary>
    /// Password reset requests one source (an IPv4 address, or an IPv6 /64) may send one Tenant's Hosted Login in
    /// <see cref="PasswordResetWindow"/>: 10 (Story 4.11, NFR-6).
    /// </summary>
    public const int PasswordResetSourceAttempts = 10;

    /// <summary>
    /// Password reset requests for one email address at one Tenant's Hosted Login in <see cref="PasswordResetWindow"/>: 3
    /// (Story 4.11, NFR-6), counted for every address alike, known or not, before any lookup, so it can't reveal an account.
    /// It sits below the per-recipient email limit, so it is the one that bites. Past it the answer stays the neutral
    /// confirmation, and nothing is issued or sent.
    /// </summary>
    public const int PasswordResetRecipientAttempts = 3;

    /// <summary>The fixed window password reset requests are counted in: 15 minutes (Story 4.11).</summary>
    public static readonly TimeSpan PasswordResetWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// How long a Passkey-only User waits between starting an email recovery and its enrol link: 24 hours (Story 6.9b, FR-27).
    /// The start's notice carries a cancel link for that whole time.
    /// </summary>
    public static readonly TimeSpan EmailRecoveryDelay = TimeSpan.FromHours(24);

    /// <summary>
    /// How long an email recovery's enrol link works once sent: 24 hours (Story 6.9b, FR-27). It works once, and only its SHA-256
    /// is stored.
    /// </summary>
    public static readonly TimeSpan EmailRecoveryEnrolLinkLifetime = TimeSpan.FromHours(24);

    /// <summary>
    /// Email recovery requests (start, cancel, and the enrol page's options and Passkey together) one Tenant's Hosted Login takes
    /// in <see cref="EmailRecoveryWindow"/>: 300, from every source together (Story 6.9b), as a Recovery Code from Login's.
    /// </summary>
    public const int EmailRecoveryTenantAttempts = 300;

    /// <summary>
    /// Email recovery requests one source may send one Tenant's Hosted Login in <see cref="EmailRecoveryWindow"/>: 10 (Story 6.9b),
    /// as a Recovery Code from Login's; never counted by account.
    /// </summary>
    public const int EmailRecoverySourceAttempts = 10;

    /// <summary>The fixed window email recovery requests are counted in: 15 minutes (Story 6.9b).</summary>
    public static readonly TimeSpan EmailRecoveryWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// How long after its expiry an unused or used one-time token row is kept before the expired-state purge deletes it:
    /// 1 hour (Story 4.7), as a sign-in transaction's restart retention.
    /// </summary>
    public static readonly TimeSpan OneTimeTokenPurgeDelay = TimeSpan.FromHours(1);

    /// <summary>
    /// A new Argon2id password hash's memory cost: 19456 KiB, 19 MiB (Story 4.7, NFR-2, OWASP's first configuration).
    /// A stored hash keeps its own parameters, so this can be raised later.
    /// </summary>
    public const int Argon2MemoryKiB = 19456;

    /// <summary>A new Argon2id password hash's iterations: 2 (Story 4.7, NFR-2).</summary>
    public const int Argon2Iterations = 2;

    /// <summary>A new Argon2id password hash's parallelism: 1 (Story 4.7, NFR-2).</summary>
    public const int Argon2Parallelism = 1;

    /// <summary>A new Argon2id password hash's random salt: 16 bytes (Story 4.7).</summary>
    public const int Argon2SaltBytes = 16;

    /// <summary>An Argon2id password hash's output: 32 bytes (Story 4.7).</summary>
    public const int Argon2HashBytes = 32;

    /// <summary>
    /// The most Argon2id hashes one host computes at once, Deployment-wide (Story 4.7, AD-14's hashing budget): 8, so at
    /// most 8 × 19 MiB of hashing memory.
    /// </summary>
    public const int PasswordHashConcurrency = 8;

    /// <summary>The most of <see cref="PasswordHashConcurrency"/> one Tenant may hold at once: 4 (Story 4.7), so one Tenant can't starve the others.</summary>
    public const int PasswordHashTenantShare = 4;

    /// <summary>
    /// How long a request waits for a hashing slot before it is refused with the generic <c>temporarily_unavailable</c>
    /// step: 2 seconds (Story 4.7).
    /// </summary>
    public static readonly TimeSpan PasswordHashWait = TimeSpan.FromSeconds(2);
}
