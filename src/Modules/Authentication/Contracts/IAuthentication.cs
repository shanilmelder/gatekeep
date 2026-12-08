using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>A sign-in Protocol asks for: the Application it is for and its authorization parameters.</summary>
public sealed record SignInRequest(Guid ApplicationId, IReadOnlyDictionary<string, string> Parameters);

/// <summary>
/// A begun sign-in. <paramref name="Binding"/> is the <c>__Host-gk_txn</c> value: base64url of
/// 32 random bytes. Only its SHA-256 is stored, so it can't be read back.
/// </summary>
public sealed record StartedSignIn(Guid TransactionId, Secret<string> Binding);

/// <summary>
/// The steps a sign-in transaction records as passed, in order, in <c>completed_steps</c> (Story 4.2): Login's
/// <see cref="Identifier"/>, or a sign-up's <see cref="Signup"/> then <see cref="Registered"/> (Story 4.7), then
/// <see cref="Authenticated"/>. From Story 4.9 a transaction at <see cref="Identifier"/> stands at the Password step, and
/// the correct password of a User whose email isn't verified records <see cref="Registered"/> after it. From Story 4.11,
/// "Forgot password?" records <see cref="Reset"/> after <see cref="Identifier"/>, and a reset request <see cref="ResetSent"/>.
/// From Story 6.1, a verified sign-up's authentication may record <see cref="PasskeyOffered"/> with it, and the offer's
/// resolution <see cref="Passkey"/>. From Story 6.2, a created Passkey that issued the User's first Recovery Codes records
/// <see cref="RecoveryCodesOffered"/> with <see cref="Passkey"/>, and the User's confirmation that they saved them
/// <see cref="RecoveryCodes"/>. From Story 6.5a, under an MFA policy of Always, a User with no Passkey or Factor records no
/// <see cref="Authenticated"/> at first: a password sign-in records <see cref="EnrolmentCodeSent"/> after
/// <see cref="Identifier"/>, a verified sign-up <see cref="EnrolmentChoice"/> after <see cref="Registered"/>, the confirmed code
/// <see cref="EnrolmentChoice"/>, the chosen Passkey <see cref="PasskeyOffered"/>, and its creation <see cref="Authenticated"/>
/// with <see cref="Passkey"/>. From Story 6.5b, a chosen authenticator app records <see cref="EnrolmentTotp"/>, and its confirmed
/// code <see cref="Authenticated"/>. From Story 6.6, a chosen security key records <see cref="EnrolmentSecurityKey"/>, and its
/// registered key <see cref="Authenticated"/>. From Story 6.7a, under Always, a User who holds an authenticator app the Tenant
/// allows records <see cref="MfaTotp"/> in place of <see cref="Authenticated"/>, and its correct code <see cref="Authenticated"/>.
/// From Story 6.7b, every User the enrolment lets through under Always is challenged: the first factor records the strongest
/// held method's step (<see cref="MfaPasskey"/>, <see cref="MfaSecurityKey"/> or <see cref="MfaTotp"/>), "Try another method"
/// <see cref="MfaChoice"/>, and a chosen method its step (from Story 6.8a, <see cref="MfaRecoveryCode"/> too). Each moves to the end of <c>completed_steps</c>, so the last is the
/// one the transaction stands at (<see cref="SignInTransaction.MfaStep"/>), until the passed challenge records
/// <see cref="Authenticated"/>. From Story 6.8b, "Use a recovery code" at Login records <see cref="RecoveryLogin"/>, and a
/// Passkey-only User's valid code <see cref="PasskeyOffered"/> after it, the User held for a required Passkey.
/// </summary>
public static class SignInSteps
{
    /// <summary>Login's email was entered and recorded.</summary>
    public const string Identifier = "identifier";

    /// <summary>"Sign up" was chosen at Login (Story 4.7): the transaction stands at Signup. Back removes it.</summary>
    public const string Signup = "signup";

    /// <summary>
    /// A sign-up was submitted and recorded (Story 4.7), or the correct password of an unverified User was (Story 4.9): the
    /// transaction stands at Email verification required.
    /// </summary>
    public const string Registered = "registered";

    /// <summary>"Forgot password?" was chosen at the Password step (Story 4.11): the transaction stands at Forgot password.</summary>
    public const string Reset = "reset";

    /// <summary>
    /// A reset was requested at Forgot password (Story 4.11), whatever the address: the transaction stands at the neutral
    /// confirmation, from which "Back to login" goes back to Login.
    /// </summary>
    public const string ResetSent = "reset_sent";

    /// <summary>A credential step authenticated the User, and a Session was issued.</summary>
    public const string Authenticated = "authenticated";

    /// <summary>
    /// Story 6.1: a sign-up's verified email authenticated the User while the Tenant offers a Passkey, recorded with
    /// <see cref="Authenticated"/>: the transaction stands at the Passkey offer until <see cref="Passkey"/> resolves it.
    /// </summary>
    public const string PasskeyOffered = "passkey_offered";

    /// <summary>Story 6.1: the Passkey offer was resolved, by a created Passkey or "Not now".</summary>
    public const string Passkey = "passkey";

    /// <summary>
    /// Story 6.2: a first enrolment issued the User's Recovery Codes, recorded with the step that enrolled: the transaction
    /// stands at "Save your recovery codes" until <see cref="RecoveryCodes"/> confirms them.
    /// </summary>
    public const string RecoveryCodesOffered = "recovery_codes_offered";

    /// <summary>Story 6.2: the User confirmed they saved their Recovery Codes, which are never shown again.</summary>
    public const string RecoveryCodes = "recovery_codes";

    /// <summary>
    /// Story 6.5a: a correct password of a User the Tenant's MFA policy sends to enrolment: no Session, an email code sent, and
    /// the transaction stands at "Confirm it's your email" until <see cref="EnrolmentChoice"/>.
    /// </summary>
    public const string EnrolmentCodeSent = "enrolment_code_sent";

    /// <summary>
    /// Story 6.5a: the enrolment's email code was confirmed, or a verified sign-up skipped it: the transaction stands at "Secure
    /// your account" until a method is chosen.
    /// </summary>
    public const string EnrolmentChoice = "enrolment_choice";

    /// <summary>
    /// Story 6.5b: an authenticator app was chosen at "Secure your account": the transaction holds a seed as ciphertext and stands
    /// at "Scan with your app" until a correct code records <see cref="Authenticated"/>.
    /// </summary>
    public const string EnrolmentTotp = "enrolment_totp";

    /// <summary>
    /// Story 6.6: a security key was chosen at "Secure your account": the transaction stands at "Use your security key" until a
    /// registered key records <see cref="Authenticated"/>. Its pending challenge is the Passkey offer's columns', as the step decides.
    /// </summary>
    public const string EnrolmentSecurityKey = "enrolment_security_key";

    /// <summary>
    /// Story 6.7a: under an MFA policy of Always, the first factor of a User who holds an authenticator app the Tenant allows: no
    /// Session, and the transaction holds the User (<see cref="SignInTransaction.MfaUserId"/>) and stands at "Enter your code" until
    /// a correct, unused code records <see cref="Authenticated"/>.
    /// </summary>
    public const string MfaTotp = "mfa_totp";

    /// <summary>
    /// Story 6.7b: the MFA challenge's security key step, "Use your security key": a second factor's assertion limited to the held
    /// User's security keys, until one asserts and records <see cref="Authenticated"/>. Its pending challenge is the Passkey offer's
    /// columns', as the step decides.
    /// </summary>
    public const string MfaSecurityKey = "mfa_security_key";

    /// <summary>
    /// Story 6.7b: the MFA challenge's Passkey step, "Use your passkey": a user-verified assertion limited to the held User's
    /// Passkeys, until one asserts and records <see cref="Authenticated"/>.
    /// </summary>
    public const string MfaPasskey = "mfa_passkey";

    /// <summary>Story 6.7b: "Choose another method", the MFA challenge's method picker, listing the held User's methods.</summary>
    public const string MfaChoice = "mfa_choice";

    /// <summary>
    /// Story 6.8a: "Use a recovery code", reached only from the picker: one of the held User's confirmed, unused Recovery Codes
    /// in place of the second factor, until one is used and records <see cref="Authenticated"/>.
    /// </summary>
    public const string MfaRecoveryCode = "mfa_recovery_code";

    /// <summary>
    /// Story 6.8b: "Use a recovery code" was chosen at Login: the transaction stands at the email-and-code screen. Back removes it.
    /// A Passkey-only User's valid code then holds the User (<see cref="SignInTransaction.EnrollingUserId"/>) and records
    /// <see cref="PasskeyOffered"/>, the required Passkey creation, with no Session until it records <see cref="Authenticated"/>.
    /// </summary>
    public const string RecoveryLogin = "recovery_login";

    /// <summary>The MFA challenge's steps (Stories 6.7a, 6.7b and 6.8a): its three challenges, its picker and the Recovery Code.</summary>
    public static IReadOnlyList<string> MfaSteps { get; } = [MfaPasskey, MfaSecurityKey, MfaTotp, MfaChoice, MfaRecoveryCode];

    /// <summary>Whether <paramref name="step"/> is one of <see cref="MfaSteps"/>.</summary>
    public static bool IsMfa(string? step) => step is MfaPasskey or MfaSecurityKey or MfaTotp or MfaChoice or MfaRecoveryCode;
}

/// <summary>
/// A sign-in transaction as it stands (Story 4.2, AD-12): the only record of which steps have passed. Its
/// <see cref="StepVersion"/> is its current step's, which every step moved on increments. Times are in UTC.
/// </summary>
/// <param name="Identifier">The email entered at Login, trimmed, or null before it.</param>
/// <param name="AuthenticatedSessionId">The Session its authentication issued, once <see cref="SignInSteps.Authenticated"/> has passed.</param>
/// <param name="CompletedAt">When the authorization request it was for completed; a completed transaction is never used again.</param>
/// <param name="SignupUserId">The User its sign-up registered (Story 4.7); null for an address already verified, which gets nothing.</param>
/// <param name="SignupCredentialId">The pending credential its sign-up made (Story 4.7). Only that credential's activation signs this transaction in.</param>
/// <param name="PasskeyChallengeSha256">
/// The SHA-256 of a pending Passkey registration's challenge (Story 6.1), or from Story 6.6 a security key's, or from Story 6.7b
/// an MFA challenge's assertion, as the step it stands at decides; null with none.
/// </param>
/// <param name="PasskeyChallengeExpiresAt">When that challenge expires (Story 6.1), or null with none.</param>
/// <param name="RecoveryCodesCiphertext">
/// The pending Recovery Codes (Story 6.2), as Transit ciphertext under the Tenant's <c>totp</c> key, until the User confirms
/// them; null with none. It prints no value.
/// </param>
/// <param name="EnrollingUserId">
/// The User whose first-Factor enrolment the transaction holds in place of a Session (Story 6.5a), until the enrolled Passkey
/// starts one; null otherwise.
/// </param>
/// <param name="TotpSeedCiphertext">
/// The seed an authenticator app enrolment shows (Story 6.5b), as Transit ciphertext under the Tenant's <c>totp</c> key, until a
/// correct code stores the factor; null otherwise. It prints no value.
/// </param>
/// <param name="MfaUserId">
/// The User whose second-factor challenge the transaction holds in place of a Session (Story 6.7a), until a correct code starts
/// one; null otherwise. Apart from <paramref name="EnrollingUserId"/>, so a challenged User never reaches an enrolment step.
/// </param>
/// <param name="MfaFailures">
/// The failures its MFA challenge has counted, across methods (Stories 6.7a and 6.7b); the
/// <see cref="MfaChallenge.MaxFailures"/>th retires the challenge (<see cref="MfaExhausted"/>).
/// </param>
public sealed record SignInTransaction(
    Guid Id,
    Guid ApplicationId,
    IReadOnlyDictionary<string, string> Parameters,
    IReadOnlyList<string> CompletedSteps,
    int StepVersion,
    string? Identifier,
    Guid? AuthenticatedSessionId,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? CompletedAt,
    Guid? SignupUserId = null,
    Guid? SignupCredentialId = null,
    byte[]? PasskeyChallengeSha256 = null,
    DateTimeOffset? PasskeyChallengeExpiresAt = null,
    KeyCiphertext? RecoveryCodesCiphertext = null,
    Guid? EnrollingUserId = null,
    KeyCiphertext? TotpSeedCiphertext = null,
    Guid? MfaUserId = null,
    int MfaFailures = 0)
{
    /// <summary>Whether <paramref name="step"/> has passed.</summary>
    public bool HasPassed(string step) => CompletedSteps.Contains(step, StringComparer.Ordinal);

    /// <summary>
    /// Whether it stands at the Passkey offer (Story 6.1): authenticated with the offer recorded, and not yet resolved. Until
    /// then its current step is the offer, never the redirect. From Story 6.5a, also an enrolment's chosen Passkey, which has
    /// no Session yet (<see cref="PasskeyRequired"/>).
    /// </summary>
    public bool PasskeyOfferPending =>
        (HasPassed(SignInSteps.Authenticated) || EnrollingUserId is not null)
        && HasPassed(SignInSteps.PasskeyOffered) && !HasPassed(SignInSteps.Passkey);

    /// <summary>Whether the pending Passkey offer is an enrolment's (Story 6.5a): it has no "Not now".</summary>
    public bool PasskeyRequired => PasskeyOfferPending && EnrollingUserId is not null;

    /// <summary>
    /// Whether it holds a first-Factor enrolment (Story 6.5a): a User is held in place of a Session, which no step before the
    /// enrolled Passkey starts. Until then nothing completes the authorization request.
    /// </summary>
    public bool EnrolmentPending => EnrollingUserId is not null && !HasPassed(SignInSteps.Authenticated);

    /// <summary>Whether it stands at "Confirm it's your email" (Story 6.5a): the code sent and not yet confirmed.</summary>
    public bool EnrolmentCodePending =>
        EnrolmentPending && HasPassed(SignInSteps.EnrolmentCodeSent) && !HasPassed(SignInSteps.EnrolmentChoice);

    /// <summary>Whether it stands at "Secure your account" (Story 6.5a): the enrolment's method not yet chosen.</summary>
    public bool EnrolmentChoicePending =>
        EnrolmentPending && HasPassed(SignInSteps.EnrolmentChoice) && !HasPassed(SignInSteps.PasskeyOffered)
        && !HasPassed(SignInSteps.EnrolmentTotp) && !HasPassed(SignInSteps.EnrolmentSecurityKey);

    /// <summary>
    /// Whether it stands at "Scan with your app" (Story 6.5b): an authenticator app chosen, its seed held, and no correct code yet.
    /// </summary>
    public bool EnrolmentTotpPending =>
        EnrolmentPending && HasPassed(SignInSteps.EnrolmentTotp) && TotpSeedCiphertext is not null;

    /// <summary>
    /// Whether it stands at "Use your security key" (Story 6.6): a security key chosen and none registered yet. Its pending
    /// challenge, if any, is a security key registration's.
    /// </summary>
    public bool EnrolmentSecurityKeyPending => EnrolmentPending && HasPassed(SignInSteps.EnrolmentSecurityKey);

    /// <summary>
    /// Whether it holds a second-factor challenge (Story 6.7a): the first factor passed under Always, the User held in place of a
    /// Session, and no passed challenge yet. Until then it stands at <see cref="MfaStep"/>, and nothing completes the
    /// authorization request.
    /// </summary>
    public bool MfaPending => MfaUserId is not null && !HasPassed(SignInSteps.Authenticated);

    /// <summary>
    /// The MFA step it stands at while <see cref="MfaPending"/> (Story 6.7b): the latest one recorded, the last of
    /// <c>completed_steps</c>, one of <see cref="SignInSteps.MfaSteps"/>; null otherwise.
    /// </summary>
    public string? MfaStep =>
        MfaPending && CompletedSteps.Count > 0 && SignInSteps.IsMfa(CompletedSteps[^1]) ? CompletedSteps[^1] : null;

    /// <summary>
    /// Whether its MFA challenge is retired (Story 6.7b): pending, with <see cref="MfaChallenge.MaxFailures"/> failures counted.
    /// Every MFA step then answers the exhausted error, and nothing moves it.
    /// </summary>
    public bool MfaExhausted => MfaPending && MfaFailures >= MfaChallenge.MaxFailures;

    /// <summary>
    /// Whether it stands at "Save your recovery codes" (Story 6.2): authenticated, with Recovery Codes issued and not yet
    /// confirmed. Until then its current step is that one, never the redirect.
    /// </summary>
    public bool RecoveryCodesPending =>
        HasPassed(SignInSteps.Authenticated) && HasPassed(SignInSteps.RecoveryCodesOffered) && !HasPassed(SignInSteps.RecoveryCodes);

    /// <summary>
    /// Whether it stands at Login's "Use a recovery code" (Story 6.8b): chosen at Login, and no code used yet, so no User is held.
    /// </summary>
    public bool RecoveryLoginPending =>
        CompletedSteps.Count == 1 && HasPassed(SignInSteps.RecoveryLogin) && EnrollingUserId is null && MfaUserId is null;

    /// <summary>Whether its sliding life has run out at <paramref name="now"/>.</summary>
    public bool IsExpiredAt(DateTimeOffset now) => ExpiresAt <= now;
}

/// <summary>
/// What recording Login's email moved a transaction on to (Story 4.2): its new step version and expiry, and the
/// Session the credential step's authentication issued, if it authenticated the User. With none, no credential
/// step is available for the transaction.
/// </summary>
public sealed record IdentifiedSignIn(int StepVersion, DateTimeOffset ExpiresAt, StartedSession? Session);

/// <summary>Sign-in (AD-8, AD-12). Authentication owns <c>signin_transaction</c>.</summary>
public interface IAuthentication
{
    /// <summary>
    /// Writes a <c>signin_transaction</c> row bound to a new browser value, the context's
    /// Tenant and the Application, and one <c>authentication.signin_transaction.started</c>
    /// audit event, both in the caller's context. It expires after the §5.2 sliding lifetime.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">
    /// The Application ID is empty, a parameter is null or holds a NUL character, or the
    /// parameters exceed 16 KiB as JSON. Nothing is written.
    /// </exception>
    [StateChanging]
    Task<StartedSignIn> BeginAsync(CommandContext context, SignInRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// The transaction bound to <paramref name="binding"/>, the <c>__Host-gk_txn</c> value, in the context's
    /// Tenant, looked up only by the value's SHA-256 under row-level security (Story 4.2): live, expired or
    /// completed. Null when none is, a malformed value included. The row stays locked until the caller's
    /// transaction ends, so two requests can't move one transaction on at once. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<SignInTransaction?> FindAsync(CommandContext context, Secret<string> binding, CancellationToken cancellationToken);

    /// <summary>
    /// Starts a new transaction in place of an expired one (Story 4.2): the same Application, parameters and
    /// identifier, a new binding and a full sliding life, with its <c>authentication.signin_transaction.started</c>
    /// event. The expired row's binding is replaced by one no cookie holds, in the same context, so its old cookie is
    /// refused from then on; the row itself is left for Story 4.3's purge.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<StartedSignIn> RestartAsync(CommandContext context, SignInTransaction expired, CancellationToken cancellationToken);

    /// <summary>
    /// Slides an uncompleted transaction's life to the §5.2 sliding lifetime from now, with one
    /// <c>authentication.signin_transaction.extended</c> event (Story 4.2). Its new expiry.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or no uncompleted transaction has that ID. Nothing is written.</exception>
    [StateChanging]
    Task<DateTimeOffset> ExtendAsync(CommandContext context, Guid transactionId, CancellationToken cancellationToken);

    /// <summary>
    /// Records Login's email in a transaction at Login (Story 4.2): the trimmed email in <c>identifier</c>,
    /// <see cref="SignInSteps.Identifier"/> appended, the step version incremented and the life slid, with
    /// <c>authentication.signin_transaction.extended</c> and <c>authentication.signin_transaction.identified</c>.
    /// Then it asks the credential step for the next step, which never depends on whether an account exists.
    /// When the credential step authenticates the User, it issues a Session through Sessions, rotating the
    /// live one <paramref name="presentedSession"/> names for the same User, and records
    /// <see cref="SignInSteps.Authenticated"/> and the Session.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at Login. Nothing is kept.</exception>
    /// <exception cref="ArgumentException">The email isn't a valid address of at most 254 characters (<c>AuthenticationContract.TryNormalizeEmail</c>). Nothing is written.</exception>
    [StateChanging]
    Task<IdentifiedSignIn> IdentifyAsync(
        CommandContext context,
        SignInTransaction transaction,
        string email,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken);

    /// <summary>
    /// Completes an authenticated transaction of <paramref name="applicationId"/> (Story 4.2): <c>completed_at</c>
    /// is set, with one <c>authentication.signin_transaction.completed</c> event, and it is never used again.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The context has no Tenant, or no uncompleted, authenticated transaction of that Application has that ID. Nothing is written.
    /// </exception>
    [StateChanging]
    Task CompleteAsync(CommandContext context, Guid transactionId, Guid applicationId, CancellationToken cancellationToken);

    /// <summary>
    /// Writes one <c>authentication.signin_transaction.refused</c> event, anonymous and with no target (Story 4.2):
    /// the one effect a refused Hosted Login request keeps, written in a fresh context once the request's own
    /// work is undone.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task RefuseAsync(CommandContext context, CancellationToken cancellationToken);
}

/// <summary>
/// Authentication's credential-step port (Story 4.2): the step after Login's email. A credential step that
/// authenticates the User returns who and how; null means it authenticated no one, and the sign-in
/// goes on to the Password step (Story 4.9) while the database Connection is enabled. The release build's default always
/// returns null; only the tests plug in one that authenticates. The step after Continue never depends on whether an
/// account exists.
/// </summary>
public interface ICredentialStep
{
    /// <summary>The authentication <paramref name="transaction"/>'s recorded identifier leads to, or null.</summary>
    ValueTask<CredentialAuthentication?> AfterIdentifierAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);
}

/// <summary>A credential step's completed authentication: the User, the methods used and when.</summary>
public sealed record CredentialAuthentication(Guid UserId, IReadOnlyList<string> Amr, DateTimeOffset AuthTime);
