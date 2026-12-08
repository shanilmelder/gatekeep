using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>How a second factor at sign-in's MFA challenge ended (Story 6.7a; from Story 6.7b a security key or Passkey too).</summary>
public enum MfaChallengeStatus
{
    /// <summary>
    /// The code was right and unused, or (Story 6.7b) the User's own key or Passkey asserted, or (Story 6.8a) one of the User's
    /// Recovery Codes was used: the factor's last used step, the credential's counter or the code's use recorded, the Session
    /// started or the presented one rotated (<c>amr</c> <c>["pwd","mfa"]</c>), <c>authentication.signin.succeeded</c> written and
    /// the transaction authenticated.
    /// </summary>
    Authenticated,

    /// <summary>
    /// The code was wrong or already used, alike, or wasn't a code; or (Story 6.7b) the assertion was refused. For a six-digit
    /// code or a refused assertion, <c>authentication.mfa.failed</c> was written and the caller counts it
    /// (<see cref="MfaChallengeResult.Counted"/>); otherwise (not a code, no assertion, no live challenge) nothing was written.
    /// </summary>
    Incorrect,

    /// <summary>
    /// The challenge is retired: this was its <see cref="MfaChallenge.MaxFailures"/>th failure, across every method (written and
    /// counted as <see cref="Incorrect"/> is), or an earlier one was and nothing was checked, written or counted. Nothing completes
    /// this transaction any more; the User starts signing in again.
    /// </summary>
    Exhausted,

    /// <summary>The User was blocked or deleted meanwhile: the caller keeps nothing and answers Blocked account.</summary>
    Blocked,

    /// <summary>
    /// The database Connection is no longer enabled for the Application: the caller keeps nothing and answers Generic error
    /// <c>temporarily_unavailable</c>.
    /// </summary>
    Unavailable,

    /// <summary>
    /// (Story 6.7b) The step's method is no longer one the User holds and the Tenant allows: nothing was checked, counted or
    /// logged, and the transaction moved to <see cref="SignInSteps.MfaChoice"/>, which the caller keeps and answers.
    /// </summary>
    Withdrawn,

    /// <summary>
    /// (Story 6.7b) The User holds no method the Tenant allows any more: nothing was checked or written, and the caller refuses
    /// the transaction, so the User signs in again.
    /// </summary>
    NoMethods,

    /// <summary>
    /// (Story 6.7b) The transaction no longer stands at the step (another request moved it): the caller keeps nothing and answers
    /// the step it stands at now.
    /// </summary>
    NotAtStep,
}

/// <summary>The MFA challenge's fixed limits (Story 6.7a).</summary>
public static class MfaChallenge
{
    /// <summary>
    /// The failures one transaction's challenge takes, across its methods (Story 6.7b: switching doesn't reset them): the fifth
    /// retires it, as the fifth wrong email code spends that code, so a guesser must sign in with the password again for each
    /// five guesses. Input that isn't six digits, and an assertion with no live challenge, isn't counted.
    /// </summary>
    public const int MaxFailures = 5;
}

/// <summary>
/// The methods the MFA challenge asks for (Story 6.7b), as Hosted Login names them (the enrolment's names), and their steps.
/// </summary>
public static class MfaMethods
{
    /// <summary>A Passkey, user-verified: always allowed.</summary>
    public const string Passkey = EnrolmentMethods.Passkey;

    /// <summary>A security key: while the Tenant allows them.</summary>
    public const string SecurityKey = EnrolmentMethods.SecurityKey;

    /// <summary>An authenticator app: while the Tenant allows TOTP.</summary>
    public const string Totp = EnrolmentMethods.Totp;

    /// <summary>
    /// A Recovery Code (Story 6.8a): while the User holds a confirmed, unused one alongside at least one Factor the Tenant allows.
    /// A recovery method, not a Factor: listed last, never the first challenge, and never offered alone.
    /// </summary>
    public const string RecoveryCode = "recovery_code";

    /// <summary>
    /// The methods held, strongest first, the order the challenge asks for them and the picker lists them: Passkey, security key,
    /// authenticator app, and (Story 6.8a) a Recovery Code last.
    /// </summary>
    public static IReadOnlyList<string> Ordered(bool passkey, bool securityKey, bool totp, bool recoveryCode = false)
    {
        List<string> methods = [];
        if (passkey)
        {
            methods.Add(Passkey);
        }

        if (securityKey)
        {
            methods.Add(SecurityKey);
        }

        if (totp)
        {
            methods.Add(Totp);
        }

        if (recoveryCode)
        {
            methods.Add(RecoveryCode);
        }

        return methods.AsReadOnly();
    }

    /// <summary>The step a method's challenge stands at, or null for a name that isn't a method.</summary>
    public static string? StepOf(string? method) => method switch
    {
        Passkey => SignInSteps.MfaPasskey,
        SecurityKey => SignInSteps.MfaSecurityKey,
        Totp => SignInSteps.MfaTotp,
        RecoveryCode => SignInSteps.MfaRecoveryCode,
        _ => null,
    };
}

/// <summary>How "Try another method" or a choice at "Choose another method" ended (Story 6.7b).</summary>
public enum MfaChoiceStatus
{
    /// <summary>The transaction moved to the picker or to the chosen method's step.</summary>
    Moved,

    /// <summary>The User doesn't hold the method, or the Tenant doesn't allow it: nothing was written.</summary>
    Unavailable,

    /// <summary>The challenge is retired (<see cref="MfaChallenge.MaxFailures"/> failures): nothing was written; the caller answers the step with the exhausted error.</summary>
    Exhausted,

    /// <summary>The User holds no method the Tenant allows any more: nothing was written, and the caller refuses the transaction.</summary>
    NoMethods,

    /// <summary>The transaction no longer stands at an MFA step: nothing was written; the caller answers the step it stands at now.</summary>
    NotAtStep,
}

/// <summary>
/// A choice's result (Story 6.7b): its status, and the transaction's step version and expiry after it. A choice never extends
/// the expiry.
/// </summary>
public sealed record MfaChoiceResult(MfaChoiceStatus Status, int StepVersion, DateTimeOffset ExpiresAt);

/// <summary>How "Use security key" or "Use passkey" ended (Story 6.7b).</summary>
public enum MfaOptionsStatus
{
    /// <summary>A fresh challenge was stored and the request options are returned.</summary>
    Issued,

    /// <summary>The challenge is retired: nothing was written; the caller answers the step with the exhausted error.</summary>
    Exhausted,

    /// <summary>
    /// The step's method is no longer one the User holds and the Tenant allows: the transaction moved to
    /// <see cref="SignInSteps.MfaChoice"/>, which the caller keeps and answers.
    /// </summary>
    Withdrawn,

    /// <summary>The User holds no method the Tenant allows any more: nothing was written, and the caller refuses the transaction.</summary>
    NoMethods,

    /// <summary>The transaction no longer stands at the step: nothing was written; the caller answers the step it stands at now.</summary>
    NotAtStep,
}

/// <summary>A WebAuthn challenge's options result (Story 6.7b): its status, and the request options when <see cref="MfaOptionsStatus.Issued"/>.</summary>
public sealed record MfaOptionsResult(MfaOptionsStatus Status, WebAuthnRequestOptions? Options = null);

/// <summary>
/// A challenge code's result (Story 6.7a): its status, the transaction's step version and expiry after it, and the Session it
/// started or rotated, whose cookie the caller sets. <see cref="Counted"/> is false for input that wasn't a code, which counts
/// under no limit.
/// </summary>
public sealed record MfaChallengeResult(
    MfaChallengeStatus Status, int StepVersion, DateTimeOffset ExpiresAt, StartedSession? Session = null, bool Counted = true);

/// <summary>
/// Sign-in's second-factor challenge (Story 6.7a, FR-25, AD-29), each call one command in the caller's Tenant context, on a
/// transaction that holds its User in place of a Session (<see cref="SignInTransaction.MfaUserId"/>) after the first factor under
/// an MFA policy of Always. The authenticator app's code (Story 6.7a); from Story 6.7b, the method picker and the security key
/// and Passkey challenges, each a second factor's assertion limited to the held User's own credentials of that kind.
/// </summary>
public interface IMfaChallenge
{
    /// <summary>
    /// Whether the context Tenant's MFA policy would send <paramref name="userId"/> to this challenge after a first factor: the
    /// policy is Always and (Story 6.7b) the User holds a method the Tenant allows: a Passkey always, a security key or an
    /// authenticator app while allowed. The same question sign-in and sign-up ask, so Session reuse refuses a Session without
    /// <c>mfa</c> only for a User who would be challenged. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<bool> ChallengesAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// The methods the held User of <paramref name="transaction"/> may pass the challenge with (Story 6.7b): those they hold and
    /// the Tenant allows, strongest first (<see cref="MfaMethods.Ordered"/>). Empty when the transaction holds no challenge. "Try
    /// another method" shows only with two or more. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<string>> MethodsAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);

    /// <summary>
    /// "Try another method" (<paramref name="method"/> null) or a row at "Choose another method" (Story 6.7b), from the MFA step
    /// the transaction stands at: null moves to <see cref="SignInSteps.MfaChoice"/>, and a method the User holds and the Tenant
    /// allows to its step (<see cref="MfaMethods.StepOf"/>), any pending assertion challenge dropped. Any other name is
    /// <see cref="MfaChoiceStatus.Unavailable"/>, with nothing written. The failures so far stand, and the expiry isn't extended.
    /// A retired challenge is <see cref="MfaChoiceStatus.Exhausted"/>, and a User holding no allowed method any more
    /// <see cref="MfaChoiceStatus.NoMethods"/>, each with nothing written.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at an MFA step. Nothing is written.</exception>
    [StateChanging]
    Task<MfaChoiceResult> ChooseAsync(CommandContext context, SignInTransaction transaction, string? method, CancellationToken cancellationToken);

    /// <summary>
    /// "Use security key" or "Use passkey" (Story 6.7b): a fresh 32-byte challenge, stored as its SHA-256 for
    /// 5 minutes in the Passkey offer's columns and replacing any earlier one, and the request options for a second factor's
    /// assertion at <paramref name="relyingParty"/>: <c>allowCredentials</c> the held User's credentials of the step's kind, with
    /// their transports, and user verification discouraged for a security key, required for a Passkey. A retired challenge is
    /// <see cref="MfaOptionsStatus.Exhausted"/> with nothing written. When the step's method is no longer one the User holds and
    /// the Tenant allows, the transaction moves to the picker (<see cref="MfaOptionsStatus.Withdrawn"/>), or with no method left
    /// at all nothing is written (<see cref="MfaOptionsStatus.NoMethods"/>).
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at a security key or Passkey challenge. Nothing is written.</exception>
    [StateChanging]
    Task<MfaOptionsResult> BeginWebAuthnAsync(
        CommandContext context, SignInTransaction transaction, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken);

    /// <summary>
    /// The browser's assertion at the security key or Passkey challenge (Story 6.7b), the transaction's row locked first. A
    /// retired challenge is <see cref="MfaChallengeStatus.Exhausted"/>, unchecked, with nothing written. Otherwise the stored
    /// challenge is consumed first; none, an expired one, or no readable <paramref name="assertion"/> is
    /// <see cref="MfaChallengeStatus.Incorrect"/>, uncounted. The asserted credential must be the held User's own of the step's
    /// kind, locked (the User's row, then the credential's); then the assertion is verified as a second factor's (user presence
    /// always, user verification for a Passkey, a user handle only if given and then the User's) and its counter advanced by
    /// compare-and-set. Any refusal there (another User's credential, the other kind, a failed ceremony) writes
    /// <see cref="AuthenticationEvents.MfaFailed"/> and is counted, the <see cref="MfaChallenge.MaxFailures"/>th
    /// <see cref="MfaChallengeStatus.Exhausted"/>. Verified, it completes as <see cref="VerifyTotpAsync"/>'s right code does.
    /// Before anything is checked, a step whose method is no longer held and allowed is <see cref="MfaChallengeStatus.Withdrawn"/>
    /// or <see cref="MfaChallengeStatus.NoMethods"/>, uncounted, and a transaction no longer at the step
    /// <see cref="MfaChallengeStatus.NotAtStep"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at a security key or Passkey challenge. Nothing is written.</exception>
    [StateChanging]
    Task<MfaChallengeResult> FinishWebAuthnAsync(
        CommandContext context,
        SignInTransaction transaction,
        WebAuthnRelyingParty relyingParty,
        WebAuthnAssertion? assertion,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken);

    /// <summary>
    /// "Verify" at "Enter your code" (<see cref="SignInTransaction.MfaStep"/> <see cref="SignInSteps.MfaTotp"/>): <paramref name="code"/>, whitespace removed,
    /// checked against the held User's authenticator app for the current RFC 6238 step or one either side, never one at or below
    /// the factor's last used step. Right, in the caller's one command: the factor's last used step recorded (an operational
    /// write), the User's hold and the database Connection checked, the Session started on the User's own Connection with
    /// <c>amr</c> <c>["pwd","mfa"]</c>, rotating the live one <paramref name="presentedSession"/> names for the same User,
    /// <see cref="AuthenticationEvents.SignInSucceeded"/> written, and the transaction records <see cref="SignInSteps.Authenticated"/>
    /// with the Session in place of its held User. No credential changed, so nothing is revoked or sent and no Recovery Code is
    /// issued. Wrong or reused, <see cref="AuthenticationEvents.MfaFailed"/> is written and the transaction counts it
    /// (<c>mfa_failures</c>), its step unchanged; the <see cref="MfaChallenge.MaxFailures"/>th is
    /// <see cref="MfaChallengeStatus.Exhausted"/>, and from then on every code is, unchecked, with nothing written. Not six
    /// digits, nothing is written or counted. The transaction's row is locked first, so concurrent codes are checked one at a time.
    /// (Story 6.7b) With the authenticator app no longer held and allowed, the code is unchecked and uncounted:
    /// <see cref="MfaChallengeStatus.Withdrawn"/> or <see cref="MfaChallengeStatus.NoMethods"/>; a transaction no longer at the
    /// step is <see cref="MfaChallengeStatus.NotAtStep"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the challenge. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">The seed couldn't be decrypted. Nothing is kept.</exception>
    [StateChanging]
    Task<MfaChallengeResult> VerifyTotpAsync(
        CommandContext context,
        SignInTransaction transaction,
        Secret<string> code,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken);

    /// <summary>
    /// "Verify" at "Use a recovery code" (Story 6.8a, <see cref="SignInTransaction.MfaStep"/> <see cref="SignInSteps.MfaRecoveryCode"/>):
    /// <paramref name="code"/>, normalized, used once in place of the second factor. The transaction's row is locked first. A
    /// retired challenge is <see cref="MfaChallengeStatus.Exhausted"/>, unchecked, with nothing written. With no confirmed, unused
    /// code left, nothing is checked or counted: <see cref="MfaChallengeStatus.Withdrawn"/> or
    /// <see cref="MfaChallengeStatus.NoMethods"/>. Input that isn't a code once normalized is <see cref="MfaChallengeStatus.Incorrect"/>
    /// with nothing written or counted. One of the held User's own confirmed, unused codes is marked used
    /// (<c>identity.recovery_code.used</c>) and completes as <see cref="VerifyTotpAsync"/>'s right code does, and then, unlike the
    /// other methods, every other Session and Token Family of the User ends for a credential change and the security notice is
    /// enqueued, in the same command; no new code is issued. A hold or Connection check refusing keeps nothing, the code unused.
    /// A wrong code, one already used, another User's or another Tenant's is refused alike: <see cref="AuthenticationEvents.MfaFailed"/>
    /// and counted, the <see cref="MfaChallenge.MaxFailures"/>th <see cref="MfaChallengeStatus.Exhausted"/>. A transaction no
    /// longer at the step is <see cref="MfaChallengeStatus.NotAtStep"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the step. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">The code's HMAC couldn't be computed. Nothing is kept.</exception>
    [StateChanging]
    Task<MfaChallengeResult> VerifyRecoveryCodeAsync(
        CommandContext context,
        SignInTransaction transaction,
        Secret<string> code,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken);
}
