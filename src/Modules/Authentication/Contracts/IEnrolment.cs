using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>The methods a User can enrol at sign-in's "Secure your account" (Story 6.5a), as Hosted Login names them.</summary>
public static class EnrolmentMethods
{
    /// <summary>A Passkey, through Story 6.1's offer, made mandatory. Always listed.</summary>
    public const string Passkey = "passkey";

    /// <summary>An authenticator app (Story 6.5b): listed when the Tenant allows TOTP.</summary>
    public const string Totp = "totp";

    /// <summary>A roaming WebAuthn security key (Story 6.6): listed when the Tenant allows it.</summary>
    public const string SecurityKey = "security_key";

    /// <summary>
    /// The methods a User can enrol here, in the order "Secure your account" lists them (EXPERIENCE.md's rows): <see cref="Passkey"/>
    /// always, then (Story 6.6) <see cref="SecurityKey"/> when the Tenant allows it, then (Story 6.5b) <see cref="Totp"/> when the
    /// Tenant allows it.
    /// </summary>
    public static IReadOnlyList<string> Available(bool totpAllowed, bool securityKeyAllowed)
    {
        List<string> methods = [Passkey];
        if (securityKeyAllowed)
        {
            methods.Add(SecurityKey);
        }

        if (totpAllowed)
        {
            methods.Add(Totp);
        }

        return methods.AsReadOnly();
    }
}

/// <summary>How an authenticator app's confirming code ended (Story 6.5b).</summary>
public enum TotpEnrolmentStatus
{
    /// <summary>
    /// The factor was stored and the enrolment completed: the Session started, the other access ended, the notice queued and,
    /// for a first enrolment, Recovery Codes issued.
    /// </summary>
    Enrolled,

    /// <summary>The code didn't match the seed, or wasn't a code: nothing was written and the seed stands.</summary>
    Incorrect,

    /// <summary>The User was blocked or deleted meanwhile: nothing stored; the caller keeps nothing and answers Blocked account.</summary>
    Blocked,

    /// <summary>
    /// The database Connection is no longer enabled for the Application: nothing stored; the caller keeps nothing and answers
    /// Generic error <c>temporarily_unavailable</c>.
    /// </summary>
    Unavailable,

    /// <summary>
    /// The Tenant no longer allows TOTP: nothing stored, and the transaction went back to the Factor choice, its seed dropped
    /// (<see cref="IEnrolment.WithdrawDisallowedAsync"/>). The caller answers the choice, as a disallowed method's choice is answered.
    /// </summary>
    Disallowed,

    /// <summary>
    /// The User gained an authenticator app in another transaction meanwhile: nothing stored. This transaction can't complete,
    /// so the caller keeps nothing and refuses it, as <c>invalid_transaction</c>, for the User to start over.
    /// </summary>
    Superseded,
}

/// <summary>
/// An authenticator app's confirming code's result (Story 6.5b): its status, the transaction's step version and expiry after
/// it, whether the enrolment issued the User's first Recovery Codes, and the Session it started, whose cookie the caller sets.
/// <see cref="Counted"/> is false for input that wasn't a code, which counts under no limit.
/// </summary>
public sealed record TotpEnrolmentResult(
    TotpEnrolmentStatus Status,
    int StepVersion,
    DateTimeOffset ExpiresAt,
    bool RecoveryCodesOffered = false,
    Gatekeep.Modules.Sessions.Contracts.StartedSession? Session = null,
    bool Counted = true);

/// <summary>
/// What "Scan with your app" shows (Story 6.5b): the seed as its setup key, RFC 4648 Base32, uppercase and unpadded, and the
/// account an authenticator app names it by, the User's email, or null with none. The key reaches only the reveal response.
/// </summary>
public sealed record TotpSetup(Secret<string> SetupKey, string? Account);

/// <summary>
/// How an enrolment's email code check ended (Story 6.5a). <see cref="Counted"/> is false for input that wasn't a code, which
/// spent no attempt and counts under no limit.
/// </summary>
public sealed record EnrolmentCodeResult(EmailCodeStatus Status, int AttemptsLeft, int StepVersion, DateTimeOffset ExpiresAt, bool Counted = true);

/// <summary>
/// The steps of a first-Factor enrolment at sign-in (Story 6.5a, FR-25, AD-29), each call one command in the caller's Tenant
/// context, on a transaction that holds its User in place of a Session (<see cref="SignInTransaction.EnrollingUserId"/>): the
/// email code check after a password, then the method choice. The enrolment itself is the chosen method's (the Passkey offer
/// with no "Not now", from Story 6.5b an authenticator app, or from Story 6.6 a security key, <see cref="ISecurityKeyEnrolment"/>),
/// which starts the Session.
/// </summary>
public interface IEnrolment
{
    /// <summary>
    /// Checks <paramref name="code"/> for a transaction at "Confirm it's your email" (<see cref="SignInTransaction.EnrolmentCodePending"/>).
    /// Right, the code is spent and the transaction records <see cref="SignInSteps.EnrolmentChoice"/>; otherwise the transaction
    /// is unchanged and only the code's attempt (and, spending it, <see cref="AuthenticationEvents.EmailCodeFailed"/>) is written.
    /// The caller commits whatever the status.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the code check. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer. Nothing is kept.</exception>
    [StateChanging]
    Task<EnrolmentCodeResult> VerifyCodeAsync(CommandContext context, SignInTransaction transaction, Secret<string> code, CancellationToken cancellationToken);

    /// <summary>
    /// "Send a new code": a new code for the transaction's User, which spends the earlier one and keeps its attempts, sent by the
    /// email job with <see cref="AuthenticationEvents.EmailCodeSent"/>. The email's per-recipient limit applies when it is sent.
    /// False, writing nothing, when the User's attempts are used up: no code is issued, sent or logged.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the code check. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer. Nothing is kept.</exception>
    [StateChanging]
    Task<bool> ResendCodeAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);

    /// <summary>
    /// The methods the context Tenant's Users can enrol at "Secure your account" (Story 6.5b): <see cref="EnrolmentMethods.Available"/>
    /// for whether the Tenant allows TOTP and (Story 6.6) security keys, read now. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<string>> MethodsAsync(CommandContext context, CancellationToken cancellationToken);

    /// <summary>
    /// Chooses <paramref name="method"/> at "Secure your account" (<see cref="SignInTransaction.EnrolmentChoicePending"/>): for
    /// <see cref="EnrolmentMethods.Passkey"/> the transaction records <see cref="SignInSteps.PasskeyOffered"/>, so it stands at a
    /// required Passkey offer. From Story 6.5b, for <see cref="EnrolmentMethods.Totp"/> it records
    /// <see cref="SignInSteps.EnrolmentTotp"/> and holds a new seed as ciphertext under the Tenant's <c>totp</c> key. From Story
    /// 6.6, for <see cref="EnrolmentMethods.SecurityKey"/> it records <see cref="SignInSteps.EnrolmentSecurityKey"/>. Null, writing
    /// nothing, for a method not in <see cref="MethodsAsync"/>'s list.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the choice. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">The seed couldn't be encrypted. Nothing is written.</exception>
    [StateChanging]
    Task<MovedSignIn?> ChooseAsync(CommandContext context, SignInTransaction transaction, string method, CancellationToken cancellationToken);

    /// <summary>
    /// "Scan with your app"'s setup (Story 6.5b), for a transaction at it (<see cref="SignInTransaction.EnrolmentTotpPending"/>):
    /// the held seed, decrypted now, as its setup key, and the account name. The same seed every time until the screen closes.
    /// Null when the User is gone. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the step.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer.</exception>
    Task<TotpSetup?> RevealTotpAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);

    /// <summary>
    /// For a transaction at a chosen method's enrolment, "Scan with your app" (Story 6.5b) or "Use your security key" (Story 6.6),
    /// whether the Tenant still allows that method. Allowed, it writes nothing and returns null. Disallowed since the choice, the
    /// transaction goes back to the Factor choice, with the step's held seed or pending challenge dropped, and the moved step is
    /// returned for the caller to answer the choice; nothing is ever stored as a factor.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at either step.</exception>
    [StateChanging]
    Task<MovedSignIn?> WithdrawDisallowedAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);

    /// <summary>
    /// "Verify &amp; continue" at "Scan with your app" (Story 6.5b): <paramref name="code"/>, whitespace removed, checked against
    /// the held seed for the current RFC 6238 step or one either side. Right, in the caller's one command: the factor stored
    /// (the same ciphertext, its last used step the matched one) with <c>identity.totp_factor.added</c>, the seed cleared from the
    /// transaction, and the enrolment completed as a Passkey's is: the User's hold and the database Connection checked, the
    /// Session started (<c>amr</c> <c>["pwd","mfa"]</c>) with <see cref="AuthenticationEvents.SignInSucceeded"/>, every other
    /// Session and Token Family of the User revoked for a credential change, the security notice queued, and a first
    /// enrolment's Recovery Codes issued; the transaction records <see cref="SignInSteps.Authenticated"/> with the Session in
    /// place of its enrolling User. Wrong, or not six digits, nothing is written and the seed stands.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the step. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer. Nothing is kept.</exception>
    /// <remarks>
    /// The Tenant is asked again whether it allows TOTP first: once it doesn't, nothing is checked or stored, and the transaction
    /// goes back to the Factor choice (<see cref="TotpEnrolmentStatus.Disallowed"/>).
    /// </remarks>
    [StateChanging]
    Task<TotpEnrolmentResult> ConfirmTotpAsync(CommandContext context, SignInTransaction transaction, Secret<string> code, CancellationToken cancellationToken);
}
