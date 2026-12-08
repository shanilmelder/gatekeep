using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.WebAuthn;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>How a security key's registration at "Use your security key" ended (Story 6.6).</summary>
public enum SecurityKeyEnrolmentStatus
{
    /// <summary>
    /// The key was stored as a security key and the enrolment completed: the Session started, the other access ended, the notice
    /// queued and, for a first enrolment, Recovery Codes issued.
    /// </summary>
    Enrolled,

    /// <summary>
    /// The key is already set up: the authenticator returned a credential the registration excluded, or the Tenant already
    /// holds its credential ID. The challenge is consumed; nothing else is written and the step stands.
    /// </summary>
    AlreadyRegistered,

    /// <summary>
    /// Refused: no live challenge, an expired one, an unreadable response, or any other ceremony refusal. The challenge is
    /// consumed; nothing else is written and the step stands.
    /// </summary>
    Failed,

    /// <summary>The User was blocked or deleted meanwhile: nothing stored; the caller keeps nothing and answers Blocked account.</summary>
    Blocked,

    /// <summary>
    /// The database Connection is no longer enabled for the Application: nothing stored; the caller keeps nothing and answers
    /// Generic error <c>temporarily_unavailable</c>.
    /// </summary>
    Unavailable,

    /// <summary>
    /// The Tenant no longer allows security keys: nothing verified or stored, and the transaction went back to the Factor choice,
    /// its challenge dropped (<see cref="IEnrolment.WithdrawDisallowedAsync"/>). The caller answers the choice.
    /// </summary>
    Disallowed,
}

/// <summary>
/// A security key registration's result (Story 6.6): its status, the transaction's step version and expiry after it, whether
/// the enrolment issued the User's first Recovery Codes, and the Session it started, whose cookie the caller sets.
/// </summary>
public sealed record SecurityKeyEnrolmentResult(
    SecurityKeyEnrolmentStatus Status,
    int StepVersion,
    DateTimeOffset ExpiresAt,
    bool RecoveryCodesOffered = false,
    Gatekeep.Modules.Sessions.Contracts.StartedSession? Session = null);

/// <summary>
/// A WebAuthn security key as a first Factor at sign-in (Story 6.6, FR-26, AD-24), for a transaction at "Use your security key"
/// (<see cref="SignInTransaction.EnrolmentSecurityKeyPending"/>), each call one command in the caller's Tenant context. The
/// registration is a second factor's: a cross-platform authenticator, no resident key and user verification discouraged, so user
/// presence is what it proves. The Relying Party is always the caller's, from the resolved Tenant. A challenge is 32 random bytes,
/// stored only as its SHA-256 in the Passkey offer's columns, for 5 minutes; a new one replaces it, and a finish that answers
/// the step (enrolled, already registered or failed) consumes it. On Blocked, Unavailable or a key custody failure the caller
/// commits nothing, so the clearing rolls back with the rest. The credential is stored as a security key because the User chose one, never from its flags, and a
/// security key never signs in on its own.
/// </summary>
public interface ISecurityKeyEnrolment
{
    /// <summary>
    /// The creation options for the User the transaction holds: a security key's selection, the User's existing credentials
    /// excluded, and a fresh challenge stored in place of any earlier one. Null, writing nothing, when the User no longer exists.
    /// It doesn't ask whether the Tenant still allows security keys: the caller runs <see cref="IEnrolment.WithdrawDisallowedAsync"/>
    /// first, as Hosted Login's handler does, and calls this only when that returned null.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the step. Nothing is written.</exception>
    [StateChanging]
    Task<WebAuthnCreationOptions?> BeginAsync(
        CommandContext context, SignInTransaction transaction, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken);

    /// <summary>
    /// Asks the Tenant again whether it allows security keys (else <see cref="SecurityKeyEnrolmentStatus.Disallowed"/>), clears the
    /// stored challenge, then verifies <paramref name="attestation"/> against it. Verified, in the caller's one command: the
    /// credential stored as a security key with <c>identity.security_key.added</c>, and the enrolment completed as an authenticator
    /// app's is: the User's hold and the database Connection checked, the Session started (<c>amr</c> <c>["pwd","mfa"]</c>) with
    /// <see cref="AuthenticationEvents.SignInSucceeded"/>, every other Session and Token Family of the User revoked for a
    /// credential change, the security notice queued, and a first enrolment's Recovery Codes issued; the transaction records
    /// <see cref="SignInSteps.Authenticated"/> with the Session in place of its enrolling User. A null <paramref name="attestation"/>
    /// is a response the caller couldn't read: refused, its challenge consumed all the same. The challenge's clearing is part of
    /// the caller's command, so it is kept only when the caller commits: on Blocked, Unavailable or a key custody failure it isn't.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the step. Nothing is written.</exception>
    /// <exception cref="Gatekeep.Kernel.Secrets.KeyCustodyException">The first Recovery Codes couldn't be issued. Nothing is kept.</exception>
    [StateChanging]
    Task<SecurityKeyEnrolmentResult> FinishAsync(
        CommandContext context,
        SignInTransaction transaction,
        WebAuthnRelyingParty relyingParty,
        WebAuthnAttestation? attestation,
        CancellationToken cancellationToken);
}
