using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.WebAuthn;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>How a Passkey offer's registration ended (Story 6.1).</summary>
public enum PasskeyOfferStatus
{
    /// <summary>The Passkey was stored, the User's other access ended, a security notice was enqueued and the offer resolved.</summary>
    Created,

    /// <summary>
    /// Refused: no live challenge, an expired one, a ceremony the verifier refused, a credential the Tenant already holds,
    /// or no live account. The challenge is consumed; nothing else is written and the offer stands.
    /// </summary>
    Refused,

    /// <summary>
    /// Story 6.5a: an enrolment's User was blocked or deleted before its Passkey was stored. No Session, no credential; the
    /// caller keeps nothing and answers Blocked account.
    /// </summary>
    Blocked,

    /// <summary>
    /// Story 6.5a: an enrolment's database Connection is no longer enabled for the Application. No Session, no credential; the
    /// caller keeps nothing and answers Generic error <c>temporarily_unavailable</c>.
    /// </summary>
    Unavailable,
}

/// <summary>
/// A Passkey offer's registration result (Story 6.1): its status, and the transaction's step version and expiry after it. From
/// Story 6.2, whether the created Passkey issued the User's first Recovery Codes, so the transaction stands at "Save your
/// recovery codes". From Story 6.5a, the Session an enrolment's created Passkey started, whose cookie the caller sets, or null
/// for any other offer.
/// </summary>
public sealed record PasskeyOfferResult(
    PasskeyOfferStatus Status, int StepVersion, DateTimeOffset ExpiresAt, bool RecoveryCodesOffered = false, Gatekeep.Modules.Sessions.Contracts.StartedSession? Session = null);

/// <summary>
/// Hosted Login's Passkey offer after a sign-up's verified email (Story 6.1, FR-11). The Relying Party is always the
/// caller's, from the resolved Tenant: its RP ID, name and Hosted Login origin, never a request header. A challenge is 32
/// random bytes, stored only as its SHA-256, for 5 minutes; a new one replaces it, and a finish consumes it whatever its
/// result.
/// </summary>
public interface IPasskeyOffer
{
    /// <summary>
    /// The creation options for a transaction at the offer (<see cref="SignInTransaction.PasskeyOfferPending"/>): user
    /// verification required, no attestation, a discoverable credential, the User's existing credentials excluded, and a
    /// fresh challenge stored in the transaction in place of any earlier one. Null, writing nothing, when its Session is no
    /// longer live or its User no longer exists. From Story 6.5a, an enrolment's offer registers to the User the transaction holds,
    /// with no Session.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the offer. Nothing is written.</exception>
    [StateChanging]
    Task<WebAuthnCreationOptions?> BeginAsync(
        CommandContext context, SignInTransaction transaction, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken);

    /// <summary>
    /// Verifies <paramref name="attestation"/> against the transaction's stored challenge, which it clears first. On success,
    /// in the caller's one command: the credential as a Passkey with <c>identity.passkey.created</c>, every other Session
    /// and Token Family of the User revoked for a credential change (never the transaction's own Session), a security
    /// notice enqueued, and the offer resolved. From Story 6.2, when the User holds no confirmed Recovery Code, the same command
    /// issues 8 unconfirmed ones (HMACs only), keeps the set as ciphertext on the transaction and records
    /// <see cref="SignInSteps.RecoveryCodesOffered"/>; a key custody failure throws <see cref="Gatekeep.Kernel.Secrets.KeyCustodyException"/>
    /// and the caller rolls the whole command back. On a refusal only the challenge's clearing is written. A null
    /// <paramref name="attestation"/> is a response the caller couldn't read: refused, its challenge consumed all the same.
    /// From Story 6.5a, an enrolment's offer (<see cref="SignInTransaction.PasskeyRequired"/>) also needs its User allowed a
    /// Session and the database Connection enabled, and then starts the Session (<c>amr</c> <c>["pwd","mfa"]</c>, or from Story
    /// 6.8b <c>["pop","user","mfa"]</c> after a Recovery Code from Login, where no password was proved), keeps it
    /// from the revocation, writes <see cref="AuthenticationEvents.SignInSucceeded"/> (from Story 6.8b, after a Recovery Code,
    /// <see cref="AuthenticationEvents.RecoveryLoginSucceeded"/>, with every other WebAuthn credential of the User removed, the
    /// codes left retired and a new set issued, and no second notice), records
    /// <see cref="SignInSteps.Authenticated"/> with it and clears the enrolling User; the result carries the Session. A User
    /// blocked or deleted meanwhile is <see cref="PasskeyOfferStatus.Blocked"/>, a disabled Connection
    /// <see cref="PasskeyOfferStatus.Unavailable"/>, and the caller keeps nothing for either.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the offer. Nothing is written.</exception>
    [StateChanging]
    Task<PasskeyOfferResult> FinishAsync(
        CommandContext context,
        SignInTransaction transaction,
        WebAuthnRelyingParty relyingParty,
        WebAuthnAttestation? attestation,
        CancellationToken cancellationToken);

    /// <summary>"Not now": resolves the offer, clearing any challenge, and writes nothing else: no Recovery Code is issued (Story 6.2).</summary>
    /// <exception cref="InvalidOperationException">
    /// The context has no Tenant, the transaction isn't at the offer, or (Story 6.5a) the offer is an enrolment's, which is
    /// required. Nothing is written.
    /// </exception>
    [StateChanging]
    Task<MovedSignIn> SkipAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);
}
