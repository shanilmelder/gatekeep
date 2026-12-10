using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.WebAuthn;

namespace Gatekeep.Modules.Identity.Contracts;

/// <summary>
/// What a Passkey registration needs of a live User (Story 6.1): its ID, its opaque WebAuthn user handle (16 bytes of a random (v4) UUID, 122 random bits,
/// never an internal ID), its email, which an authenticator shows as the account's name, or null with none, and its
/// existing WebAuthn credentials with the transports each reported, which the registration excludes.
/// </summary>
public sealed record PasskeyAccount(Guid UserId, byte[] Handle, string? Email, IReadOnlyList<WebAuthnCredentialDescriptor> Credentials);

/// <summary>
/// A stored Passkey as a sign-in's assertion needs it (Story 6.3), its row and its live User's locked: the row's ID, the User's
/// ID, the COSE public key, the last signature counter, the BE flag it was registered with, and the User's opaque WebAuthn
/// user handle, which the assertion's must equal. Only public material.
/// </summary>
public sealed record PasskeySignInCredential(Guid CredentialRow, Guid UserId, byte[] PublicKey, uint SignCount, bool BackupEligible, byte[] UserHandle);

/// <summary>
/// The second-factor methods a User holds that the Tenant allows (Story 6.7b): a Passkey always, a security key only while the
/// Tenant allows them, and an authenticator app only while it allows TOTP. Under an MFA policy of Always, the challenge asks for
/// the strongest first, in the order Passkey, security key, authenticator app.
/// </summary>
public sealed record HeldMethods(bool Passkey, bool SecurityKey, bool Totp)
{
    /// <summary>Whether any is held.</summary>
    public bool Any => Passkey || SecurityKey || Totp;
}

/// <summary>How storing a verified Passkey, or (Story 6.6) security key, ended (Story 6.1).</summary>
public enum PasskeyAddStatus
{
    /// <summary>Stored, with <see cref="IdentityEvents.PasskeyCreated"/>, or a security key's <see cref="IdentityEvents.SecurityKeyAdded"/>.</summary>
    Added,

    /// <summary>The Tenant already holds a credential with that ID: nothing was written.</summary>
    Duplicate,

    /// <summary>No live User has that ID in the context's Tenant: nothing was written.</summary>
    Missing,
}

/// <summary>
/// A User's WebAuthn credentials (Story 6.1, AD-24). Identity owns <c>webauthn_credential</c>; only public material is
/// stored: a credential's ID, COSE public key, signature counter, AAGUID, transports and backup flags.
/// </summary>
public interface IPasskeys
{
    /// <summary>
    /// The live User <paramref name="userId"/> of the context's Tenant as a registration needs it, or null for an unknown,
    /// another Tenant's or a deleted User. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<PasskeyAccount?> FindAccountAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Whether the User <paramref name="userId"/> of the context's Tenant holds a Passkey or a Factor the Tenant still allows
    /// (Story 6.5a): a Passkey always, as it satisfies Always on its own; from Story 6.6 a security key only while
    /// <paramref name="securityKeyAllowed"/>, and (Story 6.5b) an authenticator app (<c>totp_factor</c>) only while
    /// <paramref name="totpAllowed"/>. Under an MFA policy of Always a User who holds none enrols one before any Session, so a User
    /// whose only Factor the Tenant disallowed enrols a replacement. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<bool> HoldsPasskeyOrFactorAsync(
        CommandContext context, Guid userId, bool totpAllowed, bool securityKeyAllowed, CancellationToken cancellationToken);

    /// <summary>
    /// The methods the User <paramref name="userId"/> of the context's Tenant holds and the Tenant allows (Story 6.7b): a Passkey
    /// always, a security key only while <paramref name="securityKeyAllowed"/>, an authenticator app (<c>totp_factor</c>) only
    /// while <paramref name="totpAllowed"/>; none for an unknown, another Tenant's or a deleted User's credentials. The same
    /// counting as <see cref="HoldsPasskeyOrFactorAsync"/>. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<HeldMethods> MethodsAsync(
        CommandContext context, Guid userId, bool totpAllowed, bool securityKeyAllowed, CancellationToken cancellationToken);

    /// <summary>
    /// The User with <paramref name="email"/>, compared case-insensitively as password sign-in finds an account, when that User
    /// is Passkey-only (Story 6.8b, FR-27): live, not blocked, with no active password credential, and holding at least one
    /// Passkey (<c>kind</c> <c>passkey</c>); null otherwise: an unknown address, another Tenant's, a deleted or blocked User,
    /// one with a password, or one with no Passkey, alike. One statement whatever the answer. It reads every live User with
    /// that address <c>FOR SHARE</c>, whatever their credentials, holding the row until the caller's transaction ends as
    /// <see cref="IIdentity.HoldForSessionAsync"/> does, so a Block or a Delete under way makes any existing account wait alike
    /// and is then read as it ended. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<Guid?> HoldPasskeyOnlyUserAsync(CommandContext context, string email, CancellationToken cancellationToken);

    /// <summary>
    /// Deletes every WebAuthn credential of the User <paramref name="userId"/> in the context's Tenant, Passkeys and security
    /// keys alike, except the one whose credential ID is <paramref name="keptCredentialId"/> (Story 6.8b, FR-48: a Recovery Code
    /// from Login ends in a new Passkey, and the lost device stops working). Each removal writes its event, the User as Actor and
    /// target, with no detail: <see cref="IdentityEvents.PasskeyRemoved"/> for a Passkey, <see cref="IdentityEvents.SecurityKeyRemoved"/>
    /// for a security key. How many it removed.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<int> RemoveAllExceptAsync(CommandContext context, Guid userId, byte[] keptCredentialId, CancellationToken cancellationToken);

    /// <summary>
    /// The live User <paramref name="userId"/>'s credentials of <paramref name="kind"/> in the context's Tenant, with the
    /// transports each reported, oldest first (Story 6.7b): the only ones a second factor's assertion lists. Empty for an
    /// unknown, another Tenant's or a deleted User. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    /// <exception cref="ArgumentException">The kind isn't one.</exception>
    Task<IReadOnlyList<WebAuthnCredentialDescriptor>> CredentialsAsync(
        CommandContext context, Guid userId, WebAuthnCredentialUse kind, CancellationToken cancellationToken);

    /// <summary>
    /// The credential whose ID is <paramref name="credentialId"/>, for a second factor's assertion (Story 6.7b): only when it is
    /// the live User <paramref name="userId"/>'s own and of <paramref name="kind"/>. The User's row, then the credential's, are
    /// locked <c>FOR UPDATE</c>, in the order <see cref="LockForSignInAsync"/> takes them, until the caller's transaction ends.
    /// Null for an ID that is empty or over 1,023 bytes, another User's or another Tenant's credential, one of the other kind,
    /// or a deleted User. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    /// <exception cref="ArgumentException">The kind isn't one.</exception>
    Task<PasskeySignInCredential?> LockForSecondFactorAsync(
        CommandContext context, Guid userId, byte[] credentialId, WebAuthnCredentialUse kind, CancellationToken cancellationToken);

    /// <summary>
    /// Stores <paramref name="credential"/>, which the caller verified, as a credential of <paramref name="kind"/> of the live
    /// User <paramref name="userId"/>, and writes its event, the User as Actor and target, with no detail: for a Passkey
    /// <see cref="IdentityEvents.PasskeyCreated"/>, for a security key (Story 6.6, <c>kind</c> <c>security_key</c>)
    /// <see cref="IdentityEvents.SecurityKeyAdded"/>. The kind is the path the User chose, never read from the credential's
    /// flags. Only known transports are kept, and a backed-up flag without backup eligibility is stored as not backed up. A
    /// credential ID the Tenant already holds is <see cref="PasskeyAddStatus.Duplicate"/>, and an unknown or deleted User
    /// <see cref="PasskeyAddStatus.Missing"/>, each writing nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">The credential's ID or public key is empty or longer than the table allows, or the kind isn't one. Nothing is written.</exception>
    [StateChanging]
    Task<PasskeyAddStatus> AddAsync(
        CommandContext context, Guid userId, WebAuthnRegisteredCredential credential, WebAuthnCredentialUse kind, CancellationToken cancellationToken);

    /// <summary>
    /// The Passkey whose credential ID is <paramref name="credentialId"/> in the context's Tenant, for a sign-in (Story 6.3):
    /// found by <c>(tenant_id, credential_id)</c> under row-level security, then its live User's row and its own locked
    /// <c>FOR UPDATE</c>, in that order, until the caller's transaction ends, so assertions with one credential run one at a
    /// time. Null, locking nothing it returns, for an ID that is empty or over 1,023 bytes, one no credential of the Tenant has
    /// (another Tenant's included), or one whose User is deleted. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<PasskeySignInCredential?> LockForSignInAsync(CommandContext context, byte[] credentialId, CancellationToken cancellationToken);

    /// <summary>
    /// Advances a verified assertion's Passkey (Story 6.3): its signature counter to <paramref name="signCount"/> by
    /// compare-and-set on <paramref name="storedSignCount"/>, the value the assertion was verified against, and its
    /// <c>last_used_at</c> to now. An operational write, exempt from audit; the BS flag isn't updated. Whether the row matched:
    /// false when the counter moved meanwhile, writing nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<bool> AdvanceSignCountAsync(
        CommandContext context, Guid credentialRow, uint storedSignCount, uint signCount, CancellationToken cancellationToken);
}
