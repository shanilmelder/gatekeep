using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.WebAuthn;

namespace Gatekeep.Modules.Identity.Contracts;

/// <summary>
/// What a Passkey registration needs of a live User (Story 6.1): its ID, its opaque WebAuthn user handle (16 bytes of a random (v4) UUID, 122 random bits,
/// never an internal ID), its email, which an authenticator shows as the account's name, or null with none, and its
/// existing WebAuthn credentials with the transports each reported, which the registration excludes.
/// </summary>
public sealed record PasskeyAccount(Guid UserId, byte[] Handle, string? Email, IReadOnlyList<WebAuthnCredentialDescriptor> Credentials);

/// <summary>How storing a verified Passkey ended (Story 6.1).</summary>
public enum PasskeyAddStatus
{
    /// <summary>Stored, with <see cref="IdentityEvents.PasskeyCreated"/>.</summary>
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
    /// Stores <paramref name="credential"/>, which the caller verified, as a Passkey of the live User
    /// <paramref name="userId"/>, and writes <see cref="IdentityEvents.PasskeyCreated"/>, the User as Actor and target, with
    /// no detail. Only known transports are kept, and a backed-up flag without backup eligibility is stored as not backed
    /// up. A credential ID the Tenant already holds is <see cref="PasskeyAddStatus.Duplicate"/>, and an unknown or deleted
    /// User <see cref="PasskeyAddStatus.Missing"/>, each writing nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">The credential's ID or public key is empty or longer than the table allows. Nothing is written.</exception>
    [StateChanging]
    Task<PasskeyAddStatus> AddAsync(CommandContext context, Guid userId, WebAuthnRegisteredCredential credential, CancellationToken cancellationToken);
}
