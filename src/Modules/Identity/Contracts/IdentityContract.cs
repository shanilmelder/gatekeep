using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Identity.Core;

namespace Gatekeep.Modules.Identity.Contracts;

/// <summary>What composition roots and other modules use to reach Identity.</summary>
public static class IdentityContract
{
    /// <summary>
    /// Identity's Tenant purge (Story 1.29, AD-30): deletes the context Tenant's verification links, password credentials,
    /// password history and <c>user</c> rows. Tenant deletion calls it after Sessions' and Authentication's purges, whose
    /// rows reference them.
    /// </summary>
    public static ITenantPurge TenantPurge { get; } = new IdentityPurge();

    /// <summary>
    /// The context Tenant's User's email address, read now, or null when there is no such User or it has no email
    /// (Story 4.5). It writes nothing. Host.Worker reads only the User's ID and email.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't a Tenant's.</exception>
    public static Task<string?> ReadEmailAsync(CommandContext context, Guid userId, CancellationToken cancellationToken) =>
        UserEmails.ReadAsync(context, userId, cancellationToken);

    /// <summary>
    /// One page of the context Tenant's Users (Story 5.1, FR-30): at most <paramref name="limit"/>, newest first by ID
    /// (UUIDv7), after <paramref name="after"/> when it is given, matching <paramref name="filter"/>. Each row's Connection
    /// is <paramref name="preferredConnectionId"/> when the User holds a password under it, else another it holds, if any.
    /// It reads only the credential-free columns <c>gk_admin</c> is granted and writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't a Tenant's.</exception>
    public static Task<UserDirectoryPage> ListUsersAsync(
        CommandContext context, UserDirectoryFilter filter, Guid? preferredConnectionId, Guid? after, int limit, CancellationToken cancellationToken) =>
        UserDirectoryReader.ListAsync(context, filter, preferredConnectionId, after, limit, cancellationToken);

    /// <summary>
    /// One of the context Tenant's Users by ID (Story 5.2, FR-30), as the Users list shows it, with its Connection chosen
    /// as there, or null when the Tenant has no User by that ID: another Tenant's included. It reads only the
    /// credential-free columns <c>gk_admin</c> is granted and writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't a Tenant's.</exception>
    public static Task<UserDirectoryEntry?> GetUserAsync(
        CommandContext context, Guid userId, Guid? preferredConnectionId, CancellationToken cancellationToken) =>
        UserDirectoryReader.GetAsync(context, userId, preferredConnectionId, cancellationToken);

    /// <summary>
    /// Whether <paramref name="userId"/> is a User of the context Tenant an Admin blocked (Story 5.4): false for an unknown
    /// one. A refresh refuses a blocked User's token by it. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't a Tenant's.</exception>
    public static Task<bool> IsUserBlockedAsync(CommandContext context, Guid userId, CancellationToken cancellationToken) =>
        IdentityService.IsBlockedAsync(context, userId, cancellationToken);

    /// <summary>
    /// Users, their password credentials and their verification links (Story 4.7), with every event through
    /// <paramref name="audit"/> and every time from <paramref name="time"/>.
    /// </summary>
    public static IIdentity CreateIdentity(IAuditAppender audit, TimeProvider time) => new IdentityService(audit, time);

    /// <summary>
    /// Whether <paramref name="token"/> has a verification link's shape (Story 4.7): <c>{tenantPublicId}.{base64url of 32
    /// bytes}</c>, for any Tenant. A link page keeps only such a value, for "Send a new link".
    /// </summary>
    public static bool IsVerificationLinkShaped(string? token) => VerificationLinks.IsShaped(token);

    /// <summary>
    /// A link value minted exactly as a reset or verification link is (Story 4.11), for <paramref name="tenantId"/>, stored
    /// nowhere: a reset request for an address with no active password mints and discards one, so it does the work a
    /// known address does.
    /// </summary>
    public static Secret<string> MintDiscardedLink(Guid tenantId) => VerificationLinks.New(tenantId).Token;

    /// <summary>
    /// The SHA-256 a verification link <paramref name="token"/> is stored as: of the whole value's ASCII text. A reset link
    /// (Story 4.11) has the same shape and is stored the same way.
    /// </summary>
    public static byte[] VerificationLinkHash(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        return VerificationLinks.Hash(token);
    }

    /// <summary>
    /// Identity's purge of expired state (Story 4.7, AD-12): deletes the context Tenant's verification links whose
    /// <c>expires_at</c> is at least <see cref="Gatekeep.Kernel.Limits.SecurityLimits.OneTimeTokenPurgeDelay"/> before
    /// <paramref name="now"/>, used or not, then pending credentials with no link left and the unverified Users a sign-up
    /// made with no credential and no sign-in transaction naming them. A second run deletes nothing.
    /// </summary>
    /// <returns>How many rows it deleted.</returns>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    public static Task<int> PurgeExpiredStateAsync(CommandContext context, DateTimeOffset now, CancellationToken cancellationToken) =>
        IdentityExpiredStatePurge.PurgeAsync(context, now, cancellationToken);
}
