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
    /// password history, (Story 6.1) WebAuthn credentials, (Story 6.2) Recovery Codes, (Story 6.5b) authenticator apps and <c>user</c> rows. Tenant deletion calls it after Sessions' and Authentication's purges, whose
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
    /// Whether <paramref name="userId"/> is a User of the context Tenant an Admin blocked (Story 5.4) or deleted and not yet
    /// purged (Story 5.5): false for an unknown one. A refresh refuses such a User's token by it. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't a Tenant's.</exception>
    public static Task<bool> IsUserBlockedOrDeletedAsync(CommandContext context, Guid userId, CancellationToken cancellationToken) =>
        IdentityService.IsBlockedOrDeletedAsync(context, userId, cancellationToken);

    /// <summary>
    /// Whether <paramref name="userId"/> is a live User of the context Tenant (Story 5.7): neither unknown, another Tenant's,
    /// nor deleted. When it is, its row stays locked (FOR NO KEY UPDATE) until the caller's transaction ends, so a change to
    /// the Roles it holds is serialised with every other one and with its deletion. It writes nothing; as <c>gk_admin</c> only.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't a Tenant's.</exception>
    public static Task<bool> LockLiveUserAsync(CommandContext context, Guid userId, CancellationToken cancellationToken) =>
        IdentityService.LockLiveUserAsync(context, userId, cancellationToken);

    /// <summary>
    /// Identity's part of the context Tenant's live User <paramref name="userId"/>'s data export (Story 5.8, FR-49), or null
    /// for an unknown, another Tenant's or a deleted User. It reads only the personal data and credential metadata
    /// <c>gk_admin</c> is granted, never a hash, link or code, and writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't a Tenant's.</exception>
    public static Task<UserExportRecord?> ReadUserExportAsync(CommandContext context, Guid userId, CancellationToken cancellationToken) =>
        UserExportReader.ReadAsync(context, userId, cancellationToken);

    /// <summary>
    /// At most <paramref name="limit"/> of the context Tenant's deleted Users (Story 5.5), by ID order, with each one's email,
    /// skipping <paramref name="skip"/>: the ones whose rows the <c>identity.user.purge</c> Operation removes next. Sessions'
    /// and Authentication's purges take them, so neither reads Identity's tables. Story 5.9: each says whether an Owner asked
    /// for its erasure, whose purge also erases the Log detail about it. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="limit"/> isn't positive.</exception>
    public static Task<IReadOnlyList<DeletedUser>> DeletedUsersAsync(
        CommandContext context, IReadOnlyCollection<Guid> skip, int limit, CancellationToken cancellationToken) =>
        IdentityUserPurge.DeletedAsync(context, skip, limit, cancellationToken);

    /// <summary>Whether the context Tenant has any deleted User its purge hasn't removed yet (Story 5.5). It only reads.</summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    public static async Task<bool> HasDeletedUsersAsync(CommandContext context, CancellationToken cancellationToken) =>
        (await IdentityUserPurge.DeletedAsync(context, [], 1, cancellationToken)).Count > 0;

    /// <summary>
    /// Identity's purge of deleted Users (Story 5.5, AD-30): deletes the context Tenant's <c>one_time_token</c>,
    /// <c>password_credential</c>, <c>password_history</c>, (Story 6.1) <c>webauthn_credential</c>, (Story 6.2) <c>recovery_code</c> and (Story 6.5b) <c>totp_factor</c> rows of <paramref name="userIds"/>, then those <c>"user"</c>
    /// rows, and of those only the ones whose <c>deleted_at</c> is set: a live User is never deleted, nor any row of it. Pass
    /// the Users <see cref="DeletedUsersAsync"/> read, after Sessions' and Authentication's purges of the same ones: their rows
    /// reference Users. An empty list deletes nothing. A second run deletes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    public static Task PurgeDeletedUsersAsync(CommandContext context, IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken) =>
        IdentityUserPurge.PurgeAsync(context, userIds, cancellationToken);

    /// <summary>
    /// Users, their password credentials and their verification links (Story 4.7), with every event through
    /// <paramref name="audit"/> and every time from <paramref name="time"/>.
    /// </summary>
    public static IIdentity CreateIdentity(IAuditAppender audit, TimeProvider time) => new IdentityService(audit, time);

    /// <summary>
    /// A User's WebAuthn credentials (Story 6.1): the handle and credentials a Passkey registration needs, and storing a
    /// verified Passkey with its event, through <paramref name="audit"/>.
    /// </summary>
    public static IPasskeys CreatePasskeys(IAuditAppender audit) => new Passkeys(audit);

    /// <summary>
    /// A User's Recovery Codes (Story 6.2): issuing a set as HMACs under the Tenant's <c>hmac</c> key through
    /// <paramref name="custody"/>, and confirming them with their event through <paramref name="audit"/>; from Story 6.8a, using
    /// one at the MFA challenge by the same keyed lookup. With no custody, an issue or a use throws
    /// <see cref="Gatekeep.Kernel.Secrets.KeyCustodyException"/> before anything is written.
    /// </summary>
    public static IRecoveryCodes CreateRecoveryCodes(IAuditAppender audit, Gatekeep.Kernel.Secrets.IKeyCustody? custody) =>
        new RecoveryCodes(audit, custody);

    /// <summary>
    /// A User's authenticator app (Story 6.5b): new seeds encrypted under the Tenant's <c>totp</c> key through
    /// <paramref name="custody"/>, decrypted only at the moment of use, RFC 6238 checks, and storing a confirmed factor with its
    /// event through <paramref name="audit"/>. With no custody, every seed operation throws
    /// <see cref="Gatekeep.Kernel.Secrets.KeyCustodyException"/> and nothing is written.
    /// </summary>
    public static ITotpFactors CreateTotpFactors(IAuditAppender audit, Gatekeep.Kernel.Secrets.IKeyCustody? custody) =>
        new TotpFactors(audit, custody);

    /// <summary>
    /// A Passkey-only User's email recovery (Story 6.9b): its offer, cancel and enrol links, stored only as their SHA-256, and the
    /// <c>email_recovery</c> row each step moves on, every time from <paramref name="time"/>. Host.Hosted and the ready job, as
    /// <c>gk_worker</c>, both reach it; it writes no audit event.
    /// </summary>
    public static IEmailRecoveries CreateEmailRecoveries(TimeProvider time) => new EmailRecoveries(time);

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
    /// made with no credential and no sign-in transaction naming them, never a deleted one, which the <c>identity.user.purge</c>
    /// Operation owns (Story 5.5). A second run deletes nothing.
    /// </summary>
    /// <returns>How many rows it deleted.</returns>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    public static Task<int> PurgeExpiredStateAsync(CommandContext context, DateTimeOffset now, CancellationToken cancellationToken) =>
        IdentityExpiredStatePurge.PurgeAsync(context, now, cancellationToken);
}
