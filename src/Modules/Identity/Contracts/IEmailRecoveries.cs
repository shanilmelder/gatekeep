using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Identity.Contracts;

/// <summary>The three links an email recovery sends (Story 6.9b), each a <c>one_time_token</c> purpose of its own.</summary>
public enum EmailRecoveryLinkPurpose
{
    /// <summary>Forgot password's offer to a Passkey-only User: <c>email_recovery_offer</c>, opened at <c>/login/recover</c>.</summary>
    Offer,

    /// <summary>The start notice's cancel link: <c>email_recovery_cancel</c>, opened at <c>/login/recover/cancel</c>.</summary>
    Cancel,

    /// <summary>The single-use link to enrol a new Passkey once the delay has passed: <c>email_recovery_enrol</c>.</summary>
    Enrol,
}

/// <summary>Why an email recovery ended without a new Passkey (Story 6.9b), as <c>email_recovery.ended_reason</c> stores it.</summary>
public enum EmailRecoveryEndReason
{
    /// <summary>The User was no longer eligible, or the Tenant no longer allowed email recovery, when it was checked.</summary>
    Ineligible,

    /// <summary>
    /// It could no longer complete: its enrol link expired unused, or it never became ready within the enrol link's lifetime
    /// past its due time (a ready job that never ran, or ran too late to give the link its full window).
    /// </summary>
    Expired,

    /// <summary>The ready job's enrol email ended undelivered (no provider, no recipient, held back, or refused), so nothing went out.</summary>
    Undelivered,

    /// <summary>The User's email is no longer the address the recovery started under.</summary>
    AddressChanged,
}

/// <summary>
/// An email recovery link's row (Story 6.9b), found by the link's SHA-256 alone, whatever its state: its User, the Application
/// its request was for, the recovery it names (null for an offer), its expiry, when it was used, and whether its User may
/// recover by email now: live, not blocked, with no active password and at least one Passkey. Times are in UTC.
/// </summary>
public sealed record EmailRecoveryLink(
    Guid TokenId,
    Guid UserId,
    Guid? ApplicationId,
    Guid? RecoveryId,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? UsedAt,
    bool UserEligible)
{
    /// <summary>Whether it can still be used at <paramref name="now"/>: unused, unexpired, and its User still eligible.</summary>
    public bool IsUsableAt(DateTimeOffset now) => UsedAt is null && ExpiresAt > now && UserEligible;
}

/// <summary>
/// One email recovery of one User (Story 6.9b), from its start to its end. It waits until <see cref="ReadyAt"/>; then
/// (<see cref="ReadySentAt"/>) its enrol link is out; it ends cancelled, completed, or ended with a reason.
/// <see cref="AddressUnchanged"/> says whether its User's email, read with it, is still the address it started under. Times are
/// in UTC.
/// </summary>
public sealed record EmailRecovery(
    Guid Id,
    Guid UserId,
    Guid? ApplicationId,
    DateTimeOffset ReadyAt,
    DateTimeOffset? ReadySentAt,
    DateTimeOffset? CancelledAt,
    DateTimeOffset? CompletedAt,
    DateTimeOffset? EndedAt,
    byte[]? PasskeyChallengeSha256,
    DateTimeOffset? PasskeyChallengeExpiresAt,
    bool AddressUnchanged)
{
    /// <summary>Neither cancelled, completed nor ended: the one recovery a User may hold at a time.</summary>
    public bool IsLive => CancelledAt is null && CompletedAt is null && EndedAt is null;

    /// <summary>Live and still waiting out its delay: no enrol link has been sent.</summary>
    public bool IsPending => IsLive && ReadySentAt is null;

    /// <summary>Live with its enrol link sent, and that link still within its lifetime at <paramref name="now"/>.</summary>
    public bool IsReadyAt(DateTimeOffset now) =>
        IsLive && ReadySentAt is { } sent && sent + Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoveryEnrolLinkLifetime > now;

    /// <summary>
    /// Whether a ready job run at <paramref name="now"/> is too late: the enrol link could no longer have its full lifetime
    /// within <c>SecurityLimits.EmailRecoveryEnrolLinkLifetime</c> of <see cref="ReadyAt"/>.
    /// </summary>
    public bool IsTooLateAt(DateTimeOffset now) => ReadyAt + Gatekeep.Kernel.Limits.SecurityLimits.EmailRecoveryEnrolLinkLifetime <= now;

    /// <summary>
    /// Live, but nothing can complete it at <paramref name="now"/>: its enrol link was sent and that link's lifetime is over, or it
    /// never became ready and its ready job is now too late (<see cref="IsTooLateAt"/>), say one that never ran or went dead.
    /// </summary>
    public bool IsStaleAt(DateTimeOffset now) =>
        IsLive && (ReadySentAt is null ? IsTooLateAt(now) : !IsReadyAt(now));
}

/// <summary>
/// A started email recovery (Story 6.9b): its ID, when its enrol link becomes due, its cancel link and its enrol link, each shown
/// once. The enrol link opens nothing until the ready job marks the recovery ready.
/// </summary>
public sealed record StartedEmailRecovery(Guid RecoveryId, DateTimeOffset ReadyAt, Secret<string> CancelLink, Secret<string> EnrolLink);

/// <summary>
/// A Passkey-only User's email recovery (Story 6.9b, FR-27) over <c>email_recovery</c> and its three <c>one_time_token</c>
/// purposes, in the caller's Tenant context and transaction. Links are stored only as their SHA-256, minted as a verification
/// link is; a value without a link's shape, or whose prefix isn't the context Tenant's public ID, is refused before any lookup.
/// Whether a User may recover by email is read here (live, not blocked, no active password, at least one Passkey); whether the
/// Tenant allows it is Tenancy's to say. It writes no audit event: Authentication writes the recovery's events. Host.Hosted
/// calls every member but <see cref="MarkReadyAsync"/>; the ready job, as <c>gk_worker</c>, calls only <see cref="FindAsync"/>,
/// <see cref="IsEligibleAsync"/>, <see cref="MarkReadyAsync"/> and <see cref="EndAsync"/>.
/// </summary>
public interface IEmailRecoveries
{
    /// <summary>
    /// The live User with <paramref name="email"/>, ignoring case, who may recover by email: not blocked, no active password, at
    /// least one Passkey; null otherwise, unknown addresses included. One statement with no lock, which every Forgot password
    /// request runs, whatever the address, so the work is the same for every one. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<Guid?> FindEligibleUserAsync(CommandContext context, string email, CancellationToken cancellationToken);

    /// <summary>
    /// Whether the context Tenant's User <paramref name="userId"/> may recover by email now, read with no lock from only the
    /// columns <c>gk_worker</c> may read: live, not blocked, no active password, at least one Passkey. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<bool> IsEligibleAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// A new offer link for <paramref name="userId"/>, for the Application <paramref name="applicationId"/> as a reset link keeps
    /// it, valid as long as a reset link; the User's earlier unused offer links are deleted first, so only the newest works.
    /// The link, shown once: only its SHA-256 is stored.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<Secret<string>> IssueOfferLinkAsync(CommandContext context, Guid userId, Guid? applicationId, CancellationToken cancellationToken);

    /// <summary>
    /// The link <paramref name="token"/> of <paramref name="purpose"/>, whatever its state, or null when there is none: an
    /// unknown value, another purpose's, another Tenant's, or a deleted User's. With <paramref name="lockRows"/> its row and its
    /// User's are locked until the caller's transaction ends (the User's FOR NO KEY UPDATE, so a Block or a Delete waits, while
    /// a foreign key check of the ready job doesn't); a page view reads with no lock. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<EmailRecoveryLink?> FindLinkAsync(
        CommandContext context, Secret<string> token, EmailRecoveryLinkPurpose purpose, bool lockRows, CancellationToken cancellationToken);

    /// <summary>Marks the link <paramref name="tokenId"/> used, only while unused and unexpired. Whether it was.</summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<bool> UseLinkAsync(CommandContext context, Guid tokenId, CancellationToken cancellationToken);

    /// <summary>
    /// The recovery <paramref name="recoveryId"/>, whatever its state, or null when the context Tenant has none by that ID. With
    /// <paramref name="lockRow"/> its row is locked (FOR UPDATE) until the caller's transaction ends. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<EmailRecovery?> FindAsync(CommandContext context, Guid recoveryId, bool lockRow, CancellationToken cancellationToken);

    /// <summary>
    /// The User's live recovery, or null with none, its row locked (FOR UPDATE) until the caller's transaction ends. It writes
    /// nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<EmailRecovery?> LockLiveAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Starts a recovery for <paramref name="userId"/>, due <c>SecurityLimits.EmailRecoveryDelay</c> from now, with its cancel
    /// link and its single-use enrol link, both stored until well past the recovery's end: whether the recovery is still live
    /// decides whether the cancel link does anything, and the enrol link opens only once the ready job marked it ready, for
    /// <c>SecurityLimits.EmailRecoveryEnrolLinkLifetime</c> from then. The recovery is bound to the User's email as it is now
    /// (its SHA-256, lower-cased), so <see cref="EmailRecovery.AddressUnchanged"/> turns false once it changes. Null, inserting
    /// nothing, when the User already holds a live recovery or has no email.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<StartedEmailRecovery?> StartAsync(CommandContext context, Guid userId, Guid? applicationId, CancellationToken cancellationToken);

    /// <summary>
    /// Cancels the live recovery <paramref name="recoveryId"/>, and marks every unused link it sent used, so its enrol link no
    /// longer works; its User's unused offer links are deleted, so an older offer can't start another. Whether it was live.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<bool> CancelAsync(CommandContext context, Guid recoveryId, CancellationToken cancellationToken);

    /// <summary>Ends the live recovery <paramref name="recoveryId"/> with <paramref name="reason"/>. Whether it was live.</summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<bool> EndAsync(CommandContext context, Guid recoveryId, EmailRecoveryEndReason reason, CancellationToken cancellationToken);

    /// <summary>
    /// The ready job's step (as <c>gk_worker</c>): marks the pending recovery <paramref name="recoveryId"/> ready now, so its
    /// enrol link, issued when it started, opens for <c>SecurityLimits.EmailRecoveryEnrolLinkLifetime</c> from now. False,
    /// writing nothing, when the recovery isn't pending.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<bool> MarkReadyAsync(CommandContext context, Guid recoveryId, CancellationToken cancellationToken);

    /// <summary>
    /// Holds a Passkey registration's challenge on the live recovery <paramref name="recoveryId"/>, as its SHA-256 with its
    /// expiry, replacing any earlier one.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task SetChallengeAsync(
        CommandContext context, Guid recoveryId, byte[] challengeSha256, DateTimeOffset expiresAt, CancellationToken cancellationToken);

    /// <summary>Clears the recovery's Passkey challenge, so it is answered once at most.</summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task ClearChallengeAsync(CommandContext context, Guid recoveryId, CancellationToken cancellationToken);

    /// <summary>
    /// Marks the live recovery <paramref name="recoveryId"/> completed, its challenge cleared, and deletes its User's unused offer
    /// links. Whether it was live.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<bool> CompleteAsync(CommandContext context, Guid recoveryId, CancellationToken cancellationToken);
}
