using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Identity.Contracts;

/// <summary>
/// What a sign-up registered (Story 4.7): the User, new or an unverified one signing up again, and the password credential
/// it made for them, <c>pending</c> until a verification link activates it, or <c>active</c> at once where a Dev Tenant
/// turned verification off.
/// </summary>
public sealed record RegisteredUser(Guid UserId, Guid CredentialId);

/// <summary>
/// How a sign-up's registration ended (Stories 4.7 and 4.8): <see cref="Registered"/> when a new or unverified User got a
/// new password credential, else <see cref="ExistingUserId"/>, the User already holding that address, whose account the
/// sign-up didn't change, so the caller can send its owner the existing-address notice. At most one of them is set.
/// Story 5.5: neither, <see cref="Taken"/>, when an Admin deleted the User holding the address and its purge hasn't removed
/// it yet: the sign-up changes nothing, and nothing the caller writes may name that User, which the purge is to remove.
/// </summary>
public sealed record Registration(RegisteredUser? Registered, Guid? ExistingUserId)
{
    public static Registration New(RegisteredUser registered) =>
        new(registered ?? throw new ArgumentNullException(nameof(registered)), null);

    public static Registration Existing(Guid userId) => new(null, userId);

    /// <summary>An address a deleted, not yet purged User holds: no User is named, and no one is told.</summary>
    public static Registration Taken { get; } = new(null, null);
}

/// <summary>
/// A deleted User its purge hasn't removed yet (Story 5.5): its ID, and its email, which sign-in state may name. Story 5.9:
/// and whether an Owner asked for its erasure, so its purge deletes the Log detail about it too.
/// </summary>
public sealed record DeletedUser(Guid Id, string? Email, bool EraseRequested);

/// <summary>
/// A User as password sign-in reads it (Story 4.9), by address: its ID, its <c>active</c> password credential's ID, PHC
/// string and Connection, or null for each when it has none (a <c>pending</c> one never signs in), and when its email was
/// verified, or null. Times are in UTC. Story 5.4: and whether an Admin has blocked it, which sign-in tells only after a
/// correct password.
/// </summary>
public sealed record SignInAccount(
    Guid UserId,
    Guid? CredentialId,
    string? PasswordHash,
    Guid? ConnectionId,
    DateTimeOffset? EmailVerifiedAt,
    bool Blocked);

/// <summary>A password credential as sign-up reads it back (Story 4.7): its User, whether it is active, and whether the User's email is verified.</summary>
public sealed record CredentialState(Guid UserId, bool Active, bool UserVerified);

/// <summary>
/// An email verification link's row (Story 4.7), found by the link's SHA-256 alone, whatever its state: its User, the pending
/// credential it activates, the Application its sign-up was for, its expiry, when it was used, and whether its User's email
/// is already verified. Times are in UTC.
/// </summary>
public sealed record VerificationLink(
    Guid TokenId,
    Guid UserId,
    Guid CredentialId,
    Guid? ApplicationId,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? UsedAt,
    bool UserVerified)
{
    /// <summary>Whether it can still be used at <paramref name="now"/>: unused and unexpired.</summary>
    public bool IsUsableAt(DateTimeOffset now) => UsedAt is null && ExpiresAt > now;
}

/// <summary>
/// A password reset link's row (Story 4.11), found by the link's SHA-256 alone, whatever its state: its User, the active
/// credential it was issued for, the Application its request was for, its expiry, when it was used, the User's active
/// credential now (null with none), and the User's email. Times are in UTC.
/// </summary>
public sealed record ResetLink(
    Guid TokenId,
    Guid UserId,
    Guid CredentialId,
    Guid? ApplicationId,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? UsedAt,
    Guid? ActiveCredentialId,
    string? Email)
{
    /// <summary>
    /// Whether it can still be used at <paramref name="now"/>: unused, unexpired, and its credential still the User's active
    /// one. A used or expired link's row is still found, but can't be used; a superseded link's row is deleted, so it is
    /// never found at all.
    /// </summary>
    public bool IsUsableAt(DateTimeOffset now) => UsedAt is null && ExpiresAt > now && ActiveCredentialId == CredentialId;
}

/// <summary>A User an Admin created (Story 5.3): its ID, its email as stored (trimmed, as entered) and when it was created, in UTC.</summary>
public sealed record CreatedUser(Guid Id, string Email, DateTimeOffset CreatedAt);

/// <summary>How an Admin's Send verification ended in Identity (Story 5.3).</summary>
public enum AccountSetupIssueStatus
{
    /// <summary>A new account setup link was stored, every unused earlier one deleted, and the event written.</summary>
    Issued,

    /// <summary>The context Tenant has no User by that ID: nothing written.</summary>
    NotFound,

    /// <summary>The User's email is verified already: nothing written.</summary>
    AlreadyVerified,

    /// <summary>The User holds an active password (a Dev Tenant with verification off): nothing written.</summary>
    HasPassword,
}

/// <summary>An account setup link's issue (Story 5.3): how it ended, and for <see cref="AccountSetupIssueStatus.Issued"/> the link, once.</summary>
public sealed record AccountSetupIssue(AccountSetupIssueStatus Status, Secret<string>? Token = null);

/// <summary>
/// An account setup link's row (Story 5.3), found by the link's SHA-256 alone, whatever its state: its User, its expiry, when
/// it was used, the User's email, whether the User's email is verified and whether it holds an active password now. Times
/// are in UTC.
/// </summary>
public sealed record AccountSetupLink(
    Guid TokenId,
    Guid UserId,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? UsedAt,
    string? Email,
    bool UserVerified,
    bool HasActivePassword)
{
    /// <summary>
    /// Whether it can still be used at <paramref name="now"/>: unused, unexpired, and its User still unverified with no
    /// active password.
    /// </summary>
    public bool IsUsableAt(DateTimeOffset now) => UsedAt is null && ExpiresAt > now && !UserVerified && !HasActivePassword;
}

/// <summary>How an Admin's Block or Unblock ended in Identity (Story 5.4).</summary>
public enum UserBlockStatus
{
    /// <summary>The User's <c>blocked_at</c> was set, or cleared, and the event written.</summary>
    Done,

    /// <summary>The context Tenant has no User by that ID: nothing written.</summary>
    NotFound,

    /// <summary>A Block found the User blocked already, or an Unblock found it not blocked: nothing written.</summary>
    Unchanged,
}

/// <summary>
/// Whether a User may start a Session now (Story 5.4), read right before one starts with the User's row held: allowed, blocked
/// by an Admin, or (Story 5.5) missing, which an unknown User and one an Admin deleted are alike.
/// </summary>
public enum SessionHold
{
    /// <summary>A User of the context's Tenant, neither blocked nor deleted: the Session may start.</summary>
    Allowed,

    /// <summary>An Admin blocked the User: no Session starts, and the caller answers Blocked account.</summary>
    Blocked,

    /// <summary>No such User, or one an Admin deleted: no Session starts, and the caller answers as for an unknown account.</summary>
    Missing,
}

/// <summary>What using a verification link came to (Story 4.7).</summary>
public enum EmailVerificationStatus
{
    /// <summary>The link verified its User's email and activated its credential; every other pending credential is gone.</summary>
    Verified,

    /// <summary>The User's email was verified already: the link only marked itself used, and the active credential stays.</summary>
    AlreadyVerified,

    /// <summary>Malformed, another Tenant's, unknown, expired or used: nothing changed.</summary>
    Unusable,
}

/// <summary>A verification link's use (Story 4.7): how it ended, and for <see cref="EmailVerificationStatus.Verified"/> its User and credential.</summary>
public sealed record EmailVerification(EmailVerificationStatus Status, Guid? UserId = null, Guid? CredentialId = null);

/// <summary>
/// Identity's Users and their credentials (Story 4.7, AD-1): <c>"user"</c>, <c>password_credential</c>,
/// <c>one_time_token</c> and <c>password_history</c>. Every call runs in the caller's Tenant context and transaction. A
/// password reaches it only as an Argon2id PHC string, never in the clear, and a link only as the value it returns once.
/// </summary>
public interface IIdentity
{
    /// <summary>
    /// Registers a sign-up for <paramref name="email"/> (Story 4.7, FR-17), under the User row's lock. When no User has that
    /// address (compared case-insensitively) one is created with it, unverified. When one has it whose email is verified,
    /// or who already holds an active password, nothing is written and the result names that User only
    /// (<see cref="Registration.ExistingUserId"/>): a sign-up never changes an existing account. Otherwise a password
    /// credential with <paramref name="passwordHash"/> is added, made under <paramref name="connectionId"/>: <c>pending</c>,
    /// or with <paramref name="activate"/> (verification off) <c>active</c>, with every pending one deleted and the hash kept
    /// in the User's password history. When <paramref name="acceptedTermsUrl"/> is set (Story 4.8), the User records it and
    /// the time as the terms they accepted: on the new User's row, or on the unverified User's with its new credential. It
    /// writes <see cref="IdentityEvents.UserSignedUp"/>, the User as target.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">The email, hash or terms URL is empty or too long. Nothing is written.</exception>
    [StateChanging]
    Task<Registration> RegisterAsync(
        CommandContext context,
        string email,
        Guid connectionId,
        string passwordHash,
        bool activate,
        string? acceptedTermsUrl,
        CancellationToken cancellationToken);

    /// <summary>
    /// Issues an email verification link for the pending credential <paramref name="credentialId"/> of
    /// <paramref name="userId"/> (Story 4.7), or for the active one of a User whose email isn't verified (Story 4.9): <c>{tenantPublicId}.{base64url of 32 random bytes}</c>, of which only the
    /// SHA-256 of the whole value is stored. It lasts <c>SecurityLimits.EmailVerificationLinkLifetime</c> and works once. It
    /// replaces the credential's unused link, if any, so only the newest works. The value is returned once, for the email.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The context has no Tenant, or that User has no credential with that ID that is pending or belongs to an unverified
    /// User. Nothing is written.
    /// </exception>
    [StateChanging]
    Task<Secret<string>> IssueVerificationLinkAsync(
        CommandContext context, Guid userId, Guid credentialId, Guid? applicationId, CancellationToken cancellationToken);

    /// <summary>The credential <paramref name="credentialId"/>'s state, or null when the context's Tenant has none. It writes nothing.</summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<CredentialState?> FindCredentialAsync(CommandContext context, Guid credentialId, CancellationToken cancellationToken);

    /// <summary>
    /// The verification link <paramref name="token"/> is, in any state, locked until the caller's transaction ends (Story 4.7).
    /// A value without a link's shape, or whose prefix isn't the context Tenant's public ID, is refused before any lookup:
    /// null, as for an unknown one. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<VerificationLink?> FindVerificationLinkAsync(CommandContext context, Secret<string> token, CancellationToken cancellationToken);

    /// <summary>
    /// Uses the verification link <paramref name="token"/> (Story 4.7), in one command: it is marked used, and when its
    /// User's email isn't verified yet, the email is marked verified, the link's credential activated, the User's every
    /// other pending credential deleted with its links and the new hash kept in the User's password history, with
    /// <see cref="IdentityEvents.UserEmailVerified"/>. For a User already verified the link only marks itself used. A
    /// malformed, foreign, unknown, expired or used link changes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<EmailVerification> VerifyEmailAsync(CommandContext context, Secret<string> token, CancellationToken cancellationToken);

    /// <summary>
    /// The User with <paramref name="email"/>, compared case-insensitively, as password sign-in reads it (Story 4.9), with
    /// no lock; null when the Tenant has none. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<SignInAccount?> FindSignInAccountAsync(CommandContext context, string email, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces the active credential <paramref name="credentialId"/>'s PHC string with <paramref name="passwordHash"/>, the
    /// same password under the current parameters (Story 4.9, NFR-2), and its <c>updated_at</c>, in one statement, only
    /// while it still holds <paramref name="previousHash"/>, the hash that was verified: a password changed meanwhile is
    /// never overwritten. The password history is left as it is. Whether it replaced one.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">The hash is empty or too long. Nothing is written.</exception>
    [StateChanging]
    Task<bool> UpdatePasswordHashAsync(
        CommandContext context, Guid credentialId, string previousHash, string passwordHash, CancellationToken cancellationToken);

    /// <summary>The User's newest <paramref name="count"/> earlier password hashes, newest first (Story 4.7, for the history rule). It writes nothing.</summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<string>> ReadPasswordHistoryAsync(CommandContext context, Guid userId, int count, CancellationToken cancellationToken);

    /// <summary>
    /// Issues a password reset link for the active credential <paramref name="credentialId"/> of <paramref name="userId"/>
    /// (Story 4.11, FR-19), under the credential's lock: <c>{tenantPublicId}.{base64url of 32 random bytes}</c>, the shape of
    /// a verification link, of which only the SHA-256 of the whole value is stored, with the purpose <c>password_reset</c>.
    /// It lasts <c>SecurityLimits.PasswordResetLinkLifetime</c> and works once. Every other unused reset link of the User is
    /// deleted first (<see cref="SupersedeResetLinksAsync"/>), so only the newest works. The value is returned once, for the
    /// email; null, writing nothing, when that credential is no longer the User's active one (it changed since the caller
    /// read it). A User with only pending credentials, a sign-up never verified, never gets one: their path is signing up again.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<Secret<string>?> IssueResetLinkAsync(
        CommandContext context, Guid userId, Guid credentialId, Guid? applicationId, CancellationToken cancellationToken);

    /// <summary>
    /// The reset link <paramref name="token"/> is (Story 4.11): a used or expired one is found as it is, but can't be used
    /// (<see cref="ResetLink.IsUsableAt"/>); a superseded one was deleted, so it is null, as an unknown one is. With
    /// <paramref name="lockRows"/> the row is locked with its User until the caller's transaction ends, which a reset does
    /// only just before its writes; a page view and a reset's checks read with no lock. A value without a link's shape, or
    /// whose prefix isn't the context Tenant's public ID, is refused before any lookup. A verification link is never a
    /// reset link. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<ResetLink?> FindResetLinkAsync(CommandContext context, Secret<string> token, bool lockRows, CancellationToken cancellationToken);

    /// <summary>
    /// Completes a password reset with <paramref name="link"/>, as <see cref="FindResetLinkAsync"/> read it, locked, in the
    /// caller's transaction (Story 4.11), in one command: the link is marked used; the active credential's PHC string becomes
    /// <paramref name="passwordHash"/> in place, with its <c>updated_at</c>, and the hash is kept in the User's password
    /// history; every pending credential of the User is deleted with its links; the email is marked verified if it wasn't;
    /// and <see cref="IdentityEvents.PasswordReset"/> is written, the User as Actor and target. False, writing nothing, when
    /// the link can't be used now. The caller supersedes the User's other reset links, revokes access and notifies.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the link's credential is no longer active. Nothing is kept.</exception>
    /// <exception cref="ArgumentException">The hash is empty or too long. Nothing is written.</exception>
    [StateChanging]
    Task<bool> ResetPasswordAsync(CommandContext context, ResetLink link, string passwordHash, CancellationToken cancellationToken);

    /// <summary>
    /// Deletes every unused password reset link of <paramref name="userId"/> (Story 4.11), so none works any more: a newer
    /// reset link supersedes the older ones, and so does a completed reset or a password change (Story 16.4 calls it). A
    /// sign-in's rehash never does. How many it deleted.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<int> SupersedeResetLinksAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Creates a User for <paramref name="email"/> as an Admin asked (Story 5.3, FR-31): unverified, with no password, its
    /// <c>created_by_admin_at</c> set so the expired-state purge never deletes it, writing
    /// <see cref="IdentityEvents.UserCreated"/> by <paramref name="actor"/>, the User as target. Null, writing nothing, when a
    /// User of the Tenant already has that address, compared case-insensitively. The caller has checked the address.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">The email is empty or too long. Nothing is written.</exception>
    [StateChanging]
    Task<CreatedUser?> CreateUserAsync(CommandContext context, Actor actor, string email, CancellationToken cancellationToken);

    /// <summary>
    /// Issues an account setup link for <paramref name="userId"/> (Story 5.3): <c>{tenantPublicId}.{base64url of 32 random
    /// bytes}</c>, the shape of a verification link, of which only the SHA-256 is stored, with the purpose
    /// <c>account_setup</c> and no credential. It lasts <c>SecurityLimits.EmailVerificationLinkLifetime</c> and works once;
    /// every unused earlier one of the User is deleted first. It writes <see cref="IdentityEvents.VerificationSent"/> by
    /// <paramref name="actor"/>. An unknown User, or another Tenant's, is <see cref="AccountSetupIssueStatus.NotFound"/>; a
    /// verified one <see cref="AccountSetupIssueStatus.AlreadyVerified"/>; one holding an active password
    /// <see cref="AccountSetupIssueStatus.HasPassword"/>; each writing nothing. It reads only the columns <c>gk_admin</c> is
    /// granted. The value is returned once, for the email.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<AccountSetupIssue> IssueAccountSetupLinkAsync(CommandContext context, Actor actor, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// The account setup link <paramref name="token"/> is (Story 5.3), in any state, or null. With <paramref name="lockRows"/>
    /// the row is locked with its User until the caller's transaction ends. A value without a link's shape, or whose prefix
    /// isn't the context Tenant's public ID, is refused before any lookup. A verification or reset link is never an account
    /// setup link. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<AccountSetupLink?> FindAccountSetupLinkAsync(CommandContext context, Secret<string> token, bool lockRows, CancellationToken cancellationToken);

    /// <summary>
    /// Completes an account setup with <paramref name="link"/>, as <see cref="FindAccountSetupLinkAsync"/> read it, locked, in
    /// the caller's transaction (Story 5.3), in one command: the link is marked used; an <c>active</c> password credential
    /// with <paramref name="passwordHash"/> is added under <paramref name="connectionId"/> and the hash kept in the User's
    /// password history; the email is marked verified; the User's other account setup and verification links are deleted,
    /// then its pending credentials; and <see cref="IdentityEvents.PasswordSet"/> is written, the User as Actor and target.
    /// False, writing nothing, when the link can't be used now. No Session starts.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is kept.</exception>
    /// <exception cref="ArgumentException">The hash is empty or too long, or the Connection is empty. Nothing is written.</exception>
    [StateChanging]
    Task<bool> CompleteAccountSetupAsync(
        CommandContext context, AccountSetupLink link, Guid connectionId, string passwordHash, CancellationToken cancellationToken);

    /// <summary>
    /// Blocks <paramref name="userId"/> as an Admin asked (Story 5.4, FR-31): its <c>blocked_at</c> is set to now, only while
    /// it is unset, writing <see cref="IdentityEvents.UserBlocked"/> by <paramref name="actor"/>, the User as target. An unknown
    /// User, or another Tenant's, is <see cref="UserBlockStatus.NotFound"/>; one blocked already
    /// <see cref="UserBlockStatus.Unchanged"/>; each writing nothing. The caller ends the User's access in the same command.
    /// It reads and sets only the columns <c>gk_admin</c> is granted.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<UserBlockStatus> BlockUserAsync(CommandContext context, Actor actor, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Unblocks <paramref name="userId"/> (Story 5.4): its <c>blocked_at</c> is cleared, only while it is set, writing
    /// <see cref="IdentityEvents.UserUnblocked"/> by <paramref name="actor"/>, the User as target. An unknown User, or another
    /// Tenant's, is <see cref="UserBlockStatus.NotFound"/>; one not blocked <see cref="UserBlockStatus.Unchanged"/>; each
    /// writing nothing. Nothing is revoked.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<UserBlockStatus> UnblockUserAsync(CommandContext context, Actor actor, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Whether <paramref name="userId"/> may start a Session now (Story 5.4): <see cref="SessionHold.Allowed"/> for a User of
    /// the context's Tenant that is neither blocked nor (Story 5.5) deleted. Called right before a Session starts, in the same
    /// transaction. It reads the User's row <c>FOR SHARE</c>, so the row stays locked until that transaction ends: a Block's
    /// or a Delete's update waits for it, and the revocation that follows sees the Session it started. A Block or Delete not
    /// yet finished makes this wait, then read the User as <see cref="SessionHold.Blocked"/> or
    /// <see cref="SessionHold.Missing"/>. An unknown User is <see cref="SessionHold.Missing"/>, and so is a deleted one that
    /// was also blocked: a deleted User is unknown everywhere.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<SessionHold> HoldForSessionAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Deletes <paramref name="userId"/> as an Admin asked (Story 5.5, FR-31): its <c>deleted_at</c> is set to now, only while
    /// it is unset, so every read treats it as unknown at once, writing <see cref="IdentityEvents.UserDeleted"/> by
    /// <paramref name="actor"/>, the User as target, with no detail. False, writing nothing, for an unknown User, another
    /// Tenant's, or one deleted already. No row is removed: the <c>identity.user.purge</c> Operation does that. The caller
    /// ends the User's access in the same command. It reads and sets only the columns <c>gk_admin</c> is granted.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<bool> DeleteUserAsync(CommandContext context, Actor actor, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Records that <paramref name="actor"/> is exporting <paramref name="userId"/>'s data (Story 5.8, FR-49): the live User's
    /// row is locked (FOR NO KEY UPDATE) until the caller's transaction ends, so a deletion waits for it or is seen, and
    /// <see cref="IdentityEvents.UserExported"/> is written by <paramref name="actor"/>, the User as target, with no detail.
    /// False, writing nothing, for an unknown User, another Tenant's or a deleted one. The caller commits it before any of the
    /// export is read, so no disclosure goes unlogged. It changes no column; as <c>gk_admin</c> only.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<bool> RecordExportAsync(CommandContext context, Actor actor, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Erases <paramref name="userId"/> as a Tenant Owner asked (Story 5.9, FR-49): in one statement, which locks the live
    /// User's row, its <c>deleted_at</c> and <c>erase_requested_at</c> are both set to now, only while it isn't deleted, so
    /// every read treats it as unknown at once, writing <see cref="IdentityEvents.UserErased"/> by <paramref name="actor"/>,
    /// the User as target, with no detail. False, writing nothing, for an unknown User, another Tenant's, or one deleted
    /// already. No row is removed: the <c>identity.user.purge</c> Operation removes its rows and, for it, the Log detail
    /// about it. The caller ends the User's access in the same command. It reads and sets only the columns <c>gk_admin</c>
    /// is granted.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<bool> EraseUserAsync(CommandContext context, Actor actor, Guid userId, CancellationToken cancellationToken);
}
