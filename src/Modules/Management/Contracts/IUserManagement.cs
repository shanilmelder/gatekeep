using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Admins.Contracts;

namespace Gatekeep.Modules.Management.Contracts;

/// <summary>How a Users list ended (Story 5.1).</summary>
public enum UserListStatus
{
    /// <summary>Done: the result holds the page.</summary>
    Done,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was read.</summary>
    Forbidden,
}

/// <summary>How a User detail read ended (Story 5.2).</summary>
public enum UserDetailStatus
{
    /// <summary>Done: the result holds the User and its Sessions.</summary>
    Done,

    /// <summary>The path Tenant has no User by that ID: another Tenant's alike. Nothing else was read.</summary>
    NotFound,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was read.</summary>
    Forbidden,
}

/// <summary>
/// One of a User's live Sessions as the User detail shows it (Story 5.2): its row ID (Story 5.4, shown as the public
/// <c>ses_</c> ID), when it started, when the User last authenticated in it, its authentication methods as stored,
/// <c>database</c> when it was started through the Tenant's database Connection, else null, and when it expires, the earlier
/// of its idle and absolute expiry. Never its identifier or a hash.
/// </summary>
public sealed record ManagedUserSession(
    Guid Id,
    DateTimeOffset StartedAt,
    DateTimeOffset AuthenticatedAt,
    IReadOnlyList<string> Methods,
    string? Connection,
    DateTimeOffset ExpiresAt);

/// <summary>
/// A User's detail (Story 5.2, FR-30): the list's row, whether its email is verified, when it last authenticated (null
/// with no Session row left), its live Sessions, newest first, and whether more exist than were read.
/// </summary>
public sealed record ManagedUserDetail(
    ManagedUser User,
    bool EmailVerified,
    DateTimeOffset? LastLoginAt,
    IReadOnlyList<ManagedUserSession> Sessions,
    bool MoreSessions);

/// <summary>A User's detail when <see cref="Status"/> is <see cref="UserDetailStatus.Done"/>.</summary>
public sealed record UserDetailResult(UserDetailStatus Status, ManagedUserDetail? Detail = null);

/// <summary>
/// The one field a Users search filters by (Story 5.1, FR-30), as the request checks parsed it: at most one member is set,
/// and none lists every User. <see cref="Email"/> matches exactly, ignoring case; <see cref="UserId"/> by ID;
/// <see cref="DatabaseConnection"/> the Users holding a password on the Tenant's database Connection; <see cref="Verified"/>
/// Users not blocked whose email is (true, <c>active</c>) or isn't (false, <c>unverified</c>) verified; and
/// <see cref="Blocked"/> (Story 5.4) the blocked Users.
/// </summary>
public sealed record UserSearch(
    string? Email = null,
    Guid? UserId = null,
    bool DatabaseConnection = false,
    bool? Verified = null,
    bool Blocked = false)
{
    /// <summary>No filter: every User of the Tenant.</summary>
    public static UserSearch All { get; } = new();
}

/// <summary>
/// A User as the Users list shows it (Story 5.1): its ID, its email (null with none), <c>database</c> when it holds a
/// password on the Tenant's database Connection, else null, <c>blocked</c> (Story 5.4, whatever its verification),
/// <c>unverified</c> or <c>active</c>, and when it was created.
/// Never a credential, hash, Session, token or terms field.
/// </summary>
public sealed record ManagedUser(Guid Id, string? Email, string? Connection, string Status, DateTimeOffset CreatedAt);

/// <summary>A page of Users when <see cref="Status"/> is <see cref="UserListStatus.Done"/>, newest first, and the next page's cursor.</summary>
public sealed record UserPageResult(UserListStatus Status, IReadOnlyList<ManagedUser> Users, Guid? NextAfter);

/// <summary>How a Create user ended (Story 5.3).</summary>
public enum UserCreateStatus
{
    /// <summary>Done: the result holds the new User, unverified.</summary>
    Done,

    /// <summary>The email is missing, too long or not an address: <see cref="UserCreateResult.Reason"/> says which. Nothing was written.</summary>
    Invalid,

    /// <summary>A User of the path Tenant has that address already, compared case-insensitively. Nothing was written.</summary>
    EmailTaken,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was read or written.</summary>
    Forbidden,
}

/// <summary>A Create user's result: the User when <see cref="Status"/> is <see cref="UserCreateStatus.Done"/>, the refused field's reason when it is <see cref="UserCreateStatus.Invalid"/>.</summary>
public sealed record UserCreateResult(UserCreateStatus Status, ManagedUser? User = null, string? Reason = null);

/// <summary>How a Send verification ended (Story 5.3).</summary>
public enum UserVerificationStatus
{
    /// <summary>A new account setup link and its email job were written, with the event; any earlier unused link stopped working.</summary>
    Sent,

    /// <summary>The path Tenant has no User by that ID: another Tenant's alike. Nothing was written.</summary>
    NotFound,

    /// <summary>The User's email is verified already. Nothing was written.</summary>
    AlreadyVerified,

    /// <summary>The User holds an active password (a Dev Tenant with verification off). Nothing was written.</summary>
    HasPassword,

    /// <summary>Key custody can't encrypt the link. Nothing the call wrote is kept.</summary>
    Unavailable,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was read or written.</summary>
    Forbidden,
}

/// <summary>How a Block or Unblock ended (Story 5.4).</summary>
public enum UserBlockActionStatus
{
    /// <summary>Done: the User's block mark changed, with its event, and for a Block every Session and Token Family ended.</summary>
    Done,

    /// <summary>The path Tenant has no User by that ID: another Tenant's alike. Nothing was written.</summary>
    NotFound,

    /// <summary>A Block found the User blocked already. Nothing was written.</summary>
    AlreadyBlocked,

    /// <summary>An Unblock found the User not blocked. Nothing was written.</summary>
    NotBlocked,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was read or written.</summary>
    Forbidden,
}

/// <summary>How a revoke of one or all of a User's Sessions ended (Story 5.4).</summary>
public enum UserSessionRevokeStatus
{
    /// <summary>Done: the Sessions ended and their Token Families were revoked, with the event.</summary>
    Done,

    /// <summary>
    /// The path Tenant has no User by that ID, or (for one Session) no Session by that ID of this User that hasn't ended.
    /// Nothing was written.
    /// </summary>
    NotFound,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was read or written.</summary>
    Forbidden,
}

/// <summary>How a User's deletion ended (Story 5.5).</summary>
public enum UserDeleteStatus
{
    /// <summary>
    /// The User is marked deleted, its Sessions and Token Families are ended and its event written in the Tenant context; the
    /// result holds the purge Operation, started now in the Deployment context, or the active one for the Tenant (a failed
    /// one reopened by a retry). The caller commits the Tenant context, then the Deployment one.
    /// </summary>
    Started,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was written.</summary>
    Forbidden,

    /// <summary>The path Tenant has no User by that ID: an unknown one, one already deleted and another Tenant's alike. Nothing was written.</summary>
    NotFound,

    /// <summary>
    /// No purge Operation could be started or found: another kept winning the start and finishing before it was read. The
    /// deletion is written but uncommitted; the caller commits nothing, and the route answers it as unavailable.
    /// </summary>
    PurgeNotStarted,
}

/// <summary>One Role a User holds as the Admin API shows it (Story 5.7): its ID, name and description.</summary>
public sealed record ManagedUserRole(Guid Id, string Name, string Description);

/// <summary>
/// One of a User's effective Permissions as the Admin API shows it (Story 5.7): its API's ID, name, identifier and RBAC
/// setting, and its value and description.
/// </summary>
public sealed record ManagedUserPermission(Guid ApiId, string ApiName, string ApiIdentifier, bool ApiRbac, string Value, string Description);

/// <summary>How a read or change of a User's Roles ended (Story 5.7).</summary>
public enum UserRolesStatus
{
    /// <summary>Done: a read's result holds the Roles and Permissions; a write's event is written.</summary>
    Done,

    /// <summary>
    /// The path Tenant has no live User by that ID, no Role by that ID, or for a removal the User doesn't hold it: another
    /// Tenant's and a deleted one alike. Nothing was written.
    /// </summary>
    NotFound,

    /// <summary>The User already holds the Role. Nothing was written.</summary>
    Taken,

    /// <summary>The User already holds the most Roles. Nothing was written.</summary>
    LimitReached,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was read or written.</summary>
    Forbidden,
}

/// <summary>A User's Roles read's result: its Roles by name and its effective Permissions, when <see cref="Status"/> is <see cref="UserRolesStatus.Done"/>.</summary>
public sealed record UserRolesResult(
    UserRolesStatus Status,
    IReadOnlyList<ManagedUserRole>? Roles = null,
    IReadOnlyList<ManagedUserPermission>? Permissions = null);

/// <summary>How a User's data export, or one of its reads, ended (Story 5.8).</summary>
public enum UserExportStatus
{
    /// <summary>Done: the event is written, or the read's result holds its part.</summary>
    Done,

    /// <summary>The path Tenant has no live User by that ID: another Tenant's and a deleted one alike. Nothing was written or read.</summary>
    NotFound,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was read or written.</summary>
    Forbidden,
}

/// <summary>A User's active password as its export shows it (Story 5.8): its Connection's Admin API ID and when it was made and last changed.</summary>
public sealed record ManagedExportPassword(string Connection, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

/// <summary>One of a User's Passkeys as its export shows it (Story 6.1): its kind, times and backup state, never a credential byte.</summary>
public sealed record ManagedExportPasskey(string Kind, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt, bool BackedUp);

/// <summary>
/// The first part of a User's data export (Story 5.8, FR-49): its profile as Identity holds it, its status as the User detail
/// shows it, its active password's metadata (null with none) and how many earlier passwords are kept, and its Roles and
/// effective Permissions as the User Roles read gives them, and (Story 6.1) its Passkeys. Never a hash, link, code, token or
/// credential byte.
/// </summary>
public sealed record ManagedUserExportProfile(
    Guid Id,
    string? Email,
    bool EmailVerified,
    DateTimeOffset? EmailVerifiedAt,
    string Status,
    DateTimeOffset CreatedAt,
    DateTimeOffset? CreatedByAdminAt,
    DateTimeOffset? BlockedAt,
    string? TermsAcceptedUrl,
    DateTimeOffset? TermsAcceptedAt,
    ManagedExportPassword? Password,
    long PasswordHistoryCount,
    IReadOnlyList<ManagedUserRole> Roles,
    IReadOnlyList<ManagedUserPermission> Permissions,
    IReadOnlyList<ManagedExportPasskey>? Passkeys = null);

/// <summary>A User's export profile when <see cref="Status"/> is <see cref="UserExportStatus.Done"/>.</summary>
public sealed record UserExportProfileResult(UserExportStatus Status, ManagedUserExportProfile? Profile = null);

/// <summary>An Application a Token Family names, as a User's export shows it (Story 5.8): its ID and name.</summary>
public sealed record ManagedExportApplication(Guid Id, string Name);

/// <summary>
/// One Token Family of a Session in a User's export (Story 5.8): its Application (null when it names none, or the Application
/// is gone), its scopes, its status as stored and when it was created. Never its subject, properties or any token.
/// </summary>
public sealed record ManagedExportAuthorization(ManagedExportApplication? Application, IReadOnlyList<string> Scopes, string Status, DateTimeOffset? CreatedAt);

/// <summary>
/// One Session row of a User, live or ended, in its export (Story 5.8): its ID, start, authentication time, methods as stored,
/// <c>database</c> when it was started through the Tenant's database Connection, else null, its idle and absolute expiry, when
/// and why it ended (null while it hasn't), and its Token Families, newest first. Never its identifier or a hash.
/// </summary>
public sealed record ManagedExportSession(
    Guid Id,
    DateTimeOffset StartedAt,
    DateTimeOffset AuthenticatedAt,
    IReadOnlyList<string> Methods,
    string? Connection,
    DateTimeOffset IdleExpiresAt,
    DateTimeOffset AbsoluteExpiresAt,
    DateTimeOffset? EndedAt,
    string? EndReason,
    IReadOnlyList<ManagedExportAuthorization> Authorizations);

/// <summary>Where the next page of a User's exported Sessions starts: after this Session, newest first.</summary>
public sealed record ManagedExportSessionCursor(DateTimeOffset StartedAt, Guid Id);

/// <summary>A page of a User's exported Sessions, newest first, and where the next starts (null on the last), when <see cref="Status"/> is <see cref="UserExportStatus.Done"/>.</summary>
public sealed record UserExportSessionPage(UserExportStatus Status, IReadOnlyList<ManagedExportSession> Sessions, ManagedExportSessionCursor? Next);

/// <summary>
/// One Log event whose Actor or target is the exported User (Story 5.8): its envelope as a Log search gives it, and its detail
/// row, null when it has none, when another Actor caused it, or when the caller doesn't hold <c>tenant.log_detail.read</c>.
/// </summary>
public sealed record ManagedExportLogEvent(Gatekeep.Modules.Audit.Contracts.TenantLogEntry Entry, Gatekeep.Modules.Audit.Contracts.TenantLogDetail? Detail);

/// <summary>A page of the exported User's Log events, newest first, and the last one's ID when an older page follows, when <see cref="Status"/> is <see cref="UserExportStatus.Done"/>.</summary>
public sealed record UserExportLogPage(UserExportStatus Status, IReadOnlyList<ManagedExportLogEvent> Events, Guid? Next);

/// <summary>A User's deletion's result: the <c>identity.user.purge</c> Operation when <see cref="Status"/> is <see cref="UserDeleteStatus.Started"/>.</summary>
public sealed record UserDeleteResult(UserDeleteStatus Status, ManagedOperation? Operation = null);

/// <summary>How a User's erasure ended (Story 5.9).</summary>
public enum UserEraseStatus
{
    /// <summary>
    /// The User is marked deleted and for erasure, its Sessions and Token Families are ended and its event written in the
    /// Tenant context; the result holds the purge Operation, started now in the Deployment context, or the active one for the
    /// Tenant (a failed one reopened by a retry). The caller commits the Tenant context, then the Deployment one.
    /// </summary>
    Started,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was written.</summary>
    Forbidden,

    /// <summary>The path Tenant has no live User by that ID: an unknown one, a deleted one and another Tenant's alike. Nothing was written.</summary>
    NotFound,

    /// <summary>
    /// No purge Operation could be started or found. The erasure is written in the Tenant context, which the caller commits;
    /// the hourly sweep's purge finishes it. The route answers it as unavailable.
    /// </summary>
    PurgeNotStarted,
}

/// <summary>A User's erasure's result: the <c>identity.user.purge</c> Operation when <see cref="Status"/> is <see cref="UserEraseStatus.Started"/>.</summary>
public sealed record UserEraseResult(UserEraseStatus Status, ManagedOperation? Operation = null);

/// <summary>
/// A Tenant's Users (Stories 5.1 and 5.2, FR-30): listed, searched and viewed with <c>tenant.users.read</c>, in the path Tenant's own context,
/// deciding the capability again (AD-5) from the grant the request checks read; created and sent a password setup link with
/// <c>tenant.users.manage</c> (Story 5.3, FR-31); and blocked, unblocked and signed out with it (Story 5.4, FR-31, FR-48).
/// Identity owns the rows; only credential-free columns are read.
/// </summary>
public interface IUserManagement
{
    /// <summary>
    /// One page of the path Tenant's Users matching <paramref name="search"/>, at most <paramref name="limit"/>, newest
    /// first, after <paramref name="after"/>. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserPageResult> ListAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        UserSearch search,
        Guid? after,
        int limit,
        CancellationToken cancellationToken);

    /// <summary>
    /// One of the path Tenant's Users by ID with its live Sessions (Story 5.2), at most <paramref name="sessionLimit"/>,
    /// newest first, and its last login. Another Tenant's User is <see cref="UserDetailStatus.NotFound"/>, as an unknown
    /// one is. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserDetailResult> GetAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        int sessionLimit,
        CancellationToken cancellationToken);

    /// <summary>
    /// Creates a User in the path Tenant with <paramref name="email"/>, trimmed (Story 5.3, FR-31): unverified, with no
    /// password, writing <c>identity.user.created</c> by the caller in the same command. An email that is missing, empty,
    /// longer than 254 characters or not an address is <see cref="UserCreateStatus.Invalid"/>; one the Tenant has already,
    /// ignoring case, <see cref="UserCreateStatus.EmailTaken"/>; each writing nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserCreateResult> CreateAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        string? email,
        CancellationToken cancellationToken);

    /// <summary>
    /// Sends the path Tenant's User <paramref name="userId"/> a link to set its password (Story 5.3), in one command: every
    /// unused earlier account setup link is deleted, a new one stored (its SHA-256 only), the verification email queued with
    /// the link as its credential, encrypted by <paramref name="custody"/> under the Tenant's <c>payload</c> key, and
    /// <c>identity.user.verification_sent</c> written by the caller. The email worker's per-recipient limit still applies,
    /// and a send past it is dropped. The link is never returned.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserVerificationStatus> SendVerificationAsync(
        CommandContext tenantContext,
        IKeyCustody? custody,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken);

    /// <summary>
    /// Blocks the path Tenant's User <paramref name="userId"/> (Story 5.4, FR-31, FR-48), in one command: its block mark is
    /// set, <c>identity.user.blocked</c> written by the caller, and every Session and Token Family of the User ended through
    /// the one revocation path with the reason <c>user_blocked</c>, which writes <c>sessions.access.revoked</c>. Access tokens
    /// stay valid until they expire. A User blocked already is <see cref="UserBlockActionStatus.AlreadyBlocked"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserBlockActionStatus> BlockAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken);

    /// <summary>
    /// Unblocks the path Tenant's User <paramref name="userId"/> (Story 5.4): its block mark is cleared and
    /// <c>identity.user.unblocked</c> written by the caller. Nothing is revoked. A User not blocked is
    /// <see cref="UserBlockActionStatus.NotBlocked"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserBlockActionStatus> UnblockAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken);

    /// <summary>
    /// Ends one Session of the path Tenant's User <paramref name="userId"/> (Story 5.4, FR-48) and revokes its Token Families,
    /// through the one revocation path with the reason <c>admin_revoke</c>, by the caller. The User's other Sessions stay.
    /// A Session that isn't the User's, has ended, or is unknown is <see cref="UserSessionRevokeStatus.NotFound"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserSessionRevokeStatus> RevokeSessionAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        Guid sessionId,
        CancellationToken cancellationToken);

    /// <summary>
    /// Ends every Session of the path Tenant's User <paramref name="userId"/> (Story 5.4, FR-48) and revokes every Token Family
    /// anchored to them, through the one revocation path with the reason <c>admin_revoke</c>, by the caller. It runs, and
    /// writes its event, even when the User has no live Session.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserSessionRevokeStatus> RevokeSessionsAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken);

    /// <summary>
    /// Deletes the path Tenant's User <paramref name="userId"/> (Story 5.5, FR-31, FR-48, AD-30) with
    /// <c>tenant.users.manage</c>. In <paramref name="tenantContext"/>, the path Tenant's own: the capability, then the User's
    /// deletion mark, so every read treats it as unknown at once; every Session and Token Family of the User ended through the
    /// one revocation path with the reason <c>user_deleted</c> (<c>sessions.access.revoked</c>); and
    /// <c>identity.user.deleted</c> by the caller. Then, in <paramref name="deploymentContext"/>, the Tenant's
    /// <c>identity.user.purge</c> Operation is started; when one is already running for the Tenant, that one is returned, and
    /// when one has failed, it is retried, which reopens only its failed steps. Its stage purges every deleted User of the
    /// Tenant. The caller commits the Tenant context first and the Deployment one only once that has committed; a Deployment
    /// context left uncommitted after that leaves the User deleted, hidden and revoked, and the next deletion's Operation
    /// purges it. On any status but <see cref="UserDeleteStatus.Started"/> the caller commits neither. The Log's records are
    /// never touched.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// <paramref name="tenantContext"/> isn't <paramref name="tenantId"/>'s, or <paramref name="deploymentContext"/> has a Tenant.
    /// </exception>
    [StateChanging]
    Task<UserDeleteResult> DeleteAsync(
        CommandContext tenantContext,
        CommandContext deploymentContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken);

    /// <summary>
    /// Erases the path Tenant's User <paramref name="userId"/>'s data (Story 5.9, FR-49, FR-48, NFR-14, AD-30) with
    /// <c>tenant.user_data.erase</c>. In <paramref name="tenantContext"/>, the path Tenant's own: the capability, then, in one
    /// statement locking the live User, its deletion and erasure marks at the same instant, so every read treats it as
    /// unknown at once; every Session and Token Family of the User ended through the one revocation path with the reason
    /// <c>user_deleted</c> (<c>sessions.access.revoked</c>); and <c>identity.user.erased</c> by the caller, with no detail.
    /// Then, in <paramref name="deploymentContext"/>, the Tenant's <c>identity.user.purge</c> Operation is started, found or
    /// retried exactly as <see cref="DeleteAsync"/> does; its stage removes the User's rows and, for a User so marked, every
    /// <c>audit_detail</c> row about it, never an <c>audit_event</c> row. The caller commits the Tenant context first and
    /// the Deployment one only once that has committed, and on <see cref="UserEraseStatus.PurgeNotStarted"/> commits the
    /// Tenant context alone, for the hourly sweep. On <see cref="UserEraseStatus.Forbidden"/> and
    /// <see cref="UserEraseStatus.NotFound"/> it commits neither.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// <paramref name="tenantContext"/> isn't <paramref name="tenantId"/>'s, or <paramref name="deploymentContext"/> has a Tenant.
    /// </exception>
    [StateChanging]
    Task<UserEraseResult> EraseAsync(
        CommandContext tenantContext,
        CommandContext deploymentContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken);

    /// <summary>
    /// The Roles the path Tenant's User <paramref name="userId"/> holds, by name, and its effective Permissions across every
    /// API, each once, by API name then value (Story 5.7), with <c>tenant.users.read</c>. An unknown, deleted or other
    /// Tenant's User is <see cref="UserRolesStatus.NotFound"/>. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserRolesResult> ListRolesAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken);

    /// <summary>
    /// Assigns the path Tenant's Role <paramref name="roleId"/> to its User <paramref name="userId"/> (Story 5.7, FR-32) with
    /// <c>tenant.users.manage</c>, in one command: the User's row is locked, then the Role's, and the assignment and
    /// <c>directory.user.role_assigned</c> by the caller are written. An unknown User or Role is
    /// <see cref="UserRolesStatus.NotFound"/>; a Role it holds <see cref="UserRolesStatus.Taken"/>; a User already at
    /// <see cref="Gatekeep.Kernel.Limits.SecurityLimits.MaxRolesPerUser"/> <see cref="UserRolesStatus.LimitReached"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    [StateChanging]
    Task<UserRolesStatus> AssignRoleAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        Guid roleId,
        CancellationToken cancellationToken);

    /// <summary>
    /// Removes the Role <paramref name="roleId"/> from the path Tenant's User <paramref name="userId"/> (Story 5.7) with
    /// <c>tenant.users.manage</c>, writing <c>directory.user.role_removed</c> by the caller. An unknown User, or a Role it
    /// doesn't hold, is <see cref="UserRolesStatus.NotFound"/>. Its next token or refresh no longer carries the Role's
    /// Permissions.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    [StateChanging]
    Task<UserRolesStatus> RemoveRoleAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        Guid roleId,
        CancellationToken cancellationToken);

    /// <summary>
    /// Records the export of the path Tenant's User <paramref name="userId"/>'s data (Story 5.8, FR-49) with
    /// <c>tenant.user_data.export</c>, in one command: the live User's row is locked and <c>identity.user.exported</c> written
    /// by the caller, the User as target, with no detail. The caller commits it, and only then reads the document through
    /// <see cref="ReadExportProfileAsync"/>, <see cref="ReadExportSessionsAsync"/> and <see cref="ReadExportLogAsync"/>, so
    /// no disclosure goes unlogged. An unknown, deleted or other Tenant's User is <see cref="UserExportStatus.NotFound"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    [StateChanging]
    Task<UserExportStatus> ExportAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken);

    /// <summary>
    /// The first part of the path Tenant's live User <paramref name="userId"/>'s export (Story 5.8), with
    /// <c>tenant.user_data.export</c>: its profile, credential metadata, Roles and effective Permissions, read now. A User
    /// gone since the event is <see cref="UserExportStatus.NotFound"/>. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserExportProfileResult> ReadExportProfileAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken);

    /// <summary>
    /// One page of the User <paramref name="userId"/>'s Session rows, live and ended, for its export (Story 5.8), with
    /// <c>tenant.user_data.export</c>: at most <see cref="ManagementContract.UserExportPageSize"/>, newest first, after
    /// <paramref name="after"/>, each with its Token Families and their Applications' names. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserExportSessionPage> ReadExportSessionsAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        ManagedExportSessionCursor? after,
        CancellationToken cancellationToken);

    /// <summary>
    /// One page of the retained Log events whose Actor or target is the User <paramref name="userId"/>, for its export (Story
    /// 5.8), with <c>tenant.user_data.export</c>: at most <see cref="ManagementContract.UserExportPageSize"/>, newest first,
    /// older than <paramref name="after"/>, through the Tenant's Log search. Each event the User itself caused carries its
    /// detail row only when the caller also holds <c>tenant.log_detail.read</c>, the Log's own rule; another Actor's event never
    /// does, and no other <c>audit_detail</c> row is read. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<UserExportLogPage> ReadExportLogAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        Guid? after,
        CancellationToken cancellationToken);
}
