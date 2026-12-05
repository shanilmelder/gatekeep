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

/// <summary>A User's deletion's result: the <c>identity.user.purge</c> Operation when <see cref="Status"/> is <see cref="UserDeleteStatus.Started"/>.</summary>
public sealed record UserDeleteResult(UserDeleteStatus Status, ManagedOperation? Operation = null);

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
}
