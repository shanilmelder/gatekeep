using Gatekeep.Kernel.Persistence;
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
/// One of a User's live Sessions as the User detail shows it (Story 5.2): when it started, when the User last
/// authenticated in it, its authentication methods as stored, <c>database</c> when it was started through the Tenant's
/// database Connection, else null, and when it expires, the earlier of its idle and absolute expiry. Never its ID, its
/// identifier or a hash.
/// </summary>
public sealed record ManagedUserSession(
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
/// Users whose email is (true, <c>active</c>) or isn't (false, <c>unverified</c>) verified.
/// </summary>
public sealed record UserSearch(
    string? Email = null,
    Guid? UserId = null,
    bool DatabaseConnection = false,
    bool? Verified = null)
{
    /// <summary>No filter: every User of the Tenant.</summary>
    public static UserSearch All { get; } = new();
}

/// <summary>
/// A User as the Users list shows it (Story 5.1): its ID, its email (null with none), <c>database</c> when it holds a
/// password on the Tenant's database Connection, else null, <c>unverified</c> or <c>active</c>, and when it was created.
/// Never a credential, hash, Session, token or terms field.
/// </summary>
public sealed record ManagedUser(Guid Id, string? Email, string? Connection, string Status, DateTimeOffset CreatedAt);

/// <summary>A page of Users when <see cref="Status"/> is <see cref="UserListStatus.Done"/>, newest first, and the next page's cursor.</summary>
public sealed record UserPageResult(UserListStatus Status, IReadOnlyList<ManagedUser> Users, Guid? NextAfter);

/// <summary>
/// A Tenant's Users (Stories 5.1 and 5.2, FR-30): listed, searched and viewed with <c>tenant.users.read</c>, in the path Tenant's own context,
/// deciding the capability again (AD-5) from the grant the request checks read. Identity owns the rows; only credential-free
/// columns are read.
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
}
