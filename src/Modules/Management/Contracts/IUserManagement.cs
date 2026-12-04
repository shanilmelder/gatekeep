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

/// <summary>
/// A Tenant's Users (Stories 5.1 and 5.2, FR-30): listed, searched and viewed with <c>tenant.users.read</c>, in the path Tenant's own context,
/// deciding the capability again (AD-5) from the grant the request checks read; created and sent a password setup link with
/// <c>tenant.users.manage</c> (Story 5.3, FR-31). Identity owns the rows; only credential-free columns are read.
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
}
