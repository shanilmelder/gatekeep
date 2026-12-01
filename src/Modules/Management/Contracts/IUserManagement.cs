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
/// A Tenant's Users (Story 5.1, FR-30): listed and searched with <c>tenant.users.read</c>, in the path Tenant's own context,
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
}
