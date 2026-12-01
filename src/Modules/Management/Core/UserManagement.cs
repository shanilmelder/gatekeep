using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Management.Contracts;

namespace Gatekeep.Modules.Management.Core;

/// <summary>
/// The Users page's list and search (Story 5.1), over Identity's contract, with the database Connection read through
/// Directory's: Host.Admin never reaches either itself. The capability is decided again here (AD-5).
/// </summary>
internal sealed class UserManagement(IAuditAppender appender) : IUserManagement
{
    private readonly IDirectory _directory = DirectoryContract.CreateDirectory(appender, TimeProvider.System);

    public async Task<UserPageResult> ListAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        UserSearch search,
        Guid? after,
        int limit,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(search);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersRead, principal, grant, tenantId))
        {
            return new UserPageResult(UserListStatus.Forbidden, [], null);
        }

        // v1's one Connection: a User holding a password made under it shows it, and the filter matches it.
        var database = (await _directory.FindDatabaseConnectionAsync(tenantContext, cancellationToken))?.Id;
        if (search.DatabaseConnection && database is null)
        {
            return new UserPageResult(UserListStatus.Done, [], null);
        }

        var filter = new UserDirectoryFilter(
            search.Email,
            search.UserId,
            search.DatabaseConnection ? database : null,
            search.Verified);
        var page = await IdentityContract.ListUsersAsync(tenantContext, filter, database, after, limit, cancellationToken);
        return new UserPageResult(
            UserListStatus.Done,
            [.. page.Users.Select(u => new ManagedUser(
                u.Id,
                u.Email,
                database is { } id && u.ConnectionId == id ? ManagementContract.DatabaseConnectionId : null,
                u.Verified ? ManagementContract.UserStatusActive : ManagementContract.UserStatusUnverified,
                u.CreatedAt))],
            page.NextAfter);
    }
}
