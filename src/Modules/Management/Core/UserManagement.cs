using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Management.Core;

/// <summary>
/// The Users page's list and search (Story 5.1) and the User detail (Story 5.2), over Identity's contract and, for a User's
/// Sessions, Sessions', with the database Connection read through Directory's: Host.Admin never reaches any of them itself. The capability is decided again here (AD-5).
/// </summary>
internal sealed class UserManagement(IAuditAppender appender) : IUserManagement
{
    private readonly IDirectory _directory = DirectoryContract.CreateDirectory(appender, TimeProvider.System);

    private readonly TimeProvider _time = TimeProvider.System;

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
            [.. page.Users.Select(u => Managed(u, database))],
            page.NextAfter);
    }

    public async Task<UserDetailResult> GetAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        int sessionLimit,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersRead, principal, grant, tenantId))
        {
            return new UserDetailResult(UserDetailStatus.Forbidden);
        }

        var database = (await _directory.FindDatabaseConnectionAsync(tenantContext, cancellationToken))?.Id;
        if (await IdentityContract.GetUserAsync(tenantContext, userId, database, cancellationToken) is not { } user)
        {
            return new UserDetailResult(UserDetailStatus.NotFound);
        }

        var sessions = await SessionsContract.ListUserSessionsAsync(tenantContext, userId, _time.GetUtcNow(), sessionLimit, cancellationToken);
        return new UserDetailResult(
            UserDetailStatus.Done,
            new ManagedUserDetail(
                Managed(user, database),
                user.Verified,
                sessions.LastLoginAt,
                [.. sessions.Sessions.Select(s => new ManagedUserSession(
                    s.StartedAt, s.AuthenticatedAt, s.Methods, ConnectionOf(s.ConnectionId, database), s.ExpiresAt))],
                sessions.MoreSessions));
    }

    private static ManagedUser Managed(UserDirectoryEntry user, Guid? database) => new(
        user.Id,
        user.Email,
        ConnectionOf(user.ConnectionId, database),
        user.Verified ? ManagementContract.UserStatusActive : ManagementContract.UserStatusUnverified,
        user.CreatedAt);

    // v1's one Connection: database when it is the Tenant's database Connection, else none shown.
    private static string? ConnectionOf(Guid? connectionId, Guid? database) =>
        database is { } id && connectionId == id ? ManagementContract.DatabaseConnectionId : null;
}
