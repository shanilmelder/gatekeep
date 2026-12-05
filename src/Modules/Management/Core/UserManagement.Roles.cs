using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Management.Contracts;

namespace Gatekeep.Modules.Management.Core;

/// <summary>
/// A User's Roles (Story 5.7, FR-32): read with <c>tenant.users.read</c>, assigned and removed with
/// <c>tenant.users.manage</c>, from the User page. Identity decides and locks the User; Directory owns the assignments.
/// </summary>
internal sealed partial class UserManagement
{
    public async Task<UserRolesResult> ListRolesAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersRead, principal, grant, tenantId))
        {
            return new UserRolesResult(UserRolesStatus.Forbidden);
        }

        if (userId == Guid.Empty || await IdentityContract.GetUserAsync(tenantContext, userId, null, cancellationToken) is null)
        {
            return new UserRolesResult(UserRolesStatus.NotFound);
        }

        var roles = await _directory.ListUserRolesAsync(tenantContext, userId, cancellationToken);
        var permissions = await _directory.ListUserPermissionsAsync(tenantContext, userId, cancellationToken);
        return new UserRolesResult(
            UserRolesStatus.Done,
            [.. roles.Select(r => new ManagedUserRole(r.Id, r.Name, r.Description))],
            [.. permissions.Select(p => new ManagedUserPermission(p.ApiId, p.ApiName, p.ApiIdentifier, p.ApiRbac, p.Value, p.Description))]);
    }

    public async Task<UserRolesStatus> AssignRoleAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        Guid roleId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersManage, principal, grant, tenantId))
        {
            return UserRolesStatus.Forbidden;
        }

        // The User's row first, locked to the end of the command: assignments to one User serialise, so its limit holds,
        // and its deletion either waits or is seen. Then Directory locks the Role.
        if (userId == Guid.Empty || !await IdentityContract.LockLiveUserAsync(tenantContext, userId, cancellationToken))
        {
            return UserRolesStatus.NotFound;
        }

        return await _directory.AssignUserRoleAsync(tenantContext, ActorOf(principal), userId, roleId, cancellationToken) switch
        {
            UserRoleWriteStatus.Done => UserRolesStatus.Done,
            UserRoleWriteStatus.NotFound => UserRolesStatus.NotFound,
            UserRoleWriteStatus.Taken => UserRolesStatus.Taken,
            UserRoleWriteStatus.LimitReached => UserRolesStatus.LimitReached,
            var status => throw new System.Diagnostics.UnreachableException($"Unhandled User Role write status {status}."),
        };
    }

    public async Task<UserRolesStatus> RemoveRoleAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        Guid roleId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersManage, principal, grant, tenantId))
        {
            return UserRolesStatus.Forbidden;
        }

        if (userId == Guid.Empty || !await IdentityContract.LockLiveUserAsync(tenantContext, userId, cancellationToken))
        {
            return UserRolesStatus.NotFound;
        }

        return await _directory.RemoveUserRoleAsync(tenantContext, ActorOf(principal), userId, roleId, cancellationToken) == UserRoleWriteStatus.Done
            ? UserRolesStatus.Done
            : UserRolesStatus.NotFound;
    }
}
