using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Management.Contracts;

namespace Gatekeep.Modules.Management.Core;

/// <summary>
/// The Roles pages' reads and writes (Story 5.6), over Directory's contract: Host.Admin never reaches Directory itself.
/// Every call decides its capability again (AD-5) and refuses with <see cref="RoleStatus.Forbidden"/>.
/// </summary>
internal sealed class RoleManagement(IAuditAppender appender) : IRoleManagement
{
    private readonly IDirectory _directory = DirectoryContract.CreateDirectory(appender, TimeProvider.System);

    public async Task<RolePageResult> ListAsync(
        CommandContext tenantContext, Principal principal, TenantRoleGrant? grant, Guid tenantId, string? cursor, int limit, CancellationToken cancellationToken)
    {
        RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantConfigurationRead, principal, grant, tenantId))
        {
            return new RolePageResult(RoleStatus.Forbidden, [], null);
        }

        RoleCursor? after = null;
        if (cursor is not null)
        {
            if (!RoleCursor.TryParse(cursor, out var parsed))
            {
                return new RolePageResult(RoleStatus.Invalid, [], null);
            }

            after = parsed;
        }

        var page = await _directory.ListRolesPageAsync(tenantContext, after, limit, cancellationToken);
        return new RolePageResult(RoleStatus.Done, [.. page.Roles.Select(Managed)], page.NextAfter?.Format());
    }

    public async Task<RoleResult> GetAsync(
        CommandContext tenantContext, Principal principal, TenantRoleGrant? grant, Guid tenantId, Guid roleId, CancellationToken cancellationToken)
    {
        RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantConfigurationRead, principal, grant, tenantId))
        {
            return new RoleResult(RoleStatus.Forbidden);
        }

        return await DetailAsync(tenantContext, RoleStatus.Done, roleId, cancellationToken);
    }

    public async Task<RoleResult> CreateAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        string name,
        string? description,
        CancellationToken cancellationToken)
    {
        RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(name);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantRolesManage, principal, grant, tenantId))
        {
            return new RoleResult(RoleStatus.Forbidden);
        }

        // Every field named, before anything is written. Both are trimmed.
        var trimmedName = name.Trim();
        var trimmedDescription = description?.Trim() ?? string.Empty;
        var problems = DirectoryContract.CheckRole(trimmedName, trimmedDescription);
        if (problems.Count != 0)
        {
            return Invalid(problems);
        }

        var created = await _directory.CreateRoleAsync(tenantContext, ActorOf(principal), trimmedName, trimmedDescription, cancellationToken);
        return created.Status == RoleWriteStatus.Done
            ? new RoleResult(RoleStatus.Done, Managed(created.Role!), [])
            : new RoleResult(RoleStatus.NameTaken);
    }

    public async Task<RoleResult> UpdateAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid roleId,
        string? name,
        string? description,
        CancellationToken cancellationToken)
    {
        RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantRolesManage, principal, grant, tenantId))
        {
            return new RoleResult(RoleStatus.Forbidden);
        }

        var trimmedName = name?.Trim();
        var trimmedDescription = description?.Trim();
        var problems = DirectoryContract.CheckRole(trimmedName, trimmedDescription);
        if (problems.Count != 0)
        {
            return Invalid(problems);
        }

        var write = await _directory.UpdateRoleAsync(tenantContext, ActorOf(principal), roleId, trimmedName, trimmedDescription, cancellationToken);
        return write.Status switch
        {
            RoleWriteStatus.Done => await DetailAsync(tenantContext, RoleStatus.Done, roleId, cancellationToken),
            RoleWriteStatus.Unchanged => await DetailAsync(tenantContext, RoleStatus.Unchanged, roleId, cancellationToken),
            RoleWriteStatus.NotFound => new RoleResult(RoleStatus.NotFound),
            RoleWriteStatus.NameTaken => new RoleResult(RoleStatus.NameTaken),
            _ => throw new System.Diagnostics.UnreachableException($"Unhandled Role write status {write.Status}."),
        };
    }

    public async Task<RoleResult> DeleteAsync(
        CommandContext tenantContext, Principal principal, TenantRoleGrant? grant, Guid tenantId, Guid roleId, CancellationToken cancellationToken)
    {
        RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantRolesManage, principal, grant, tenantId))
        {
            return new RoleResult(RoleStatus.Forbidden);
        }

        return await _directory.DeleteRoleAsync(tenantContext, ActorOf(principal), roleId, cancellationToken)
            ? new RoleResult(RoleStatus.Done)
            : new RoleResult(RoleStatus.NotFound);
    }

    public async Task<RoleResult> AddPermissionAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid roleId,
        Guid apiId,
        string value,
        CancellationToken cancellationToken)
    {
        RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(value);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantRolesManage, principal, grant, tenantId))
        {
            return new RoleResult(RoleStatus.Forbidden);
        }

        var write = await _directory.AddRolePermissionAsync(tenantContext, ActorOf(principal), roleId, apiId, value, cancellationToken);
        return Written(write);
    }

    public async Task<RoleResult> RemovePermissionAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid roleId,
        Guid apiId,
        string value,
        CancellationToken cancellationToken)
    {
        RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(value);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantRolesManage, principal, grant, tenantId))
        {
            return new RoleResult(RoleStatus.Forbidden);
        }

        var write = await _directory.RemoveRolePermissionAsync(tenantContext, ActorOf(principal), roleId, apiId, value, cancellationToken);
        return Written(write);
    }

    public async Task<ApiRoleMatrixResult> GetApiMatrixAsync(
        CommandContext tenantContext, Principal principal, TenantRoleGrant? grant, Guid tenantId, Guid apiId, CancellationToken cancellationToken)
    {
        RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantConfigurationRead, principal, grant, tenantId))
        {
            return new ApiRoleMatrixResult(RoleStatus.Forbidden);
        }

        // No Role ever holds a Management API Permission, so the built-in API has no matrix: the same 404 as none.
        if (await _directory.FindApiAsync(tenantContext, apiId, cancellationToken) is not { BuiltIn: false } api)
        {
            return new ApiRoleMatrixResult(RoleStatus.NotFound);
        }

        // Null when the API is gone since it was found (deleted mid-read): the same 404, never an empty matrix.
        if (await _directory.ListPermissionsAsync(tenantContext, apiId, cancellationToken) is not { } permissions)
        {
            return new ApiRoleMatrixResult(RoleStatus.NotFound);
        }

        var roles = await _directory.ListApiRolesAsync(tenantContext, apiId, cancellationToken);
        return new ApiRoleMatrixResult(
            RoleStatus.Done,
            new ApiRoleMatrix(
                api.Id,
                api.Name,
                api.Identifier,
                api.Rbac,
                [.. permissions.Select(p => new ManagedPermission(p.Value, p.Description))],
                [.. roles.Select(r => new ManagedApiRole(r.Id, r.Name, r.Values))]));
    }

    private static RoleResult Written(RolePermissionWrite write) => write.Status switch
    {
        RolePermissionWriteStatus.Done => new RoleResult(RoleStatus.Done),
        RolePermissionWriteStatus.NotFound => new RoleResult(RoleStatus.NotFound),
        RolePermissionWriteStatus.BuiltIn => new RoleResult(RoleStatus.BuiltIn),
        RolePermissionWriteStatus.Taken => new RoleResult(RoleStatus.PermissionTaken),
        RolePermissionWriteStatus.PermissionUnknown =>
            new RoleResult(RoleStatus.Invalid, Errors: [new RoleFieldError(write.Field ?? RoleFields.Value, RoleReasons.PermissionUnknown)]),
        RolePermissionWriteStatus.LimitReached =>
            new RoleResult(RoleStatus.Invalid, Errors: [new RoleFieldError(RoleFields.Permissions, RoleReasons.TooMany)]),
        _ => throw new System.Diagnostics.UnreachableException($"Unhandled Role Permission write status {write.Status}."),
    };

    /// <summary>The Role as it stands, with its Permissions, or <see cref="RoleStatus.NotFound"/>.</summary>
    private async Task<RoleResult> DetailAsync(CommandContext tenantContext, RoleStatus status, Guid roleId, CancellationToken cancellationToken)
    {
        if (await _directory.FindRoleAsync(tenantContext, roleId, cancellationToken) is not { } role)
        {
            return new RoleResult(RoleStatus.NotFound);
        }

        var permissions = await _directory.ListRolePermissionsAsync(tenantContext, roleId, cancellationToken);
        return new RoleResult(
            status,
            Managed(role),
            [.. permissions.Select(p => new ManagedRolePermission(p.ApiId, p.ApiName, p.ApiIdentifier, p.Value, p.Description))]);
    }

    private static RoleResult Invalid(IReadOnlyList<RoleFieldProblem> problems) =>
        new(RoleStatus.Invalid, Errors: [.. problems.Select(p => new RoleFieldError(p.Field, p.Reason))]);

    private static ManagedRole Managed(DirectoryRole role) => new(role.Id, role.Name, role.Description, role.PermissionCount, role.CreatedAt);

    /// <summary>Who a write is by: the Admin, or the machine client a Management API token names.</summary>
    private static Actor ActorOf(Principal principal) => principal switch
    {
        AdminPrincipal admin => Actor.Admin(admin.AdminId),
        MachinePrincipal machine => Actor.Client(machine.ClientId),
        _ => throw new ArgumentOutOfRangeException(nameof(principal)),
    };

    private static void RequireOwnContext(CommandContext context, Guid tenantId)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (tenantId == Guid.Empty || context.TenantId != tenantId)
        {
            throw new InvalidOperationException("A Tenant's Roles are read and written in its own context.");
        }
    }
}
