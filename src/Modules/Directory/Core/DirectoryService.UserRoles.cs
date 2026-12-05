using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Directory.Contracts;

namespace Gatekeep.Modules.Directory.Core;

/// <summary>
/// The Roles a User holds and the Permissions they give (Story 5.7, FR-32, FR-16): Directory owns <c>user_role</c>. The
/// User's own row is Identity's: a caller decides and locks it first, then calls here.
/// </summary>
internal sealed partial class DirectoryService
{
    public Task<IReadOnlyList<DirectoryUserRole>> ListUserRolesAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        return UserRoleRows.RolesAsync(context, userId, cancellationToken);
    }

    public Task<IReadOnlyList<DirectoryUserPermission>> ListUserPermissionsAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        return UserRoleRows.PermissionsAsync(context, userId, cancellationToken);
    }

    public Task<IReadOnlyList<string>> EffectivePermissionsAsync(CommandContext context, Guid userId, Guid apiId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        return UserRoleRows.EffectiveValuesAsync(context, userId, apiId, cancellationToken);
    }

    public Task<IReadOnlyList<DirectoryApiRole>> ListApiRolesAsync(CommandContext context, Guid apiId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        return UserRoleRows.ApiRolesAsync(context, apiId, cancellationToken);
    }

    public async Task<UserRoleWriteStatus> AssignUserRoleAsync(
        CommandContext context, Actor actor, Guid userId, Guid roleId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(actor);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A Role is assigned only in a Tenant context.");

        // The Role's key share-locked to the end of the caller's transaction, after the User's lock the caller holds: the
        // Role's deletion (FOR UPDATE) waits for the assignment, or the assignment waits for it and finds no Role.
        if (await RoleRows.FindAsync(context, roleId, RoleLock.KeyShare, cancellationToken) is null)
        {
            return UserRoleWriteStatus.NotFound;
        }

        if (await UserRoleRows.HoldsAsync(context, userId, roleId, cancellationToken))
        {
            return UserRoleWriteStatus.Taken;
        }

        // Counted in a statement of its own under the User's lock, so another assignment that waited on it is counted.
        if (await UserRoleRows.CountAsync(context, userId, cancellationToken) >= SecurityLimits.MaxRolesPerUser)
        {
            return UserRoleWriteStatus.LimitReached;
        }

        if (!await UserRoleRows.InsertAsync(context, tenantId, userId, roleId, cancellationToken))
        {
            return UserRoleWriteStatus.Taken;
        }

        await _audit.AppendAsync(
            context,
            new AuditEvent(DirectoryEvents.UserRoleAssigned.Code, actor, AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);

        return UserRoleWriteStatus.Done;
    }

    public async Task<UserRoleWriteStatus> RemoveUserRoleAsync(
        CommandContext context, Actor actor, Guid userId, Guid roleId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(actor);
        _ = context.TenantId ?? throw new InvalidOperationException("A Role is removed from a User only in a Tenant context.");

        if (!await UserRoleRows.DeleteAsync(context, userId, roleId, cancellationToken))
        {
            return UserRoleWriteStatus.NotFound;
        }

        await _audit.AppendAsync(
            context,
            new AuditEvent(DirectoryEvents.UserRoleRemoved.Code, actor, AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);

        return UserRoleWriteStatus.Done;
    }
}

/// <summary>Reads and writes <c>user_role</c> rows (Story 5.7), always in the context Tenant.</summary>
internal static class UserRoleRows
{
    private const string Holds =
        "SELECT EXISTS (SELECT 1 FROM user_role WHERE tenant_id = @tenant_id AND user_id = @user_id AND role_id = @role_id)";

    private const string Count = "SELECT count(*) FROM user_role WHERE tenant_id = @tenant_id AND user_id = @user_id";

    private const string Insert =
        """
        INSERT INTO user_role (tenant_id, user_id, role_id)
        VALUES (@tenant_id, @user_id, @role_id)
        ON CONFLICT DO NOTHING
        """;

    private const string Delete =
        "DELETE FROM user_role WHERE tenant_id = @tenant_id AND user_id = @user_id AND role_id = @role_id";

    // A Role's holders, removed before the Role, never by a cascade; which Users, for their events.
    private const string DeleteOfRole =
        "DELETE FROM user_role WHERE tenant_id = @tenant_id AND role_id = @role_id RETURNING user_id";

    // Story 5.5's purge of deleted Users: their rows before the Users. It runs as gk_worker, naming only tenant_id and user_id.
    private const string DeleteOfUsers =
        "DELETE FROM user_role WHERE tenant_id = @tenant_id AND user_id = ANY (@user_ids)";

    // By name, compared case-insensitively (unique per Tenant), then ID.
    private const string Roles =
        """
        SELECT r.id, r.name, r.description
        FROM user_role ur
        JOIN role r ON r.tenant_id = ur.tenant_id AND r.id = ur.role_id
        WHERE ur.tenant_id = @tenant_id AND ur.user_id = @user_id
        ORDER BY lower(r.name), r.id
        """;

    // Every API's, each Permission once however many Roles hold it; joined to permission and api, so only a Permission that
    // still exists is listed. By API name compared case-insensitively, as the other lists, then API ID, then value.
    private const string Permissions =
        """
        SELECT d.name, d.id, d.value, d.identifier, d.rbac, d.description
        FROM (
          SELECT DISTINCT a.name, a.id, p.value, a.identifier, a.rbac, p.description
          FROM user_role ur
          JOIN role_permission rp ON rp.tenant_id = ur.tenant_id AND rp.role_id = ur.role_id
          JOIN permission p ON p.tenant_id = rp.tenant_id AND p.api_id = rp.api_id AND p.value = rp.value
          JOIN api a ON a.tenant_id = rp.tenant_id AND a.id = rp.api_id
          WHERE ur.tenant_id = @tenant_id AND ur.user_id = @user_id
        ) d
        ORDER BY lower(d.name), d.id, d.value
        """;

    // A token's read (as gk_hosted): only user_role and role_permission's keys, never a Role's name or description. Every
    // role_permission row references a Permission that exists (ON DELETE RESTRICT), so no join to permission is needed.
    private const string EffectiveValues =
        """
        SELECT DISTINCT rp.value
        FROM user_role ur
        JOIN role_permission rp ON rp.tenant_id = ur.tenant_id AND rp.role_id = ur.role_id
        WHERE ur.tenant_id = @tenant_id AND ur.user_id = @user_id AND rp.api_id = @api_id
        """;

    // The RBAC matrix's columns: only the Roles holding at least one of the API's Permissions, by name then ID.
    private const string ApiRoles =
        """
        SELECT r.id, r.name, rp.value
        FROM role_permission rp
        JOIN role r ON r.tenant_id = rp.tenant_id AND r.id = rp.role_id
        WHERE rp.tenant_id = @tenant_id AND rp.api_id = @api_id
        ORDER BY lower(r.name), r.id
        """;

    public static async Task<bool> HoldsAsync(CommandContext context, Guid userId, Guid roleId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Holds;
        AddKey(command, context, userId, roleId);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    public static async Task<long> CountAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Count;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "user_id", userId);
        return await command.ExecuteScalarAsync(cancellationToken) is long count ? count : 0;
    }

    public static async Task<bool> InsertAsync(CommandContext context, Guid tenantId, Guid userId, Guid roleId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Insert;
        DirectoryService.Add(command, "tenant_id", tenantId);
        DirectoryService.Add(command, "user_id", userId);
        DirectoryService.Add(command, "role_id", roleId);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    /// <summary>Deletes one Role from the User. Whether the User held it.</summary>
    public static async Task<bool> DeleteAsync(CommandContext context, Guid userId, Guid roleId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Delete;
        AddKey(command, context, userId, roleId);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    /// <summary>Deletes every holder of the Role: the Users that held it, in ID order.</summary>
    public static async Task<IReadOnlyList<Guid>> DeleteOfRoleAsync(CommandContext context, Guid roleId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = DeleteOfRole;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "role_id", roleId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var users = new List<Guid>();
        while (await reader.ReadAsync(cancellationToken))
        {
            users.Add(reader.GetGuid(0));
        }

        users.Sort();
        return users;
    }

    /// <summary>Deletes every Role the Users hold. An empty list deletes nothing.</summary>
    public static async Task DeleteOfUsersAsync(CommandContext context, IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(userIds);
        var tenantId = TenantOf(context);
        if (userIds.Count == 0)
        {
            return;
        }

        await using var command = context.CreateCommand();
        command.CommandText = DeleteOfUsers;
        DirectoryService.Add(command, "tenant_id", tenantId);
        DirectoryService.Add(command, "user_ids", userIds.ToArray());
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public static async Task<IReadOnlyList<DirectoryUserRole>> RolesAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Roles;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "user_id", userId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var roles = new List<DirectoryUserRole>();
        while (await reader.ReadAsync(cancellationToken))
        {
            roles.Add(new DirectoryUserRole(reader.GetGuid(0), reader.GetString(1), reader.GetString(2)));
        }

        return roles;
    }

    public static async Task<IReadOnlyList<DirectoryUserPermission>> PermissionsAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Permissions;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "user_id", userId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var permissions = new List<DirectoryUserPermission>();
        while (await reader.ReadAsync(cancellationToken))
        {
            permissions.Add(new DirectoryUserPermission(
                reader.GetGuid(1), reader.GetString(0), reader.GetString(3), reader.GetBoolean(4), reader.GetString(2), reader.GetString(5)));
        }

        return permissions;
    }

    /// <summary>The values of the API's Permissions the User's Roles hold, each once, in ordinal order.</summary>
    public static async Task<IReadOnlyList<string>> EffectiveValuesAsync(CommandContext context, Guid userId, Guid apiId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = EffectiveValues;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "user_id", userId);
        DirectoryService.Add(command, "api_id", apiId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var values = new List<string>();
        while (await reader.ReadAsync(cancellationToken))
        {
            values.Add(reader.GetString(0));
        }

        values.Sort(StringComparer.Ordinal);
        return values;
    }

    /// <summary>The Roles holding any of the API's Permissions, by name then ID, each one's values in ordinal order.</summary>
    public static async Task<IReadOnlyList<DirectoryApiRole>> ApiRolesAsync(CommandContext context, Guid apiId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = ApiRoles;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "api_id", apiId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var roles = new List<(Guid Id, string Name, List<string> Values)>();
        while (await reader.ReadAsync(cancellationToken))
        {
            var id = reader.GetGuid(0);
            if (roles.Count == 0 || roles[^1].Id != id)
            {
                roles.Add((id, reader.GetString(1), []));
            }

            roles[^1].Values.Add(reader.GetString(2));
        }

        return [.. roles.Select(r =>
        {
            r.Values.Sort(StringComparer.Ordinal);
            return new DirectoryApiRole(r.Id, r.Name, r.Values);
        })];
    }

    private static void AddKey(System.Data.Common.DbCommand command, CommandContext context, Guid userId, Guid roleId)
    {
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "user_id", userId);
        DirectoryService.Add(command, "role_id", roleId);
    }

    private static Guid TenantOf(CommandContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.TenantId
            ?? throw new InvalidOperationException("A User's Roles are read only in a Tenant context.");
    }
}
