using System.Data.Common;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Directory.Contracts;

namespace Gatekeep.Modules.Directory.Core;

/// <summary>Roles and the Permissions they hold (Story 5.6, FR-32): Directory owns <c>role</c> and <c>role_permission</c>.</summary>
internal sealed partial class DirectoryService
{
    public Task<DirectoryRolePage> ListRolesPageAsync(CommandContext context, RoleCursor? after, int limit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        return RoleRows.ListPageAsync(context, after, limit, cancellationToken);
    }

    public Task<DirectoryRole?> FindRoleAsync(CommandContext context, Guid id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        return RoleRows.FindAsync(context, id, RoleLock.None, cancellationToken);
    }

    public Task<IReadOnlyList<DirectoryRolePermission>> ListRolePermissionsAsync(CommandContext context, Guid roleId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        return RoleRows.PermissionsAsync(context, roleId, cancellationToken);
    }

    public async Task<RoleWrite> CreateRoleAsync(CommandContext context, Actor actor, string name, string description, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(description);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A Role is created only in a Tenant context.");

        if (RoleRules.Check(name, description).Count != 0)
        {
            throw new ArgumentException("The Role's name or description breaks a rule.", nameof(name));
        }

        var now = _time.GetUtcNow();
        var id = Guid.CreateVersion7(now);
        if (!await RoleRows.InsertAsync(context, tenantId, id, name, description, now, cancellationToken))
        {
            return new RoleWrite(RoleWriteStatus.NameTaken);
        }

        await _audit.AppendAsync(
            context,
            new AuditEvent(DirectoryEvents.RoleCreated.Code, actor, AuditTargetKind.Role, id),
            detail: null,
            cancellationToken);

        return new RoleWrite(RoleWriteStatus.Done, new DirectoryRole(id, name, description, 0, now));
    }

    public async Task<RoleWrite> UpdateRoleAsync(
        CommandContext context, Actor actor, Guid id, string? name, string? description, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(actor);
        _ = context.TenantId ?? throw new InvalidOperationException("A Role is updated only in a Tenant context.");

        if (RoleRules.Check(name, description).Count != 0)
        {
            throw new ArgumentException("The Role's name or description breaks a rule.", nameof(name));
        }

        // Decided under the row's lock, on the same row the update then writes.
        if (await RoleRows.FindAsync(context, id, RoleLock.NoKeyUpdate, cancellationToken) is not { } current)
        {
            return new RoleWrite(RoleWriteStatus.NotFound);
        }

        var newName = name ?? current.Name;
        var newDescription = description ?? current.Description;

        // Nothing to change: no write and no event. A change of case alone is a change.
        if (string.Equals(newName, current.Name, StringComparison.Ordinal)
            && string.Equals(newDescription, current.Description, StringComparison.Ordinal))
        {
            return new RoleWrite(RoleWriteStatus.Unchanged, current);
        }

        if (await RoleRows.NameTakenAsync(context, id, newName, cancellationToken))
        {
            return new RoleWrite(RoleWriteStatus.NameTaken);
        }

        // A concurrent rename to the same name that won after the check above trips role_name_unique: that is the same
        // taken name, answered as such, with the caller's transaction still usable.
        switch (await RoleRows.UpdateAsync(context, id, newName, newDescription, cancellationToken))
        {
            case RoleUpdate.NameTaken:
                return new RoleWrite(RoleWriteStatus.NameTaken);
            case RoleUpdate.NotFound:
                return new RoleWrite(RoleWriteStatus.NotFound);
        }

        await _audit.AppendAsync(
            context,
            new AuditEvent(DirectoryEvents.RoleUpdated.Code, actor, AuditTargetKind.Role, id),
            detail: null,
            cancellationToken);

        return new RoleWrite(RoleWriteStatus.Done, current with { Name = newName, Description = newDescription });
    }

    public async Task<bool> DeleteRoleAsync(CommandContext context, Actor actor, Guid id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(actor);
        _ = context.TenantId ?? throw new InvalidOperationException("A Role is deleted only in a Tenant context.");

        // FOR UPDATE: a Permission add, which takes the Role's lock first, waits, then finds no Role.
        if (await RoleRows.FindAsync(context, id, RoleLock.Update, cancellationToken) is null)
        {
            return false;
        }

        // Its holders and Permissions first, never by a cascade: user_role's and role_permission's foreign keys refuse the
        // Role's delete while any is left.
        if (await RoleRows.DeleteAsync(context, id, cancellationToken) is not { } holders)
        {
            return false;
        }

        // Story 5.7: each User that held it loses it, by the same Actor, as a removal would: one event per User, all written
        // in one statement, not a round-trip each.
        await _audit.AppendManyAsync(
            context,
            [.. holders.Select(userId => new AuditEvent(DirectoryEvents.UserRoleRemoved.Code, actor, AuditTargetKind.User, userId))],
            cancellationToken);

        await _audit.AppendAsync(
            context,
            new AuditEvent(DirectoryEvents.RoleDeleted.Code, actor, AuditTargetKind.Role, id),
            detail: null,
            cancellationToken);

        return true;
    }

    public async Task<RolePermissionWrite> AddRolePermissionAsync(
        CommandContext context, Actor actor, Guid roleId, Guid apiId, string value, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(value);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A Role's Permission is added only in a Tenant context.");

        // Under the Role's row lock, held to the end of the caller's transaction: a deletion waits, and so does another add.
        if (await RoleRows.FindAsync(context, roleId, RoleLock.NoKeyUpdate, cancellationToken) is null)
        {
            return new RolePermissionWrite(RolePermissionWriteStatus.NotFound);
        }

        // Under the API's row lock, as a grant is (Story 3.7): a Permission's removal, which takes the same lock, can't
        // remove the value between the check and the insert.
        if (await ApiRows.FindAsync(context, apiId, locked: true, cancellationToken) is not { } api)
        {
            return new RolePermissionWrite(RolePermissionWriteStatus.PermissionUnknown, RoleFields.Api);
        }

        // Before anything else about the value: no Role ever holds a Management API Permission (AD-33).
        if (api.BuiltIn)
        {
            return new RolePermissionWrite(RolePermissionWriteStatus.BuiltIn);
        }

        if (!(await ApiRows.PermissionValuesAsync(context, apiId, cancellationToken)).Contains(value))
        {
            return new RolePermissionWrite(RolePermissionWriteStatus.PermissionUnknown, RoleFields.Value);
        }

        if (await RoleRows.HoldsAsync(context, roleId, apiId, value, cancellationToken))
        {
            return new RolePermissionWrite(RolePermissionWriteStatus.Taken);
        }

        // Counted again in a statement of its own, now the lock is held: the locking read's count is of its snapshot from
        // before any wait, so an add that waited on another would miss the row that one just wrote.
        if (await RoleRows.CountPermissionsAsync(context, roleId, cancellationToken) >= SecurityLimits.MaxPermissionsPerRole)
        {
            return new RolePermissionWrite(RolePermissionWriteStatus.LimitReached, RoleFields.Permissions);
        }

        if (!await RoleRows.InsertPermissionAsync(context, tenantId, roleId, apiId, value, cancellationToken))
        {
            return new RolePermissionWrite(RolePermissionWriteStatus.Taken);
        }

        await _audit.AppendAsync(
            context,
            new AuditEvent(DirectoryEvents.RolePermissionAdded.Code, actor, AuditTargetKind.Role, roleId),
            detail: null,
            cancellationToken);

        return new RolePermissionWrite(RolePermissionWriteStatus.Done);
    }

    public async Task<RolePermissionWrite> RemoveRolePermissionAsync(
        CommandContext context, Actor actor, Guid roleId, Guid apiId, string value, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(value);
        _ = context.TenantId ?? throw new InvalidOperationException("A Role's Permission is removed only in a Tenant context.");

        if (!await RoleRows.DeletePermissionAsync(context, roleId, apiId, value, cancellationToken))
        {
            return new RolePermissionWrite(RolePermissionWriteStatus.NotFound);
        }

        await _audit.AppendAsync(
            context,
            new AuditEvent(DirectoryEvents.RolePermissionRemoved.Code, actor, AuditTargetKind.Role, roleId),
            detail: null,
            cancellationToken);

        return new RolePermissionWrite(RolePermissionWriteStatus.Done);
    }
}

/// <summary>How a Role's name and description write ended.</summary>
internal enum RoleUpdate
{
    Done,

    NotFound,

    /// <summary>Another Role took the name first: <c>role_name_unique</c> refused it.</summary>
    NameTaken,
}

/// <summary>Which lock a Role read takes, held to the end of the caller's transaction.</summary>
internal enum RoleLock
{
    None,

    /// <summary>FOR NO KEY UPDATE: a write to the Role's own columns or Permissions; a <c>role_permission</c> insert's foreign-key check doesn't wait on it.</summary>
    NoKeyUpdate,

    /// <summary>FOR UPDATE: the Role's deletion.</summary>
    Update,

    /// <summary>FOR KEY SHARE: a Role assigned to a User (Story 5.7). Only the Role's deletion waits on it.</summary>
    KeyShare,
}

/// <summary>Reads and writes <c>role</c> and <c>role_permission</c> rows (Story 5.6), always in the context Tenant.</summary>
internal static class RoleRows
{
    private const string Columns =
        "r.id, r.name, r.description, "
        + "(SELECT count(*) FROM role_permission rp WHERE rp.tenant_id = r.tenant_id AND rp.role_id = r.id)::integer, r.created_at";

    // A name another of the Tenant's Roles has, compared case-insensitively, inserts nothing.
    private const string Insert =
        """
        INSERT INTO role (tenant_id, id, name, description, created_at)
        VALUES (@tenant_id, @id, @name, @description, @created_at)
        ON CONFLICT (tenant_id, lower(name)) DO NOTHING
        """;

    private const string Select = $"SELECT {Columns} FROM role r WHERE r.tenant_id = @tenant_id AND r.id = @id";

    private const string NameTaken =
        "SELECT EXISTS (SELECT 1 FROM role WHERE tenant_id = @tenant_id AND lower(name) = lower(@name) AND id <> @id)";

    private const string Update =
        "UPDATE role SET name = @name, description = @description WHERE tenant_id = @tenant_id AND id = @id";

    private const string UpdateSavepoint = "role_update";

    /// <summary>The unique violation's SQLSTATE, raised here only by <c>role_name_unique</c>.</summary>
    private const string UniqueViolation = "23505";

    private const string CountPermissions =
        "SELECT count(*) FROM role_permission WHERE tenant_id = @tenant_id AND role_id = @role_id";

    // The Role's Permissions first, so role_permission's foreign key holds when the Role goes.
    private const string DeletePermissions = "DELETE FROM role_permission WHERE tenant_id = @tenant_id AND role_id = @id";

    private const string Delete = "DELETE FROM role WHERE tenant_id = @tenant_id AND id = @id";

    private const string Holds =
        """
        SELECT EXISTS (
          SELECT 1 FROM role_permission
          WHERE tenant_id = @tenant_id AND role_id = @role_id AND api_id = @api_id AND value = @value)
        """;

    private const string InsertPermission =
        """
        INSERT INTO role_permission (tenant_id, role_id, api_id, value)
        VALUES (@tenant_id, @role_id, @api_id, @value)
        ON CONFLICT DO NOTHING
        """;

    private const string DeletePermission =
        "DELETE FROM role_permission WHERE tenant_id = @tenant_id AND role_id = @role_id AND api_id = @api_id AND value = @value";

    // Joined to permission and api, so only a Permission that still exists is ever listed; by API name, then value.
    private const string Permissions =
        """
        SELECT a.id, a.name, a.identifier, p.value, p.description
        FROM role_permission rp
        JOIN permission p ON p.tenant_id = rp.tenant_id AND p.api_id = rp.api_id AND p.value = rp.value
        JOIN api a ON a.tenant_id = rp.tenant_id AND a.id = rp.api_id
        WHERE rp.tenant_id = @tenant_id AND rp.role_id = @role_id
        ORDER BY a.name, a.id, p.value
        """;

    // By name, compared case-insensitively (unique per Tenant), then ID; each row's sort key last, for the next cursor.
    private const string FirstPage =
        $"SELECT {Columns}, lower(r.name) FROM role r WHERE r.tenant_id = @tenant_id ORDER BY lower(r.name), r.id LIMIT @limit";

    // Keyset after the previous page's last Role, by the key the cursor carries: that Role deleted or renamed since moves
    // no other Role across it.
    private const string NextPage =
        $"""
        SELECT {Columns}, lower(r.name) FROM role r
        WHERE r.tenant_id = @tenant_id AND (lower(r.name), r.id) > (@after_name, @after_id)
        ORDER BY lower(r.name), r.id LIMIT @limit
        """;

    public static async Task<bool> InsertAsync(
        CommandContext context, Guid tenantId, Guid id, string name, string description, DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Insert;
        DirectoryService.Add(command, "tenant_id", tenantId);
        DirectoryService.Add(command, "id", id);
        DirectoryService.Add(command, "name", name);
        DirectoryService.Add(command, "description", description);
        DirectoryService.Add(command, "created_at", now);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    public static async Task<DirectoryRole?> FindAsync(CommandContext context, Guid id, RoleLock lockMode, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = lockMode switch
        {
            RoleLock.NoKeyUpdate => Select + " FOR NO KEY UPDATE OF r",
            RoleLock.Update => Select + " FOR UPDATE OF r",
            RoleLock.KeyShare => Select + " FOR KEY SHARE OF r",
            _ => Select,
        };
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "id", id);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? Read(reader) : null;
    }

    public static async Task<bool> NameTakenAsync(CommandContext context, Guid id, string name, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = NameTaken;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "id", id);
        DirectoryService.Add(command, "name", name);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    /// <summary>
    /// Writes the Role's name and description under a savepoint, so a <c>role_name_unique</c> violation, a concurrent
    /// rename's, leaves the caller's transaction usable and is answered <see cref="RoleUpdate.NameTaken"/>.
    /// </summary>
    public static async Task<RoleUpdate> UpdateAsync(CommandContext context, Guid id, string name, string description, CancellationToken cancellationToken)
    {
        await ExecuteAsync(context, $"SAVEPOINT {UpdateSavepoint}", cancellationToken);
        int updated;
        try
        {
            await using var command = context.CreateCommand();
            command.CommandText = Update;
            DirectoryService.Add(command, "tenant_id", TenantOf(context));
            DirectoryService.Add(command, "id", id);
            DirectoryService.Add(command, "name", name);
            DirectoryService.Add(command, "description", description);
            updated = await command.ExecuteNonQueryAsync(cancellationToken);
        }
        catch (DbException e) when (e.SqlState == UniqueViolation && !cancellationToken.IsCancellationRequested)
        {
            await ExecuteAsync(context, $"ROLLBACK TO SAVEPOINT {UpdateSavepoint}", CancellationToken.None);
            await ExecuteAsync(context, $"RELEASE SAVEPOINT {UpdateSavepoint}", CancellationToken.None);
            return RoleUpdate.NameTaken;
        }

        await ExecuteAsync(context, $"RELEASE SAVEPOINT {UpdateSavepoint}", cancellationToken);
        return updated == 1 ? RoleUpdate.Done : RoleUpdate.NotFound;
    }

    /// <summary>How many Permissions the Role holds, read in a statement of its own.</summary>
    public static async Task<long> CountPermissionsAsync(CommandContext context, Guid roleId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = CountPermissions;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "role_id", roleId);
        return await command.ExecuteScalarAsync(cancellationToken) is long count ? count : 0;
    }

    private static async Task ExecuteAsync(CommandContext context, string sql, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    /// <summary>
    /// Deletes the Role's holders (Story 5.7) and Permissions, then the Role: the Users that held it, in ID order, or null
    /// when the Role wasn't there.
    /// </summary>
    public static async Task<IReadOnlyList<Guid>?> DeleteAsync(CommandContext context, Guid id, CancellationToken cancellationToken)
    {
        var holders = await UserRoleRows.DeleteOfRoleAsync(context, id, cancellationToken);

        await using (var permissions = context.CreateCommand())
        {
            permissions.CommandText = DeletePermissions;
            DirectoryService.Add(permissions, "tenant_id", TenantOf(context));
            DirectoryService.Add(permissions, "id", id);
            await permissions.ExecuteNonQueryAsync(cancellationToken);
        }

        await using var command = context.CreateCommand();
        command.CommandText = Delete;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "id", id);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1 ? holders : null;
    }

    public static async Task<bool> HoldsAsync(CommandContext context, Guid roleId, Guid apiId, string value, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Holds;
        AddPermissionKey(command, context, roleId, apiId, value);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    public static async Task<bool> InsertPermissionAsync(
        CommandContext context, Guid tenantId, Guid roleId, Guid apiId, string value, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = InsertPermission;
        DirectoryService.Add(command, "tenant_id", tenantId);
        DirectoryService.Add(command, "role_id", roleId);
        DirectoryService.Add(command, "api_id", apiId);
        DirectoryService.Add(command, "value", value);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    /// <summary>Deletes one Permission from the Role. Whether the Role held it.</summary>
    public static async Task<bool> DeletePermissionAsync(CommandContext context, Guid roleId, Guid apiId, string value, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = DeletePermission;
        AddPermissionKey(command, context, roleId, apiId, value);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    public static async Task<IReadOnlyList<DirectoryRolePermission>> PermissionsAsync(CommandContext context, Guid roleId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Permissions;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "role_id", roleId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var permissions = new List<DirectoryRolePermission>();
        while (await reader.ReadAsync(cancellationToken))
        {
            permissions.Add(new DirectoryRolePermission(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4)));
        }

        return permissions;
    }

    public static async Task<DirectoryRolePage> ListPageAsync(CommandContext context, RoleCursor? after, int limit, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = after is null ? FirstPage : NextPage;
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        if (after is { } cursor)
        {
            DirectoryService.Add(command, "after_name", cursor.SortName);
            DirectoryService.Add(command, "after_id", cursor.Id);
        }

        // One more than a page says whether another follows.
        DirectoryService.Add(command, "limit", limit + 1);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var roles = new List<(DirectoryRole Role, string SortName)>();
        while (await reader.ReadAsync(cancellationToken))
        {
            roles.Add((Read(reader), reader.GetString(5)));
        }

        if (roles.Count <= limit)
        {
            return new DirectoryRolePage([.. roles.Select(r => r.Role)], null);
        }

        var page = roles.Take(limit).ToList();
        return new DirectoryRolePage([.. page.Select(r => r.Role)], new RoleCursor(page[^1].SortName, page[^1].Role.Id));
    }

    private static void AddPermissionKey(DbCommand command, CommandContext context, Guid roleId, Guid apiId, string value)
    {
        DirectoryService.Add(command, "tenant_id", TenantOf(context));
        DirectoryService.Add(command, "role_id", roleId);
        DirectoryService.Add(command, "api_id", apiId);
        DirectoryService.Add(command, "value", value);
    }

    private static Guid TenantOf(CommandContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.TenantId
            ?? throw new InvalidOperationException("Roles are read only in a Tenant context.");
    }

    private static DirectoryRole Read(DbDataReader reader) =>
        new(
            reader.GetGuid(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetInt32(3),
            reader.GetFieldValue<DateTimeOffset>(4));
}
