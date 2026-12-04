using System.Data.Common;
using System.Text;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Identity.Core;

/// <summary>
/// The Users list's read (Story 5.1, FR-30), in the caller's Tenant context, newest first by the UUIDv7 ID, keyset after the
/// previous page's last. It reads only <c>"user"</c>'s <c>tenant_id</c>, <c>id</c>, <c>email</c>, <c>email_verified_at</c> and
/// <c>created_at</c> (and, from Story 5.4, <c>blocked_at</c>; from Story 5.5, <c>deleted_at</c>, so a deleted User is never
/// listed or found), and <c>password_credential</c>'s <c>tenant_id</c>, <c>user_id</c> and <c>connection_id</c>: the columns
/// <c>gk_admin</c> is granted, never a hash, a status or a terms field. It writes nothing.
/// </summary>
internal static class UserDirectoryReader
{
    // The Connection a User's password credential was made under, the preferred one first when the User holds it, so a
    // row shows the Connection the Connection search matches it by.
    private const string Select =
        """
        SELECT u.id, u.email, u.email_verified_at IS NOT NULL, u.created_at, u.blocked_at IS NOT NULL,
               (SELECT c.connection_id FROM password_credential c
                WHERE c.tenant_id = u.tenant_id AND c.user_id = u.id
                ORDER BY c.connection_id = @preferred DESC, c.connection_id LIMIT 1)
        FROM "user" u
        WHERE u.tenant_id = @tenant_id AND u.deleted_at IS NULL
        """;

    // The user_email index's own expression: exact, ignoring case, with no pattern.
    private const string ByEmail = " AND u.email IS NOT NULL AND lower(u.email) = lower(@email)";

    private const string ById = " AND u.id = @user_id";

    // The password_credential (tenant_id, connection_id, user_id) index.
    private const string ByConnection =
        """
         AND EXISTS (SELECT 1 FROM password_credential c
                     WHERE c.tenant_id = u.tenant_id AND c.connection_id = @connection_id AND c.user_id = u.id)
        """;

    // Story 5.4: a blocked User's status is blocked, whatever its verification, so it matches neither of these.
    private const string Verified = " AND u.email_verified_at IS NOT NULL AND u.blocked_at IS NULL";

    private const string Unverified = " AND u.email_verified_at IS NULL AND u.blocked_at IS NULL";

    private const string Blocked = " AND u.blocked_at IS NOT NULL";

    private const string After = " AND u.id < @after";

    private const string Order = " ORDER BY u.id DESC LIMIT @limit";

    public static async Task<UserDirectoryPage> ListAsync(
        CommandContext context, UserDirectoryFilter filter, Guid? preferredConnectionId, Guid? after, int limit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(filter);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A Tenant's Users are listed in its own scope.");

        await using var command = context.CreateCommand();
        var sql = new StringBuilder(Select);
        Add(command, "tenant_id", tenantId);
        // No preferred Connection matches none: the empty UUID is never a Connection's ID.
        Add(command, "preferred", preferredConnectionId ?? Guid.Empty);

        if (filter.Email is { } address)
        {
            sql.Append(ByEmail);
            Add(command, "email", address);
        }

        if (filter.UserId is { } userId)
        {
            sql.Append(ById);
            Add(command, "user_id", userId);
        }

        if (filter.ConnectionId is { } connectionId)
        {
            sql.Append(ByConnection);
            Add(command, "connection_id", connectionId);
        }

        if (filter.Verified is { } verified)
        {
            sql.Append(verified ? Verified : Unverified);
        }

        if (filter.Blocked)
        {
            sql.Append(Blocked);
        }

        if (after is { } cursor)
        {
            sql.Append(After);
            Add(command, "after", cursor);
        }

        // One more than a page says whether another follows.
        sql.Append(Order);
        Add(command, "limit", limit + 1);
        command.CommandText = sql.ToString();

        var users = new List<UserDirectoryEntry>();
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                users.Add(new UserDirectoryEntry(
                    reader.GetGuid(0),
                    reader.IsDBNull(1) ? null : reader.GetString(1),
                    reader.IsDBNull(5) ? null : reader.GetGuid(5),
                    reader.GetBoolean(2),
                    reader.GetFieldValue<DateTimeOffset>(3),
                    reader.GetBoolean(4)));
            }
        }

        if (users.Count <= limit)
        {
            return new UserDirectoryPage(users, null);
        }

        var page = users.Take(limit).ToList();
        return new UserDirectoryPage(page, page[^1].Id);
    }

    /// <summary>
    /// One User of the context Tenant by ID (Story 5.2), with the list's projection and Connection preference, or null when
    /// the Tenant has none by that ID.
    /// </summary>
    public static async Task<UserDirectoryEntry?> GetAsync(
        CommandContext context, Guid userId, Guid? preferredConnectionId, CancellationToken cancellationToken)
    {
        var page = await ListAsync(context, new UserDirectoryFilter(UserId: userId), preferredConnectionId, null, 1, cancellationToken);
        return page.Users.Count == 0 ? null : page.Users[0];
    }

    private static void Add(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
