using System.Data.Common;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Sessions.Core;

/// <summary>
/// The User detail's Session read (Story 5.2, FR-30), in the caller's Tenant context. It reads only
/// <c>user_session</c>'s <c>tenant_id</c>, <c>user_id</c>, <c>amr</c>, <c>auth_time</c>, <c>connection_id</c>,
/// <c>idle_expires_at</c>, <c>absolute_expires_at</c>, <c>created_at</c> and <c>ended_at</c>: the columns <c>gk_admin</c> is
/// granted, never <c>id</c>, <c>id_hash</c> or <c>end_reason</c>. It writes nothing.
/// </summary>
internal static class SessionDirectoryReader
{
    // A live Session: not ended, and within both its idle and absolute expiry. The user_session_user index.
    private const string SelectLive =
        """
        SELECT amr, auth_time, connection_id, idle_expires_at, absolute_expires_at, created_at
        FROM user_session
        WHERE tenant_id = @tenant_id AND user_id = @user_id
          AND ended_at IS NULL AND idle_expires_at > @now AND absolute_expires_at > @now
        ORDER BY created_at DESC, auth_time DESC
        LIMIT @limit
        """;

    // Every row, ended ones included: a sign-in or re-authentication sets auth_time.
    private const string SelectLastLogin =
        "SELECT max(auth_time) FROM user_session WHERE tenant_id = @tenant_id AND user_id = @user_id";

    public static async Task<UserSessionDirectory> ReadAsync(
        CommandContext context, Guid userId, DateTimeOffset now, int limit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A User's Sessions are read in its Tenant's own scope.");

        var sessions = new List<UserSessionEntry>();
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectLive;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_id", userId);
            Add(command, "now", now.ToUniversalTime());
            // One more than asked for says whether more exist.
            Add(command, "limit", limit + 1);

            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                var idle = reader.GetFieldValue<DateTimeOffset>(3);
                var absolute = reader.GetFieldValue<DateTimeOffset>(4);
                sessions.Add(new UserSessionEntry(
                    reader.GetFieldValue<DateTimeOffset>(5),
                    reader.GetFieldValue<DateTimeOffset>(1),
                    reader.GetFieldValue<string[]>(0),
                    reader.IsDBNull(2) ? null : reader.GetGuid(2),
                    idle <= absolute ? idle : absolute));
            }
        }

        DateTimeOffset? lastLogin;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectLastLogin;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_id", userId);
            var value = await command.ExecuteScalarAsync(cancellationToken);
            lastLogin = value switch
            {
                null or DBNull => null,
                DateTimeOffset instant => instant,
                DateTime instant => new DateTimeOffset(DateTime.SpecifyKind(instant, DateTimeKind.Utc)),
                _ => throw new InvalidOperationException("A Session's authentication time has an unexpected type."),
            };
        }

        var more = sessions.Count > limit;
        return new UserSessionDirectory(more ? sessions.Take(limit).ToList() : sessions, more, lastLogin);
    }

    private static void Add(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
