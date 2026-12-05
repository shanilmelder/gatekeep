using System.Data.Common;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Sessions.Core;

/// <summary>
/// Sessions' part of a User's data export (Story 5.8, FR-49), in the caller's Tenant context: every <c>user_session</c> row of
/// the User, live and ended, newest first, a page at a time, each with its Token Families. It reads only the columns
/// <c>gk_admin</c> is granted: never a Session's <c>id_hash</c>, nor a family's <c>subject</c> or <c>properties</c>, nor any
/// <c>token</c> row. It writes nothing.
/// </summary>
internal static class SessionExportReader
{
    // The user_session_user index; the keyset is the page's last (created_at, id).
    private const string SelectSessions =
        """
        SELECT id, created_at, auth_time, amr, connection_id, idle_expires_at, absolute_expires_at, ended_at, end_reason
        FROM user_session
        WHERE tenant_id = @tenant_id AND user_id = @user_id
        """;

    private const string After = " AND (created_at, id) < (@after_created, @after_id)";

    private const string Page = " ORDER BY created_at DESC, id DESC LIMIT @limit";

    // The authorization_user_session index. The newest first, with the ID breaking ties and placing unrecorded times last.
    private const string SelectAuthorizations =
        """
        SELECT user_session_id, application_id, scopes, status, creation_date
        FROM "authorization"
        WHERE tenant_id = @tenant_id AND user_session_id = ANY (@sessions)
        ORDER BY creation_date DESC NULLS LAST, id DESC
        """;

    public static async Task<UserSessionExportPage> ReadAsync(
        CommandContext context, Guid userId, UserSessionExportCursor? after, int limit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A User's Sessions are exported in its Tenant's own scope.");

        var rows = new List<UserSessionExport>();
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectSessions + (after is null ? string.Empty : After) + Page;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_id", userId);
            if (after is not null)
            {
                Add(command, "after_created", after.StartedAt.ToUniversalTime());
                Add(command, "after_id", after.Id);
            }

            // One more than asked for says whether another page follows.
            Add(command, "limit", limit + 1);

            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                rows.Add(new UserSessionExport(
                    reader.GetGuid(0),
                    reader.GetFieldValue<DateTimeOffset>(1),
                    reader.GetFieldValue<DateTimeOffset>(2),
                    reader.GetFieldValue<string[]>(3),
                    reader.IsDBNull(4) ? null : reader.GetGuid(4),
                    reader.GetFieldValue<DateTimeOffset>(5),
                    reader.GetFieldValue<DateTimeOffset>(6),
                    reader.IsDBNull(7) ? null : reader.GetFieldValue<DateTimeOffset>(7),
                    reader.IsDBNull(8) ? null : reader.GetString(8),
                    []));
            }
        }

        var more = rows.Count > limit;
        if (more)
        {
            rows.RemoveAt(rows.Count - 1);
        }

        if (rows.Count == 0)
        {
            return new UserSessionExportPage([], null);
        }

        var families = rows.ToDictionary(r => r.Id, _ => new List<SessionAuthorizationExport>());
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectAuthorizations;
            Add(command, "tenant_id", tenantId);
            Add(command, "sessions", families.Keys.ToArray());

            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                families[reader.GetGuid(0)].Add(new SessionAuthorizationExport(
                    reader.IsDBNull(1) ? null : reader.GetGuid(1),
                    reader.GetFieldValue<string[]>(2),
                    reader.GetString(3),
                    reader.IsDBNull(4) ? null : reader.GetFieldValue<DateTimeOffset>(4)));
            }
        }

        var sessions = rows.Select(r => r with { Authorizations = families[r.Id] }).ToList();
        var last = sessions[^1];
        return new UserSessionExportPage(sessions, more ? new UserSessionExportCursor(last.StartedAt, last.Id) : null);
    }

    private static void Add(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
