using System.Data.Common;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Identity.Core;

/// <summary>
/// Identity's part of a User's data export (Story 5.8, FR-49), in the caller's Tenant context. It reads only the columns
/// <c>gk_admin</c> is granted: of <c>"user"</c> its ID, email, verification, creation, Admin mark, block and accepted terms;
/// of <c>password_credential</c> an active password's Connection and times; and of <c>password_history</c> how many rows
/// name the User; and (Story 6.1) of <c>webauthn_credential</c> each Passkey's kind, times and backup state. Never a hash, a
/// link, a code or a credential byte. It writes nothing.
/// </summary>
internal static class UserExportReader
{
    // A live User only: a deleted one is unknown, as everywhere an Admin reads Users.
    private const string SelectUser =
        """
        SELECT u.id, u.email, u.email_verified_at, u.created_at, u.created_by_admin_at, u.blocked_at,
               u.terms_accepted_url, u.terms_accepted_at,
               (SELECT count(*) FROM password_history h WHERE h.tenant_id = u.tenant_id AND h.user_id = u.id)
        FROM "user" u
        WHERE u.tenant_id = @tenant_id AND u.id = @id AND u.deleted_at IS NULL
        """;

    // The active credential: a pending one is a sign-up not yet verified, which holds no password the User can use.
    private const string SelectPassword =
        """
        SELECT connection_id, created_at, updated_at
        FROM password_credential
        WHERE tenant_id = @tenant_id AND user_id = @id AND status = 'active'
        ORDER BY updated_at DESC
        LIMIT 1
        """;

    // Story 6.1: a Passkey's kind, times and backup state only, the columns gk_admin is granted for the export.
    private const string SelectPasskeys =
        """
        SELECT kind, created_at, last_used_at, backed_up
        FROM webauthn_credential
        WHERE tenant_id = @tenant_id AND user_id = @id
        ORDER BY created_at
        """;

    public static async Task<UserExportRecord?> ReadAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A User's data is exported in its Tenant's own scope.");

        UserExportRecord record;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectUser;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", userId);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return null;
            }

            record = new UserExportRecord(
                reader.GetGuid(0),
                reader.IsDBNull(1) ? null : reader.GetString(1),
                Instant(reader, 2),
                reader.GetFieldValue<DateTimeOffset>(3),
                Instant(reader, 4),
                Instant(reader, 5),
                reader.IsDBNull(6) ? null : reader.GetString(6),
                Instant(reader, 7),
                Password: null,
                reader.GetInt64(8));
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectPassword;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", userId);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                record = record with
                {
                    Password = new UserExportPassword(
                        reader.GetGuid(0), reader.GetFieldValue<DateTimeOffset>(1), reader.GetFieldValue<DateTimeOffset>(2)),
                };
            }
        }

        var passkeys = new List<UserExportPasskey>();
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectPasskeys;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", userId);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                passkeys.Add(new UserExportPasskey(reader.GetString(0), reader.GetFieldValue<DateTimeOffset>(1), Instant(reader, 2), reader.GetBoolean(3)));
            }
        }

        return record with { Passkeys = passkeys };
    }

    private static DateTimeOffset? Instant(DbDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetFieldValue<DateTimeOffset>(ordinal);

    private static void Add(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
