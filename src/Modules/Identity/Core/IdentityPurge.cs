using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Identity.Core;

/// <summary>
/// Identity's Tenant purge (Story 1.29): its Users, with their verification links, password credentials, password history (Stories 4.6 and 4.7), WebAuthn credentials (Story 6.1), Recovery Codes (Story 6.2), authenticator apps (Story 6.5b) and email recoveries (Story 6.9b), once Sessions' purge has removed what references them.
/// It runs in the Tenant's own scope, so row-level security holds it to that Tenant too, and deletes nothing of any other module (AD-1). A second run deletes nothing.
/// </summary>
internal sealed class IdentityPurge : ITenantPurge
{
    private static readonly string[] Statements =
    [
        // Story 4.7: a link references its credential and User, and a credential its User, so they go first.
        "DELETE FROM one_time_token WHERE tenant_id = @tenant_id",
        "DELETE FROM password_credential WHERE tenant_id = @tenant_id",
        // Story 6.9b: an email recovery references its User, and its links reference it, which went first.
        "DELETE FROM email_recovery WHERE tenant_id = @tenant_id",
        // Story 4.6: a User's password history references the User, so it goes first.
        "DELETE FROM password_history WHERE tenant_id = @tenant_id",
        // Story 6.1: a WebAuthn credential references its User.
        "DELETE FROM webauthn_credential WHERE tenant_id = @tenant_id",
        // Story 6.2: and a Recovery Code its User.
        "DELETE FROM recovery_code WHERE tenant_id = @tenant_id",
        // Story 6.5b: and an authenticator app its User.
        "DELETE FROM totp_factor WHERE tenant_id = @tenant_id",
        "DELETE FROM \"user\" WHERE tenant_id = @tenant_id",
    ];

    public async Task PurgeAsync(CommandContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A Tenant purge runs in its Tenant's own scope.");

        foreach (var statement in Statements)
        {
            await using var command = context.CreateCommand();
            command.CommandText = statement;
            var parameter = command.CreateParameter();
            parameter.ParameterName = "tenant_id";
            parameter.Value = tenantId;
            command.Parameters.Add(parameter);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
    }
}

/// <summary>
/// Identity's side of deleted Users' purge (Story 5.5, AD-30): it names the context Tenant's deleted Users for Sessions' and
/// Authentication's purges, which run first, and then deletes the links, password credentials and password history of
/// exactly the Users it is given, then the Users, children before parents, and of those only the ones whose
/// <c>deleted_at</c> is set: never a live User. It runs in the Tenant's own scope, reads no hash, and deletes nothing of any
/// other module (AD-1). A second run deletes nothing.
/// </summary>
internal static class IdentityUserPurge
{
    // At most @limit of them, skipping the ones a run already found conflicting, oldest IDs first.
    private const string Deleted =
        """
        SELECT id, email, erase_requested_at IS NOT NULL FROM "user"
        WHERE tenant_id = @tenant_id AND deleted_at IS NOT NULL AND NOT (id = ANY (@skip))
        ORDER BY id
        LIMIT @limit
        """;

    // Only the rows of Users still marked deleted: a list read before is never trusted to name a live User.
    private const string MarkedUsers =
        "SELECT id FROM \"user\" WHERE tenant_id = @tenant_id AND id = ANY (@user_ids) AND deleted_at IS NOT NULL";

    private static readonly string[] Statements =
    [
        // A link references its credential and User, and a credential its User, so they go first.
        $"DELETE FROM one_time_token WHERE tenant_id = @tenant_id AND user_id IN ({MarkedUsers})",
        $"DELETE FROM password_credential WHERE tenant_id = @tenant_id AND user_id IN ({MarkedUsers})",
        // Story 6.9b: an email recovery references its User, and its links reference it, which went first.
        $"DELETE FROM email_recovery WHERE tenant_id = @tenant_id AND user_id IN ({MarkedUsers})",
        $"DELETE FROM password_history WHERE tenant_id = @tenant_id AND user_id IN ({MarkedUsers})",
        // Story 6.1: and a WebAuthn credential its User.
        $"DELETE FROM webauthn_credential WHERE tenant_id = @tenant_id AND user_id IN ({MarkedUsers})",
        // Story 6.2: and a Recovery Code its User.
        $"DELETE FROM recovery_code WHERE tenant_id = @tenant_id AND user_id IN ({MarkedUsers})",
        // Story 6.5b: and an authenticator app its User.
        $"DELETE FROM totp_factor WHERE tenant_id = @tenant_id AND user_id IN ({MarkedUsers})",
        "DELETE FROM \"user\" WHERE tenant_id = @tenant_id AND id = ANY (@user_ids) AND deleted_at IS NOT NULL",
    ];

    public static async Task<IReadOnlyList<DeletedUser>> DeletedAsync(
        CommandContext context, IReadOnlyCollection<Guid> skip, int limit, CancellationToken cancellationToken)
    {
        var tenantId = TenantOf(context);
        ArgumentNullException.ThrowIfNull(skip);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);

        await using var command = context.CreateCommand();
        command.CommandText = Deleted;
        Add(command, "tenant_id", tenantId);
        Add(command, "skip", skip.ToArray());
        Add(command, "limit", limit);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var users = new List<DeletedUser>();
        while (await reader.ReadAsync(cancellationToken))
        {
            users.Add(new DeletedUser(reader.GetGuid(0), reader.IsDBNull(1) ? null : reader.GetString(1), reader.GetBoolean(2)));
        }

        return users;
    }

    public static async Task PurgeAsync(CommandContext context, IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken)
    {
        var tenantId = TenantOf(context);
        ArgumentNullException.ThrowIfNull(userIds);

        if (userIds.Count == 0)
        {
            return;
        }

        foreach (var statement in Statements)
        {
            await using var command = context.CreateCommand();
            command.CommandText = statement;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_ids", userIds.ToArray());
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
    }

    private static Guid TenantOf(CommandContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.TenantId
            ?? throw new InvalidOperationException("A User purge runs in its Tenant's own scope.");
    }

    private static void Add(System.Data.Common.DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
