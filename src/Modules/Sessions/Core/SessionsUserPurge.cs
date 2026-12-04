using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;

namespace Gatekeep.Modules.Sessions.Core;

/// <summary>
/// Sessions' purge of deleted Users (Story 5.5, AD-30): the tokens and Token Families of the given Users' Sessions, and any
/// family or token whose subject is one of the Users' <c>usr_</c> IDs, then those Sessions, children before parents. Identity
/// names the Users, so this reads nothing of its tables. It runs in the Tenant's own scope, so row-level security holds it to
/// that Tenant too, and deletes nothing of any other module (AD-1). A second run deletes nothing.
/// </summary>
internal static class SessionsUserPurge
{
    // The families of the Users' Sessions, and any family whose subject is one of the Users.
    private const string Families =
        """
        SELECT a.id FROM "authorization" a
        WHERE a.tenant_id = @tenant_id
          AND (a.subject = ANY (@subjects)
               OR a.user_session_id IN (
                 SELECT s.id FROM user_session s WHERE s.tenant_id = @tenant_id AND s.user_id = ANY (@user_ids)))
        """;

    private static readonly string[] Statements =
    [
        $"""
        DELETE FROM token
        WHERE tenant_id = @tenant_id
          AND (subject = ANY (@subjects) OR authorization_id IN ({Families}))
        """,
        $"DELETE FROM \"authorization\" WHERE tenant_id = @tenant_id AND id IN ({Families})",
        "DELETE FROM user_session WHERE tenant_id = @tenant_id AND user_id = ANY (@user_ids)",
    ];

    /// <summary>The IDs of every Session of the Users, ended or not, read before <see cref="PurgeAsync"/> deletes them.</summary>
    public static async Task<IReadOnlyList<Guid>> SessionIdsAsync(CommandContext context, IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(userIds);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A User purge runs in its Tenant's own scope.");

        if (userIds.Count == 0)
        {
            return [];
        }

        await using var command = context.CreateCommand();
        command.CommandText = "SELECT id FROM user_session WHERE tenant_id = @tenant_id AND user_id = ANY (@user_ids) ORDER BY id";
        Add(command, "tenant_id", tenantId);
        Add(command, "user_ids", userIds.ToArray());
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var ids = new List<Guid>();
        while (await reader.ReadAsync(cancellationToken))
        {
            ids.Add(reader.GetGuid(0));
        }

        return ids;
    }

    public static async Task PurgeAsync(CommandContext context, IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(userIds);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A User purge runs in its Tenant's own scope.");

        if (userIds.Count == 0)
        {
            return;
        }

        // The subject every token and family of a User carries: its public usr_ ID, as the authorize endpoint sets it.
        var subjects = userIds.Select(id => PublicId.Format(PublicIdType.User, id)).ToArray();
        foreach (var statement in Statements)
        {
            await using var command = context.CreateCommand();
            command.CommandText = statement;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_ids", userIds.ToArray());
            if (statement.Contains("@subjects", StringComparison.Ordinal))
            {
                Add(command, "subjects", subjects);
            }

            await command.ExecuteNonQueryAsync(cancellationToken);
        }
    }

    private static void Add(System.Data.Common.DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
