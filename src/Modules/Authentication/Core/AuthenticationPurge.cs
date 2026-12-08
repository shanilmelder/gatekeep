using Gatekeep.Kernel.Persistence;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// Authentication's Tenant purge (Story 1.29): its pending sign-in transactions, from Story 2.5 its attempt counters, and from
/// Story 6.5a its email codes.
/// It runs in the Tenant's own scope, so row-level security holds it to that Tenant too, and deletes nothing of any other module (AD-1). A second run deletes nothing.
/// </summary>
internal sealed class AuthenticationPurge : ITenantPurge
{
    private static readonly string[] Statements =
    [
        // Story 6.5a: an email code names its User and transaction.
        "DELETE FROM email_code WHERE tenant_id = @tenant_id",
        "DELETE FROM signin_transaction WHERE tenant_id = @tenant_id",
        "DELETE FROM tenant_attempt WHERE tenant_id = @tenant_id",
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

    /// <summary>
    /// Story 3.5 (AD-30): the pending sign-in transactions of the given deleted Applications only, which Directory
    /// names, so this reads nothing of its tables. A second run deletes nothing.
    /// </summary>
    public static async Task PurgeApplicationsAsync(CommandContext context, IReadOnlyCollection<Guid> applicationIds, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(applicationIds);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("An Application purge runs in its Tenant's own scope.");

        if (applicationIds.Count == 0)
        {
            return;
        }

        await using var command = context.CreateCommand();
        command.CommandText = "DELETE FROM signin_transaction WHERE tenant_id = @tenant_id AND application_id = ANY (@application_ids)";
        var tenant = command.CreateParameter();
        tenant.ParameterName = "tenant_id";
        tenant.Value = tenantId;
        command.Parameters.Add(tenant);
        var ids = command.CreateParameter();
        ids.ParameterName = "application_ids";
        ids.Value = applicationIds.ToArray();
        command.Parameters.Add(ids);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    /// <summary>
    /// Story 5.5 (AD-30): every sign-in transaction of the given deleted Users: one whose sign-up made one of them, (Story 6.5a)
    /// one whose enrolment holds one of them, and their email codes, (Story 6.7a) one whose MFA challenge holds one of them, one that
    /// authenticated one of <paramref name="sessionIds"/> (their Sessions, which Sessions read before deleting them), and one
    /// whose identifier is one of <paramref name="emails"/>, compared case-insensitively. Identity and Sessions name them, so
    /// this reads nothing of their tables. A second run deletes nothing.
    /// </summary>
    public static async Task PurgeUsersAsync(
        CommandContext context,
        IReadOnlyCollection<Guid> userIds,
        IReadOnlyCollection<Guid> sessionIds,
        IReadOnlyCollection<string> emails,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(userIds);
        ArgumentNullException.ThrowIfNull(sessionIds);
        ArgumentNullException.ThrowIfNull(emails);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A User purge runs in its Tenant's own scope.");

        if (userIds.Count == 0 && sessionIds.Count == 0 && emails.Count == 0)
        {
            return;
        }

        // Story 6.5a: a deleted User's email codes, which reference the User.
        await using (var codes = context.CreateCommand())
        {
            codes.CommandText = "DELETE FROM email_code WHERE tenant_id = @tenant_id AND user_id = ANY (@user_ids)";
            Add(codes, "tenant_id", tenantId);
            Add(codes, "user_ids", userIds.ToArray());
            await codes.ExecuteNonQueryAsync(cancellationToken);
        }

        await using var command = context.CreateCommand();
        command.CommandText =
            """
            DELETE FROM signin_transaction
            WHERE tenant_id = @tenant_id
              AND (signup_user_id = ANY (@user_ids)
                   OR enrolling_user_id = ANY (@user_ids)
                   OR mfa_user_id = ANY (@user_ids)
                   OR authenticated_session_id = ANY (@session_ids)
                   OR lower(identifier) IN (SELECT lower(e) FROM unnest(@identifiers) AS e))
            """;
        Add(command, "tenant_id", tenantId);
        Add(command, "user_ids", userIds.ToArray());
        Add(command, "session_ids", sessionIds.ToArray());
        Add(command, "identifiers", emails.ToArray());
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static void Add(System.Data.Common.DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
