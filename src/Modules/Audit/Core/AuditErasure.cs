using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;

namespace Gatekeep.Modules.Audit.Core;

/// <summary>
/// A User's erasure from the Log (Story 5.9): its detail rows, found through the envelope's indexed Actor and target
/// references, and by email. The envelope is only read, so <c>seq</c>, <c>hash</c> and <c>prev_hash</c> never change, and the
/// chain verifies as before.
/// </summary>
internal sealed class AuditErasure : IAuditErasure
{
    private const string ByReference =
        """
        DELETE FROM audit_detail
        WHERE tenant_id = @tenant_id
          AND (event_id IN (
                 SELECT id FROM audit_event
                 WHERE tenant_id = @tenant_id AND actor_kind = 'user' AND actor_id = @user_id
                 UNION
                 SELECT id FROM audit_event
                 WHERE tenant_id = @tenant_id AND target_kind = 'user' AND target_id = @user_id)
        """;

    // An address names the person too, on an anonymous attempt as much as on their own events.
    // Matches audit_detail_erase_email (tenant_id, lower(email)) WHERE email IS NOT NULL.
    private const string OrByEmail = "\n       OR (email IS NOT NULL AND lower(email) = lower(@email))";

    public async Task<int> EraseUserDetailAsync(CommandContext context, Guid userId, string? email, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A User's Log detail is erased in its Tenant's own scope.");

        var byEmail = !string.IsNullOrEmpty(email);
        await using var command = context.CreateCommand();
        command.CommandText = ByReference + (byEmail ? OrByEmail : string.Empty) + ")";
        Add(command, "tenant_id", tenantId);
        Add(command, "user_id", userId);
        if (byEmail)
        {
            Add(command, "email", email!);
        }

        return await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static void Add(System.Data.Common.DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
