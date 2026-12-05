using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;

namespace Gatekeep.Modules.Identity.Core;

/// <summary>
/// Identity's purge of expired state (Story 4.7, AD-12): the verification links more than
/// <see cref="SecurityLimits.OneTimeTokenPurgeDelay"/> past their expiry, used or not; then the pending credentials left
/// with no link, an abandoned sign-up's; then the unverified Users a sign-up made that hold no credential and that no sign-in
/// transaction names, never one an Admin created (Story 5.3) nor one an Admin blocked (Story 5.4), so a blocked address can't sign up again unblocked, nor one an Admin deleted (Story 5.5), which the <c>identity.user.purge</c> Operation owns, nor one holding a Role (Story 5.7). Each statement names the scope's Tenant, and row-level security holds it there too; it deletes nothing
/// of any other module (AD-1) and reads no hash. A second run with the same clock deletes nothing.
/// </summary>
internal static class IdentityExpiredStatePurge
{
    private const string DeleteExpired =
        "DELETE FROM one_time_token WHERE tenant_id = @tenant_id AND expires_at <= @cutoff";

    // A pending credential is written with its link, so one with none left is an abandoned sign-up's.
    private const string DeleteAbandonedCredentials =
        """
        DELETE FROM password_credential c
        WHERE c.tenant_id = @tenant_id AND c.status = 'pending'
          AND NOT EXISTS (SELECT 1 FROM one_time_token t WHERE t.tenant_id = c.tenant_id AND t.credential_id = c.id)
        """;

    // Only a User a sign-up made (it has an email), never verified, holding no credential and named by no transaction. Story
    // 5.3: never a User an Admin created, which only its deletion (Story 5.5) removes, nor one a live link still names, as an
    // Admin's account setup link may name a sign-up's User. Story 5.4: nor a blocked one, whose address would sign up again unblocked.
    // Story 5.5: nor a deleted one, which only the identity.user.purge Operation removes, after Sessions' and Authentication's rows.
    // Story 5.7: nor one an Admin assigned a Role, whose user_role row (Directory's, ON DELETE RESTRICT) would refuse the delete
    // and undo the whole purge; this purge deletes nothing of another module, so such a User stays until its Roles are removed.
    private const string DeleteAbandonedUsers =
        """
        DELETE FROM "user" u
        WHERE u.tenant_id = @tenant_id AND u.email IS NOT NULL AND u.email_verified_at IS NULL AND u.created_by_admin_at IS NULL
          AND u.blocked_at IS NULL AND u.deleted_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM password_credential c WHERE c.tenant_id = u.tenant_id AND c.user_id = u.id)
          AND NOT EXISTS (SELECT 1 FROM signin_transaction s WHERE s.tenant_id = u.tenant_id AND s.signup_user_id = u.id)
          AND NOT EXISTS (SELECT 1 FROM one_time_token t WHERE t.tenant_id = u.tenant_id AND t.user_id = u.id)
          AND NOT EXISTS (SELECT 1 FROM user_role r WHERE r.tenant_id = u.tenant_id AND r.user_id = u.id)
        """;

    /// <returns>How many rows it deleted.</returns>
    public static async Task<int> PurgeAsync(CommandContext context, DateTimeOffset now, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("An expired-state purge runs in its Tenant's own scope.");

        var deleted = 0;
        foreach (var statement in new[] { DeleteExpired, DeleteAbandonedCredentials, DeleteAbandonedUsers })
        {
            await using var command = context.CreateCommand();
            command.CommandText = statement;
            var tenant = command.CreateParameter();
            tenant.ParameterName = "tenant_id";
            tenant.Value = tenantId;
            command.Parameters.Add(tenant);
            if (statement == DeleteExpired)
            {
                var cutoff = command.CreateParameter();
                cutoff.ParameterName = "cutoff";
                cutoff.Value = (now - SecurityLimits.OneTimeTokenPurgeDelay).ToUniversalTime();
                command.Parameters.Add(cutoff);
            }

            deleted += await command.ExecuteNonQueryAsync(cancellationToken);
        }

        return deleted;
    }
}
