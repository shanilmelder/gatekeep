using System.Globalization;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Keys.Contracts;

namespace Gatekeep.Cli;

/// <summary>
/// AD-18 step 1 (Story 12.3): in every live Tenant, one <see cref="TenantScope"/> each, every <c>next</c>,
/// <c>current</c> or <c>previous</c> <c>signing_key</c> row whose Transit key the restored key custody doesn't hold
/// becomes <c>revoked</c>, and the Tenant gets a working <c>current</c> and <c>next</c> again for both purposes
/// (<see cref="KeysContract.ReconcileTenantKeysAsync"/>). Custody that refuses or can't be reached stops the restore
/// at this step, with the gate still set. A rerun finds every key present and changes nothing. It prints counts only.
/// </summary>
public sealed class ReconcileSigningKeysStep : IRestoreStep
{
    public string Name => "reconcile Signing Keys";

    public async Task RunAsync(RestoreStepContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var appender = AuditContract.CreateAppender();
        var tenants = await RestoreSteps.LiveTenantsAsync(context.Database, cancellationToken);
        var revoked = 0;
        var created = 0;

        foreach (var tenantId in tenants)
        {
            await using var scope = await TenantScope.BeginAsync(context.Database, tenantId, cancellationToken);
            var outcome = await KeysContract.ReconcileTenantKeysAsync(
                scope.CreateCommandContext(), context.Custody, appender, tenantId, cancellationToken);
            await scope.CommitAsync(cancellationToken);
            revoked += outcome.Revoked;
            created += outcome.Created;
        }

        await context.Output.WriteLineAsync(string.Create(
            CultureInfo.InvariantCulture,
            $"Signing Key reconcile: Tenants: {tenants.Count:N0}, rows without a Transit key revoked: {revoked:N0}, replacement keys created: {created:N0}."));
    }
}
