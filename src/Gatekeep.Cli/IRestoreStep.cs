using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Npgsql;

namespace Gatekeep.Cli;

/// <summary>
/// What a restore step is given (Story 12.2): the restored database as <c>gk_cli</c>, the restored key
/// custody as the cli AppRole, the verified backup manifest and the head records whose signatures
/// verified, the clock and the output. A step writes only fixed lines, IDs and counts. From Story 12.3:
/// whether the Operator asked for a planned rollback (<c>--planned-rollback</c>), and when the restore gate
/// was set pending, by database time, which marks what a restore already did on a rerun.
/// </summary>
public sealed record RestoreStepContext(
    NpgsqlDataSource Database,
    IKeyCustody Custody,
    BackupManifest Manifest,
    IReadOnlyList<HeadRecord> VerifiedHeads,
    TimeProvider Time,
    TextWriter Output,
    bool PlannedRollback,
    DateTimeOffset PendingSince);

/// <summary>
/// One step of <c>gatekeep restore</c>, run in order once the manifest's signature has verified and the
/// bootstrap guard has passed, and before the restore is alerted, logged and its gate cleared (AD-18). A
/// step that throws stops the restore with the gate still set, so it is run again after the cause is
/// fixed: each step must be safe to run twice. Story 12.3 adds the Signing Key reconcile and the end of
/// stale access; Story 12.4 adds revocation replay between them, then the signed restore record and the
/// new epoch.
/// </summary>
public interface IRestoreStep
{
    /// <summary>A short name for the step, printed as it runs and named in a failure.</summary>
    string Name { get; }

    Task RunAsync(RestoreStepContext context, CancellationToken cancellationToken);
}

/// <summary>
/// The ordered steps <c>gatekeep restore</c> runs (AD-18): step 1, <see cref="ReconcileSigningKeysStep"/>, then
/// step 3, <see cref="EndStaleAccessStep"/> (Story 12.3). Story 12.4 inserts step 2 between them and appends step 4.
/// </summary>
public static class RestoreSteps
{
    public static IReadOnlyList<IRestoreStep> Ordered { get; } = [new ReconcileSigningKeysStep(), new EndStaleAccessStep()];

    private const string SelectLiveTenants = "SELECT id FROM tenant WHERE status IN ('creating', 'active') ORDER BY id";

    /// <summary>
    /// Every live Tenant's ID, <c>creating</c> or <c>active</c>, read in one Deployment scope. A <c>deleting</c> or
    /// <c>deleted</c> Tenant is left to its purge.
    /// </summary>
    internal static async Task<IReadOnlyList<Guid>> LiveTenantsAsync(NpgsqlDataSource database, CancellationToken cancellationToken)
    {
        var tenants = new List<Guid>();
        await using var scope = await DeploymentScope.BeginAsync(database, cancellationToken);
        await using (var command = scope.CreateCommandContext().CreateCommand())
        {
            command.CommandText = SelectLiveTenants;
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                tenants.Add(reader.GetGuid(0));
            }
        }

        await scope.CommitAsync(cancellationToken);
        return tenants;
    }
}
