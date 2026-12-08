using Gatekeep.Kernel.Secrets;
using Npgsql;

namespace Gatekeep.Cli;

/// <summary>
/// What a restore step is given (Story 12.2): the restored database as <c>gk_cli</c>, the restored key
/// custody as the cli AppRole, the verified backup manifest and the head records whose signatures
/// verified, the clock and the output. A step writes only fixed lines, IDs and counts.
/// </summary>
public sealed record RestoreStepContext(
    NpgsqlDataSource Database,
    IKeyCustody Custody,
    BackupManifest Manifest,
    IReadOnlyList<HeadRecord> VerifiedHeads,
    TimeProvider Time,
    TextWriter Output);

/// <summary>
/// One step of <c>gatekeep restore</c>, run in order once the manifest's signature has verified and the
/// bootstrap guard has passed, and before the restore is alerted, logged and its gate cleared (AD-18). A
/// step that throws stops the restore with the gate still set, so it is run again after the cause is
/// fixed: each step must be safe to run twice. Stories 12.3 and 12.4 add theirs (Signing Key reconcile,
/// revocation replay, ending stale access, the signed restore record and the new epoch).
/// </summary>
public interface IRestoreStep
{
    /// <summary>A short name for the step, printed as it runs and named in a failure.</summary>
    string Name { get; }

    Task RunAsync(RestoreStepContext context, CancellationToken cancellationToken);
}

/// <summary>The ordered steps <c>gatekeep restore</c> runs (Story 12.2): none yet.</summary>
public static class RestoreSteps
{
    public static IReadOnlyList<IRestoreStep> Ordered { get; } = [];
}
