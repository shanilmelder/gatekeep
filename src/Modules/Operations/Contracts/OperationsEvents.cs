using Gatekeep.Kernel.Audit;

namespace Gatekeep.Modules.Operations.Contracts;

/// <summary>
/// The audit events Operations writes. Codes are a public contract, published in
/// <c>docs/audit-events.md</c>: removing or renaming one is a contract break.
/// </summary>
public static class OperationsEvents
{
    /// <summary>Written by the job runner in the job's own chain, with a <c>system</c> Actor, as the job goes dead.</summary>
    public static readonly AuditEventDefinition JobDead = new(
        new AuditTypeCode("operations.job.dead"),
        "A job used its last attempt and went dead. Only its fixed failure code is kept.",
        AuditOutcome.Failure);

    /// <summary>
    /// Written on the Deployment chain when an Admin retries a failed Operation (Story 1.27), in the
    /// transaction that reopens its failed steps. The Actor is the Admin; the target the Operation's
    /// Tenant, when it has one: the envelope has no Operation target kind.
    /// </summary>
    public static readonly AuditEventDefinition OperationRetried = new(
        new AuditTypeCode("operations.operation.retried"),
        "An Admin retried a failed Operation's failed steps. Names the Operation's Tenant only, when it has one.",
        AuditOutcome.Success);

    /// <summary>
    /// Written on the Deployment chain by <c>gatekeep restore</c> (Story 12.2), with a <c>system</c> Actor, in the
    /// transaction that clears the restore gate, after the restore's Security Alert was delivered. The envelope holds
    /// no free text: the restored backup's label stays on the gate's row.
    /// </summary>
    public static readonly AuditEventDefinition DeploymentRestoreCompleted = new(
        new AuditTypeCode("deployment.restore.completed"),
        "gatekeep restore restored the Deployment from an off-server backup of the same release and cleared the restore gate. Changes after the backup are lost.",
        AuditOutcome.Success);

    /// <summary>
    /// Written on the Deployment chain by <c>gatekeep restore</c> told to keep access (Story 12.3, UJ-4), with a
    /// <c>system</c> Actor, in place of ending stale access (AD-18 step 3): Sessions, tokens and Admin Sessions from
    /// backup time stay valid, and no Signing Key is rotated.
    /// </summary>
    public static readonly AuditEventDefinition DeploymentRestoreAccessKept = new(
        new AuditTypeCode("deployment.restore.access_kept"),
        "A restore told to keep access kept every Session, token and Admin Session from backup time valid and rotated no Signing Key.",
        AuditOutcome.Success);
}
