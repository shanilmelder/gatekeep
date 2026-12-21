using Gatekeep.Kernel.Audit;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Microsoft.Extensions.Logging;

namespace Gatekeep.Modules.Operations.Core;

/// <summary>
/// The Story 6.9b ready job, <c>notifications.email_recovery.ready</c> (FR-27, AD-15), as <c>gk_worker</c> in its Tenant's
/// scope and one transaction. Its payload is the enrol email's, its link encrypted by Host.Hosted when the recovery started,
/// plus the recovery's ID. Authentication re-reads and locks the recovery and, only for a pending, due one, run within the enrol
/// link's lifetime of its due time, whose User may still recover by email at the address it started under in a Tenant still
/// allowing it, has the email sent exactly as the send job sends it, in the same transaction; delivered, the recovery is marked
/// ready, and ended undelivered (no provider, no recipient, refused), it ends. A transient failure rolls everything back and the
/// runner retries. Any other pending one ends with nothing sent, and a cancelled, ended, completed or already ready one is left
/// as it is, so a second run sends nothing.
/// </summary>
internal static class EmailRecoveryJobs
{
    private static readonly IAuditAppender Appender = AuditContract.CreateAppender();

    public static async Task ReadyAsync(JobRun run, CancellationToken cancellationToken)
    {
        // The send needs both: misconfiguration fails fast, before anything is read, and the runner retries.
        _ = run.Services.Custody ?? throw new InvalidOperationException("Host.Worker has no key custody to decrypt the email recovery's link.");
        _ = run.Services.Email ?? throw new InvalidOperationException("Host.Worker has no email sender.");

        if (!run.Ids.TryGetValue(NotificationsContract.EmailRecoveryIdName, out var recoveryId))
        {
            run.Services.Logger?.LogWarning("Email recovery job {JobId} names no recovery.", run.JobId);
            return;
        }

        var status = await AuthenticationContract.RunEmailRecoveryReadyAsync(
            run.Context,
            recoveryId,
            Appender,
            run.Services.Time ?? TimeProvider.System,
            token => EmailSendJobs.DeliverAsync(run, token),
            cancellationToken);
        run.Services.Logger?.LogInformation("Email recovery job {JobId} checked its recovery: {Status}.", run.JobId, status);
    }
}
