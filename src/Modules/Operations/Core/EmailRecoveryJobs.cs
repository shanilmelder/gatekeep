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
/// plus the recovery's ID. Authentication re-reads and locks the recovery and, only for a pending, due one whose User may still
/// recover by email in a Tenant still allowing it, marks it ready; then the email is sent exactly as the send job sends it, in
/// the same transaction, so a transient failure rolls the mark back with it and the runner retries. Any other pending one ends
/// with nothing sent, and a cancelled, ended, completed or already ready one is left as it is, so a second run sends nothing.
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
            run.Context, recoveryId, Appender, run.Services.Time ?? TimeProvider.System, cancellationToken);
        run.Services.Logger?.LogInformation("Email recovery job {JobId} checked its recovery: {Status}.", run.JobId, status);
        if (status == EmailRecoveryReadyStatus.Sent)
        {
            await EmailSendJobs.SendAsync(run, cancellationToken);
        }
    }
}
