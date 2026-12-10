using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>How a first enrolment's checks before its Session ended (Story 6.5a): allowed on a Connection, or why not.</summary>
internal enum EnrolmentHold
{
    /// <summary>The User may have a Session, on <see cref="EnrolmentAllowance.ConnectionId"/>.</summary>
    Allowed,

    /// <summary>The User was blocked or deleted: Blocked account, nothing kept.</summary>
    Blocked,

    /// <summary>The database Connection is no longer enabled for the Application: <c>temporarily_unavailable</c>, nothing kept.</summary>
    Unavailable,
}

/// <summary>The checks' result: the hold and, when allowed, the Connection the enrolment's Session records.</summary>
internal sealed record EnrolmentAllowance(EnrolmentHold Hold, Guid? ConnectionId = null);

/// <summary>What completing a first enrolment did: the Session it started, if any, and the pending Recovery Codes' ciphertext, if issued.</summary>
internal sealed record EnrolmentCompleted(StartedSession? Session, KeyCiphertext? RecoveryCodes);

/// <summary>
/// The one path a new second method completes by (Stories 6.1, 6.2, 6.5a and 6.5b), shared by the Passkey offer and an
/// authenticator app's enrolment so neither copies it: an enrolment's checks before its Session, then in the caller's one
/// command the Session (<c>amr</c> <c>["pwd","mfa"]</c>, on the User's own Connection), <see cref="AuthenticationEvents.SignInSucceeded"/>,
/// <c>RevokeAccess</c> of every other Session and Token Family for a credential change, the security notice, and the User's first
/// Recovery Codes unless they still hold an unused confirmed one.
/// </summary>
internal sealed class EnrolmentCompletion(
    IAuditAppender audit,
    TimeProvider time,
    ISessions sessions,
    IJobEnqueuer enqueuer,
    IRecoveryCodes recoveryCodes,
    IKeyCustody? custody,
    IIdentity identity,
    IDirectory directory)
{
    /// <summary>
    /// An enrolment's Session (Story 6.5a, RFC 8176): the User proved their password, then a newly enrolled second factor in
    /// the same transaction.
    /// </summary>
    public static readonly IReadOnlyList<string> EnrolledAmr = ["pwd", "mfa"];

    /// <summary>
    /// A Recovery Code from Login's Session (Story 6.8b, RFC 8176): no password was proved, so the Session records only the newly
    /// created, user-verified Passkey, as a Passkey sign-in does.
    /// </summary>
    public static readonly IReadOnlyList<string> RecoveredAmr = ["pop", "user", "mfa"];

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ISessions _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
    private readonly IJobEnqueuer _enqueuer = enqueuer ?? throw new ArgumentNullException(nameof(enqueuer));
    private readonly IRecoveryCodes _recoveryCodes = recoveryCodes ?? throw new ArgumentNullException(nameof(recoveryCodes));
    private readonly IKeyCustody? _custody = custody;
    private readonly IIdentity _identity = identity ?? throw new ArgumentNullException(nameof(identity));
    private readonly IDirectory _directory = directory ?? throw new ArgumentNullException(nameof(directory));

    /// <summary>
    /// Story 6.5a: an enrolment's Session needs the User still allowed one, held to the end of the command as a sign-in holds it
    /// (Blocked account otherwise), and the database Connection still enabled for the Application (unavailable otherwise). The
    /// Session records the User's own Connection, as a password sign-in does. It writes nothing but the hold's lock.
    /// </summary>
    public async Task<EnrolmentAllowance> CheckAsync(
        CommandContext context, Guid applicationId, Guid userId, string? email, CancellationToken cancellationToken)
    {
        if (await _identity.HoldForSessionAsync(context, userId, cancellationToken) != SessionHold.Allowed)
        {
            return new EnrolmentAllowance(EnrolmentHold.Blocked);
        }

        if (await _directory.FindDatabaseConnectionForApplicationAsync(context, applicationId, cancellationToken)
            is not { Enabled: true } connection)
        {
            return new EnrolmentAllowance(EnrolmentHold.Unavailable);
        }

        var own = email is not null ? await _identity.FindSignInAccountAsync(context, email, cancellationToken) : null;
        return new EnrolmentAllowance(
            EnrolmentHold.Allowed, own is { ConnectionId: { } ownConnection } && own.UserId == userId ? ownConnection : connection.Id);
    }

    /// <summary>
    /// Completes a new method of <paramref name="userId"/>, already stored with its own event, in the caller's command. With
    /// <paramref name="enrolmentConnection"/> (a first-Factor enrolment's), it starts the Session the enrolment held back, with
    /// <see cref="AuthenticationEvents.SignInSucceeded"/>. Then every other Session and Token Family of the User ends for a
    /// credential change, never the new one nor <paramref name="keptSessionId"/>; the security notice is enqueued; and, unless the
    /// User holds a confirmed, unused Recovery Code, a new set is issued (HMACs only) and returned encrypted for the transaction.
    /// The Session records <see cref="EnrolledAmr"/>.
    /// </summary>
    /// <exception cref="KeyCustodyException">The Recovery Codes couldn't be issued; the caller's rollback keeps nothing.</exception>
    public Task<EnrolmentCompleted> CompleteAsync(
        CommandContext context, Guid tenantId, Guid userId, Guid? enrolmentConnection, Guid? keptSessionId, CancellationToken cancellationToken) =>
        CompleteAsync(context, tenantId, userId, enrolmentConnection, keptSessionId, recovered: false, cancellationToken);

    /// <summary>
    /// <see cref="CompleteAsync(CommandContext, Guid, Guid, Guid?, Guid?, CancellationToken)"/>; when <paramref name="recovered"/>
    /// (Story 6.8b: the new Passkey after a Recovery Code from Login), the Session records <see cref="RecoveredAmr"/> with
    /// <see cref="AuthenticationEvents.RecoveryLoginSucceeded"/> in place of a password sign-in's event, no second security notice
    /// is enqueued (the code's use sent one), and the User's remaining Recovery Codes are retired and a new set issued whatever
    /// they held.
    /// </summary>
    /// <exception cref="KeyCustodyException">The Recovery Codes couldn't be issued; the caller's rollback keeps nothing.</exception>
    public async Task<EnrolmentCompleted> CompleteAsync(
        CommandContext context,
        Guid tenantId,
        Guid userId,
        Guid? enrolmentConnection,
        Guid? keptSessionId,
        bool recovered,
        CancellationToken cancellationToken)
    {
        StartedSession? started = null;
        if (enrolmentConnection is { } connectionId)
        {
            started = await _sessions.StartOrRotateAsync(
                context,
                new NewSession(userId, recovered ? RecoveredAmr : EnrolledAmr, _time.GetUtcNow(), connectionId),
                presented: null,
                cancellationToken);

            // The sign-in completes with the Session: the Tenant's sign-in log records it as a password sign-in's would, or (Story
            // 6.8b) as a Recovery Code's, which proved no password.
            var signedIn = recovered ? AuthenticationEvents.RecoveryLoginSucceeded : AuthenticationEvents.SignInSucceeded;
            await _audit.AppendAsync(
                context,
                new AuditEvent(signedIn.Code, Actor.User(userId), AuditTargetKind.User, userId),
                detail: null,
                cancellationToken);
        }

        // A new credential ends every other Session and Token Family of the User, never the one creating it.
        await _sessions.RevokeAccessAsync(
            context,
            new RevocationScope.User(userId),
            exceptSessionId: started?.SessionId ?? keptSessionId,
            RevocationReason.CredentialChange,
            Actor.User(userId),
            cancellationToken);

        // Story 6.8b: a recovery's code use already enqueued the notice, in its own command; one is enough.
        if (!recovered)
        {
            await _enqueuer.EnqueueAsync(
                context,
                NotificationsContract.SendEmailJob,
                NotificationsContract.EmailPayload(userId, NotificationsContract.SecurityNotificationTemplate),
                runAfter: null,
                cancellationToken);
        }

        // Story 6.2: an enrolment issues the User's Recovery Codes, unless they still hold a confirmed, unused one; a User who
        // used every code (Story 6.8a) gets a new set. Story 6.8b: a recovery retires whatever codes are left and issues a new
        // set. Custody comes before any code is written; a failure throws, and the caller's rollback keeps nothing, the new
        // method included.
        if (recovered)
        {
            await _recoveryCodes.RetireAsync(context, userId, cancellationToken);
        }

        KeyCiphertext? codes = null;
        if (recovered || !await _recoveryCodes.HoldsUnusedAsync(context, userId, cancellationToken))
        {
            var issued = await _recoveryCodes.IssueAsync(context, userId, cancellationToken);
            codes = await RecoveryCodeSets.EncryptAsync(_custody, tenantId, issued, cancellationToken);
        }

        return new EnrolmentCompleted(started, codes);
    }
}
