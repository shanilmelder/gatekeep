using System.Data.Common;
using System.Text;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// Story 6.5a's gate (FR-25, AD-29): whether the Tenant's MFA policy sends a User to enrol a first Factor before any Session,
/// and the enrolment's email code, sent by the email job. Sign-in and sign-up ask it where they would start a Session.
/// </summary>
internal sealed class EnrolmentGate(IAuditAppender audit, ITenants tenants, IPasskeys passkeys, IEmailCodes codes, IJobEnqueuer enqueuer)
{
    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly ITenants _tenants = tenants ?? throw new ArgumentNullException(nameof(tenants));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));
    private readonly IEmailCodes _codes = codes ?? throw new ArgumentNullException(nameof(codes));
    private readonly IJobEnqueuer _enqueuer = enqueuer ?? throw new ArgumentNullException(nameof(enqueuer));

    /// <summary>
    /// Whether <paramref name="userId"/> must enrol first: the Tenant's policy is Always and the User holds no Passkey or Factor.
    /// Under Never, or for a User who holds one, nothing changes (Story 6.7 adds their challenge).
    /// </summary>
    public async Task<bool> RequiresAsync(CommandContext context, Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        await _tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken) is { Policy: MfaPolicy.Always }
        && !await _passkeys.HoldsPasskeyOrFactorAsync(context, userId, cancellationToken);

    /// <summary>Writes <see cref="AuthenticationEvents.EnrolmentRequired"/>, the User as Actor and target, with no detail.</summary>
    public Task RecordRequiredAsync(CommandContext context, Guid userId, CancellationToken cancellationToken) =>
        _audit.AppendAsync(
            context,
            new AuditEvent(AuthenticationEvents.EnrolmentRequired.Code, Actor.User(userId), AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);

    /// <summary>
    /// Issues an enrolment code for the User and transaction and queues it by the email job, as <c>OneTimeCodeTemplate</c> with
    /// the code as the job's Transit-encrypted credential, with <see cref="AuthenticationEvents.EmailCodeSent"/>. The code goes
    /// nowhere else. False, writing nothing, when the User's attempts are used up, so no code can be issued.
    /// </summary>
    public async Task<bool> SendCodeAsync(CommandContext context, Guid userId, Guid transactionId, CancellationToken cancellationToken)
    {
        if (await _codes.IssueAsync(context, EmailCodePurpose.Enrolment, userId, transactionId, cancellationToken) is not { } code)
        {
            return false;
        }

        var credential = new Secret<byte[]>(code.Use(static value => Encoding.ASCII.GetBytes(value)));
        await _enqueuer.EnqueueAsync(
            context,
            NotificationsContract.SendEmailJob,
            NotificationsContract.EmailPayload(userId, NotificationsContract.OneTimeCodeTemplate, credential),
            runAfter: null,
            cancellationToken);
        await _audit.AppendAsync(
            context,
            new AuditEvent(AuthenticationEvents.EmailCodeSent.Code, Actor.Anonymous, AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);
        return true;
    }
}

/// <summary>
/// The email code check and the method choice of a first-Factor enrolment (Story 6.5a). The transaction moves only by guarded
/// statements that require its enrolling User, so a later step can't be reached first.
/// </summary>
internal sealed class EnrolmentService(TimeProvider time, IEmailCodes codes, EnrolmentGate gate) : IEnrolment
{
    // Only a live transaction at the code check: enrolling, the code sent and not yet confirmed.
    private const string RecordChoice =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @choice), step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND enrolling_user_id = @user_id
          AND @sent = ANY (completed_steps) AND NOT (@choice = ANY (completed_steps)) AND NOT (@authenticated = ANY (completed_steps))
        RETURNING step_version
        """;

    // Only a live transaction at the choice: enrolling, at the choice and no method chosen yet.
    private const string RecordOffered =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @offered), step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND enrolling_user_id = @user_id
          AND @choice = ANY (completed_steps) AND NOT (@offered = ANY (completed_steps)) AND NOT (@authenticated = ANY (completed_steps))
        RETURNING step_version
        """;

    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly IEmailCodes _codes = codes ?? throw new ArgumentNullException(nameof(codes));
    private readonly EnrolmentGate _gate = gate ?? throw new ArgumentNullException(nameof(gate));

    public async Task<EnrolmentCodeResult> VerifyCodeAsync(
        CommandContext context, SignInTransaction transaction, Secret<string> code, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(code);
        var (tenantId, userId) = Require(context, transaction, transaction?.EnrolmentCodePending == true, "the code check");

        var check = await _codes.VerifyAsync(context, EmailCodePurpose.Enrolment, userId, transaction!.Id, code, cancellationToken);
        if (check.Status != EmailCodeStatus.Verified)
        {
            return new EnrolmentCodeResult(check.Status, check.AttemptsLeft, transaction.StepVersion, transaction.ExpiresAt, check.Counted);
        }

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context, RecordChoice, tenantId, transaction.Id, userId, expiresAt, cancellationToken, ("sent", SignInSteps.EnrolmentCodeSent));
        return new EnrolmentCodeResult(EmailCodeStatus.Verified, 0, stepVersion, expiresAt);
    }

    public Task<bool> ResendCodeAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        var (_, userId) = Require(context, transaction, transaction?.EnrolmentCodePending == true, "the code check");
        return _gate.SendCodeAsync(context, userId, transaction!.Id, cancellationToken);
    }

    public async Task<MovedSignIn?> ChooseAsync(CommandContext context, SignInTransaction transaction, string method, CancellationToken cancellationToken)
    {
        var (tenantId, userId) = Require(context, transaction, transaction?.EnrolmentChoicePending == true, "the method choice");
        if (!EnrolmentMethods.Available.Contains(method, StringComparer.Ordinal))
        {
            return null;
        }

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context, RecordOffered, tenantId, transaction!.Id, userId, expiresAt, cancellationToken, ("offered", SignInSteps.PasskeyOffered));
        return new MovedSignIn(stepVersion, expiresAt);
    }

    private static (Guid TenantId, Guid UserId) Require(CommandContext context, SignInTransaction? transaction, bool at, string step)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = context.TenantId ?? throw new InvalidOperationException("An enrolment is reached only in a Tenant context.");
        if (!at || transaction.CompletedAt is not null || transaction.EnrollingUserId is not { } userId)
        {
            throw new InvalidOperationException($"The sign-in transaction isn't at {step}.");
        }

        return (tenantId, userId);
    }

    private static async Task<int> StepAsync(
        CommandContext context,
        string sql,
        Guid tenantId,
        Guid transactionId,
        Guid userId,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken,
        (string Name, object? Value) step)
    {
        await using var command = context.CreateCommand();
        command.CommandText = sql;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transactionId);
        Add(command, "user_id", userId);
        Add(command, "choice", SignInSteps.EnrolmentChoice);
        Add(command, "authenticated", SignInSteps.Authenticated);
        Add(command, "expires_at", expiresAt);
        Add(command, step.Name, step.Value);
        return await command.ExecuteScalarAsync(cancellationToken) is int version
            ? version
            : throw new InvalidOperationException("The sign-in transaction can't move on in its enrolment.");
    }

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
