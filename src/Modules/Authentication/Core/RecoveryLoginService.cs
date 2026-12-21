using System.Data.Common;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// Login's "Use a recovery code" (Story 6.8b, FR-27, NFR-20), each call one command in the caller's Tenant context. A
/// Passkey-only User's valid code takes the place of sign-in: it is used once, every Session of the User ends, the notice goes
/// out, and the transaction holds the User at the required Passkey creation (Story 6.5a's), with no Session. Every other
/// address does the same work, with the update run against an ID no User has, so no code is used and the answer is a wrong
/// code's.
/// </summary>
internal sealed class RecoveryLoginService(
    IAuditAppender audit,
    TimeProvider time,
    ISessions sessions,
    IPasskeys passkeys,
    IRecoveryCodes codes,
    IJobEnqueuer enqueuer) : IRecoveryLogin
{
    private static readonly AuditTypeCode Extended = AuthenticationEvents.SignInTransactionExtended.Code;

    // Only a transaction at Login, with nothing passed.
    private const string RecordStart =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @step), step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND completed_steps = ARRAY[]::text[]
          AND enrolling_user_id IS NULL AND mfa_user_id IS NULL
        RETURNING step_version
        """;

    // Back: Login again, the identifier as it was.
    private const string RecordBack =
        """
        UPDATE signin_transaction
        SET completed_steps = array_remove(completed_steps, @step), step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND completed_steps = ARRAY[@step]::text[]
          AND enrolling_user_id IS NULL AND mfa_user_id IS NULL
        RETURNING step_version
        """;

    // Story 6.9b: "No codes? Recover by email": Forgot password, as the Password step's "Forgot password?" reaches it, with the
    // address typed as the identifier.
    private const string RecordReset =
        """
        UPDATE signin_transaction
        SET completed_steps = ARRAY[@identifier_step, @reset]::text[], identifier = @identifier,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND completed_steps = ARRAY[@step]::text[]
          AND enrolling_user_id IS NULL AND mfa_user_id IS NULL
        RETURNING step_version
        """;

    // A used code: the transaction holds the User for the required Passkey creation, with no Session (Story 6.5a's enrolment).
    private const string RecordEnrolling =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @offered), enrolling_user_id = @user_id, identifier = @identifier,
            passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND completed_steps = ARRAY[@step]::text[]
          AND enrolling_user_id IS NULL AND mfa_user_id IS NULL
        RETURNING step_version
        """;

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ISessions _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));
    private readonly IRecoveryCodes _codes = codes ?? throw new ArgumentNullException(nameof(codes));
    private readonly IJobEnqueuer _enqueuer = enqueuer ?? throw new ArgumentNullException(nameof(enqueuer));

    public async Task<MovedSignIn> StartAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = TenantOf(context);
        if (transaction.CompletedSteps.Count != 0 || transaction.CompletedAt is not null)
        {
            throw new InvalidOperationException("The sign-in transaction isn't at Login.");
        }

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context,
            RecordStart,
            "The sign-in transaction isn't at Login.",
            cancellationToken,
            ("tenant_id", tenantId),
            ("id", transaction.Id),
            ("step", SignInSteps.RecoveryLogin),
            ("expires_at", expiresAt));
        await _audit.AppendAsync(context, new AuditEvent(Extended, Actor.Anonymous), detail: null, cancellationToken);
        return new MovedSignIn(stepVersion, expiresAt);
    }

    public async Task<MovedSignIn> BackAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        RequireAtStep(transaction);

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context,
            RecordBack,
            "The sign-in transaction isn't at \"Use a recovery code\".",
            cancellationToken,
            ("tenant_id", tenantId),
            ("id", transaction.Id),
            ("step", SignInSteps.RecoveryLogin),
            ("expires_at", expiresAt));
        await _audit.AppendAsync(context, new AuditEvent(Extended, Actor.Anonymous), detail: null, cancellationToken);
        return new MovedSignIn(stepVersion, expiresAt);
    }

    public async Task<MovedSignIn> ResetAsync(CommandContext context, SignInTransaction transaction, string? email, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        RequireAtStep(transaction);

        var identifier = AuthenticationContract.TryNormalizeEmail(email, out var normalized) ? normalized : null;
        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context,
            RecordReset,
            "The sign-in transaction isn't at \"Use a recovery code\".",
            cancellationToken,
            ("tenant_id", tenantId),
            ("id", transaction.Id),
            ("step", SignInSteps.RecoveryLogin),
            ("identifier_step", SignInSteps.Identifier),
            ("reset", SignInSteps.Reset),
            ("identifier", identifier),
            ("expires_at", expiresAt));
        await _audit.AppendAsync(context, new AuditEvent(Extended, Actor.Anonymous), detail: null, cancellationToken);
        return new MovedSignIn(stepVersion, expiresAt);
    }

    public async Task<RecoveryLoginResult> UseCodeAsync(
        CommandContext context, SignInTransaction transaction, string email, Secret<string> code, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(code);
        var tenantId = TenantOf(context);
        RequireAtStep(transaction);
        var invalid = new RecoveryLoginResult(RecoveryLoginStatus.Invalid, transaction.StepVersion, transaction.ExpiresAt);

        // Input that isn't an address and a code looks nothing up, whatever the address.
        if (!AuthenticationContract.TryNormalizeEmail(email, out var address) || code.Use(UserRecoveryCode.Normalize) is null)
        {
            return invalid with { Looked = false };
        }

        // The same two statements for every address (NFR-20): one that holds any live User with the address FOR SHARE, whatever
        // their credentials, as a sign-in holds its User, and says whether they are Passkey-only and not blocked, so a Block or a
        // Delete under way makes every existing account wait alike; then the code's HMAC and one guarded update, against that
        // User only when eligible, else against an ID no User has, which matches nothing.
        var userId = await _passkeys.HoldPasskeyOnlyUserAsync(context, address, cancellationToken) ?? Guid.Empty;
        if (!await _codes.UseAsync(context, userId, code, cancellationToken) || userId == Guid.Empty)
        {
            return invalid;
        }

        // FR-48: the code ends every Session and Token Family of the User now, before the new Passkey, so a device held by
        // someone else loses its access even if the User never finishes; the notice that can't be turned off goes with it.
        await _sessions.RevokeAccessAsync(
            context,
            new RevocationScope.User(userId),
            exceptSessionId: null,
            RevocationReason.CredentialChange,
            Actor.User(userId),
            cancellationToken);
        await _enqueuer.EnqueueAsync(
            context,
            NotificationsContract.SendEmailJob,
            NotificationsContract.EmailPayload(userId, NotificationsContract.SecurityNotificationTemplate),
            runAfter: null,
            cancellationToken);

        // No Session: the transaction holds the User at the required Passkey creation (Story 6.5a), which starts one.
        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context,
            RecordEnrolling,
            "The sign-in transaction can't hold its enrolment.",
            cancellationToken,
            ("tenant_id", tenantId),
            ("id", transaction.Id),
            ("step", SignInSteps.RecoveryLogin),
            ("offered", SignInSteps.PasskeyOffered),
            ("user_id", userId),
            ("identifier", address),
            ("expires_at", expiresAt));
        return new RecoveryLoginResult(RecoveryLoginStatus.Enrolling, stepVersion, expiresAt);
    }

    public Task RecordFailureAsync(CommandContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        TenantOf(context);

        // Anonymous with no target: the Log can't tell an unknown address from a Passkey-only User's wrong code.
        return _audit.AppendAsync(
            context, new AuditEvent(AuthenticationEvents.RecoveryLoginFailed.Code, Actor.Anonymous), detail: null, cancellationToken);
    }

    private static void RequireAtStep(SignInTransaction transaction)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        if (!transaction.RecoveryLoginPending || transaction.CompletedAt is not null)
        {
            throw new InvalidOperationException("The sign-in transaction isn't at \"Use a recovery code\".");
        }
    }

    private static async Task<int> StepAsync(
        CommandContext context, string sql, string refusal, CancellationToken cancellationToken, params (string Name, object? Value)[] parameters)
    {
        await using var command = context.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            Add(command, name, value);
        }

        return await command.ExecuteScalarAsync(cancellationToken) is int version ? version : throw new InvalidOperationException(refusal);
    }

    private static Guid TenantOf(CommandContext context) =>
        context.TenantId ?? throw new InvalidOperationException("A Recovery Code from Login is reached only in a Tenant context.");

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
