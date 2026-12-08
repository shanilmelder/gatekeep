using System.Data.Common;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Sessions.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// Story 6.7a's gate (FR-25, AD-29): whether the Tenant's MFA policy sends a User to a second-factor challenge before any
/// Session. Sign-in and sign-up ask it where they would start a Session, after <see cref="EnrolmentGate.RequiresAsync"/>.
/// </summary>
internal sealed class MfaChallengeGate(ITenants tenants, ITotpFactors totp)
{
    private readonly ITenants _tenants = tenants ?? throw new ArgumentNullException(nameof(tenants));
    private readonly ITotpFactors _totp = totp ?? throw new ArgumentNullException(nameof(totp));

    /// <summary>
    /// Whether <paramref name="userId"/> passes an authenticator app's code first: the Tenant's policy is Always, it allows TOTP,
    /// and the User holds an authenticator app. Under Never, for a User holding none, or (until Story 6.7b) one holding only a
    /// Passkey or security key, nothing changes. It writes nothing.
    /// </summary>
    public async Task<bool> ChallengesAsync(CommandContext context, Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        await _tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken) is { Policy: MfaPolicy.Always, TotpAllowed: true }
        && await _totp.HoldsAsync(context, userId, cancellationToken);
}

/// <summary>
/// Sign-in's authenticator app challenge (Story 6.7a). The transaction moves only by a guarded statement that requires its held
/// User and the challenge's step, so the redirect can't be reached first.
/// </summary>
internal sealed class MfaChallengeService(
    IAuditAppender audit,
    TimeProvider time,
    ISessions sessions,
    IPasskeys passkeys,
    ITotpFactors totp,
    EnrolmentCompletion completion,
    MfaChallengeGate gate) : IMfaChallenge
{
    // Only a live transaction at the challenge, still holding its User. The Session takes the User's place.
    private const string RecordAuthenticated =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @authenticated), authenticated_session_id = @session_id,
            mfa_user_id = NULL, step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND mfa_user_id = @user_id
          AND @mfa = ANY (completed_steps) AND NOT (@authenticated = ANY (completed_steps))
        RETURNING step_version
        """;

    // The transaction at the challenge, still holding its User, locked; and its wrong codes so far.
    private const string LockFailures =
        """
        SELECT mfa_failures FROM signin_transaction
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND mfa_user_id = @user_id
        FOR UPDATE
        """;

    // One more wrong code, on the row locked above; its step is unchanged.
    private const string CountFailure =
        """
        UPDATE signin_transaction SET mfa_failures = mfa_failures + 1
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND mfa_user_id = @user_id
        RETURNING mfa_failures
        """;

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ISessions _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));
    private readonly ITotpFactors _totp = totp ?? throw new ArgumentNullException(nameof(totp));
    private readonly EnrolmentCompletion _completion = completion ?? throw new ArgumentNullException(nameof(completion));
    private readonly MfaChallengeGate _gate = gate ?? throw new ArgumentNullException(nameof(gate));

    public Task<bool> ChallengesAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = context.TenantId ?? throw new InvalidOperationException("An MFA challenge is reached only in a Tenant context.");
        return _gate.ChallengesAsync(context, tenantId, userId, cancellationToken);
    }

    public async Task<MfaChallengeResult> VerifyTotpAsync(
        CommandContext context,
        SignInTransaction transaction,
        Secret<string> code,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentNullException.ThrowIfNull(code);
        var tenantId = context.TenantId ?? throw new InvalidOperationException("An MFA challenge is reached only in a Tenant context.");
        if (!transaction.MfaPending || !transaction.HasPassed(SignInSteps.MfaTotp) || transaction.CompletedAt is not null
            || transaction.MfaUserId is not { } userId)
        {
            throw new InvalidOperationException("The sign-in transaction isn't at the MFA challenge.");
        }

        var incorrect = new MfaChallengeResult(MfaChallengeStatus.Incorrect, transaction.StepVersion, transaction.ExpiresAt);

        // The transaction's row, locked to the end of the command so its codes are checked one at a time, and its wrong codes so
        // far. Gone from the challenge meanwhile (another request completed it): nothing is checked, written or counted. Retired
        // by its last wrong code: every code is refused unchecked, as a spent email code is.
        var failures = await LockFailuresAsync(context, tenantId, transaction.Id, userId, cancellationToken);
        if (failures is null)
        {
            return incorrect with { Counted = false };
        }

        if (failures >= MfaChallenge.MaxFailures)
        {
            return incorrect with { Status = MfaChallengeStatus.Exhausted, Counted = false };
        }

        // Input that isn't six digits once whitespace is gone is no code: nothing is checked, written or counted.
        var normalized = code.Use(static value => TotpCodes.Normalize(value));
        if (!TotpCodes.IsShaped(normalized))
        {
            return incorrect with { Counted = false };
        }

        // A wrong code and one already used are refused alike, with the same event, and the caller counts both. The transaction
        // counts it too, in the same command; the last one it takes retires the challenge.
        if (await _totp.UseAsync(context, userId, new Secret<string>(normalized), _time.GetUtcNow(), cancellationToken) is null)
        {
            await _audit.AppendAsync(
                context,
                new AuditEvent(AuthenticationEvents.MfaFailed.Code, Actor.User(userId), AuditTargetKind.User, userId),
                detail: null,
                cancellationToken);
            return await CountFailureAsync(context, tenantId, transaction.Id, userId, cancellationToken) >= MfaChallenge.MaxFailures
                ? incorrect with { Status = MfaChallengeStatus.Exhausted }
                : incorrect;
        }

        // A User blocked or deleted meanwhile, or a disabled Connection: the caller keeps nothing, the used step included.
        if (await _passkeys.FindAccountAsync(context, userId, cancellationToken) is not { } account)
        {
            return incorrect with { Status = MfaChallengeStatus.Blocked, Counted = false };
        }

        var allowance = await _completion.CheckAsync(context, transaction.ApplicationId, userId, account.Email, cancellationToken);
        switch (allowance.Hold)
        {
            case EnrolmentHold.Blocked:
                return incorrect with { Status = MfaChallengeStatus.Blocked, Counted = false };
            case EnrolmentHold.Unavailable:
                return incorrect with { Status = MfaChallengeStatus.Unavailable, Counted = false };
        }

        // An allowance names the Connection the Session records; one naming none has no Connection to start it on.
        if (allowance.ConnectionId is not { } connectionId)
        {
            return incorrect with { Status = MfaChallengeStatus.Unavailable, Counted = false };
        }

        // The password and the second factor, proved in this transaction. A Session the browser presented for the same User is
        // rotated, so its old identifier is refused from now on.
        var session = await _sessions.StartOrRotateAsync(
            context,
            new NewSession(userId, EnrolmentCompletion.EnrolledAmr, _time.GetUtcNow(), connectionId),
            presentedSession,
            cancellationToken);
        await _audit.AppendAsync(
            context,
            new AuditEvent(AuthenticationEvents.SignInSucceeded.Code, Actor.User(userId), AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        await using var command = context.CreateCommand();
        command.CommandText = RecordAuthenticated;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transaction.Id);
        Add(command, "user_id", userId);
        Add(command, "mfa", SignInSteps.MfaTotp);
        Add(command, "authenticated", SignInSteps.Authenticated);
        Add(command, "session_id", session.SessionId);
        Add(command, "expires_at", expiresAt);
        var stepVersion = await command.ExecuteScalarAsync(cancellationToken) is int version
            ? version
            : throw new InvalidOperationException("The sign-in transaction can't record its MFA challenge.");
        return new MfaChallengeResult(MfaChallengeStatus.Authenticated, stepVersion, expiresAt, session);
    }

    private static async Task<int?> LockFailuresAsync(
        CommandContext context, Guid tenantId, Guid transactionId, Guid userId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = LockFailures;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transactionId);
        Add(command, "user_id", userId);
        return await command.ExecuteScalarAsync(cancellationToken) is short failures ? failures : null;
    }

    private static async Task<int> CountFailureAsync(
        CommandContext context, Guid tenantId, Guid transactionId, Guid userId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = CountFailure;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transactionId);
        Add(command, "user_id", userId);
        return await command.ExecuteScalarAsync(cancellationToken) is short failures
            ? failures
            : throw new InvalidOperationException("The sign-in transaction can't count its MFA challenge's wrong code.");
    }

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
