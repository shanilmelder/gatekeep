using System.Data.Common;
using System.Security.Cryptography;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Sessions.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// Story 6.7a's gate (FR-25, AD-29): whether the Tenant's MFA policy sends a User to a second-factor challenge before any
/// Session, and from Story 6.7b which step comes first. Sign-in and sign-up ask it where they would start a Session, after
/// <see cref="EnrolmentGate.RequiresAsync"/>. From Story 6.8a, a User's confirmed, unused Recovery Codes are one more method to
/// pick, listed last, but never the first challenge nor a reason for one: a Recovery Code isn't a Factor.
/// </summary>
internal sealed class MfaChallengeGate(ITenants tenants, IPasskeys passkeys, IRecoveryCodes recoveryCodes)
{
    private readonly ITenants _tenants = tenants ?? throw new ArgumentNullException(nameof(tenants));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));
    private readonly IRecoveryCodes _recoveryCodes = recoveryCodes ?? throw new ArgumentNullException(nameof(recoveryCodes));

    /// <summary>
    /// The step <paramref name="userId"/>'s challenge starts at, or null for none: under Always, the strongest method the User
    /// holds and the Tenant allows (Story 6.7b): <see cref="SignInSteps.MfaPasskey"/>, <see cref="SignInSteps.MfaSecurityKey"/>,
    /// then <see cref="SignInSteps.MfaTotp"/>. Under Never, or for a User holding none (whom the enrolment gate sends to enrol
    /// first), null; Recovery Codes alone (Story 6.8a) are none. It writes nothing.
    /// </summary>
    public async Task<string?> FirstStepAsync(CommandContext context, Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        await _tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken) is { Policy: MfaPolicy.Always } settings
        && (await HeldAsync(context, settings, userId, recoveryCode: false, cancellationToken)).FirstOrDefault() is { } strongest
            ? MfaMethods.StepOf(strongest)
            : null;

    /// <summary>Whether <paramref name="userId"/> passes a challenge first: <see cref="FirstStepAsync"/> names a step. It writes nothing.</summary>
    public async Task<bool> ChallengesAsync(CommandContext context, Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        await FirstStepAsync(context, tenantId, userId, cancellationToken) is not null;

    /// <summary>
    /// The methods <paramref name="userId"/> holds and the Tenant allows, strongest first, whatever the policy, and (Story 6.8a)
    /// <see cref="MfaMethods.RecoveryCode"/> last while the User holds a confirmed, unused code alongside at least one of those
    /// methods; codes alone are no method. It writes nothing.
    /// </summary>
    public async Task<IReadOnlyList<string>> MethodsAsync(CommandContext context, Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        await _tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken) is { } settings
            ? await HeldAsync(context, settings, userId, recoveryCode: true, cancellationToken)
            : [];

    private async Task<IReadOnlyList<string>> HeldAsync(
        CommandContext context, TenantMfaSettings settings, Guid userId, bool recoveryCode, CancellationToken cancellationToken)
    {
        var held = await _passkeys.MethodsAsync(context, userId, settings.TotpAllowed, settings.SecurityKeyAllowed, cancellationToken);

        // Recovery Codes stand in for a Factor the User holds, never for having none: a User left with codes alone (every
        // Factor gone or disallowed) has no method, so codes can't take the place of the policy's second factor.
        var factor = held.Passkey || held.SecurityKey || held.Totp;
        var codes = recoveryCode && factor && await _recoveryCodes.HoldsUnusedAsync(context, userId, cancellationToken);
        return MfaMethods.Ordered(held.Passkey, held.SecurityKey, held.Totp, codes);
    }
}

/// <summary>
/// Sign-in's MFA challenge: the authenticator app's code (Story 6.7a), and from Story 6.7b the method picker and the security key
/// and Passkey assertions, and from Story 6.8a a Recovery Code in place of them. The transaction moves only by guarded statements
/// that require its held User and the MFA step it stands at, the last of its recorded steps, so the redirect can't be reached
/// first. Every method completes by the same path.
/// </summary>
internal sealed class MfaChallengeService(
    IAuditAppender audit,
    TimeProvider time,
    ISessions sessions,
    IPasskeys passkeys,
    ITotpFactors totp,
    IWebAuthnVerifier? verifier,
    EnrolmentCompletion completion,
    MfaChallengeGate gate,
    IRecoveryCodes recoveryCodes,
    IJobEnqueuer enqueuer) : IMfaChallenge
{
    private const int ChallengeBytes = 32;

    /// <summary>The security key and Passkey challenges' steps (Story 6.7b).</summary>
    private static readonly string[] WebAuthnSteps = [SignInSteps.MfaSecurityKey, SignInSteps.MfaPasskey];

    // A live transaction holding its User at the MFA step @mfa, the last it recorded, and no passed challenge.
    private const string AtStep =
        """
        tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND mfa_user_id = @user_id
          AND NOT (@authenticated = ANY (completed_steps)) AND completed_steps[cardinality(completed_steps)] = @mfa
        """;

    // Only a live transaction at the challenge, still holding its User. The Session takes the User's place, and any pending
    // assertion challenge goes.
    private const string RecordAuthenticated =
        $"""
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @authenticated), authenticated_session_id = @session_id,
            mfa_user_id = NULL, passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE {AtStep}
        RETURNING step_version
        """;

    // Story 6.7b: "Try another method" or a choice, from any MFA step: the new step moves to the end, so it is the one the
    // transaction stands at, and any pending assertion challenge goes. The expiry stays as it is: choosing never extends it.
    private const string RecordChoice =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(array_remove(completed_steps, @step), @step),
            passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL,
            step_version = step_version + 1
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND mfa_user_id = @user_id
          AND NOT (@authenticated = ANY (completed_steps)) AND completed_steps[cardinality(completed_steps)] = ANY (@mfa_steps)
        RETURNING step_version
        """;

    private const string StoreChallenge =
        $"""
        UPDATE signin_transaction
        SET passkey_challenge_sha256 = @challenge, passkey_challenge_expires_at = @challenge_expires_at
        WHERE {AtStep}
        RETURNING step_version
        """;

    private const string ClearChallenge =
        $"""
        UPDATE signin_transaction
        SET passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL
        WHERE {AtStep}
        RETURNING step_version
        """;

    // The transaction at the challenge's step, still holding its User, locked; and its failures so far.
    private const string LockFailures =
        $"""
        SELECT mfa_failures FROM signin_transaction
        WHERE {AtStep}
        FOR UPDATE
        """;

    // One more failure, on the row locked above; its step is unchanged.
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
    private readonly IWebAuthnVerifier? _verifier = verifier;
    private readonly EnrolmentCompletion _completion = completion ?? throw new ArgumentNullException(nameof(completion));
    private readonly MfaChallengeGate _gate = gate ?? throw new ArgumentNullException(nameof(gate));
    private readonly IRecoveryCodes _recoveryCodes = recoveryCodes ?? throw new ArgumentNullException(nameof(recoveryCodes));
    private readonly IJobEnqueuer _enqueuer = enqueuer ?? throw new ArgumentNullException(nameof(enqueuer));

    public Task<bool> ChallengesAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = context.TenantId ?? throw new InvalidOperationException("An MFA challenge is reached only in a Tenant context.");
        return _gate.ChallengesAsync(context, tenantId, userId, cancellationToken);
    }

    public async Task<IReadOnlyList<string>> MethodsAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = context.TenantId ?? throw new InvalidOperationException("An MFA challenge is reached only in a Tenant context.");
        return transaction.MfaPending && transaction.MfaUserId is { } userId
            ? await _gate.MethodsAsync(context, tenantId, userId, cancellationToken)
            : [];
    }

    public async Task<MfaChoiceResult> ChooseAsync(
        CommandContext context, SignInTransaction transaction, string? method, CancellationToken cancellationToken)
    {
        var (tenantId, userId, _) = Require(context, transaction, SignInSteps.MfaSteps);
        var refused = new MfaChoiceResult(MfaChoiceStatus.Unavailable, transaction.StepVersion, transaction.ExpiresAt);

        // A retired challenge moves nowhere: every MFA step answers its exhausted error.
        if (transaction.MfaFailures >= MfaChallenge.MaxFailures)
        {
            return refused with { Status = MfaChoiceStatus.Exhausted };
        }

        // Never a picker with nothing on it: a User holding no allowed method any more is refused.
        var methods = await _gate.MethodsAsync(context, tenantId, userId, cancellationToken);
        if (methods.Count == 0)
        {
            return refused with { Status = MfaChoiceStatus.NoMethods };
        }

        // Only a method the User holds and the Tenant allows; never one it would list to nobody.
        string step;
        if (method is null)
        {
            step = SignInSteps.MfaChoice;
        }
        else if (MfaMethods.StepOf(method) is { } chosen && methods.Contains(method, StringComparer.Ordinal))
        {
            step = chosen;
        }
        else
        {
            return refused;
        }

        return await RecordChoiceAsync(context, tenantId, transaction.Id, userId, step, cancellationToken) is { } stepVersion
            ? new MfaChoiceResult(MfaChoiceStatus.Moved, stepVersion, transaction.ExpiresAt)
            : refused with { Status = MfaChoiceStatus.NotAtStep };
    }

    public async Task<MfaOptionsResult> BeginWebAuthnAsync(
        CommandContext context, SignInTransaction transaction, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken)
    {
        var (tenantId, userId, step) = Require(context, transaction, WebAuthnSteps);
        ArgumentNullException.ThrowIfNull(relyingParty);
        var verifier = _verifier ?? throw new InvalidOperationException("No WebAuthn verifier was given.");
        var kind = KindOf(step);

        // A retired challenge asks for nothing more.
        if (transaction.MfaFailures >= MfaChallenge.MaxFailures)
        {
            return new MfaOptionsResult(MfaOptionsStatus.Exhausted);
        }

        // The step's method must still be one the User holds and the Tenant allows, and only the held User's own credentials of
        // this kind are listed; with none left, the User picks another method, or with no method at all is refused.
        var methods = await _gate.MethodsAsync(context, tenantId, userId, cancellationToken);
        IReadOnlyList<WebAuthnCredentialDescriptor> allowed = methods.Contains(MethodOf(step), StringComparer.Ordinal)
            ? await _passkeys.CredentialsAsync(context, userId, kind, cancellationToken)
            : [];
        if (allowed.Count == 0)
        {
            return new MfaOptionsResult(
                await WithdrawAsync(context, tenantId, transaction.Id, userId, methods, cancellationToken) switch
                {
                    MfaChallengeStatus.Withdrawn => MfaOptionsStatus.Withdrawn,
                    MfaChallengeStatus.NoMethods => MfaOptionsStatus.NoMethods,
                    _ => MfaOptionsStatus.NotAtStep,
                });
        }

        var challenge = RandomNumberGenerator.GetBytes(ChallengeBytes);
        var options = verifier.BeginAssertion(
            new WebAuthnAssertionBegin(relyingParty, challenge, WebAuthnAssertionScope.SecondFactor(kind, allowed)));
        var stored = await StepAsync(
            context,
            StoreChallenge,
            tenantId,
            transaction.Id,
            userId,
            step,
            cancellationToken,
            ("challenge", SHA256.HashData(challenge)),
            ("challenge_expires_at", _time.GetUtcNow() + SecurityLimits.WebAuthnChallengeLifetime));
        return stored is null ? new MfaOptionsResult(MfaOptionsStatus.NotAtStep) : new MfaOptionsResult(MfaOptionsStatus.Issued, options);
    }

    public async Task<MfaChallengeResult> FinishWebAuthnAsync(
        CommandContext context,
        SignInTransaction transaction,
        WebAuthnRelyingParty relyingParty,
        WebAuthnAssertion? assertion,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken)
    {
        var (tenantId, userId, step) = Require(context, transaction, WebAuthnSteps);
        ArgumentNullException.ThrowIfNull(relyingParty);
        var verifier = _verifier ?? throw new InvalidOperationException("No WebAuthn verifier was given.");
        var kind = KindOf(step);
        var failed = new MfaChallengeResult(MfaChallengeStatus.Incorrect, transaction.StepVersion, transaction.ExpiresAt);

        // The transaction's row, locked to the end of the command, and its failures so far. Gone from the step meanwhile:
        // nothing is checked, written or counted. Retired: refused unchecked, the challenge left as it is.
        var failures = await LockFailuresAsync(context, tenantId, transaction.Id, userId, step, cancellationToken);
        if (failures is null)
        {
            return failed with { Status = MfaChallengeStatus.NotAtStep, Counted = false };
        }

        if (failures >= MfaChallenge.MaxFailures)
        {
            return failed with { Status = MfaChallengeStatus.Exhausted, Counted = false };
        }

        // The step's method must still be one the User holds and the Tenant allows; otherwise nothing is checked or counted.
        if (await StillHeldAsync(context, tenantId, transaction.Id, userId, step, cancellationToken) is { } withdrawn)
        {
            return failed with { Status = withdrawn, Counted = false };
        }

        // The challenge is consumed first: a second answer to it is refused. None, an expired one, or no readable assertion
        // counts nothing.
        if (await StepAsync(context, ClearChallenge, tenantId, transaction.Id, userId, step, cancellationToken) is not { } stepVersion)
        {
            return failed with { Status = MfaChallengeStatus.NotAtStep, Counted = false };
        }

        failed = failed with { StepVersion = stepVersion };
        if (assertion is null
            || transaction.PasskeyChallengeSha256 is not { } challengeSha256
            || transaction.PasskeyChallengeExpiresAt is not { } challengeExpiresAt
            || challengeExpiresAt <= _time.GetUtcNow())
        {
            return failed with { Counted = false };
        }

        // The User's own credentials of this kind, the only ones the options listed; and the asserted one locked, the User's row
        // first, only as theirs and of this kind. Another User's credential, or the other kind, is a failure like any other.
        var allowed = await _passkeys.CredentialsAsync(context, userId, kind, cancellationToken);
        if (allowed.Count == 0
            || await _passkeys.LockForSecondFactorAsync(context, userId, assertion.CredentialId, kind, cancellationToken) is not { } credential)
        {
            return await FailAsync(context, tenantId, transaction.Id, userId, failed, cancellationToken);
        }

        var result = await verifier.FinishAssertionAsync(
            new WebAuthnAssertionFinish(
                relyingParty,
                challengeSha256,
                assertion,
                new WebAuthnStoredCredential(
                    assertion.CredentialId, credential.PublicKey, credential.SignCount, credential.UserHandle, credential.BackupEligible),
                WebAuthnAssertionScope.SecondFactor(kind, allowed)),
            cancellationToken);

        // A Passkey's must be user-verified; the scope already required it, and this is a second look.
        if (!result.Verified || (kind == WebAuthnCredentialUse.Passkey && !result.UserVerified))
        {
            return await FailAsync(context, tenantId, transaction.Id, userId, failed, cancellationToken);
        }

        // The row lock serialises assertions with one credential, so the compare-and-set can't lose; if it ever did, it is refused.
        if (!await _passkeys.AdvanceSignCountAsync(context, credential.CredentialRow, credential.SignCount, result.SignCount, cancellationToken))
        {
            return await FailAsync(context, tenantId, transaction.Id, userId, failed, cancellationToken);
        }

        return await CompleteAsync(context, tenantId, transaction, userId, step, presentedSession, failed, cancellationToken);
    }

    public async Task<MfaChallengeResult> VerifyTotpAsync(
        CommandContext context,
        SignInTransaction transaction,
        Secret<string> code,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(code);
        var (tenantId, userId, _) = Require(context, transaction, [SignInSteps.MfaTotp]);

        var incorrect = new MfaChallengeResult(MfaChallengeStatus.Incorrect, transaction.StepVersion, transaction.ExpiresAt);

        // The transaction's row, locked to the end of the command so its codes are checked one at a time, and its wrong codes so
        // far. Gone from the challenge meanwhile (another request completed it): nothing is checked, written or counted. Retired
        // by its last wrong code: every code is refused unchecked, as a spent email code is.
        var failures = await LockFailuresAsync(context, tenantId, transaction.Id, userId, SignInSteps.MfaTotp, cancellationToken);
        if (failures is null)
        {
            return incorrect with { Status = MfaChallengeStatus.NotAtStep, Counted = false };
        }

        if (failures >= MfaChallenge.MaxFailures)
        {
            return incorrect with { Status = MfaChallengeStatus.Exhausted, Counted = false };
        }

        // The authenticator app must still be one the User holds and the Tenant allows; otherwise nothing is checked or counted.
        if (await StillHeldAsync(context, tenantId, transaction.Id, userId, SignInSteps.MfaTotp, cancellationToken) is { } withdrawn)
        {
            return incorrect with { Status = withdrawn, Counted = false };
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
            return await FailAsync(context, tenantId, transaction.Id, userId, incorrect, cancellationToken);
        }

        return await CompleteAsync(context, tenantId, transaction, userId, SignInSteps.MfaTotp, presentedSession, incorrect, cancellationToken);
    }

    public async Task<MfaChallengeResult> VerifyRecoveryCodeAsync(
        CommandContext context,
        SignInTransaction transaction,
        Secret<string> code,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(code);
        var (tenantId, userId, _) = Require(context, transaction, [SignInSteps.MfaRecoveryCode]);

        var invalid = new MfaChallengeResult(MfaChallengeStatus.Incorrect, transaction.StepVersion, transaction.ExpiresAt);

        // The transaction's row, locked to the end of the command so its codes are checked one at a time, and its failures so far,
        // across every method. Gone from the step meanwhile: nothing is checked, written or counted. Retired: refused unchecked.
        var failures = await LockFailuresAsync(context, tenantId, transaction.Id, userId, SignInSteps.MfaRecoveryCode, cancellationToken);
        if (failures is null)
        {
            return invalid with { Status = MfaChallengeStatus.NotAtStep, Counted = false };
        }

        if (failures >= MfaChallenge.MaxFailures)
        {
            return invalid with { Status = MfaChallengeStatus.Exhausted, Counted = false };
        }

        // The User must still hold a confirmed, unused code; otherwise nothing is checked or counted.
        if (await StillHeldAsync(context, tenantId, transaction.Id, userId, SignInSteps.MfaRecoveryCode, cancellationToken) is { } withdrawn)
        {
            return invalid with { Status = withdrawn, Counted = false };
        }

        // Input that isn't a code once normalized (empty, too long, or not 8 of the alphabet's characters) is no code: nothing is
        // checked, written or counted.
        if (code.Use(UserRecoveryCode.Normalize) is null)
        {
            return invalid with { Counted = false };
        }

        // A wrong code, one already used, another User's and another Tenant's are refused alike, with the same event, and the
        // caller counts each. The transaction counts it too, in the same command; the last one it takes retires the challenge.
        if (!await _recoveryCodes.UseAsync(context, userId, code, cancellationToken))
        {
            return await FailAsync(context, tenantId, transaction.Id, userId, invalid, cancellationToken);
        }

        // The code stood in for the second factor: whoever held the User's other Sessions may hold the lost device, so they end.
        return await CompleteAsync(
            context, tenantId, transaction, userId, SignInSteps.MfaRecoveryCode, presentedSession, invalid, cancellationToken, recovered: true);
    }

    /// <summary>
    /// A failed second factor (Stories 6.7a and 6.7b): <see cref="AuthenticationEvents.MfaFailed"/>, the User as Actor and target,
    /// and the transaction's count of it, in the caller's command; the last one the challenge takes retires it.
    /// </summary>
    private async Task<MfaChallengeResult> FailAsync(
        CommandContext context, Guid tenantId, Guid transactionId, Guid userId, MfaChallengeResult failed, CancellationToken cancellationToken)
    {
        await _audit.AppendAsync(
            context,
            new AuditEvent(AuthenticationEvents.MfaFailed.Code, Actor.User(userId), AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);
        return await CountFailureAsync(context, tenantId, transactionId, userId, cancellationToken) >= MfaChallenge.MaxFailures
            ? failed with { Status = MfaChallengeStatus.Exhausted, Counted = true }
            : failed with { Counted = true };
    }

    /// <summary>
    /// A passed challenge, by any method, completed in the caller's command (Stories 6.7a and 6.7b): the User's hold and the
    /// database Connection checked, the Session started on the User's own Connection with <c>amr</c> <c>["pwd","mfa"]</c>, rotating
    /// the live one <paramref name="presentedSession"/> names, <see cref="AuthenticationEvents.SignInSucceeded"/> written, and the
    /// transaction authenticated with the Session in place of its held User. For a second factor no credential changed, so
    /// nothing is revoked or sent and no Recovery Code is issued. When <paramref name="recovered"/> (Story 6.8a, a Recovery Code
    /// used), every other Session and Token Family of the User then ends for a credential change, never the new one, and the
    /// security notice is enqueued; still no code is issued.
    /// </summary>
    private async Task<MfaChallengeResult> CompleteAsync(
        CommandContext context,
        Guid tenantId,
        SignInTransaction transaction,
        Guid userId,
        string step,
        Secret<string>? presentedSession,
        MfaChallengeResult refused,
        CancellationToken cancellationToken,
        bool recovered = false)
    {
        var incorrect = refused with { Counted = false };

        // Story 6.8b: a transaction a Recovery Code from Login held never completes as a password sign-in, so no pwd amr is
        // issued to it: the caller keeps nothing and answers the current step.
        if (transaction.HasPassed(SignInSteps.RecoveryLogin))
        {
            return incorrect with { Status = MfaChallengeStatus.NotAtStep };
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
        Add(command, "mfa", step);
        Add(command, "authenticated", SignInSteps.Authenticated);
        Add(command, "session_id", session.SessionId);
        Add(command, "expires_at", expiresAt);
        // Moved off the step meanwhile: the caller keeps nothing, the Session started here included.
        if (await command.ExecuteScalarAsync(cancellationToken) is not int stepVersion)
        {
            return incorrect with { Status = MfaChallengeStatus.NotAtStep, Counted = false };
        }

        if (recovered)
        {
            // Story 6.8a (FR-48): a Recovery Code used ends every other Session and Token Family of the User, never the one it
            // started, and the notice that can't be turned off goes out with it.
            await _sessions.RevokeAccessAsync(
                context,
                new RevocationScope.User(userId),
                exceptSessionId: session.SessionId,
                RevocationReason.CredentialChange,
                Actor.User(userId),
                cancellationToken);
            await _enqueuer.EnqueueAsync(
                context,
                NotificationsContract.SendEmailJob,
                NotificationsContract.EmailPayload(userId, NotificationsContract.SecurityNotificationTemplate),
                runAfter: null,
                cancellationToken);
        }

        return new MfaChallengeResult(MfaChallengeStatus.Authenticated, stepVersion, expiresAt, session);
    }

    /// <summary>
    /// Null while <paramref name="step"/>'s method is one the User holds and the Tenant allows (Story 6.7b). Otherwise the
    /// transaction moves to the picker (<see cref="MfaChallengeStatus.Withdrawn"/>), or with no method left at all nothing is
    /// written (<see cref="MfaChallengeStatus.NoMethods"/>). Nothing is counted or logged either way.
    /// </summary>
    private async Task<MfaChallengeStatus?> StillHeldAsync(
        CommandContext context, Guid tenantId, Guid transactionId, Guid userId, string step, CancellationToken cancellationToken)
    {
        var methods = await _gate.MethodsAsync(context, tenantId, userId, cancellationToken);
        return methods.Contains(MethodOf(step), StringComparer.Ordinal)
            ? null
            : await WithdrawAsync(context, tenantId, transactionId, userId, methods, cancellationToken);
    }

    /// <summary>
    /// A step whose method went (Story 6.7b): with <paramref name="methods"/> left, the transaction moves to the picker
    /// (<see cref="MfaChallengeStatus.Withdrawn"/>), any pending assertion challenge dropped; with none,
    /// <see cref="MfaChallengeStatus.NoMethods"/> and nothing written. <see cref="MfaChallengeStatus.NotAtStep"/> if it moved meanwhile.
    /// </summary>
    private static async Task<MfaChallengeStatus> WithdrawAsync(
        CommandContext context, Guid tenantId, Guid transactionId, Guid userId, IReadOnlyList<string> methods, CancellationToken cancellationToken)
    {
        if (methods.Count == 0)
        {
            return MfaChallengeStatus.NoMethods;
        }

        return await RecordChoiceAsync(context, tenantId, transactionId, userId, SignInSteps.MfaChoice, cancellationToken) is null
            ? MfaChallengeStatus.NotAtStep
            : MfaChallengeStatus.Withdrawn;
    }

    /// <summary>Moves the transaction to <paramref name="step"/> from any MFA step; its new step version, or null if it is at none.</summary>
    private static async Task<int?> RecordChoiceAsync(
        CommandContext context, Guid tenantId, Guid transactionId, Guid userId, string step, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = RecordChoice;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transactionId);
        Add(command, "user_id", userId);
        Add(command, "authenticated", SignInSteps.Authenticated);
        Add(command, "step", step);
        Add(command, "mfa_steps", SignInSteps.MfaSteps.ToArray());
        return await command.ExecuteScalarAsync(cancellationToken) is int version ? version : null;
    }

    /// <summary>The kind of credential a WebAuthn challenge's step asks for.</summary>
    private static WebAuthnCredentialUse KindOf(string step) =>
        step == SignInSteps.MfaPasskey ? WebAuthnCredentialUse.Passkey : WebAuthnCredentialUse.SecurityKey;

    /// <summary>The method a challenge's step asks for.</summary>
    private static string MethodOf(string step) => step switch
    {
        SignInSteps.MfaPasskey => MfaMethods.Passkey,
        SignInSteps.MfaSecurityKey => MfaMethods.SecurityKey,
        SignInSteps.MfaTotp => MfaMethods.Totp,
        SignInSteps.MfaRecoveryCode => MfaMethods.RecoveryCode,
        _ => throw new ArgumentException("Only a challenge's step asks for a method.", nameof(step)),
    };

    /// <summary>The context's Tenant, the held User, and the MFA step the transaction stands at, which must be one of <paramref name="steps"/>.</summary>
    private static (Guid TenantId, Guid UserId, string Step) Require(
        CommandContext context, SignInTransaction transaction, IReadOnlyList<string> steps)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = context.TenantId ?? throw new InvalidOperationException("An MFA challenge is reached only in a Tenant context.");
        if (transaction.CompletedAt is not null || transaction.MfaUserId is not { } userId
            || transaction.MfaStep is not { } step || !steps.Contains(step, StringComparer.Ordinal))
        {
            throw new InvalidOperationException("The sign-in transaction isn't at that MFA step.");
        }

        return (tenantId, userId, step);
    }

    /// <summary>Runs a guarded statement at <paramref name="step"/>; the step version it returns, or null when the transaction isn't there.</summary>
    private static async Task<int?> StepAsync(
        CommandContext context,
        string sql,
        Guid tenantId,
        Guid transactionId,
        Guid userId,
        string step,
        CancellationToken cancellationToken,
        params (string Name, object? Value)[] parameters)
    {
        await using var command = context.CreateCommand();
        command.CommandText = sql;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transactionId);
        Add(command, "user_id", userId);
        Add(command, "mfa", step);
        Add(command, "authenticated", SignInSteps.Authenticated);
        foreach (var (name, value) in parameters)
        {
            Add(command, name, value);
        }

        return await command.ExecuteScalarAsync(cancellationToken) is int version ? version : null;
    }

    /// <summary>The transaction's failures, its row locked, or null when it no longer stands at <paramref name="step"/>.</summary>
    private static async Task<int?> LockFailuresAsync(
        CommandContext context, Guid tenantId, Guid transactionId, Guid userId, string step, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = LockFailures;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transactionId);
        Add(command, "user_id", userId);
        Add(command, "mfa", step);
        Add(command, "authenticated", SignInSteps.Authenticated);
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
