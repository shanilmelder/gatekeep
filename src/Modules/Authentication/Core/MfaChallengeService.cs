using System.Data.Common;
using System.Security.Cryptography;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Sessions.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// Story 6.7a's gate (FR-25, AD-29): whether the Tenant's MFA policy sends a User to a second-factor challenge before any
/// Session, and from Story 6.7b which step comes first. Sign-in and sign-up ask it where they would start a Session, after
/// <see cref="EnrolmentGate.RequiresAsync"/>.
/// </summary>
internal sealed class MfaChallengeGate(ITenants tenants, IPasskeys passkeys)
{
    private readonly ITenants _tenants = tenants ?? throw new ArgumentNullException(nameof(tenants));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));

    /// <summary>
    /// The step <paramref name="userId"/>'s challenge starts at, or null for none: under Always, the strongest method the User
    /// holds and the Tenant allows (Story 6.7b): <see cref="SignInSteps.MfaPasskey"/>, <see cref="SignInSteps.MfaSecurityKey"/>,
    /// then <see cref="SignInSteps.MfaTotp"/>. Under Never, or for a User holding none (whom the enrolment gate sends to enrol
    /// first), null. It writes nothing.
    /// </summary>
    public async Task<string?> FirstStepAsync(CommandContext context, Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        await _tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken) is { Policy: MfaPolicy.Always } settings
        && (await HeldAsync(context, settings, userId, cancellationToken)).FirstOrDefault() is { } strongest
            ? MfaMethods.StepOf(strongest)
            : null;

    /// <summary>Whether <paramref name="userId"/> passes a challenge first: <see cref="FirstStepAsync"/> names a step. It writes nothing.</summary>
    public async Task<bool> ChallengesAsync(CommandContext context, Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        await FirstStepAsync(context, tenantId, userId, cancellationToken) is not null;

    /// <summary>
    /// The methods <paramref name="userId"/> holds and the Tenant allows, strongest first, whatever the policy. It writes nothing.
    /// </summary>
    public async Task<IReadOnlyList<string>> MethodsAsync(CommandContext context, Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        await _tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken) is { } settings
            ? await HeldAsync(context, settings, userId, cancellationToken)
            : [];

    private async Task<IReadOnlyList<string>> HeldAsync(
        CommandContext context, TenantMfaSettings settings, Guid userId, CancellationToken cancellationToken)
    {
        var held = await _passkeys.MethodsAsync(context, userId, settings.TotpAllowed, settings.SecurityKeyAllowed, cancellationToken);
        return MfaMethods.Ordered(held.Passkey, held.SecurityKey, held.Totp);
    }
}

/// <summary>
/// Sign-in's MFA challenge: the authenticator app's code (Story 6.7a), and from Story 6.7b the method picker and the security key
/// and Passkey assertions. The transaction moves only by guarded statements that require its held User and the MFA step it stands
/// at, the last of its recorded steps, so the redirect can't be reached first. Every method completes by the same path.
/// </summary>
internal sealed class MfaChallengeService(
    IAuditAppender audit,
    TimeProvider time,
    ISessions sessions,
    IPasskeys passkeys,
    ITotpFactors totp,
    IWebAuthnVerifier? verifier,
    EnrolmentCompletion completion,
    MfaChallengeGate gate) : IMfaChallenge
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
    // transaction stands at, and any pending assertion challenge goes.
    private const string RecordChoice =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(array_remove(completed_steps, @step), @step),
            passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL,
            step_version = step_version + 1, expires_at = @expires_at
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

    // The transaction at the challenge, still holding its User, locked; and its failures so far.
    private const string LockFailures =
        """
        SELECT mfa_failures FROM signin_transaction
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND mfa_user_id = @user_id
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
        var unavailable = new MfaChoiceResult(MfaChoiceStatus.Unavailable, transaction.StepVersion, transaction.ExpiresAt);

        // Only a method the User holds and the Tenant allows; never one it would list to nobody.
        string step;
        if (method is null)
        {
            step = SignInSteps.MfaChoice;
        }
        else if (MfaMethods.StepOf(method) is { } chosen
                 && (await _gate.MethodsAsync(context, tenantId, userId, cancellationToken)).Contains(method, StringComparer.Ordinal))
        {
            step = chosen;
        }
        else
        {
            return unavailable;
        }

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        await using var command = context.CreateCommand();
        command.CommandText = RecordChoice;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transaction.Id);
        Add(command, "user_id", userId);
        Add(command, "authenticated", SignInSteps.Authenticated);
        Add(command, "step", step);
        Add(command, "mfa_steps", SignInSteps.MfaSteps.ToArray());
        Add(command, "expires_at", expiresAt);
        var stepVersion = await command.ExecuteScalarAsync(cancellationToken) is int version
            ? version
            : throw new InvalidOperationException("The sign-in transaction isn't at an MFA step.");
        return new MfaChoiceResult(MfaChoiceStatus.Moved, stepVersion, expiresAt);
    }

    public async Task<WebAuthnRequestOptions?> BeginWebAuthnAsync(
        CommandContext context, SignInTransaction transaction, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken)
    {
        var (tenantId, userId, step) = Require(context, transaction, WebAuthnSteps);
        ArgumentNullException.ThrowIfNull(relyingParty);
        var verifier = _verifier ?? throw new InvalidOperationException("No WebAuthn verifier was given.");
        var kind = KindOf(step);

        // Only the held User's own credentials of this kind are listed; with none left, nothing is asked.
        var allowed = await _passkeys.CredentialsAsync(context, userId, kind, cancellationToken);
        if (allowed.Count == 0)
        {
            return null;
        }

        var challenge = RandomNumberGenerator.GetBytes(ChallengeBytes);
        var options = verifier.BeginAssertion(
            new WebAuthnAssertionBegin(relyingParty, challenge, WebAuthnAssertionScope.SecondFactor(kind, allowed)));
        await StepAsync(
            context,
            StoreChallenge,
            tenantId,
            transaction.Id,
            userId,
            step,
            cancellationToken,
            ("challenge", SHA256.HashData(challenge)),
            ("challenge_expires_at", _time.GetUtcNow() + SecurityLimits.WebAuthnChallengeLifetime));
        return options;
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

        // The transaction's row, locked to the end of the command, and its failures so far. Gone from the challenge meanwhile:
        // nothing is checked, written or counted. Retired: refused unchecked, the challenge left as it is.
        var failures = await LockFailuresAsync(context, tenantId, transaction.Id, userId, cancellationToken);
        if (failures is null)
        {
            return failed with { Counted = false };
        }

        if (failures >= MfaChallenge.MaxFailures)
        {
            return failed with { Status = MfaChallengeStatus.Exhausted, Counted = false };
        }

        // The challenge is consumed first: a second answer to it is refused. None, an expired one, or no readable assertion
        // counts nothing.
        var stepVersion = await StepAsync(context, ClearChallenge, tenantId, transaction.Id, userId, step, cancellationToken);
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
            return await FailAsync(context, tenantId, transaction.Id, userId, incorrect, cancellationToken);
        }

        return await CompleteAsync(context, tenantId, transaction, userId, SignInSteps.MfaTotp, presentedSession, incorrect, cancellationToken);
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
    /// transaction authenticated with the Session in place of its held User. No credential changed, so nothing is revoked or sent
    /// and no Recovery Code is issued.
    /// </summary>
    private async Task<MfaChallengeResult> CompleteAsync(
        CommandContext context,
        Guid tenantId,
        SignInTransaction transaction,
        Guid userId,
        string step,
        Secret<string>? presentedSession,
        MfaChallengeResult refused,
        CancellationToken cancellationToken)
    {
        var incorrect = refused with { Counted = false };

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
        var stepVersion = await command.ExecuteScalarAsync(cancellationToken) is int version
            ? version
            : throw new InvalidOperationException("The sign-in transaction can't record its MFA challenge.");
        return new MfaChallengeResult(MfaChallengeStatus.Authenticated, stepVersion, expiresAt, session);
    }

    /// <summary>The kind of credential a WebAuthn challenge's step asks for.</summary>
    private static WebAuthnCredentialUse KindOf(string step) =>
        step == SignInSteps.MfaPasskey ? WebAuthnCredentialUse.Passkey : WebAuthnCredentialUse.SecurityKey;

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

    private static async Task<int> StepAsync(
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

        return await command.ExecuteScalarAsync(cancellationToken) is int version
            ? version
            : throw new InvalidOperationException("The sign-in transaction isn't at that MFA step.");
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
