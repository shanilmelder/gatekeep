using System.Data.Common;
using System.Security.Cryptography;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// A security key's enrolment at "Use your security key" (Story 6.6), for the User a first-Factor enrolment holds. The registration
/// is a second factor's (<see cref="WebAuthnCredentialUse.SecurityKey"/>); its challenge lives in the Passkey offer's columns, as
/// its SHA-256 with its expiry, and the step the transaction stands at says whose it is. A registered key is stored as a security
/// key and completes through <see cref="EnrolmentCompletion"/>, the path a Passkey and an authenticator app complete by. The
/// transaction moves only by guarded statements that require its enrolling User at this step.
/// </summary>
internal sealed class SecurityKeyEnrolmentService(
    TimeProvider time,
    IPasskeys passkeys,
    IWebAuthnVerifier verifier,
    IEnrolment enrolment,
    EnrolmentCompletion completion) : ISecurityKeyEnrolment
{
    private const int ChallengeBytes = 32;

    // Only a live transaction at "Use your security key": enrolling, the key chosen and none registered yet.
    private const string AtSecurityKey =
        """
        tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND enrolling_user_id = @user_id
          AND @security_key = ANY (completed_steps) AND NOT (@authenticated = ANY (completed_steps))
        """;

    private const string StoreChallenge =
        $"""
        UPDATE signin_transaction
        SET passkey_challenge_sha256 = @challenge, passkey_challenge_expires_at = @challenge_expires_at
        WHERE {AtSecurityKey}
        RETURNING step_version
        """;

    private const string ClearChallenge =
        $"""
        UPDATE signin_transaction
        SET passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL
        WHERE {AtSecurityKey}
        RETURNING step_version
        """;

    // The Session takes the User's place, the challenge goes, and a first enrolment's Recovery Codes are kept as ciphertext.
    private const string RecordEnrolled =
        $"""
        UPDATE signin_transaction
        SET completed_steps = completed_steps || @appended,
            recovery_codes_ciphertext = CAST(@codes_ciphertext AS text),
            authenticated_session_id = @session_id,
            enrolling_user_id = NULL,
            passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE {AtSecurityKey}
        RETURNING step_version
        """;

    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));
    private readonly IWebAuthnVerifier _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
    private readonly IEnrolment _enrolment = enrolment ?? throw new ArgumentNullException(nameof(enrolment));
    private readonly EnrolmentCompletion _completion = completion ?? throw new ArgumentNullException(nameof(completion));

    public async Task<WebAuthnCreationOptions?> BeginAsync(
        CommandContext context, SignInTransaction transaction, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken)
    {
        var (tenantId, userId) = Require(context, transaction);
        ArgumentNullException.ThrowIfNull(relyingParty);

        if (await _passkeys.FindAccountAsync(context, userId, cancellationToken) is not { } account)
        {
            return null;
        }

        var challenge = RandomNumberGenerator.GetBytes(ChallengeBytes);
        var options = _verifier.BeginRegistration(
            new WebAuthnRegistrationBegin(relyingParty, UserOf(account), account.Credentials, challenge, WebAuthnCredentialUse.SecurityKey));

        await StepAsync(
            context,
            StoreChallenge,
            tenantId,
            transaction.Id,
            userId,
            cancellationToken,
            ("challenge", SHA256.HashData(challenge)),
            ("challenge_expires_at", _time.GetUtcNow() + SecurityLimits.WebAuthnChallengeLifetime));
        return options;
    }

    public async Task<SecurityKeyEnrolmentResult> FinishAsync(
        CommandContext context,
        SignInTransaction transaction,
        WebAuthnRelyingParty relyingParty,
        WebAuthnAttestation? attestation,
        CancellationToken cancellationToken)
    {
        var (tenantId, userId) = Require(context, transaction);
        ArgumentNullException.ThrowIfNull(relyingParty);

        // Story 6.8b: a transaction a Recovery Code from Login holds completes only by its new Passkey, never as a password
        // sign-in's enrolment would: refused, with nothing written.
        if (transaction.HasPassed(SignInSteps.RecoveryLogin))
        {
            return new SecurityKeyEnrolmentResult(SecurityKeyEnrolmentStatus.Failed, transaction.StepVersion, transaction.ExpiresAt);
        }

        // The Tenant may have disallowed security keys since the choice. Then nothing is verified or stored.
        if (await _enrolment.WithdrawDisallowedAsync(context, transaction, cancellationToken) is { } withdrawn)
        {
            return new SecurityKeyEnrolmentResult(SecurityKeyEnrolmentStatus.Disallowed, withdrawn.StepVersion, withdrawn.ExpiresAt);
        }

        // The challenge is consumed whatever the result: a second answer to it is refused.
        var stepVersion = await StepAsync(context, ClearChallenge, tenantId, transaction.Id, userId, cancellationToken);
        var failed = new SecurityKeyEnrolmentResult(SecurityKeyEnrolmentStatus.Failed, stepVersion, transaction.ExpiresAt);

        if (attestation is null
            || transaction.PasskeyChallengeSha256 is not { } challengeSha256
            || transaction.PasskeyChallengeExpiresAt is not { } challengeExpiresAt
            || challengeExpiresAt <= _time.GetUtcNow())
        {
            return failed;
        }

        // A User deleted meanwhile is no account to sign in: Blocked account, nothing kept.
        if (await _passkeys.FindAccountAsync(context, userId, cancellationToken) is not { } account)
        {
            return failed with { Status = SecurityKeyEnrolmentStatus.Blocked };
        }

        var result = await _verifier.FinishRegistrationAsync(
            new WebAuthnRegistrationFinish(
                relyingParty, UserOf(account), account.Credentials, challengeSha256, attestation, WebAuthnCredentialUse.SecurityKey),
            cancellationToken);
        if (result.Credential is not { } credential)
        {
            // The browser's own excluded-credential answer, made by an authenticator that didn't refuse: already set up.
            return result.Refusal == WebAuthnRefusal.ExcludedCredential
                ? failed with { Status = SecurityKeyEnrolmentStatus.AlreadyRegistered }
                : failed;
        }

        // The checks come before anything is stored: a User blocked or deleted meanwhile, or a disabled Connection, keeps nothing.
        var allowance = await _completion.CheckAsync(context, transaction.ApplicationId, userId, account.Email, cancellationToken);
        switch (allowance.Hold)
        {
            case EnrolmentHold.Blocked:
                return failed with { Status = SecurityKeyEnrolmentStatus.Blocked };
            case EnrolmentHold.Unavailable:
                return failed with { Status = SecurityKeyEnrolmentStatus.Unavailable };
        }

        // The kind is the path the User chose. A credential ID the Tenant already holds writes nothing: already set up.
        switch (await _passkeys.AddAsync(context, userId, credential, WebAuthnCredentialUse.SecurityKey, cancellationToken))
        {
            case PasskeyAddStatus.Duplicate:
                return failed with { Status = SecurityKeyEnrolmentStatus.AlreadyRegistered };
            case PasskeyAddStatus.Missing:
                return failed with { Status = SecurityKeyEnrolmentStatus.Blocked };
        }

        var completed = await _completion.CompleteAsync(
            context, tenantId, userId, allowance.ConnectionId, keptSessionId: null, cancellationToken);

        List<string> appended = [SignInSteps.Authenticated];
        if (completed.RecoveryCodes is not null)
        {
            appended.Add(SignInSteps.RecoveryCodesOffered);
        }

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var enrolledVersion = await StepAsync(
            context,
            RecordEnrolled,
            tenantId,
            transaction.Id,
            userId,
            cancellationToken,
            ("appended", appended.ToArray()),
            ("codes_ciphertext", completed.RecoveryCodes?.Value),
            ("session_id", completed.Session?.SessionId),
            ("expires_at", expiresAt));
        return new SecurityKeyEnrolmentResult(
            SecurityKeyEnrolmentStatus.Enrolled, enrolledVersion, expiresAt, completed.RecoveryCodes is not null, completed.Session);
    }

    /// <summary>The account as an authenticator shows it: its email, never an internal ID.</summary>
    private static WebAuthnUser UserOf(PasskeyAccount account)
    {
        var name = string.IsNullOrEmpty(account.Email) ? "Account" : account.Email;
        return new WebAuthnUser(account.Handle, name, name);
    }

    private static (Guid TenantId, Guid UserId) Require(CommandContext context, SignInTransaction transaction)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = context.TenantId ?? throw new InvalidOperationException("An enrolment is reached only in a Tenant context.");
        if (!transaction.EnrolmentSecurityKeyPending || transaction.CompletedAt is not null || transaction.EnrollingUserId is not { } userId)
        {
            throw new InvalidOperationException("The sign-in transaction isn't at the security key's setup.");
        }

        return (tenantId, userId);
    }

    private static async Task<int> StepAsync(
        CommandContext context,
        string sql,
        Guid tenantId,
        Guid transactionId,
        Guid userId,
        CancellationToken cancellationToken,
        params (string Name, object? Value)[] parameters)
    {
        await using var command = context.CreateCommand();
        command.CommandText = sql;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transactionId);
        Add(command, "user_id", userId);
        Add(command, "security_key", SignInSteps.EnrolmentSecurityKey);
        Add(command, "authenticated", SignInSteps.Authenticated);
        foreach (var (name, value) in parameters)
        {
            Add(command, name, value);
        }

        return await command.ExecuteScalarAsync(cancellationToken) is int version
            ? version
            : throw new InvalidOperationException("The sign-in transaction isn't at the security key's setup.");
    }

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
