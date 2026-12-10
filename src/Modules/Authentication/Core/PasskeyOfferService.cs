using System.Data.Common;
using System.Security.Cryptography;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// Hosted Login's Passkey offer (Story 6.1). The challenge lives on the sign-in transaction, as its SHA-256 with its expiry;
/// the User is the one the transaction's live Session is for, so the offer reaches only the account that just verified.
/// From Story 6.2, a created Passkey issues the User's first Recovery Codes when they hold no confirmed ones: HMACs in
/// Identity's table, and the pending set as ciphertext on the transaction, until the User confirms they saved it. From Story
/// 6.5a, an enrolment's required offer has no Session yet: its User is the one the transaction holds, and the created Passkey
/// starts the Session. From Story 6.5b, the completion after a stored Passkey is <see cref="EnrolmentCompletion"/>, which an
/// authenticator app's enrolment shares.
/// </summary>
internal sealed class PasskeyOfferService(
    TimeProvider time,
    ISessions sessions,
    IPasskeys passkeys,
    IWebAuthnVerifier verifier,
    EnrolmentCompletion completion) : IPasskeyOffer
{
    private const int ChallengeBytes = 32;

    // Only a live transaction at the offer: authenticated, offered and not yet resolved.
    private const string AtOffer =
        """
        tenant_id = @tenant_id AND id = @id AND completed_at IS NULL
          AND @offered = ANY (completed_steps) AND NOT (@resolved = ANY (completed_steps))
        """;

    private const string StoreChallenge =
        $"""
        UPDATE signin_transaction
        SET passkey_challenge_sha256 = @challenge, passkey_challenge_expires_at = @challenge_expires_at
        WHERE {AtOffer}
        RETURNING step_version
        """;

    private const string ClearChallenge =
        $"""
        UPDATE signin_transaction
        SET passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL
        WHERE {AtOffer}
        RETURNING step_version
        """;

    // Story 6.2: with the resolution, the Recovery Codes' marker and pending set when the Passkey issued them. Story 6.5a: and an
    // enrolment's new Session, in place of the User it held.
    private const string Resolve =
        $"""
        UPDATE signin_transaction
        SET completed_steps = completed_steps || @appended,
            recovery_codes_ciphertext = CAST(@codes_ciphertext AS text),
            authenticated_session_id = COALESCE(CAST(@session_id AS uuid), authenticated_session_id),
            enrolling_user_id = CASE WHEN CAST(@session_id AS uuid) IS NULL THEN enrolling_user_id END,
            passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE {AtOffer}
        RETURNING step_version
        """;

    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ISessions _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));
    private readonly IWebAuthnVerifier _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
    private readonly EnrolmentCompletion _completion = completion ?? throw new ArgumentNullException(nameof(completion));

    public async Task<WebAuthnCreationOptions?> BeginAsync(
        CommandContext context, SignInTransaction transaction, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken)
    {
        var tenantId = RequireOffer(context, transaction);
        ArgumentNullException.ThrowIfNull(relyingParty);

        if (await AccountAsync(context, transaction, cancellationToken) is not { } account)
        {
            return null;
        }

        var challenge = RandomNumberGenerator.GetBytes(ChallengeBytes);
        var options = _verifier.BeginRegistration(
            new WebAuthnRegistrationBegin(relyingParty, UserOf(account), account.Credentials, challenge));

        await StepAsync(
            context,
            StoreChallenge,
            tenantId,
            transaction.Id,
            cancellationToken,
            ("challenge", SHA256.HashData(challenge)),
            ("challenge_expires_at", _time.GetUtcNow() + SecurityLimits.WebAuthnChallengeLifetime));
        return options;
    }

    public async Task<PasskeyOfferResult> FinishAsync(
        CommandContext context,
        SignInTransaction transaction,
        WebAuthnRelyingParty relyingParty,
        WebAuthnAttestation? attestation,
        CancellationToken cancellationToken)
    {
        var tenantId = RequireOffer(context, transaction);
        ArgumentNullException.ThrowIfNull(relyingParty);

        // The challenge is consumed whatever the result: a second answer to it is refused.
        var stepVersion = await StepAsync(context, ClearChallenge, tenantId, transaction.Id, cancellationToken);
        var refused = new PasskeyOfferResult(PasskeyOfferStatus.Refused, stepVersion, transaction.ExpiresAt);

        if (attestation is null
            || transaction.PasskeyChallengeSha256 is not { } challengeSha256
            || transaction.PasskeyChallengeExpiresAt is not { } challengeExpiresAt
            || challengeExpiresAt <= _time.GetUtcNow())
        {
            return refused;
        }

        if (await AccountAsync(context, transaction, cancellationToken) is not { } account)
        {
            // Story 6.5a: an enrolment's User deleted meanwhile is no account to sign in: Blocked account, nothing kept.
            return transaction.EnrollingUserId is null ? refused : refused with { Status = PasskeyOfferStatus.Blocked };
        }

        var result = await _verifier.FinishRegistrationAsync(
            new WebAuthnRegistrationFinish(relyingParty, UserOf(account), account.Credentials, challengeSha256, attestation),
            cancellationToken);

        // Registration requires user verification; a credential without it is refused as the verifier would.
        if (result.Credential is not { UserVerified: true } credential)
        {
            return refused;
        }

        // Story 6.5a: an enrolment's Session needs the User still allowed one and the database Connection still enabled; the
        // caller keeps nothing for either. The checks are the shared completion's (Story 6.5b).
        Guid? enrolmentConnection = null;
        if (transaction.EnrollingUserId is not null)
        {
            var allowance = await _completion.CheckAsync(context, transaction.ApplicationId, account.UserId, account.Email, cancellationToken);
            switch (allowance.Hold)
            {
                case EnrolmentHold.Blocked:
                    return refused with { Status = PasskeyOfferStatus.Blocked };
                case EnrolmentHold.Unavailable:
                    return refused with { Status = PasskeyOfferStatus.Unavailable };
            }

            enrolmentConnection = allowance.ConnectionId;
        }

        if (await _passkeys.AddAsync(context, account.UserId, credential, WebAuthnCredentialUse.Passkey, cancellationToken) != PasskeyAddStatus.Added)
        {
            return refused;
        }

        // Story 6.8b: after a Recovery Code from Login, the new Passkey replaces every other credential of the User, Passkeys and
        // security keys alike, so the lost device no longer signs in; each removal writes its event.
        var recovered = transaction.HasPassed(SignInSteps.RecoveryLogin);
        if (recovered)
        {
            await _passkeys.RemoveAllExceptAsync(context, account.UserId, credential.CredentialId, cancellationToken);
        }

        // Story 6.5a: the enrolled Passkey starts the Session the enrolment held back; then the other access ends, the notice is
        // queued and (Story 6.2) a first enrolment's Recovery Codes are issued, all through the shared completion.
        // Story 6.8b: after a Recovery Code from Login no password was proved; the Session records the new Passkey alone, the
        // code's notice stands for this one, and a new set of codes replaces what was left.
        var completed = await _completion.CompleteAsync(
            context,
            tenantId,
            account.UserId,
            enrolmentConnection,
            transaction.AuthenticatedSessionId,
            recovered,
            cancellationToken);

        var moved = await ResolveAsync(context, tenantId, transaction.Id, completed.RecoveryCodes, completed.Session?.SessionId, cancellationToken);
        return new PasskeyOfferResult(
            PasskeyOfferStatus.Created,
            moved.StepVersion,
            moved.ExpiresAt,
            RecoveryCodesOffered: completed.RecoveryCodes is not null,
            Session: completed.Session);
    }

    public Task<MovedSignIn> SkipAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        var tenantId = RequireOffer(context, transaction);

        // Story 6.5a: an enrolment's offer is required, so it has no "Not now".
        if (transaction.PasskeyRequired)
        {
            throw new InvalidOperationException("An enrolment's Passkey offer can't be skipped.");
        }

        // "Not now" never issues Recovery Codes.
        return ResolveAsync(context, tenantId, transaction.Id, codes: null, sessionId: null, cancellationToken);
    }

    private async Task<MovedSignIn> ResolveAsync(
        CommandContext context, Guid tenantId, Guid transactionId, KeyCiphertext? codes, Guid? sessionId, CancellationToken cancellationToken)
    {
        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        List<string> appended = [SignInSteps.Passkey];
        if (sessionId is not null)
        {
            // Story 6.5a: the enrolment's Session is the transaction's authentication.
            appended.Add(SignInSteps.Authenticated);
        }

        if (codes is not null)
        {
            appended.Add(SignInSteps.RecoveryCodesOffered);
        }

        var stepVersion = await StepAsync(
            context,
            Resolve,
            tenantId,
            transactionId,
            cancellationToken,
            ("expires_at", expiresAt),
            ("appended", appended.ToArray()),
            ("codes_ciphertext", codes?.Value),
            ("session_id", sessionId));
        return new MovedSignIn(stepVersion, expiresAt);
    }

    /// <summary>
    /// The live account the offer registers to, or null when it is gone: Story 6.5a's enrolling User, or else the User of the
    /// transaction's live Session.
    /// </summary>
    private async Task<PasskeyAccount?> AccountAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        if (transaction.EnrollingUserId is { } enrolling)
        {
            return await _passkeys.FindAccountAsync(context, enrolling, cancellationToken);
        }

        if (transaction.AuthenticatedSessionId is not { } sessionId
            || await _sessions.FindLiveAsync(context, sessionId, cancellationToken) is not { } session)
        {
            return null;
        }

        return await _passkeys.FindAccountAsync(context, session.UserId, cancellationToken);
    }

    /// <summary>The account as an authenticator shows it: its email, never an internal ID.</summary>
    private static WebAuthnUser UserOf(PasskeyAccount account)
    {
        var name = string.IsNullOrEmpty(account.Email) ? "Account" : account.Email;
        return new WebAuthnUser(account.Handle, name, name);
    }

    private static Guid RequireOffer(CommandContext context, SignInTransaction transaction)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A Passkey offer is reached only in a Tenant context.");
        if (!transaction.PasskeyOfferPending || transaction.CompletedAt is not null)
        {
            throw new InvalidOperationException("The sign-in transaction isn't at the Passkey offer.");
        }

        return tenantId;
    }

    private static async Task<int> StepAsync(
        CommandContext context,
        string sql,
        Guid tenantId,
        Guid transactionId,
        CancellationToken cancellationToken,
        params (string Name, object? Value)[] parameters)
    {
        await using var command = context.CreateCommand();
        command.CommandText = sql;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transactionId);
        Add(command, "offered", SignInSteps.PasskeyOffered);
        Add(command, "resolved", SignInSteps.Passkey);
        foreach (var (name, value) in parameters)
        {
            Add(command, name, value);
        }

        return await command.ExecuteScalarAsync(cancellationToken) is int version
            ? version
            : throw new InvalidOperationException("The sign-in transaction isn't at the Passkey offer.");
    }

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
