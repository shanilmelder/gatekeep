using System.Data.Common;
using System.Security.Cryptography;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// Hosted Login's Passkey offer (Story 6.1). The challenge lives on the sign-in transaction, as its SHA-256 with its expiry;
/// the User is the one the transaction's live Session is for, so the offer reaches only the account that just verified.
/// From Story 6.2, a created Passkey issues the User's first Recovery Codes when they hold no confirmed ones: HMACs in
/// Identity's table, and the pending set as ciphertext on the transaction, until the User confirms they saved it. From Story
/// 6.5a, an enrolment's required offer has no Session yet: its User is the one the transaction holds, and the created Passkey
/// starts the Session.
/// </summary>
internal sealed class PasskeyOfferService(
    IAuditAppender audit,
    TimeProvider time,
    ISessions sessions,
    IPasskeys passkeys,
    IJobEnqueuer enqueuer,
    IWebAuthnVerifier verifier,
    IRecoveryCodes recoveryCodes,
    IKeyCustody? custody,
    IIdentity identity,
    IDirectory directory) : IPasskeyOffer
{
    private const int ChallengeBytes = 32;

    /// <summary>
    /// An enrolment's Session (Story 6.5a, RFC 8176): the User proved their password, then a newly enrolled, user-verified
    /// Passkey in the same transaction.
    /// </summary>
    private static readonly IReadOnlyList<string> EnrolledAmr = ["pwd", "mfa"];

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

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ISessions _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));
    private readonly IJobEnqueuer _enqueuer = enqueuer ?? throw new ArgumentNullException(nameof(enqueuer));
    private readonly IWebAuthnVerifier _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
    private readonly IRecoveryCodes _recoveryCodes = recoveryCodes ?? throw new ArgumentNullException(nameof(recoveryCodes));
    private readonly IKeyCustody? _custody = custody;
    private readonly IIdentity _identity = identity ?? throw new ArgumentNullException(nameof(identity));
    private readonly IDirectory _directory = directory ?? throw new ArgumentNullException(nameof(directory));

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

        // Story 6.5a: an enrolment's Session needs the User still allowed one, held to the end of the command as a sign-in holds
        // it (Blocked account otherwise), and the database Connection still enabled for the Application (unavailable otherwise).
        // The caller keeps nothing for either. The Session records the User's own Connection, as a password sign-in does.
        Guid? enrolmentConnection = null;
        if (transaction.EnrollingUserId is not null)
        {
            if (await _identity.HoldForSessionAsync(context, account.UserId, cancellationToken) != SessionHold.Allowed)
            {
                return refused with { Status = PasskeyOfferStatus.Blocked };
            }

            if (await _directory.FindDatabaseConnectionForApplicationAsync(context, transaction.ApplicationId, cancellationToken)
                is not { Enabled: true } connection)
            {
                return refused with { Status = PasskeyOfferStatus.Unavailable };
            }

            var own = account.Email is { } email ? await _identity.FindSignInAccountAsync(context, email, cancellationToken) : null;
            enrolmentConnection = own is { ConnectionId: { } ownConnection } && own.UserId == account.UserId ? ownConnection : connection.Id;
        }

        if (await _passkeys.AddAsync(context, account.UserId, credential, cancellationToken) != PasskeyAddStatus.Added)
        {
            return refused;
        }

        // Story 6.5a: the enrolled Passkey starts the Session the enrolment held back.
        StartedSession? started = null;
        if (enrolmentConnection is { } connectionId)
        {
            started = await _sessions.StartOrRotateAsync(
                context, new NewSession(account.UserId, EnrolledAmr, _time.GetUtcNow(), connectionId), presented: null, cancellationToken);

            // The sign-in completes with the Session: the Tenant's sign-in log records it as a password sign-in's would.
            await _audit.AppendAsync(
                context,
                new AuditEvent(AuthenticationEvents.SignInSucceeded.Code, Actor.User(account.UserId), AuditTargetKind.User, account.UserId),
                detail: null,
                cancellationToken);
        }

        // A new credential ends every other Session and Token Family of the User, never the one creating it.
        await _sessions.RevokeAccessAsync(
            context,
            new RevocationScope.User(account.UserId),
            exceptSessionId: started?.SessionId ?? transaction.AuthenticatedSessionId,
            RevocationReason.CredentialChange,
            Actor.User(account.UserId),
            cancellationToken);
        await _enqueuer.EnqueueAsync(
            context,
            NotificationsContract.SendEmailJob,
            NotificationsContract.EmailPayload(account.UserId, NotificationsContract.SecurityNotificationTemplate),
            runAfter: null,
            cancellationToken);

        // Story 6.2: a first enrolment issues the User's Recovery Codes, unless they already hold confirmed ones. Custody comes
        // before any code is written; a failure throws, and the caller's rollback keeps nothing, the Passkey included.
        KeyCiphertext? codes = null;
        if (!await _recoveryCodes.HasConfirmedAsync(context, account.UserId, cancellationToken))
        {
            var issued = await _recoveryCodes.IssueAsync(context, account.UserId, cancellationToken);
            codes = await RecoveryCodeSets.EncryptAsync(_custody, tenantId, issued, cancellationToken);
        }

        var moved = await ResolveAsync(context, tenantId, transaction.Id, codes, started?.SessionId, cancellationToken);
        return new PasskeyOfferResult(
            PasskeyOfferStatus.Created, moved.StepVersion, moved.ExpiresAt, RecoveryCodesOffered: codes is not null, Session: started);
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
