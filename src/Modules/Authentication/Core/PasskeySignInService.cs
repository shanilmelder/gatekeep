using System.Data.Common;
using System.Security.Cryptography;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// Passkey sign-in at Hosted Login's Login step (Story 6.3). The challenge lives on the sign-in transaction, as its SHA-256
/// with its expiry, in the columns the Passkey offer uses (Story 6.1), guarded here on Login rather than on the offer. No
/// account is looked up before the assertion: the credential it names leads to its User, whose handle it must carry.
/// </summary>
internal sealed class PasskeySignInService(
    IAuditAppender audit,
    TimeProvider time,
    ISessions sessions,
    IIdentity identity,
    IPasskeys passkeys,
    IDirectory directory,
    IWebAuthnVerifier verifier) : IPasskeySignIn
{
    private const int ChallengeBytes = 32;

    /// <summary>
    /// A Passkey sign-in's authentication methods (RFC 8176): proof of possession of the key, true of synced and device-bound
    /// Passkeys alike; the user verification the assertion requires; and both factors, which is how a user-verified Passkey
    /// satisfies an MFA policy of Always on its own (FR-25).
    /// </summary>
    private static readonly IReadOnlyList<string> PasskeyAmr = ["pop", "user", "mfa"];

    // Only a live transaction at Login: no step passed.
    private const string AtLogin =
        "tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND cardinality(completed_steps) = 0";

    private const string StoreChallenge =
        $"""
        UPDATE signin_transaction
        SET passkey_challenge_sha256 = @challenge, passkey_challenge_expires_at = @challenge_expires_at
        WHERE {AtLogin}
        RETURNING step_version
        """;

    private const string ClearChallenge =
        $"""
        UPDATE signin_transaction
        SET passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL
        WHERE {AtLogin}
        RETURNING step_version
        """;

    // From Login straight to authenticated: a Passkey sign-in has no further step. Its life slides, so the resume that follows
    // isn't refused for an expiry the User didn't cause.
    private const string RecordAuthenticated =
        $"""
        UPDATE signin_transaction
        SET completed_steps = ARRAY[@step]::text[], authenticated_session_id = @session_id,
            passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE {AtLogin}
        RETURNING step_version
        """;

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ISessions _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
    private readonly IIdentity _identity = identity ?? throw new ArgumentNullException(nameof(identity));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));
    private readonly IDirectory _directory = directory ?? throw new ArgumentNullException(nameof(directory));
    private readonly IWebAuthnVerifier _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));

    public async Task<WebAuthnRequestOptions> BeginAsync(
        CommandContext context, SignInTransaction transaction, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken)
    {
        var tenantId = RequireAtLogin(context, transaction);
        ArgumentNullException.ThrowIfNull(relyingParty);

        // Alike for every caller: no account is known yet, and no credential is listed.
        var challenge = RandomNumberGenerator.GetBytes(ChallengeBytes);
        var options = _verifier.BeginAssertion(new WebAuthnAssertionBegin(relyingParty, challenge));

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

    public async Task<PasskeySignInResult> FinishAsync(
        CommandContext context,
        SignInTransaction transaction,
        WebAuthnRelyingParty relyingParty,
        WebAuthnAssertion? assertion,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken)
    {
        var tenantId = RequireAtLogin(context, transaction);
        ArgumentNullException.ThrowIfNull(relyingParty);

        // The challenge is consumed whatever the result: a second answer to it is refused.
        var stepVersion = await StepAsync(context, ClearChallenge, tenantId, transaction.Id, cancellationToken);
        var failed = new PasskeySignInResult(PasskeySignInStatus.Failed, stepVersion, transaction.ExpiresAt);

        if (assertion is null
            || transaction.PasskeyChallengeSha256 is not { } challengeSha256
            || transaction.PasskeyChallengeExpiresAt is not { } challengeExpiresAt
            || challengeExpiresAt <= _time.GetUtcNow())
        {
            return failed;
        }

        // Unknown here, another Tenant's, or a deleted User's: the same refusal, with nobody to audit.
        if (await _passkeys.LockForSignInAsync(context, assertion.CredentialId, cancellationToken) is not { } credential)
        {
            return failed;
        }

        var result = await _verifier.FinishAssertionAsync(
            new WebAuthnAssertionFinish(
                relyingParty,
                challengeSha256,
                assertion,
                new WebAuthnStoredCredential(
                    assertion.CredentialId, credential.PublicKey, credential.SignCount, credential.UserHandle, credential.BackupEligible)),
            cancellationToken);

        if (!result.Verified || !result.UserVerified)
        {
            // Only the holder's own signature proves who sent it; a bad signature, a handle or RP that isn't this
            // credential's, and the rest could come from anyone who knows a credential ID.
            if (!result.SignatureVerified)
            {
                return failed;
            }

            await RecordFailedAsync(context, credential.UserId, cancellationToken);
            return failed with { FailedUserId = credential.UserId };
        }

        // The row lock serialises assertions with one credential, so the compare-and-set can't lose; if it ever did, the
        // signature had verified, so the refusal is the holder's.
        if (!await _passkeys.AdvanceSignCountAsync(context, credential.CredentialRow, credential.SignCount, result.SignCount, cancellationToken))
        {
            await RecordFailedAsync(context, credential.UserId, cancellationToken);
            return failed with { FailedUserId = credential.UserId };
        }

        var userId = credential.UserId;

        // Story 5.4 and 5.5: held until the Session is kept, so a Block or Delete either waits and then ends it, or is seen here.
        switch (await _identity.HoldForSessionAsync(context, userId, cancellationToken))
        {
            case SessionHold.Blocked:
                return new PasskeySignInResult(PasskeySignInStatus.Blocked, stepVersion, transaction.ExpiresAt);
            case SessionHold.Missing:
                return failed;
        }

        // Story 4.12: only while the database Connection is enabled for the transaction's Application, as Login is.
        if (await _directory.FindDatabaseConnectionForApplicationAsync(context, transaction.ApplicationId, cancellationToken) is not { Enabled: true } connection)
        {
            return new PasskeySignInResult(PasskeySignInStatus.Unavailable, stepVersion, transaction.ExpiresAt);
        }

        var now = _time.GetUtcNow();
        var session = await _sessions.StartOrRotateAsync(
            context, new NewSession(userId, PasskeyAmr, now, connection.Id), presentedSession, cancellationToken);
        var expiresAt = now + SecurityLimits.SignInTransactionLifetime;
        var authenticatedVersion = await StepAsync(
            context,
            RecordAuthenticated,
            tenantId,
            transaction.Id,
            cancellationToken,
            ("step", SignInSteps.Authenticated),
            ("session_id", session.SessionId),
            ("expires_at", expiresAt));
        await _audit.AppendAsync(
            context,
            new AuditEvent(AuthenticationEvents.PasskeySignInSucceeded.Code, Actor.User(userId), AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);
        return new PasskeySignInResult(PasskeySignInStatus.Authenticated, authenticatedVersion, expiresAt, session);
    }

    /// <summary>A refusal after the credential's own signature: anonymous, targeting its User, with no detail.</summary>
    private Task RecordFailedAsync(CommandContext context, Guid userId, CancellationToken cancellationToken) =>
        _audit.AppendAsync(
            context,
            new AuditEvent(AuthenticationEvents.PasskeySignInFailed.Code, Actor.Anonymous, AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);

    private static Guid RequireAtLogin(CommandContext context, SignInTransaction transaction)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("A Passkey sign-in is reached only in a Tenant context.");
        if (transaction.CompletedSteps.Count != 0 || transaction.CompletedAt is not null)
        {
            throw new InvalidOperationException("The sign-in transaction isn't at Login.");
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
        foreach (var (name, value) in parameters)
        {
            Add(command, name, value);
        }

        return await command.ExecuteScalarAsync(cancellationToken) is int version
            ? version
            : throw new InvalidOperationException("The sign-in transaction isn't at Login.");
    }

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
