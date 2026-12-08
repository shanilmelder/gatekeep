using System.Data.Common;
using System.Text;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Sessions.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// Sign-up and email verification (Story 4.7, FR-17, FR-18, NFR-2), each call one command in the caller's Tenant context.
/// The transaction's steps move only by guarded statements, so a step that hasn't passed can't be skipped. A Session is
/// started only through Sessions, for a User whose credential the sign-up made is active: after its link verified the
/// email, or at once where a Dev Tenant turned verification off.
/// </summary>
internal sealed class SignUpService(
    IAuditAppender audit,
    TimeProvider time,
    ISessions sessions,
    IIdentity identity,
    IDirectory directory,
    ITenants tenants,
    IJobEnqueuer enqueuer,
    IPasswordHashGate gate,
    EnrolmentGate enrolment,
    MfaChallengeGate mfa) : ISignUp
{
    /// <summary>A password sign-up's one authentication method (RFC 8176).</summary>
    private static readonly IReadOnlyList<string> PasswordAmr = ["pwd"];

    private static readonly AuditTypeCode Extended = AuthenticationEvents.SignInTransactionExtended.Code;

    // Only a transaction at Login opens Signup, and the email typed there is kept when it is valid.
    private const string RecordOpened =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @step), identifier = COALESCE(@identifier, identifier),
            step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND cardinality(completed_steps) = 0
        RETURNING step_version
        """;

    private const string RecordBack =
        """
        UPDATE signin_transaction
        SET completed_steps = array_remove(completed_steps, @step), step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND completed_steps = ARRAY[@step]::text[]
        RETURNING step_version
        """;

    private const string RecordRegistered =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @registered), identifier = @identifier,
            signup_user_id = @user_id, signup_credential_id = @credential_id,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND completed_steps = ARRAY[@signup]::text[]
        RETURNING step_version
        """;

    // Only the transaction whose sign-up made the credential records its authentication, and only once. Its life slides, so
    // the resume that follows isn't refused for an expiry the User didn't cause.
    // Story 6.1: a verified email's authentication records the Passkey offer with it, when the Tenant offers one.
    private const string RecordAuthenticated =
        """
        UPDATE signin_transaction
        SET completed_steps = completed_steps || @steps, authenticated_session_id = @session_id,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL
          AND @registered = ANY (completed_steps) AND NOT (@step = ANY (completed_steps))
          AND signup_user_id = @user_id AND signup_credential_id = @credential_id
        RETURNING step_version
        """;

    // Story 6.5a: a User the Tenant's MFA policy sends to enrolment records no authentication and no Session: the transaction
    // holds the User, and stands at "Secure your account" when the email was just verified, else (verification off) at
    // "Confirm it's your email". The same guards as RecordAuthenticated.
    private const string RecordEnrolling =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @enrolment_step), enrolling_user_id = @user_id,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL
          AND @registered = ANY (completed_steps) AND NOT (@step = ANY (completed_steps)) AND NOT (@choice = ANY (completed_steps))
          AND NOT (@sent = ANY (completed_steps))
          AND signup_user_id = @user_id AND signup_credential_id = @credential_id
        RETURNING step_version
        """;

    // Story 6.7a: a User the Tenant's MFA policy sends to a second-factor challenge records no authentication and no Session:
    // the transaction holds the User, and stands at the challenge's first step (Story 6.7b: the strongest method held). The same
    // guards as RecordAuthenticated. Any challenge left pending goes, so no assertion over it reaches the MFA step.
    private const string RecordMfa =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @mfa), mfa_user_id = @user_id,
            passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL
          AND @registered = ANY (completed_steps) AND NOT (@step = ANY (completed_steps)) AND NOT (@mfa = ANY (completed_steps))
          AND mfa_user_id IS NULL AND signup_user_id = @user_id AND signup_credential_id = @credential_id
        RETURNING step_version
        """;

    private const string Slide =
        """
        UPDATE signin_transaction
        SET expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND @registered = ANY (completed_steps)
        """;

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ISessions _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
    private readonly IIdentity _identity = identity ?? throw new ArgumentNullException(nameof(identity));
    private readonly IDirectory _directory = directory ?? throw new ArgumentNullException(nameof(directory));
    private readonly ITenants _tenants = tenants ?? throw new ArgumentNullException(nameof(tenants));
    private readonly IJobEnqueuer _enqueuer = enqueuer ?? throw new ArgumentNullException(nameof(enqueuer));
    private readonly IPasswordHashGate _gate = gate ?? throw new ArgumentNullException(nameof(gate));
    private readonly EnrolmentGate _enrolment = enrolment ?? throw new ArgumentNullException(nameof(enrolment));
    private readonly MfaChallengeGate _mfa = mfa ?? throw new ArgumentNullException(nameof(mfa));

    public async Task<SignupPolicy> ReadPolicyAsync(CommandContext context, Guid? applicationId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        var policy = Policy(await _directory.FindDatabaseConnectionForApplicationAsync(context, applicationId, cancellationToken));
        var settings = await _tenants.GetSignupSettingsAsync(context, tenantId, cancellationToken);
        return policy with { TermsUrl = settings?.TermsUrl };
    }

    public async Task<MovedSignIn?> OpenAsync(CommandContext context, SignInTransaction transaction, string? email, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = TenantOf(context);

        // Story 4.12: only while the database Connection is enabled for the transaction's Application.
        if (!Policy(await _directory.FindDatabaseConnectionForApplicationAsync(context, transaction.ApplicationId, cancellationToken)).Enabled)
        {
            return null;
        }

        var identifier = AuthenticationContract.TryNormalizeEmail(email, out var normalized) ? normalized : null;
        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context,
            RecordOpened,
            "The sign-in transaction isn't at Login.",
            cancellationToken,
            ("tenant_id", tenantId),
            ("id", transaction.Id),
            ("step", SignInSteps.Signup),
            ("identifier", identifier),
            ("expires_at", expiresAt));
        await AppendAnonymousAsync(context, Extended, cancellationToken);
        return new MovedSignIn(stepVersion, expiresAt);
    }

    public async Task<MovedSignIn> BackAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = TenantOf(context);

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context,
            RecordBack,
            "The sign-in transaction isn't at Signup.",
            cancellationToken,
            ("tenant_id", tenantId),
            ("id", transaction.Id),
            ("step", SignInSteps.Signup),
            ("expires_at", expiresAt));
        await AppendAnonymousAsync(context, Extended, cancellationToken);
        return new MovedSignIn(stepVersion, expiresAt);
    }

    public async Task<SignUpResult> SignUpAsync(
        CommandContext context,
        SignInTransaction transaction,
        string email,
        Secret<string> password,
        bool acceptTerms,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentNullException.ThrowIfNull(password);
        var tenantId = TenantOf(context);
        if (!AuthenticationContract.TryNormalizeEmail(email, out var address))
        {
            throw new ArgumentException("A sign-up's email is a valid address of at most 254 characters.", nameof(email));
        }

        if (!IsAt(transaction, SignInSteps.Signup))
        {
            throw new InvalidOperationException("The sign-in transaction isn't at Signup.");
        }

        var connection = await _directory.FindDatabaseConnectionForApplicationAsync(context, transaction.ApplicationId, cancellationToken);
        if (connection is null || !Policy(connection).Enabled)
        {
            var back = await BackAsync(context, transaction, cancellationToken);
            return new SignUpResult(SignUpStatus.Disabled, [], back.StepVersion, back.ExpiresAt);
        }

        // Story 4.8: where the Tenant set terms, they must be accepted, before the rules and the hash, writing nothing. The
        // Tenant's terms URL at submit time is the terms' version recorded as accepted.
        var settings = await _tenants.GetSignupSettingsAsync(context, tenantId, cancellationToken);
        var termsUrl = settings?.TermsUrl;
        if (termsUrl is not null && !acceptTerms)
        {
            return new SignUpResult(SignUpStatus.TermsRequired, [], transaction.StepVersion, transaction.ExpiresAt);
        }

        // The policy first, so a refused password is never hashed. A sign-up has no earlier password to compare with.
        var failed = password.Use(value => PasswordRules.Check(value, connection.Policy, address));
        if (failed.Count != 0)
        {
            return new SignUpResult(SignUpStatus.RuleFailed, failed, transaction.StepVersion, transaction.ExpiresAt);
        }

        // One hash, whatever the address, so an existing account costs the same.
        string hash;
        using (var slot = await _gate.EnterAsync(tenantId, cancellationToken))
        {
            if (slot is null)
            {
                return new SignUpResult(SignUpStatus.Unavailable, [], transaction.StepVersion, transaction.ExpiresAt);
            }

            hash = await PasswordHasher.HashAsync(password);
        }

        var verificationOff = settings?.EmailVerificationOff == true;
        var registration = await _identity.RegisterAsync(
            context, address, connection.Id, hash, activate: verificationOff, acceptedTermsUrl: termsUrl, cancellationToken);
        var registered = registration.Registered;

        if (registered is not null && !verificationOff)
        {
            var link = await _identity.IssueVerificationLinkAsync(
                context, registered.UserId, registered.CredentialId, transaction.ApplicationId, cancellationToken);
            await EnqueueVerificationAsync(context, registered.UserId, link, cancellationToken);
        }
        else if (registration.ExistingUserId is { } existing)
        {
            // Story 4.8: an address someone already holds changes nothing, and its owner is told, through the same one
            // enqueue a new address costs. The per-recipient email limit still caps their inbox.
            await _enqueuer.EnqueueAsync(
                context,
                NotificationsContract.SendEmailJob,
                NotificationsContract.EmailPayload(existing, NotificationsContract.SecurityNotificationTemplate),
                runAfter: null,
                cancellationToken);
        }

        // Story 5.5: an address a deleted User still holds names no User at all (Registration.Taken), so neither a job nor this
        // transaction's signup_user_id names one its purge is to remove; the person is answered as for any other address.
        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context,
            RecordRegistered,
            "The sign-in transaction isn't at Signup.",
            cancellationToken,
            ("tenant_id", tenantId),
            ("id", transaction.Id),
            ("registered", SignInSteps.Registered),
            ("signup", SignInSteps.Signup),
            ("identifier", address),
            ("user_id", registered?.UserId),
            ("credential_id", registered?.CredentialId),
            ("expires_at", expiresAt));
        await AppendAnonymousAsync(context, Extended, cancellationToken);

        if (registered is null || !verificationOff)
        {
            return new SignUpResult(SignUpStatus.Registered, [], stepVersion, expiresAt);
        }

        // Story 5.4: an unverified User an Admin blocked, signing up again on a Dev Tenant with verification off, gets no
        // Session: the transaction stays at Registered, and its Continue answers Blocked account.
        // Story 6.1: an email verification turned off verified nothing, so no Passkey is offered.
        var authenticated = await AuthenticateAsync(
            context, tenantId, transaction.Id, registered.UserId, registered.CredentialId, connection.Id, presentedSession, offerPasskey: false, cancellationToken, emailVerified: false);
        if (authenticated.Enrolling)
        {
            // Story 6.5a: the Tenant's MFA policy sends the User to enrol first, with no Session.
            return new SignUpResult(SignUpStatus.EnrolmentRequired, [], authenticated.StepVersion, authenticated.ExpiresAt);
        }

        if (authenticated.Challenged)
        {
            // Story 6.7a: the Tenant's MFA policy sends the User to a second-factor challenge first, with no Session.
            return new SignUpResult(SignUpStatus.MfaRequired, [], authenticated.StepVersion, authenticated.ExpiresAt);
        }

        if (authenticated is not (_, { } session, var authenticatedVersion, var authenticatedUntil, _, _))
        {
            return new SignUpResult(SignUpStatus.Registered, [], stepVersion, expiresAt);
        }

        return new SignUpResult(SignUpStatus.Authenticated, [], authenticatedVersion, authenticatedUntil, session);
    }

    public async Task<DateTimeOffset> ResendAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = TenantOf(context);
        RequireRegistered(transaction);

        // Story 4.12: with the database Connection off for the transaction's Application, nothing is sent or written.
        if (!await EnabledForAsync(context, transaction.ApplicationId, cancellationToken))
        {
            return transaction.ExpiresAt;
        }

        // Story 4.9: an unverified User's active credential, after a sign-in with the correct password, gets a link too.
        if (transaction is { SignupUserId: { } userId, SignupCredentialId: { } credentialId }
            && await _identity.FindCredentialAsync(context, credentialId, cancellationToken) is { UserVerified: false } credential
            && credential.UserId == userId)
        {
            var link = await _identity.IssueVerificationLinkAsync(context, userId, credentialId, transaction.ApplicationId, cancellationToken);
            await EnqueueVerificationAsync(context, userId, link, cancellationToken);
        }

        return await SlideAsync(context, tenantId, transaction.Id, cancellationToken);
    }

    public async Task<ContinuedSignUp> ContinueAsync(
        CommandContext context, SignInTransaction transaction, Secret<string>? presentedSession, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = TenantOf(context);
        RequireRegistered(transaction);

        // Only the credential this sign-up made, once active, signs it in: another sign-up's verification deleted it. A
        // database Connection disabled since signs nobody in. Story 4.9: an active credential isn't enough on its own, since a
        // sign-in may record an unverified User's: the email must be verified, or verification off on a Dev Tenant.
        if (transaction is { SignupUserId: { } userId, SignupCredentialId: { } credentialId }
            && await _identity.FindCredentialAsync(context, credentialId, cancellationToken) is { Active: true } credential
            && credential.UserId == userId
            && (credential.UserVerified
                || (await _tenants.GetSignupSettingsAsync(context, tenantId, cancellationToken))?.EmailVerificationOff == true)
            && await _directory.FindDatabaseConnectionForApplicationAsync(context, transaction.ApplicationId, cancellationToken) is { Enabled: true } connection)
        {
            // Story 6.1: a verified email is offered a Passkey, unless the Tenant turned the offer off; verification off isn't.
            var offer = credential.UserVerified && await OffersPasskeyAsync(context, tenantId, cancellationToken);
            var authenticated = await AuthenticateAsync(
                context, tenantId, transaction.Id, userId, credentialId, connection.Id, presentedSession, offer, cancellationToken);
            if (authenticated.Enrolling)
            {
                // Story 6.5a: the Tenant's MFA policy sends the User to enrol first, with no Session.
                return new ContinuedSignUp(authenticated.StepVersion, authenticated.ExpiresAt, null, Blocked: false, EnrolmentRequired: true);
            }

            if (authenticated.Challenged)
            {
                // Story 6.7a: the Tenant's MFA policy sends the User to a second-factor challenge first, with no Session.
                return new ContinuedSignUp(authenticated.StepVersion, authenticated.ExpiresAt, null, Blocked: false, MfaRequired: true);
            }

            if (authenticated is not (_, { } session, var stepVersion, var expiresAt, _, _))
            {
                // Story 5.5: a User an Admin deleted meanwhile is no account: no Session, and not Blocked either.
                return new ContinuedSignUp(
                    transaction.StepVersion, transaction.ExpiresAt, null, Blocked: authenticated.Hold == SessionHold.Blocked);
            }

            return new ContinuedSignUp(stepVersion, expiresAt, session, Blocked: false, PasskeyOffered: offer);
        }

        return new ContinuedSignUp(transaction.StepVersion, transaction.ExpiresAt, null, Blocked: false);
    }

    public async Task<LinkVerification> VerifyLinkAsync(
        CommandContext context,
        Secret<string> token,
        SignInTransaction? transaction,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(token);
        var tenantId = TenantOf(context);

        var verification = await _identity.VerifyEmailAsync(context, token, cancellationToken);
        if (verification.Status == EmailVerificationStatus.Unusable)
        {
            return new LinkVerification(false, null, Blocked: false);
        }

        // The same browser: the live transaction whose sign-up made the very credential this link activated. The email is
        // verified either way; with the database Connection disabled since, no Session starts.
        var now = _time.GetUtcNow();
        if (verification is { Status: EmailVerificationStatus.Verified, UserId: { } userId, CredentialId: { } credentialId }
            && transaction is { CompletedAt: null } live
            && !live.IsExpiredAt(now)
            && IsRegistered(live)
            && live.SignupUserId == userId
            && live.SignupCredentialId == credentialId
            && await _directory.FindDatabaseConnectionForApplicationAsync(context, live.ApplicationId, cancellationToken) is { Enabled: true } connection)
        {
            // Story 6.1: the link verified the email, so a Passkey is offered, unless the Tenant turned the offer off.
            var offer = await OffersPasskeyAsync(context, tenantId, cancellationToken);
            var authenticated = await AuthenticateAsync(
                context, tenantId, live.Id, userId, credentialId, connection.Id, presentedSession, offer, cancellationToken);
            if (authenticated.Enrolling)
            {
                // Story 6.5a: the Tenant's MFA policy sends the User to enrol first, with no Session.
                return new LinkVerification(true, null, Blocked: false, authenticated.StepVersion, EnrolmentRequired: true);
            }

            if (authenticated.Challenged)
            {
                // Story 6.7a: the Tenant's MFA policy sends the User to a second-factor challenge first, with no Session.
                return new LinkVerification(true, null, Blocked: false, authenticated.StepVersion, MfaRequired: true);
            }

            if (authenticated is not (_, { } session, var stepVersion, _, _, _))
            {
                // Story 5.5: a User an Admin deleted meanwhile is no account: no Session, and not Blocked either.
                return new LinkVerification(true, null, Blocked: authenticated.Hold == SessionHold.Blocked);
            }

            return new LinkVerification(true, session, Blocked: false, stepVersion, PasskeyOffered: offer);
        }

        return new LinkVerification(true, null, Blocked: false);
    }

    public async Task SendNewLinkAsync(CommandContext context, Secret<string> token, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(token);
        TenantOf(context);

        // Story 4.12: only while the database Connection is enabled for the Application the link's sign-up was for.
        if (await _identity.FindVerificationLinkAsync(context, token, cancellationToken) is { UserVerified: false } link
            && await EnabledForAsync(context, link.ApplicationId, cancellationToken)
            && await _identity.FindCredentialAsync(context, link.CredentialId, cancellationToken) is { UserVerified: false })
        {
            var fresh = await _identity.IssueVerificationLinkAsync(context, link.UserId, link.CredentialId, link.ApplicationId, cancellationToken);
            await EnqueueVerificationAsync(context, link.UserId, fresh, cancellationToken);
        }
    }

    /// <summary>Whether the Tenant offers a Passkey after email verification (Story 6.1): unless it turned the offer off.</summary>
    private async Task<bool> OffersPasskeyAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken) =>
        (await _tenants.GetSignupSettingsAsync(context, tenantId, cancellationToken)) is { PasskeyPromptOff: false };

    /// <summary>Whether the database Connection is enabled for <paramref name="applicationId"/> (Story 4.12); a null one is the Tenant's own view.</summary>
    private async Task<bool> EnabledForAsync(CommandContext context, Guid? applicationId, CancellationToken cancellationToken) =>
        await _directory.FindDatabaseConnectionForApplicationAsync(context, applicationId, cancellationToken) is { Enabled: true };

    /// <summary>
    /// The Connection as Hosted Login shows it: sign-up open only while it is enabled with sign-up on, and (Story 4.9) the
    /// Password step offered while it is enabled.
    /// </summary>
    private static SignupPolicy Policy(DatabaseConnection? connection) =>
        connection is null
            ? new SignupPolicy(false, DirectoryContract.DefaultPasswordPolicy.MinLength, DirectoryContract.DefaultPasswordPolicy.Strength)
            : new SignupPolicy(connection.Enabled && connection.SignupEnabled, connection.Policy.MinLength, connection.Policy.Strength)
            {
                PasswordEnabled = connection.Enabled,
            };

    /// <summary>
    /// A Session for the User, through Sessions with <c>amr: ["pwd"]</c> and the database Connection, and the transaction's
    /// <see cref="SignInSteps.Authenticated"/>, with (Story 6.1) <see cref="SignInSteps.PasskeyOffered"/> when
    /// <paramref name="offerPasskey"/>, in one command. Story 5.4: no Session, starting nothing, for a User an Admin
    /// blocked, or (Story 5.5) deleted, with the hold saying which; the User's row is held until the caller's transaction
    /// ends, so a Block or Delete running meanwhile ends the Session. Story 6.5a: under an MFA policy of Always, a User with no
    /// Passkey or Factor gets no Session either: the transaction holds the User at <see cref="SignInSteps.EnrolmentChoice"/>,
    /// with <c>authentication.enrolment.required</c>, and <c>Enrolling</c> says so. With <paramref name="emailVerified"/> false (a
    /// Dev Tenant's verification off), nothing proved the email, so it stands at <see cref="SignInSteps.EnrolmentCodeSent"/>
    /// instead and an email code goes out.
    /// </summary>
    private async Task<(SessionHold Hold, StartedSession? Session, int StepVersion, DateTimeOffset ExpiresAt, bool Enrolling, bool Challenged)> AuthenticateAsync(
        CommandContext context,
        Guid tenantId,
        Guid transactionId,
        Guid userId,
        Guid credentialId,
        Guid connectionId,
        Secret<string>? presentedSession,
        bool offerPasskey,
        CancellationToken cancellationToken,
        bool emailVerified = true)
    {
        var hold = await _identity.HoldForSessionAsync(context, userId, cancellationToken);
        if (hold != SessionHold.Allowed)
        {
            return (hold, null, 0, default, false, false);
        }

        if (await _enrolment.RequiresAsync(context, tenantId, userId, cancellationToken))
        {
            var enrollingUntil = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
            var enrollingVersion = await StepAsync(
                context,
                RecordEnrolling,
                "The sign-in transaction can't hold its enrolment.",
                cancellationToken,
                ("tenant_id", tenantId),
                ("id", transactionId),
                ("step", SignInSteps.Authenticated),
                ("choice", SignInSteps.EnrolmentChoice),
                ("sent", SignInSteps.EnrolmentCodeSent),
                ("enrolment_step", emailVerified ? SignInSteps.EnrolmentChoice : SignInSteps.EnrolmentCodeSent),
                ("registered", SignInSteps.Registered),
                ("user_id", userId),
                ("credential_id", credentialId),
                ("expires_at", enrollingUntil));
            await _enrolment.RecordRequiredAsync(context, userId, cancellationToken);
            if (!emailVerified)
            {
                await _enrolment.SendCodeAsync(context, userId, transactionId, cancellationToken);
            }

            return (SessionHold.Allowed, null, enrollingVersion, enrollingUntil, true, false);
        }

        // Story 6.7a: under Always, a User who holds a method the Tenant allows passes its challenge first, with no Session (Story
        // 6.7b: any method, the strongest asked for first).
        if (await _mfa.FirstStepAsync(context, tenantId, userId, cancellationToken) is { } mfaStep)
        {
            var challengedUntil = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
            var challengedVersion = await StepAsync(
                context,
                RecordMfa,
                "The sign-in transaction can't hold its MFA challenge.",
                cancellationToken,
                ("tenant_id", tenantId),
                ("id", transactionId),
                ("step", SignInSteps.Authenticated),
                ("mfa", mfaStep),
                ("registered", SignInSteps.Registered),
                ("user_id", userId),
                ("credential_id", credentialId),
                ("expires_at", challengedUntil));
            return (SessionHold.Allowed, null, challengedVersion, challengedUntil, false, true);
        }

        var session = await _sessions.StartOrRotateAsync(
            context, new NewSession(userId, PasswordAmr, _time.GetUtcNow(), connectionId), presentedSession, cancellationToken);
        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;

        var stepVersion = await StepAsync(
            context,
            RecordAuthenticated,
            "The sign-in transaction can't record its authentication.",
            cancellationToken,
            ("tenant_id", tenantId),
            ("id", transactionId),
            ("step", SignInSteps.Authenticated),
            ("steps", offerPasskey ? new[] { SignInSteps.Authenticated, SignInSteps.PasskeyOffered } : new[] { SignInSteps.Authenticated }),
            ("registered", SignInSteps.Registered),
            ("session_id", session.SessionId),
            ("user_id", userId),
            ("credential_id", credentialId),
            ("expires_at", expiresAt));
        return (SessionHold.Allowed, session, stepVersion, expiresAt, false, false);
    }

    /// <summary>The verification email, enqueued in the caller's command, with the link as the job's Transit-encrypted credential.</summary>
    private Task<Guid> EnqueueVerificationAsync(CommandContext context, Guid userId, Secret<string> link, CancellationToken cancellationToken)
    {
        var credential = new Secret<byte[]>(link.Use(static value => Encoding.ASCII.GetBytes(value)));
        return _enqueuer.EnqueueAsync(
            context,
            NotificationsContract.SendEmailJob,
            NotificationsContract.EmailPayload(userId, NotificationsContract.VerificationTemplate, credential),
            runAfter: null,
            cancellationToken);
    }

    private async Task<DateTimeOffset> SlideAsync(CommandContext context, Guid tenantId, Guid transactionId, CancellationToken cancellationToken)
    {
        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = Slide;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", transactionId);
            Add(command, "registered", SignInSteps.Registered);
            Add(command, "expires_at", expiresAt);
            if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                throw new InvalidOperationException("No uncompleted, registered sign-in transaction has that ID in this Tenant.");
            }
        }

        await AppendAnonymousAsync(context, Extended, cancellationToken);
        return expiresAt;
    }

    /// <summary>Whether the transaction has passed exactly <paramref name="steps"/>, in order.</summary>
    private static bool IsAt(SignInTransaction transaction, params string[] steps) =>
        transaction.CompletedSteps.SequenceEqual(steps, StringComparer.Ordinal);

    /// <summary>
    /// Whether the transaction stands at Email verification required: after a sign-up (Story 4.7), or after an unverified
    /// User's correct password at the Password step (Story 4.9).
    /// </summary>
    private static bool IsRegistered(SignInTransaction transaction) =>
        IsAt(transaction, SignInSteps.Signup, SignInSteps.Registered) || IsAt(transaction, SignInSteps.Identifier, SignInSteps.Registered);

    private static void RequireRegistered(SignInTransaction transaction)
    {
        if (!IsRegistered(transaction))
        {
            throw new InvalidOperationException("The sign-in transaction isn't registered.");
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

    private Task AppendAnonymousAsync(CommandContext context, AuditTypeCode code, CancellationToken cancellationToken) =>
        _audit.AppendAsync(context, new AuditEvent(code, Actor.Anonymous), detail: null, cancellationToken);

    private static Guid TenantOf(CommandContext context) =>
        context.TenantId ?? throw new InvalidOperationException("A sign-up is reached only in a Tenant context.");

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
