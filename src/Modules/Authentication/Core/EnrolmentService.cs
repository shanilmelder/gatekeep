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
    /// Whether <paramref name="userId"/> must enrol first: the Tenant's policy is Always and the User holds no Passkey, nor (Story
    /// 6.6) any Factor the Tenant still allows, so a User whose only Factor was disallowed enrols a replacement. Under Never, or
    /// for a User who holds one, nothing changes (Story 6.7 adds their challenge).
    /// </summary>
    public async Task<bool> RequiresAsync(CommandContext context, Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        await _tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken) is { Policy: MfaPolicy.Always } settings
        && !await _passkeys.HoldsPasskeyOrFactorAsync(context, userId, settings.TotpAllowed, settings.SecurityKeyAllowed, cancellationToken);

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
/// statements that require its enrolling User, so a later step can't be reached first. From Story 6.5b, an authenticator app's
/// enrolment: the seed held on the transaction as ciphertext, revealed once per request, and a correct code that stores the
/// factor and completes through <see cref="EnrolmentCompletion"/>, the path a Passkey completes by. From Story 6.6, the choice of a
/// security key, whose registration is <see cref="SecurityKeyEnrolmentService"/>'s, and one withdrawal for either chosen method
/// the Tenant disallowed since.
/// </summary>
internal sealed class EnrolmentService(
    TimeProvider time,
    IEmailCodes codes,
    EnrolmentGate gate,
    ITenants tenants,
    IPasskeys passkeys,
    ITotpFactors totp,
    EnrolmentCompletion completion) : IEnrolment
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
    private const string AtChoice =
        """
        tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND enrolling_user_id = @user_id
          AND @choice = ANY (completed_steps) AND NOT (@offered = ANY (completed_steps)) AND NOT (@totp = ANY (completed_steps))
          AND NOT (@security_key = ANY (completed_steps)) AND NOT (@authenticated = ANY (completed_steps))
        """;

    private const string RecordOffered =
        $"""
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @offered), step_version = step_version + 1, expires_at = @expires_at
        WHERE {AtChoice}
        RETURNING step_version
        """;

    // Story 6.5b: the seed the screen shows, held until a code confirms it or the transaction ends. The choice is made once.
    private const string RecordTotp =
        $"""
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @totp), totp_seed_ciphertext = @seed,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE {AtChoice}
        RETURNING step_version
        """;

    // Story 6.6: "Use your security key", its challenge stored only when the key's options are asked for. The choice is made once.
    private const string RecordSecurityKey =
        $"""
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @security_key), step_version = step_version + 1, expires_at = @expires_at
        WHERE {AtChoice}
        RETURNING step_version
        """;

    // Story 6.5b: only a live transaction at "Scan with your app", still holding its User and seed. The seed goes, the Session
    // takes the User's place, and a first enrolment's Recovery Codes are kept as ciphertext.
    private const string RecordTotpEnrolled =
        """
        UPDATE signin_transaction
        SET completed_steps = completed_steps || @appended,
            totp_seed_ciphertext = NULL,
            recovery_codes_ciphertext = CAST(@codes_ciphertext AS text),
            authenticated_session_id = @session_id,
            enrolling_user_id = NULL,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND enrolling_user_id = @user_id
          AND totp_seed_ciphertext IS NOT NULL
          AND @totp = ANY (completed_steps) AND NOT (@authenticated = ANY (completed_steps))
        RETURNING step_version
        """;

    // Story 6.5b: the Tenant disallowed the chosen method after the choice, TOTP or (Story 6.6) a security key. The transaction
    // goes back to the choice, the step's held seed or pending challenge dropped.
    private const string RecordWithdrawn =
        """
        UPDATE signin_transaction
        SET completed_steps = array_remove(completed_steps, @withdrawn), totp_seed_ciphertext = NULL,
            passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL AND enrolling_user_id = @user_id
          AND @withdrawn = ANY (completed_steps) AND NOT (@authenticated = ANY (completed_steps))
        RETURNING step_version
        """;

    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly IEmailCodes _codes = codes ?? throw new ArgumentNullException(nameof(codes));
    private readonly EnrolmentGate _gate = gate ?? throw new ArgumentNullException(nameof(gate));
    private readonly ITenants _tenants = tenants ?? throw new ArgumentNullException(nameof(tenants));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));
    private readonly ITotpFactors _totp = totp ?? throw new ArgumentNullException(nameof(totp));
    private readonly EnrolmentCompletion _completion = completion ?? throw new ArgumentNullException(nameof(completion));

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

    public async Task<IReadOnlyList<string>> MethodsAsync(CommandContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = context.TenantId ?? throw new InvalidOperationException("An enrolment is reached only in a Tenant context.");
        var settings = await _tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken);
        return EnrolmentMethods.Available(settings is { TotpAllowed: true }, settings is { SecurityKeyAllowed: true });
    }

    public async Task<MovedSignIn?> ChooseAsync(CommandContext context, SignInTransaction transaction, string method, CancellationToken cancellationToken)
    {
        var (tenantId, userId) = Require(context, transaction, transaction?.EnrolmentChoicePending == true, "the method choice");
        if (!(await MethodsAsync(context, cancellationToken)).Contains(method, StringComparer.Ordinal))
        {
            return null;
        }

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        int stepVersion;
        if (method == EnrolmentMethods.Totp)
        {
            // Story 6.5b: custody first, so a failure writes nothing.
            var seed = await _totp.NewSeedAsync(context, cancellationToken);
            stepVersion = await StepAsync(
                context, RecordTotp, tenantId, transaction!.Id, userId, expiresAt, cancellationToken, ("seed", seed.Value));
        }
        else if (method == EnrolmentMethods.SecurityKey)
        {
            // Story 6.6: "Use your security key". Its challenge comes with the key's options.
            stepVersion = await StepAsync(context, RecordSecurityKey, tenantId, transaction!.Id, userId, expiresAt, cancellationToken);
        }
        else
        {
            stepVersion = await StepAsync(context, RecordOffered, tenantId, transaction!.Id, userId, expiresAt, cancellationToken);
        }

        return new MovedSignIn(stepVersion, expiresAt);
    }

    public async Task<TotpSetup?> RevealTotpAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        var (_, userId) = Require(context, transaction, transaction?.EnrolmentTotpPending == true, "the authenticator app's setup");
        if (await _passkeys.FindAccountAsync(context, userId, cancellationToken) is not { } account)
        {
            return null;
        }

        var seed = await _totp.DecryptSeedAsync(context, transaction!.TotpSeedCiphertext!, cancellationToken);
        var key = seed.Use(static bytes =>
        {
            try
            {
                return TotpCodes.Base32(bytes);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
            }
        });
        return new TotpSetup(new Secret<string>(key), account.Email);
    }

    public async Task<MovedSignIn?> WithdrawDisallowedAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        var (tenantId, userId) = Require(
            context,
            transaction,
            transaction?.EnrolmentTotpPending == true || transaction?.EnrolmentSecurityKeyPending == true,
            "a chosen method's enrolment");

        // The step stood at, and the method whose allowance it needs.
        var (method, step) = transaction!.EnrolmentTotpPending
            ? (EnrolmentMethods.Totp, SignInSteps.EnrolmentTotp)
            : (EnrolmentMethods.SecurityKey, SignInSteps.EnrolmentSecurityKey);
        if ((await MethodsAsync(context, cancellationToken)).Contains(method, StringComparer.Ordinal))
        {
            return null;
        }

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context, RecordWithdrawn, tenantId, transaction.Id, userId, expiresAt, cancellationToken, ("withdrawn", step));
        return new MovedSignIn(stepVersion, expiresAt);
    }

    public async Task<TotpEnrolmentResult> ConfirmTotpAsync(
        CommandContext context, SignInTransaction transaction, Secret<string> code, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(code);
        Require(context, transaction, transaction?.EnrolmentTotpPending == true, "the authenticator app's setup");

        // Story 6.8b: a transaction a Recovery Code from Login holds completes only by its new Passkey, never as a password
        // sign-in's enrolment would: it is refused, keeping nothing, so the User starts over.
        if (transaction!.HasPassed(SignInSteps.RecoveryLogin))
        {
            return new TotpEnrolmentResult(TotpEnrolmentStatus.Superseded, transaction.StepVersion, transaction.ExpiresAt, Counted: false);
        }

        // Story 6.5b: the Tenant may have disallowed TOTP since the choice. Then nothing is checked or stored.
        if (await WithdrawDisallowedAsync(context, transaction!, cancellationToken) is { } withdrawn)
        {
            return new TotpEnrolmentResult(TotpEnrolmentStatus.Disallowed, withdrawn.StepVersion, withdrawn.ExpiresAt, Counted: false);
        }

        var (tenantId, userId) = (context.TenantId!.Value, transaction!.EnrollingUserId!.Value);
        var incorrect = new TotpEnrolmentResult(TotpEnrolmentStatus.Incorrect, transaction.StepVersion, transaction.ExpiresAt);

        // Input that isn't six digits once whitespace is gone is no code: nothing is checked or counted.
        var normalized = code.Use(static value => TotpCodes.Normalize(value));
        if (!TotpCodes.IsShaped(normalized))
        {
            return incorrect with { Counted = false };
        }

        var seed = transaction.TotpSeedCiphertext!;
        if (await _totp.VerifyAsync(context, seed, new Secret<string>(normalized), _time.GetUtcNow(), cancellationToken) is not { } step)
        {
            return incorrect;
        }

        // The checks come before anything is stored: a User blocked or deleted meanwhile, or a disabled Connection, keeps nothing.
        if (await _passkeys.FindAccountAsync(context, userId, cancellationToken) is not { } account)
        {
            return incorrect with { Status = TotpEnrolmentStatus.Blocked };
        }

        var allowance = await _completion.CheckAsync(context, transaction.ApplicationId, userId, account.Email, cancellationToken);
        switch (allowance.Hold)
        {
            case EnrolmentHold.Blocked:
                return incorrect with { Status = TotpEnrolmentStatus.Blocked };
            case EnrolmentHold.Unavailable:
                return incorrect with { Status = TotpEnrolmentStatus.Unavailable };
        }

        // The seed is stored as the same ciphertext, under the same key and Tenant. A User who gained one meanwhile (another
        // transaction) writes nothing here, and this transaction can't complete: the caller refuses it, for a fresh start.
        if (await _totp.AddAsync(context, userId, seed, step, cancellationToken) != TotpFactorAddStatus.Added)
        {
            return incorrect with { Status = TotpEnrolmentStatus.Superseded, Counted = false };
        }

        var completed = await _completion.CompleteAsync(
            context, tenantId, userId, allowance.ConnectionId, keptSessionId: null, cancellationToken);

        List<string> appended = [SignInSteps.Authenticated];
        if (completed.RecoveryCodes is not null)
        {
            appended.Add(SignInSteps.RecoveryCodesOffered);
        }

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        var stepVersion = await StepAsync(
            context,
            RecordTotpEnrolled,
            tenantId,
            transaction.Id,
            userId,
            expiresAt,
            cancellationToken,
            ("appended", appended.ToArray()),
            ("codes_ciphertext", completed.RecoveryCodes?.Value),
            ("session_id", completed.Session?.SessionId));
        return new TotpEnrolmentResult(
            TotpEnrolmentStatus.Enrolled, stepVersion, expiresAt, completed.RecoveryCodes is not null, completed.Session);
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
        params (string Name, object? Value)[] parameters)
    {
        await using var command = context.CreateCommand();
        command.CommandText = sql;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transactionId);
        Add(command, "user_id", userId);
        Add(command, "choice", SignInSteps.EnrolmentChoice);
        Add(command, "offered", SignInSteps.PasskeyOffered);
        Add(command, "totp", SignInSteps.EnrolmentTotp);
        Add(command, "security_key", SignInSteps.EnrolmentSecurityKey);
        Add(command, "authenticated", SignInSteps.Authenticated);
        Add(command, "expires_at", expiresAt);
        foreach (var (name, value) in parameters)
        {
            Add(command, name, value);
        }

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
