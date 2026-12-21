using System.Security.Cryptography;
using System.Text;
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
/// A Passkey-only User's recovery by email (Story 6.9b, FR-27), each call one command in the caller's Tenant context. Identity
/// holds the links and the <c>email_recovery</c> row; this decides, at every step, whether the User may still recover and the
/// Tenant still allows it, and writes the recovery's events. No Session is ever started.
/// </summary>
internal sealed class EmailRecoveryService(
    IAuditAppender audit,
    TimeProvider time,
    ISessions sessions,
    IEmailRecoveries recoveries,
    IPasskeys passkeys,
    IRecoveryCodes recoveryCodes,
    ITenants tenants,
    IWebAuthnVerifier verifier,
    IJobEnqueuer enqueuer) : IEmailRecovery
{
    private const int ChallengeBytes = 32;

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ISessions _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
    private readonly IEmailRecoveries _recoveries = recoveries ?? throw new ArgumentNullException(nameof(recoveries));
    private readonly IPasskeys _passkeys = passkeys ?? throw new ArgumentNullException(nameof(passkeys));
    private readonly IRecoveryCodes _recoveryCodes = recoveryCodes ?? throw new ArgumentNullException(nameof(recoveryCodes));
    private readonly ITenants _tenants = tenants ?? throw new ArgumentNullException(nameof(tenants));
    private readonly IWebAuthnVerifier _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
    private readonly IJobEnqueuer _enqueuer = enqueuer ?? throw new ArgumentNullException(nameof(enqueuer));

    public async Task<bool> IsUsableAsync(CommandContext context, Secret<string> token, EmailRecoveryPage page, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(token);
        var tenantId = TenantOf(context);

        var purpose = page switch
        {
            EmailRecoveryPage.Offer => EmailRecoveryLinkPurpose.Offer,
            EmailRecoveryPage.Cancel => EmailRecoveryLinkPurpose.Cancel,
            EmailRecoveryPage.Enrol => EmailRecoveryLinkPurpose.Enrol,
            _ => throw new ArgumentOutOfRangeException(nameof(page)),
        };

        var now = _time.GetUtcNow();
        if (await _recoveries.FindLinkAsync(context, token, purpose, lockRows: false, cancellationToken) is not { UsedAt: null } link
            || link.ExpiresAt <= now)
        {
            return false;
        }

        // A cancel link works while its recovery is under way, whoever the User has become: cancelling only takes something away.
        if (page == EmailRecoveryPage.Cancel)
        {
            return link.RecoveryId is { } cancelled
                && await _recoveries.FindAsync(context, cancelled, lockRow: false, cancellationToken) is { IsLive: true };
        }

        if (!link.UserEligible || !await AllowedAsync(context, tenantId, cancellationToken))
        {
            return false;
        }

        return page == EmailRecoveryPage.Offer
            || (link.RecoveryId is { } recoveryId
                && await _recoveries.FindAsync(context, recoveryId, lockRow: false, cancellationToken) is { } recovery
                && recovery.UserId == link.UserId
                && recovery.AddressUnchanged
                && recovery.IsReadyAt(now));
    }

    public async Task<EmailRecoveryStartStatus> StartAsync(CommandContext context, Secret<string> token, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(token);
        var tenantId = TenantOf(context);

        // The offer link and its User, locked together, then everything checked again under that lock.
        var now = _time.GetUtcNow();
        if (await _recoveries.FindLinkAsync(context, token, EmailRecoveryLinkPurpose.Offer, lockRows: true, cancellationToken) is not { } link
            || !link.IsUsableAt(now)
            || !await AllowedAsync(context, tenantId, cancellationToken)
            || !await _recoveries.UseLinkAsync(context, link.TokenId, cancellationToken))
        {
            return EmailRecoveryStartStatus.Unusable;
        }

        // A recovery under way stays the only one: the same waiting answer, nothing new. One that can't complete any more ends
        // and a new one starts: its enrol link ran out unused, or it never became ready and its ready job is now too late (one
        // that never ran or went dead).
        if (await _recoveries.LockLiveAsync(context, link.UserId, cancellationToken) is { } live)
        {
            if (!live.IsStaleAt(now))
            {
                return EmailRecoveryStartStatus.Waiting;
            }

            await _recoveries.EndAsync(context, live.Id, EmailRecoveryEndReason.Expired, cancellationToken);
        }

        if (await _recoveries.StartAsync(context, link.UserId, link.ApplicationId, cancellationToken) is not { } started)
        {
            return EmailRecoveryStartStatus.Waiting;
        }

        await _enqueuer.EnqueueAsync(
            context,
            NotificationsContract.SendEmailJob,
            LinkPayload(link.UserId, NotificationsContract.EmailRecoveryStartedTemplate, started.CancelLink),
            runAfter: null,
            cancellationToken);
        // The ready job carries the enrol email, its link encrypted now as the notice's is, due when the delay ends.
        await _enqueuer.EnqueueAsync(
            context,
            NotificationsContract.EmailRecoveryReadyJob,
            NotificationsContract.EmailRecoveryReadyPayload(started.RecoveryId, link.UserId, Ascii(started.EnrolLink)),
            started.ReadyAt,
            cancellationToken);
        await AppendAsync(context, AuthenticationEvents.EmailRecoveryStarted, Actor.Anonymous, link.UserId, cancellationToken);
        return EmailRecoveryStartStatus.Started;
    }

    public async Task<bool> CancelAsync(CommandContext context, Secret<string> token, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(token);
        TenantOf(context);

        // The link and its User first, then the recovery, the order every step takes them in. A User no longer eligible may
        // still cancel: cancelling only takes something away.
        var now = _time.GetUtcNow();
        if (await _recoveries.FindLinkAsync(context, token, EmailRecoveryLinkPurpose.Cancel, lockRows: true, cancellationToken) is not
                { UsedAt: null, RecoveryId: { } recoveryId } link
            || link.ExpiresAt <= now
            || await _recoveries.FindAsync(context, recoveryId, lockRow: true, cancellationToken) is not { IsLive: true }
            || !await _recoveries.UseLinkAsync(context, link.TokenId, cancellationToken)
            || !await _recoveries.CancelAsync(context, recoveryId, cancellationToken))
        {
            return false;
        }

        await AppendAsync(context, AuthenticationEvents.EmailRecoveryCancelled, Actor.Anonymous, link.UserId, cancellationToken);
        return true;
    }

    public async Task<WebAuthnCreationOptions?> BeginPasskeyAsync(
        CommandContext context, Secret<string> token, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(relyingParty);
        var tenantId = TenantOf(context);

        if (await EnrollingAsync(context, tenantId, token, cancellationToken) is not { } enrolling
            || await _passkeys.FindAccountAsync(context, enrolling.Recovery.UserId, cancellationToken) is not { } account)
        {
            return null;
        }

        var recovery = enrolling.Recovery;

        var challenge = RandomNumberGenerator.GetBytes(ChallengeBytes);
        var options = _verifier.BeginRegistration(new WebAuthnRegistrationBegin(relyingParty, UserOf(account), account.Credentials, challenge));
        await _recoveries.SetChallengeAsync(
            context, recovery.Id, SHA256.HashData(challenge), _time.GetUtcNow() + SecurityLimits.WebAuthnChallengeLifetime, cancellationToken);
        return options;
    }

    public async Task<EmailRecoveryEnrolResult> FinishPasskeyAsync(
        CommandContext context,
        Secret<string> token,
        WebAuthnRelyingParty relyingParty,
        WebAuthnAttestation? attestation,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(relyingParty);
        var tenantId = TenantOf(context);

        if (await EnrollingAsync(context, tenantId, token, cancellationToken) is not { } enrolling)
        {
            return EmailRecoveryEnrolResult.Refused;
        }

        var (link, recovery) = enrolling;

        // The challenge is spent whatever the result: a second answer to it is refused.
        await _recoveries.ClearChallengeAsync(context, recovery.Id, cancellationToken);
        if (attestation is null
            || recovery.PasskeyChallengeSha256 is not { } challengeSha256
            || recovery.PasskeyChallengeExpiresAt is not { } challengeExpiresAt
            || challengeExpiresAt <= _time.GetUtcNow()
            || await _passkeys.FindAccountAsync(context, recovery.UserId, cancellationToken) is not { } account)
        {
            return EmailRecoveryEnrolResult.Refused;
        }

        var verified = await _verifier.FinishRegistrationAsync(
            new WebAuthnRegistrationFinish(relyingParty, UserOf(account), account.Credentials, challengeSha256, attestation),
            cancellationToken);

        // Registration requires user verification, as the Passkey offer's does.
        if (verified.Credential is not { UserVerified: true } credential
            || await _passkeys.AddAsync(context, account.UserId, credential, WebAuthnCredentialUse.Passkey, cancellationToken) != PasskeyAddStatus.Added)
        {
            return EmailRecoveryEnrolResult.Refused;
        }

        // The new Passkey replaces every other credential of the User, Passkeys and security keys alike, so a lost or stolen
        // device no longer signs in; each removal writes its event.
        await _passkeys.RemoveAllExceptAsync(context, account.UserId, credential.CredentialId, cancellationToken);

        if (!await _recoveries.UseLinkAsync(context, link.TokenId, cancellationToken)
            || !await _recoveries.CompleteAsync(context, recovery.Id, cancellationToken))
        {
            // The locks make this unreachable; the caller rolls back whatever was written.
            throw new InvalidOperationException("The email recovery changed under its lock.");
        }

        await _sessions.RevokeAccessAsync(
            context,
            new RevocationScope.User(account.UserId),
            exceptSessionId: null,
            RevocationReason.CredentialChange,
            Actor.User(account.UserId),
            cancellationToken);

        // What was left of the old Recovery Codes never works again; the fresh set is shown once, on this page, and confirmed
        // now, as no later step holds it.
        await _recoveryCodes.RetireAsync(context, account.UserId, cancellationToken);
        var codes = await _recoveryCodes.IssueAsync(context, account.UserId, cancellationToken);
        await _recoveryCodes.ConfirmAsync(context, account.UserId, cancellationToken);

        await _enqueuer.EnqueueAsync(
            context,
            NotificationsContract.SendEmailJob,
            NotificationsContract.EmailPayload(account.UserId, NotificationsContract.SecurityNotificationTemplate),
            runAfter: null,
            cancellationToken);
        await AppendAsync(context, AuthenticationEvents.EmailRecoverySucceeded, Actor.User(account.UserId), account.UserId, cancellationToken);
        return new EmailRecoveryEnrolResult(true, codes);
    }

    /// <summary>
    /// The ready job's run for <paramref name="recoveryId"/> (as <c>gk_worker</c>): the recovery locked and read again. A pending,
    /// due one is ended with nothing sent when the run is too late to give its enrol link a full window (<c>expired</c>), when its
    /// User may no longer recover or the Tenant no longer allows it (<c>ineligible</c>), or when its User's email is no longer the
    /// address it started under (<c>address_changed</c>). Otherwise <paramref name="send"/> sends the enrol email the job carries:
    /// delivered, the recovery is marked ready; ended undelivered, the recovery ends (<c>undelivered</c>). Anything not pending is
    /// left as it is, so a second run does nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the recovery isn't due yet, so the runner retries.</exception>
    internal static async Task<EmailRecoveryReadyStatus> ReadyAsync(
        CommandContext context,
        Guid recoveryId,
        IEmailRecoveries recoveries,
        ITenants tenants,
        TimeProvider time,
        Func<CancellationToken, Task<bool>> send,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(send);
        var tenantId = TenantOf(context);

        if (await recoveries.FindAsync(context, recoveryId, lockRow: true, cancellationToken) is not { IsPending: true } recovery)
        {
            return EmailRecoveryReadyStatus.Skipped;
        }

        // Due at ready_at: a run before it, on a clock behind the database's, fails so the runner retries it later.
        var now = time.GetUtcNow();
        if (recovery.ReadyAt > now)
        {
            throw new InvalidOperationException("The email recovery isn't due yet.");
        }

        // Too late to give the enrol link its full window: nothing is sent, and a new request may start again.
        if (recovery.IsTooLateAt(now))
        {
            await recoveries.EndAsync(context, recovery.Id, EmailRecoveryEndReason.Expired, cancellationToken);
            return EmailRecoveryReadyStatus.Ended;
        }

        var settings = await tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken);
        if (settings is not { EmailRecoveryEffective: true } || !await recoveries.IsEligibleAsync(context, recovery.UserId, cancellationToken))
        {
            await recoveries.EndAsync(context, recovery.Id, EmailRecoveryEndReason.Ineligible, cancellationToken);
            return EmailRecoveryReadyStatus.Ended;
        }

        // The enrol link goes only to the address the recovery started under.
        if (!recovery.AddressUnchanged)
        {
            await recoveries.EndAsync(context, recovery.Id, EmailRecoveryEndReason.AddressChanged, cancellationToken);
            return EmailRecoveryReadyStatus.Ended;
        }

        // Ready only once the enrol email was delivered; one that ended undelivered ends the recovery, so no live recovery
        // waits on a link nobody received.
        if (!await send(cancellationToken))
        {
            await recoveries.EndAsync(context, recovery.Id, EmailRecoveryEndReason.Undelivered, cancellationToken);
            return EmailRecoveryReadyStatus.Undelivered;
        }

        return await recoveries.MarkReadyAsync(context, recovery.Id, cancellationToken)
            ? EmailRecoveryReadyStatus.Sent
            : throw new InvalidOperationException("The email recovery changed under its lock.");
    }

    /// <summary>
    /// The enrol link and its recovery, locked in that order with the link's User, when the link opens the enrol page now: the link
    /// usable, its User eligible, the Tenant allowing email recovery, and its recovery ready with the link within its lifetime and
    /// its User's email still the address it started under.
    /// </summary>
    private async Task<(EmailRecoveryLink Link, EmailRecovery Recovery)?> EnrollingAsync(
        CommandContext context, Guid tenantId, Secret<string> token, CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow();
        if (await _recoveries.FindLinkAsync(context, token, EmailRecoveryLinkPurpose.Enrol, lockRows: true, cancellationToken) is not
                { RecoveryId: { } recoveryId } link
            || !link.IsUsableAt(now)
            || !await AllowedAsync(context, tenantId, cancellationToken)
            || await _recoveries.FindAsync(context, recoveryId, lockRow: true, cancellationToken) is not { } recovery
            || recovery.UserId != link.UserId
            || !recovery.AddressUnchanged
            || !recovery.IsReadyAt(now))
        {
            return null;
        }

        return (link, recovery);
    }

    /// <summary>Whether the context Tenant allows email recovery now: MFA policy Never, and allowed (Story 6.9a).</summary>
    private async Task<bool> AllowedAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken) =>
        await _tenants.GetMfaSettingsAsync(context, tenantId, cancellationToken) is { EmailRecoveryEffective: true };

    /// <summary>A link email's payload, with the link as the job's credential, which the enqueuer encrypts under the Tenant's payload key.</summary>
    internal static JobPayload LinkPayload(Guid userId, Guid templateId, Secret<string> link) =>
        NotificationsContract.EmailPayload(userId, templateId, Ascii(link));

    private static Secret<byte[]> Ascii(Secret<string> link) => new(link.Use(static value => Encoding.ASCII.GetBytes(value)));

    /// <summary>The account as an authenticator shows it: its email, never an internal ID.</summary>
    private static WebAuthnUser UserOf(PasskeyAccount account)
    {
        var name = string.IsNullOrEmpty(account.Email) ? "Account" : account.Email;
        return new WebAuthnUser(account.Handle, name, name);
    }

    private Task AppendAsync(CommandContext context, AuditEventDefinition definition, Actor actor, Guid userId, CancellationToken cancellationToken) =>
        _audit.AppendAsync(context, new AuditEvent(definition.Code, actor, AuditTargetKind.User, userId), detail: null, cancellationToken);

    private static Guid TenantOf(CommandContext context) =>
        context.TenantId ?? throw new InvalidOperationException("An email recovery is reached only in a Tenant context.");
}
