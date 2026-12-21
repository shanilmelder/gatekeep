using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>Which email recovery page a link opens (Story 6.9b).</summary>
public enum EmailRecoveryPage
{
    /// <summary>Forgot password's offer: "Recover your account".</summary>
    Offer,

    /// <summary>The start notice's cancel link: "Cancel recovery?".</summary>
    Cancel,

    /// <summary>The ready email's enrol link: "Set up a new passkey".</summary>
    Enrol,
}

/// <summary>How "Start recovery" ended (Story 6.9b).</summary>
public enum EmailRecoveryStartStatus
{
    /// <summary>The offer link was used and a recovery started: its notice and its delayed ready job enqueued.</summary>
    Started,

    /// <summary>The offer link was used, but the User already holds a recovery under way: nothing new was started or sent.</summary>
    Waiting,

    /// <summary>Refused, alike for every cause: Link expired, with nothing written.</summary>
    Unusable,
}

/// <summary>How the ready job's run for one recovery ended (Story 6.9b).</summary>
public enum EmailRecoveryReadyStatus
{
    /// <summary>The recovery was pending, due, and still qualified, and its enrol email was delivered: it is ready.</summary>
    Sent,

    /// <summary>
    /// The recovery was pending and due, but the run was too late, its User or Tenant no longer qualified, or its User's address
    /// changed: it ended, and nothing was sent.
    /// </summary>
    Ended,

    /// <summary>The recovery qualified, but its enrol email ended undelivered: it ended, and nothing went out.</summary>
    Undelivered,

    /// <summary>The recovery wasn't pending (cancelled, ended, completed or already ready), or is gone: nothing was done.</summary>
    Skipped,
}

/// <summary>
/// What a Passkey enrolled through email recovery did (Story 6.9b): <see cref="Enrolled"/> with the User's fresh Recovery Codes,
/// shown once, or refused, alike for every cause, as Link expired. No Session is ever started.
/// </summary>
public sealed record EmailRecoveryEnrolResult(bool Enrolled, Secret<string[]>? RecoveryCodes)
{
    public static EmailRecoveryEnrolResult Refused { get; } = new(false, null);
}

/// <summary>
/// A Passkey-only User's recovery by email (Story 6.9b, FR-27, NFR-20), where the Tenant allows it (MFA policy Never and email
/// recovery allowed, Story 6.9a). Forgot password sends the offer (<see cref="IPasswordReset.RequestAsync"/>); its link, once
/// confirmed, starts a recovery that waits 24 hours, its notice carrying a cancel link; then a delayed job sends a single-use
/// link to enrol a new Passkey, which replaces every other credential, ends every Session and re-issues the Recovery Codes. No
/// Session is ever started. Every step checks again that the User still may recover by email and the Tenant still allows it,
/// and every refusal is one Link expired, whatever its cause. Each call is one command in the caller's Tenant context.
/// </summary>
public interface IEmailRecovery
{
    /// <summary>
    /// Whether <paramref name="token"/> opens <paramref name="page"/> now: the link unused, unexpired and its User still eligible,
    /// the Tenant still allowing email recovery, and, for a cancel link, its recovery still under way; for an enrol link, its
    /// recovery ready and its link within its lifetime. It writes nothing: a mail scanner or prefetch starts nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<bool> IsUsableAsync(CommandContext context, Secret<string> token, EmailRecoveryPage page, CancellationToken cancellationToken);

    /// <summary>
    /// "Start recovery": under a lock of the offer link and its User, the link used, the User's eligibility and the Tenant's
    /// setting checked again, then a recovery started, due in 24 hours, its notice with the cancel link and its delayed ready job
    /// enqueued, with <see cref="AuthenticationEvents.EmailRecoveryStarted"/>. A User already holding one gets
    /// <see cref="EmailRecoveryStartStatus.Waiting"/>, nothing new.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<EmailRecoveryStartStatus> StartAsync(CommandContext context, Secret<string> token, CancellationToken cancellationToken);

    /// <summary>
    /// "Cancel recovery": under a lock of the cancel link and its User, then its recovery, a recovery still under way is
    /// cancelled, the link used and its enrol link made unusable, with <see cref="AuthenticationEvents.EmailRecoveryCancelled"/>.
    /// False, writing nothing, for any other link or state.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<bool> CancelAsync(CommandContext context, Secret<string> token, CancellationToken cancellationToken);

    /// <summary>
    /// "Create passkey" on the enrol page: the creation options for the link's User, the challenge held on its recovery as its
    /// SHA-256 with its expiry, replacing any earlier one. Null, writing nothing, when the link doesn't open the page now.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<WebAuthnCreationOptions?> BeginPasskeyAsync(
        CommandContext context, Secret<string> token, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken);

    /// <summary>
    /// The created Passkey, in one command under a lock of the enrol link, its User and its recovery: everything checked again,
    /// the attestation verified with user verification required against the held challenge, which is spent whatever the result;
    /// then the Passkey added, every other WebAuthn credential of the User removed, the link used, the recovery completed, every
    /// Session and Token Family of the User revoked for a credential change, the Recovery Codes left retired and a fresh set
    /// issued and confirmed, the security notice enqueued, and <see cref="AuthenticationEvents.EmailRecoverySucceeded"/> written.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    /// <exception cref="KeyCustodyException">The fresh Recovery Codes couldn't be issued. The caller rolls back.</exception>
    [StateChanging]
    Task<EmailRecoveryEnrolResult> FinishPasskeyAsync(
        CommandContext context,
        Secret<string> token,
        WebAuthnRelyingParty relyingParty,
        WebAuthnAttestation? attestation,
        CancellationToken cancellationToken);
}
