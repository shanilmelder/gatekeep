using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>The methods a User can enrol at sign-in's "Secure your account" (Story 6.5a), as Hosted Login names them.</summary>
public static class EnrolmentMethods
{
    /// <summary>A Passkey, through Story 6.1's offer, made mandatory. Always listed.</summary>
    public const string Passkey = "passkey";

    /// <summary>An authenticator app (Story 6.5b): listed once its enrolment exists and the Tenant allows it.</summary>
    public const string Totp = "totp";

    /// <summary>A roaming security key (Story 6.6): listed once its enrolment exists and the Tenant allows it.</summary>
    public const string SecurityKey = "security_key";

    /// <summary>
    /// The methods a User can enrol here: <see cref="Passkey"/> always, and an allowed Factor only once its enrolment exists.
    /// Neither does yet, so it is <c>["passkey"]</c> whatever the Tenant allows.
    /// </summary>
    public static IReadOnlyList<string> Available { get; } = [Passkey];
}

/// <summary>
/// How an enrolment's email code check ended (Story 6.5a). <see cref="Counted"/> is false for input that wasn't a code, which
/// spent no attempt and counts under no limit.
/// </summary>
public sealed record EnrolmentCodeResult(EmailCodeStatus Status, int AttemptsLeft, int StepVersion, DateTimeOffset ExpiresAt, bool Counted = true);

/// <summary>
/// The steps of a first-Factor enrolment at sign-in (Story 6.5a, FR-25, AD-29), each call one command in the caller's Tenant
/// context, on a transaction that holds its User in place of a Session (<see cref="SignInTransaction.EnrollingUserId"/>): the
/// email code check after a password, then the method choice. The enrolment itself is the chosen method's (the Passkey offer
/// with no "Not now"), which starts the Session.
/// </summary>
public interface IEnrolment
{
    /// <summary>
    /// Checks <paramref name="code"/> for a transaction at "Confirm it's your email" (<see cref="SignInTransaction.EnrolmentCodePending"/>).
    /// Right, the code is spent and the transaction records <see cref="SignInSteps.EnrolmentChoice"/>; otherwise the transaction
    /// is unchanged and only the code's attempt (and, spending it, <see cref="AuthenticationEvents.EmailCodeFailed"/>) is written.
    /// The caller commits whatever the status.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the code check. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer. Nothing is kept.</exception>
    [StateChanging]
    Task<EnrolmentCodeResult> VerifyCodeAsync(CommandContext context, SignInTransaction transaction, Secret<string> code, CancellationToken cancellationToken);

    /// <summary>
    /// "Send a new code": a new code for the transaction's User, which spends the earlier one and keeps its attempts, sent by the
    /// email job with <see cref="AuthenticationEvents.EmailCodeSent"/>. The email's per-recipient limit applies when it is sent.
    /// False, writing nothing, when the User's attempts are used up: no code is issued, sent or logged.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the code check. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer. Nothing is kept.</exception>
    [StateChanging]
    Task<bool> ResendCodeAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);

    /// <summary>
    /// Chooses <paramref name="method"/> at "Secure your account" (<see cref="SignInTransaction.EnrolmentChoicePending"/>): for
    /// <see cref="EnrolmentMethods.Passkey"/> the transaction records <see cref="SignInSteps.PasskeyOffered"/>, so it stands at a
    /// required Passkey offer. Null, writing nothing, for a method not in <see cref="EnrolmentMethods.Available"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the choice. Nothing is written.</exception>
    [StateChanging]
    Task<MovedSignIn?> ChooseAsync(CommandContext context, SignInTransaction transaction, string method, CancellationToken cancellationToken);
}
