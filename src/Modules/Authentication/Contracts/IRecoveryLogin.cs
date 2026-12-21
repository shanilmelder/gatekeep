using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>How a Recovery Code from Login ended (Story 6.8b).</summary>
public enum RecoveryLoginStatus
{
    /// <summary>
    /// A Passkey-only User's confirmed, unused code was used: the code marked used, every Session and Token Family of the User
    /// ended, the security notice enqueued, and the transaction holding the User at the required Passkey creation, with no
    /// Session.
    /// </summary>
    Enrolling,

    /// <summary>
    /// Refused, alike for every cause: a wrong or used code, an address that isn't a Passkey-only account's, a User blocked or
    /// deleted meanwhile, or input that isn't an address and a code. No code is used and nothing is written for any account.
    /// </summary>
    Invalid,
}

/// <summary>
/// What a Recovery Code from Login did (Story 6.8b): its status, and the transaction's step version and expiry after it.
/// <paramref name="Looked"/> is false only for input that isn't an address and a code, which looked nothing up.
/// </summary>
public sealed record RecoveryLoginResult(RecoveryLoginStatus Status, int StepVersion, DateTimeOffset ExpiresAt, bool Looked = true);

/// <summary>
/// Login's "Use a recovery code" (Story 6.8b, FR-27, NFR-20): a Passkey-only User who lost their device uses one of their saved
/// Recovery Codes in place of sign-in, and must then create a new Passkey before any Session starts. For any other address the
/// answer, and the work done, is a wrong code's, and no code is used. The transaction moves only by guarded statements.
/// </summary>
public interface IRecoveryLogin
{
    /// <summary>
    /// "Use a recovery code" at Login: a transaction at Login (no step passed) records <see cref="SignInSteps.RecoveryLogin"/>,
    /// its step version incremented and its life slid, with <c>authentication.signin_transaction.extended</c>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at Login. Nothing is written.</exception>
    [StateChanging]
    Task<MovedSignIn> StartAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);

    /// <summary>Back at "Use a recovery code": Login again, the step removed, with <c>authentication.signin_transaction.extended</c>.</summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the step. Nothing is written.</exception>
    [StateChanging]
    Task<MovedSignIn> BackAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);

    /// <summary>
    /// "No codes? Recover by email" at "Use a recovery code" (Story 6.9b): Forgot password straight from the step, the step
    /// replaced by <see cref="SignInSteps.Identifier"/> and <see cref="SignInSteps.Reset"/>, with <paramref name="email"/>,
    /// normalized, as the transaction's identifier (none when it isn't a valid address), its step version incremented and its life
    /// slid, with <c>authentication.signin_transaction.extended</c>. Nothing is looked up: whether the address has an account is
    /// Forgot password's to keep to itself. The caller checks that the Tenant offers email recovery.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the step. Nothing is written.</exception>
    [StateChanging]
    Task<MovedSignIn> ResetAsync(CommandContext context, SignInTransaction transaction, string? email, CancellationToken cancellationToken);

    /// <summary>
    /// "Continue" at "Use a recovery code" (<see cref="SignInTransaction.RecoveryLoginPending"/>). Input that isn't a valid
    /// address (<see cref="AuthenticationContract.TryNormalizeEmail"/>) and a Recovery Code once normalized is
    /// <see cref="RecoveryLoginStatus.Invalid"/>, looking nothing up. Otherwise the same work for every address: one statement
    /// holds any live User with that address as a sign-in holds it, whatever their credentials, and says whether they are
    /// Passkey-only and unblocked; then the code's HMAC is computed and one guarded update run, against that User only when
    /// eligible and else against an ID no User has, so only a Passkey-only User's own confirmed, unused code is ever used. Used,
    /// in the caller's one command: every Session and Token Family of the User ends for a credential change, the security notice
    /// is enqueued, and the transaction records the address as its identifier, holds the User for enrolment and records
    /// <see cref="SignInSteps.PasskeyOffered"/>, the required Passkey creation; no Session starts. A Passkey created there
    /// completes as an enrolment's does, and also removes the User's other WebAuthn credentials, retires their codes and issues
    /// a new set, writing <see cref="AuthenticationEvents.RecoveryLoginSucceeded"/> with no second notice.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the step. Nothing is kept.</exception>
    /// <exception cref="KeyCustodyException">The code's HMAC couldn't be computed. Nothing is kept.</exception>
    [StateChanging]
    Task<RecoveryLoginResult> UseCodeAsync(
        CommandContext context, SignInTransaction transaction, string email, Secret<string> code, CancellationToken cancellationToken);

    /// <summary>
    /// Writes one <see cref="AuthenticationEvents.RecoveryLoginFailed"/>, anonymous and with no target, whatever the account:
    /// the one effect a refused code keeps, written in its own context once the request's own work is undone.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task RecordFailureAsync(CommandContext context, CancellationToken cancellationToken);
}
