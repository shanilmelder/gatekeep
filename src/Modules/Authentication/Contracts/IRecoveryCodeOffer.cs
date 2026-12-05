using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>
/// "Save your recovery codes" after a User's first enrolment (Story 6.2, FR-27, AD-24). The pending set lives on the sign-in
/// transaction only as Transit ciphertext under the Tenant's <c>totp</c> key, bound to the Tenant, and is decrypted only at
/// the moment it is shown. Until the User confirms they saved it, it can be shown again; once confirmed, never.
/// </summary>
public interface IRecoveryCodeOffer
{
    /// <summary>
    /// The pending codes of a transaction at "Save your recovery codes" (<see cref="SignInTransaction.RecoveryCodesPending"/>),
    /// decrypted now, each as it is shown (<c>XXXX-XXXX</c>), in order. Null when it holds none. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the step.</exception>
    /// <exception cref="KeyCustodyException">Key custody failed or didn't answer.</exception>
    Task<Secret<string[]>?> RevealAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);

    /// <summary>
    /// The User saved them, in the caller's one command: the User's unconfirmed codes are confirmed with
    /// <c>identity.recovery_codes.issued</c> (when the transaction's Session is still live), the pending set is cleared, and
    /// <see cref="SignInSteps.RecoveryCodes"/> is recorded. The codes are never shown again.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the step. Nothing is written.</exception>
    [StateChanging]
    Task<MovedSignIn> ConfirmAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken);
}
