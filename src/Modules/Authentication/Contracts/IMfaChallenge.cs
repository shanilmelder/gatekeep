using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>How an authenticator app's code at sign-in's MFA challenge ended (Story 6.7a).</summary>
public enum MfaChallengeStatus
{
    /// <summary>
    /// The code was right and unused: the factor's last used step recorded, the Session started or the presented one rotated
    /// (<c>amr</c> <c>["pwd","mfa"]</c>), <c>authentication.signin.succeeded</c> written and the transaction authenticated.
    /// </summary>
    Authenticated,

    /// <summary>
    /// The code was wrong or already used, alike, or wasn't a code. For a six-digit code, <c>authentication.mfa.failed</c> was
    /// written and the caller counts it (<see cref="MfaChallengeResult.Counted"/>); otherwise nothing was written.
    /// </summary>
    Incorrect,

    /// <summary>
    /// The challenge is retired: this code was its <see cref="MfaChallenge.MaxFailures"/>th wrong one (written and counted as
    /// <see cref="Incorrect"/> is), or an earlier one was and nothing was checked, written or counted. No code completes this
    /// transaction any more; the User starts signing in again.
    /// </summary>
    Exhausted,

    /// <summary>The User was blocked or deleted meanwhile: the caller keeps nothing and answers Blocked account.</summary>
    Blocked,

    /// <summary>
    /// The database Connection is no longer enabled for the Application: the caller keeps nothing and answers Generic error
    /// <c>temporarily_unavailable</c>.
    /// </summary>
    Unavailable,
}

/// <summary>The MFA challenge's fixed limits (Story 6.7a).</summary>
public static class MfaChallenge
{
    /// <summary>
    /// The wrong codes one transaction's challenge takes: the fifth retires it, as the fifth wrong email code spends that code,
    /// so a guesser must sign in with the password again for each five guesses. Input that isn't six digits isn't counted.
    /// </summary>
    public const int MaxFailures = 5;
}

/// <summary>
/// A challenge code's result (Story 6.7a): its status, the transaction's step version and expiry after it, and the Session it
/// started or rotated, whose cookie the caller sets. <see cref="Counted"/> is false for input that wasn't a code, which counts
/// under no limit.
/// </summary>
public sealed record MfaChallengeResult(
    MfaChallengeStatus Status, int StepVersion, DateTimeOffset ExpiresAt, StartedSession? Session = null, bool Counted = true);

/// <summary>
/// Sign-in's second-factor challenge (Story 6.7a, FR-25, AD-29), each call one command in the caller's Tenant context, on a
/// transaction that holds its User in place of a Session (<see cref="SignInTransaction.MfaUserId"/>) after the first factor under
/// an MFA policy of Always. The authenticator app's code here; the method picker and WebAuthn challenges are Story 6.7b's.
/// </summary>
public interface IMfaChallenge
{
    /// <summary>
    /// Whether the context Tenant's MFA policy would send <paramref name="userId"/> to this challenge after a first factor: the
    /// policy is Always, it allows TOTP, and the User holds an authenticator app. The same question sign-in and sign-up ask, so
    /// Session reuse refuses a Session without <c>mfa</c> only for a User who would be challenged. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<bool> ChallengesAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// "Verify" at "Enter your code" (<see cref="SignInTransaction.MfaPending"/>): <paramref name="code"/>, whitespace removed,
    /// checked against the held User's authenticator app for the current RFC 6238 step or one either side, never one at or below
    /// the factor's last used step. Right, in the caller's one command: the factor's last used step recorded (an operational
    /// write), the User's hold and the database Connection checked, the Session started on the User's own Connection with
    /// <c>amr</c> <c>["pwd","mfa"]</c>, rotating the live one <paramref name="presentedSession"/> names for the same User,
    /// <see cref="AuthenticationEvents.SignInSucceeded"/> written, and the transaction records <see cref="SignInSteps.Authenticated"/>
    /// with the Session in place of its held User. No credential changed, so nothing is revoked or sent and no Recovery Code is
    /// issued. Wrong or reused, <see cref="AuthenticationEvents.MfaFailed"/> is written and the transaction counts it
    /// (<c>mfa_failures</c>), its step unchanged; the <see cref="MfaChallenge.MaxFailures"/>th is
    /// <see cref="MfaChallengeStatus.Exhausted"/>, and from then on every code is, unchecked, with nothing written. Not six
    /// digits, nothing is written or counted. The transaction's row is locked first, so concurrent codes are checked one at a time.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at the challenge. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">The seed couldn't be decrypted. Nothing is kept.</exception>
    [StateChanging]
    Task<MfaChallengeResult> VerifyTotpAsync(
        CommandContext context,
        SignInTransaction transaction,
        Secret<string> code,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken);
}
