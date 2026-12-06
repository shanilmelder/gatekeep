using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>How a Passkey sign-in at Login ended (Story 6.3).</summary>
public enum PasskeySignInStatus
{
    /// <summary>
    /// A verified, user-verified assertion of a live User's Passkey: its counter advanced, a Session started with
    /// <c>amr: ["pop","user","mfa"]</c>, and the transaction records its authentication. No step follows.
    /// </summary>
    Authenticated,

    /// <summary>
    /// Refused, alike for every cause: no live or an expired challenge, an unknown credential, a refused ceremony, a counter
    /// that didn't advance, or a User gone. The challenge is consumed. <see cref="PasskeySignInResult.FailedUserId"/> names
    /// the User only when the refusal came after the credential's own signature verified.
    /// </summary>
    Failed,

    /// <summary>A verified assertion of a User an Admin blocked (Story 5.4): no Session and no step.</summary>
    Blocked,

    /// <summary>A verified assertion while no database Connection is enabled for the Application: no Session and no step.</summary>
    Unavailable,
}

/// <summary>
/// A Passkey sign-in's result (Story 6.3): its status, the transaction's step version and expiry after it, the Session when
/// authenticated, and the User a failure is attributed to, only after a verified signature.
/// </summary>
public sealed record PasskeySignInResult(
    PasskeySignInStatus Status,
    int StepVersion,
    DateTimeOffset ExpiresAt,
    StartedSession? Session = null,
    Guid? FailedUserId = null);

/// <summary>
/// Passkey sign-in at Hosted Login's Login step (Story 6.3, FR-21, AD-24): a discoverable, usernameless WebAuthn assertion,
/// with no account looked up before it. The Relying Party is always the caller's, from the resolved Tenant's stored record,
/// never a request header. A challenge is 32 random bytes, stored on the transaction only as its SHA-256, for 5 minutes; a new
/// one replaces it, and a finish consumes it whatever its result. Counting failures is the caller's, after this returns.
/// </summary>
public interface IPasskeySignIn
{
    /// <summary>
    /// The request options for a transaction at Login (no step passed): the Relying Party's RP ID, no credential listed and
    /// user verification required, alike for every caller, and a fresh challenge stored in the transaction in place of any
    /// earlier one.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at Login. Nothing is written.</exception>
    [StateChanging]
    Task<WebAuthnRequestOptions> BeginAsync(
        CommandContext context, SignInTransaction transaction, WebAuthnRelyingParty relyingParty, CancellationToken cancellationToken);

    /// <summary>
    /// Verifies <paramref name="assertion"/> against the transaction's stored challenge, which it clears first. The credential
    /// is found by its ID in the context's Tenant and locked with its live User, then verified with its stored key, counter, BE
    /// flag and the User's handle. On a verified assertion with user verification, in the caller's one command: the counter
    /// advanced by compare-and-set with its last use (audit-exempt), the User held for the Session, the database Connection
    /// required, a Session started with <c>amr: ["pop","user","mfa"]</c> rotating the live one
    /// <paramref name="presentedSession"/> names for the same User, <see cref="SignInSteps.Authenticated"/> recorded, and
    /// <c>authentication.passkey_signin.succeeded</c> written. A refusal after the credential's signature verified writes
    /// <c>authentication.passkey_signin.failed</c> targeting its User; any other writes nothing but the challenge's clearing.
    /// A null <paramref name="assertion"/> is a response the caller couldn't read: refused, its challenge consumed all the same.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant, or the transaction isn't at Login. Nothing is written.</exception>
    [StateChanging]
    Task<PasskeySignInResult> FinishAsync(
        CommandContext context,
        SignInTransaction transaction,
        WebAuthnRelyingParty relyingParty,
        WebAuthnAssertion? assertion,
        Secret<string>? presentedSession,
        CancellationToken cancellationToken);
}
