using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>
/// An account setup link's page as Hosted Login shows it (Story 5.3): whether the value is an account setup link at all
/// (<see cref="Found"/>; otherwise the page treats it as a verification link), whether it can be used now (never while the
/// Tenant's database Connection isn't enabled), the password policy the strength meter checks in the browser, the database
/// Connection's or the defaults, and for a usable link its User's email, shown on the page.
/// </summary>
public sealed record AccountSetupLinkState(bool Found, bool Usable, int MinLength, string Strength, string? Email = null);

/// <summary>How "Set password" ended (Story 5.3).</summary>
public enum AccountSetupStatus
{
    /// <summary>
    /// The link is malformed, another Tenant's, unknown, expired or used, its User is verified or holds a password already,
    /// or the database Connection isn't enabled: nothing written.
    /// </summary>
    Unusable,

    /// <summary>The confirmation isn't the new password: nothing written.</summary>
    Mismatch,

    /// <summary>The new password failed the policy: <see cref="AccountSetupResult.FailedRules"/> names each rule. Nothing written.</summary>
    RuleFailed,

    /// <summary>No hashing slot came free in time: nothing written.</summary>
    Unavailable,

    /// <summary>The password was set and the email verified. No Session started.</summary>
    Set,
}

/// <summary>"Set password"'s result (Story 5.3): its status and any failed rules.</summary>
public sealed record AccountSetupResult(AccountSetupStatus Status, IReadOnlyList<string> FailedRules);

/// <summary>
/// An Admin-created User's first password, set through Hosted Login from the account setup link an Admin's Send verification
/// emailed (Story 5.3, FR-31). Each call is one command in the caller's Tenant context and transaction. Setting the password
/// never starts a Session, revokes nothing and sends no email.
/// </summary>
public interface IAccountSetup
{
    /// <summary>
    /// The link <paramref name="token"/>'s page (Story 5.3), read with no lock: whether it is an account setup link, whether
    /// it can be used now, the Tenant's database Connection policy and the User's email. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<AccountSetupLinkState> OpenLinkAsync(CommandContext context, Secret<string> token, CancellationToken cancellationToken);

    /// <summary>
    /// "Set password" with the link <paramref name="token"/> (Story 5.3), in this order: an unusable link, or a database
    /// Connection not enabled, is <see cref="AccountSetupStatus.Unusable"/>; a <paramref name="confirm"/> other than
    /// <paramref name="password"/> <see cref="AccountSetupStatus.Mismatch"/>; then, in one slot of the hashing budget
    /// (<see cref="AccountSetupStatus.Unavailable"/> with none), the database Connection's rules, with the User's email for
    /// the personal-data rule and no history, <see cref="AccountSetupStatus.RuleFailed"/>, and the new hash. All of those
    /// read the link with no lock and write nothing. Then the link is locked and checked again, and in one command Identity
    /// adds the User's active password under the database Connection, keeps it in the history, verifies the email, uses the
    /// link and deletes the User's other links and pending credentials. No Session starts.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is kept.</exception>
    [StateChanging]
    Task<AccountSetupResult> CompleteAsync(
        CommandContext context,
        Secret<string> token,
        Secret<string> password,
        Secret<string> confirm,
        CancellationToken cancellationToken);
}
