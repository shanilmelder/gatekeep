using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>What a one-time email code is for (Story 6.5a). Each purpose's codes are apart: one never answers another's.</summary>
public enum EmailCodePurpose
{
    /// <summary>The email check before a first-Factor enrolment at sign-in (Story 6.5a): a stolen password alone stops there.</summary>
    Enrolment,
}

/// <summary>How checking a one-time email code ended (Story 6.5a).</summary>
public enum EmailCodeStatus
{
    /// <summary>The code was right, unexpired and unspent: it is spent now, and works no more.</summary>
    Verified,

    /// <summary>The code was wrong: its attempt was counted, and <see cref="EmailCodeCheck.AttemptsLeft"/> remain.</summary>
    Incorrect,

    /// <summary>No unspent code stands, or it ran past its 10 minutes: a new one must be asked for. Nothing was counted.</summary>
    Expired,

    /// <summary>
    /// The fifth wrong attempt spent the code, or the User's codes for this purpose are already used up: until the exhausted
    /// code's 10 minutes end, no new one is issued and none works, whichever sign-in transaction asks.
    /// </summary>
    Exhausted,
}

/// <summary>
/// A checked email code's result: its status and, for <see cref="EmailCodeStatus.Incorrect"/>, the attempts left (1 to 5).
/// <see cref="Counted"/> is false for input that isn't six digits once whitespace is removed: no attempt was spent, and the
/// caller counts no limit either.
/// </summary>
public sealed record EmailCodeCheck(EmailCodeStatus Status, int AttemptsLeft = 0, bool Counted = true);

/// <summary>
/// One-time email codes (Story 6.5a, AD-24), Authentication's <c>email_code</c>, each call in the caller's Tenant context and
/// command. A code is 6 digits drawn uniformly from a CSPRNG, stored only as its HMAC under the Tenant's Transit <c>hmac</c>
/// key, domain-separated by <c>gatekeep-email-code\0</c> with its purpose and User bound in, so one never answers another
/// purpose's or User's check. It is for one purpose, User and sign-in transaction, lives 10 minutes and takes 5 attempts
/// (<see cref="Gatekeep.Kernel.Limits.SecurityLimits"/>), counted per User and purpose across transactions, so restarting a
/// sign-in never resets them. The caller sends the code by the email job's Transit-encrypted
/// credential and nowhere else: it never reaches a log, an event, a table or a response. Story 14.6 reuses this primitive with a
/// purpose of its own.
/// </summary>
public interface IEmailCodes
{
    /// <summary>
    /// Issues a new code for <paramref name="purpose"/>, <paramref name="userId"/> and <paramref name="transactionId"/>, for the
    /// caller's email job only. Any unspent code of the User for the same purpose, in any transaction, is spent first, and the
    /// new one keeps the most attempts any of the User's unexpired codes for the purpose counted, so neither asking again nor
    /// restarting the sign-in resets them. Null, writing nothing, when those attempts are used up: the User waits out the
    /// exhausted code's 10 minutes. Custody comes first: an HMAC failure throws and nothing is written.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer in time. Nothing is written.</exception>
    [StateChanging]
    Task<Secret<string>?> IssueAsync(
        CommandContext context, EmailCodePurpose purpose, Guid userId, Guid transactionId, CancellationToken cancellationToken);

    /// <summary>
    /// Checks <paramref name="code"/>, all whitespace removed, against the newest code for <paramref name="purpose"/> and
    /// <paramref name="transactionId"/>, whose row it locks, comparing HMACs in constant time. Right, it is spent
    /// (<see cref="EmailCodeStatus.Verified"/>). Wrong, its attempt is counted (<see cref="EmailCodeStatus.Incorrect"/>), and the
    /// fifth spends it (<see cref="EmailCodeStatus.Exhausted"/>) with <see cref="AuthenticationEvents.EmailCodeFailed"/>,
    /// anonymous, targeting the User. A code past its expiry, spent, or for another User, is <see cref="EmailCodeStatus.Expired"/>
    /// (or <see cref="EmailCodeStatus.Exhausted"/> once the User's attempts for the purpose are used up), counting nothing. Input
    /// that isn't six digits is <see cref="EmailCodeStatus.Incorrect"/> with the attempts left unchanged and
    /// <see cref="EmailCodeCheck.Counted"/> false. The caller commits whatever the status, so the count is kept.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer in time. Nothing is written.</exception>
    [StateChanging]
    Task<EmailCodeCheck> VerifyAsync(
        CommandContext context,
        EmailCodePurpose purpose,
        Guid userId,
        Guid transactionId,
        Secret<string> code,
        CancellationToken cancellationToken);
}
