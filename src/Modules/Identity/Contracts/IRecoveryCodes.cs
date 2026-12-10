using System.Security.Cryptography;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Identity.Contracts;

/// <summary>
/// A User's Recovery Code's value (Story 6.2, FR-27): 8 characters from Crockford's base32 alphabet (<c>0–9</c> and
/// <c>A–Z</c> without <c>I L O U</c>), 40 bits, drawn from the CSPRNG and shown as <c>XXXX-XXXX</c>. Input is normalized
/// before any check: uppercase, hyphens and spaces removed, <c>O</c> read as <c>0</c> and <c>I</c> and <c>L</c> as <c>1</c>.
/// Story 6.8a reads typed codes through <see cref="Normalize"/>.
/// </summary>
public static class UserRecoveryCode
{
    public const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /// <summary>A code's length, normalized.</summary>
    public const int Length = 8;

    /// <summary>How many codes one issue holds (FR-27).</summary>
    public const int SetSize = 8;

    /// <summary>The longest input read at all: anything longer is refused unread.</summary>
    public const int MaxInputLength = 32;

    /// <summary>
    /// <see cref="SetSize"/> new codes, normalized, each drawn from the CSPRNG and all different from each other.
    /// </summary>
    public static string[] GenerateSet()
    {
        var codes = new List<string>(SetSize);
        while (codes.Count < SetSize)
        {
            var code = Generate();
            if (!codes.Contains(code, StringComparer.Ordinal))
            {
                codes.Add(code);
            }
        }

        return [.. codes];
    }

    /// <summary>One new code, normalized, drawn from the CSPRNG.</summary>
    public static string Generate() => RandomNumberGenerator.GetString(Alphabet, Length);

    /// <summary>
    /// <paramref name="input"/> normalized to its 8 alphabet characters, or null when it isn't one once normalized.
    /// </summary>
    public static string? Normalize(string? input)
    {
        if (input is null || input.Length > MaxInputLength)
        {
            return null;
        }

        var chars = new List<char>(Length);
        foreach (var c in input)
        {
            if (c is '-' or ' ')
            {
                continue;
            }

            var upper = char.ToUpperInvariant(c);
            var read = upper switch
            {
                'O' => '0',
                'I' or 'L' => '1',
                _ => upper,
            };
            if (Alphabet.IndexOf(read, StringComparison.Ordinal) < 0 || chars.Count == Length)
            {
                return null;
            }

            chars.Add(read);
        }

        return chars.Count == Length ? new string([.. chars]) : null;
    }

    /// <summary>A normalized code as it is shown: <c>XXXX-XXXX</c>.</summary>
    public static string Display(string normalized)
    {
        ArgumentNullException.ThrowIfNull(normalized);
        if (normalized.Length != Length)
        {
            throw new ArgumentException("A code is 8 characters.", nameof(normalized));
        }

        return string.Concat(normalized.AsSpan(0, 4), "-", normalized.AsSpan(4));
    }
}

/// <summary>
/// A User's Recovery Codes (Story 6.2, FR-27, AD-24). Identity owns <c>recovery_code</c>, which holds each code only as
/// <c>HMAC(hmac-{tenantId}, "gatekeep-recovery-code\0" + code)</c> with its key version, never the code or a ciphertext. A
/// code counts only once confirmed. Every call runs in the caller's Tenant context and transaction. A key custody failure
/// throws <see cref="KeyCustodyException"/>, a call custody didn't answer within <c>SecurityLimits.KeyCustodyCallTimeout</c>
/// included; the caller rolls back.
/// </summary>
public interface IRecoveryCodes
{
    /// <summary>
    /// Whether the User <paramref name="userId"/> holds a confirmed Recovery Code not yet used (Story 6.8a): the MFA challenge
    /// offers "Recovery code" only then, and an enrolment issues a new set only when not. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<bool> HoldsUnusedAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Uses one of the User <paramref name="userId"/>'s Recovery Codes at the MFA challenge (Story 6.8a), or (Story 6.8b) at Login
    /// for a Passkey-only User: <paramref name="code"/>
    /// is normalized (<see cref="UserRecoveryCode.Normalize"/>), its HMAC computed under the Tenant's <c>hmac</c> key as the issue
    /// stores it, and the one confirmed, unused code of this User with that HMAC marked used, with
    /// <see cref="IdentityEvents.RecoveryCodeUsed"/>, the User as Actor and target, with no detail. Whether a code was used:
    /// false for input that isn't a code (no HMAC is computed), a wrong code, one already used, unconfirmed, another User's or
    /// another Tenant's, alike, each writing nothing. The code is never logged, audited or returned. Story 6.8b: a
    /// <paramref name="userId"/> no User has, such as <see cref="Guid.Empty"/>, computes the same HMAC and runs the same update,
    /// which matches nothing, so a refusal for any account does the work a wrong code does and uses no code.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    /// <exception cref="KeyCustodyException">Key custody failed or didn't answer. The caller rolls back.</exception>
    [StateChanging]
    Task<bool> UseAsync(CommandContext context, Guid userId, Secret<string> code, CancellationToken cancellationToken);

    /// <summary>
    /// Issues a new set of <see cref="UserRecoveryCode.SetSize"/> codes to the User <paramref name="userId"/>, unconfirmed:
    /// every code's HMAC is computed first, then the User's unconfirmed codes are deleted and the new ones inserted. A code
    /// whose HMAC the Tenant already holds is drawn again. The codes stored, normalized and in order, for the caller to keep
    /// pending and show once; nothing else ever holds them.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    /// <exception cref="KeyCustodyException">Key custody failed or didn't answer. The caller rolls back.</exception>
    [StateChanging]
    Task<Secret<string[]>> IssueAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Retires every Recovery Code of the User <paramref name="userId"/> (Story 6.8b): after a recovery from Login, the codes
    /// left of the old set are deleted, used or not, confirmed or not, before a new set is issued, so none of them works again.
    /// No event: the new set's confirmation writes <see cref="IdentityEvents.RecoveryCodesIssued"/>. How many it deleted.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<int> RetireAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Confirms the User's unconfirmed codes, setting their <c>confirmed_at</c>, and, when any were, deletes the User's used codes
    /// of earlier sets (Story 6.8a: the new set replaces them) and writes <see cref="IdentityEvents.RecoveryCodesIssued"/>, the
    /// User as Actor and target, with no detail. How many it confirmed.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    [StateChanging]
    Task<int> ConfirmAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);
}
