using System.Buffers.Binary;
using System.Security.Cryptography;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Identity.Contracts;

/// <summary>
/// RFC 6238 TOTP, implemented here (Story 6.5b, FR-26): HMAC-SHA1 over the 8-byte big-endian time step, dynamic truncation
/// (RFC 4226 §5.3), 30-second steps from the Unix epoch and 6 digits. A check accepts the current step and one either side,
/// compares in constant time, and never accepts a step at or below the factor's last used one. No seed is ever logged.
/// </summary>
public static class TotpCodes
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// <summary>The time step <paramref name="at"/> falls in: whole <see cref="SecurityLimits.TotpStep"/>s since the Unix epoch.</summary>
    public static long StepAt(DateTimeOffset at) => at.ToUnixTimeSeconds() / (long)SecurityLimits.TotpStep.TotalSeconds;

    /// <summary>The code <paramref name="seed"/> gives at <paramref name="step"/>, <paramref name="digits"/> digits with leading zeros.</summary>
    /// <exception cref="ArgumentException">The seed is empty, or the step negative, or digits outside 6 to 8.</exception>
    public static string Compute(ReadOnlySpan<byte> seed, long step, int digits = SecurityLimits.TotpDigits)
    {
        if (seed.IsEmpty)
        {
            throw new ArgumentException("A TOTP seed has at least one byte.", nameof(seed));
        }

        ArgumentOutOfRangeException.ThrowIfNegative(step);
        ArgumentOutOfRangeException.ThrowIfLessThan(digits, 6);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(digits, 8);

        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);
        Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
        HMACSHA1.HashData(seed, counter, hash);

        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        CryptographicOperations.ZeroMemory(hash);

        var modulus = 1;
        for (var i = 0; i < digits; i++)
        {
            modulus *= 10;
        }

        return (binary % modulus).ToString(new string('0', digits), System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// The step <paramref name="code"/> matches for <paramref name="seed"/> at <paramref name="now"/>: the current step or one
    /// either side (<see cref="SecurityLimits.TotpWindowSteps"/>), never one at or below <paramref name="lastUsedStep"/>. Every
    /// step in the window is compared, in constant time, whatever matched. Null when none does, or the code isn't 6 digits.
    /// </summary>
    public static long? Match(ReadOnlySpan<byte> seed, string? code, DateTimeOffset now, long? lastUsedStep)
    {
        if (!IsShaped(code))
        {
            return null;
        }

        var current = StepAt(now);
        long? matched = null;
        Span<byte> expected = stackalloc byte[SecurityLimits.TotpDigits];
        Span<byte> given = stackalloc byte[SecurityLimits.TotpDigits];
        for (var i = 0; i < SecurityLimits.TotpDigits; i++)
        {
            given[i] = (byte)code![i];
        }

        for (var step = current - SecurityLimits.TotpWindowSteps; step <= current + SecurityLimits.TotpWindowSteps; step++)
        {
            if (step < 0)
            {
                continue;
            }

            var candidate = Compute(seed, step);
            for (var i = 0; i < SecurityLimits.TotpDigits; i++)
            {
                expected[i] = (byte)candidate[i];
            }

            var equal = CryptographicOperations.FixedTimeEquals(expected, given);
            var fresh = lastUsedStep is not { } last || step > last;
            if (equal && fresh && matched is null)
            {
                matched = step;
            }
        }

        return matched;
    }

    /// <summary>Whether <paramref name="code"/> is exactly <see cref="SecurityLimits.TotpDigits"/> ASCII digits.</summary>
    public static bool IsShaped(string? code) =>
        code is { Length: SecurityLimits.TotpDigits } && code.All(char.IsAsciiDigit);

    /// <summary>
    /// <paramref name="value"/> with every whitespace character removed, as a code input sends it (Story 6.5b): paste and grouping
    /// spaces don't count. The result may still not be a code.
    /// </summary>
    public static string Normalize(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return string.Concat(value.Where(c => !char.IsWhiteSpace(c)));
    }

    /// <summary>
    /// <paramref name="data"/> as RFC 4648 Base32: uppercase, unpadded, the form an authenticator app's setup key and an
    /// <c>otpauth</c> URI's <c>secret</c> take.
    /// </summary>
    public static string Base32(ReadOnlySpan<byte> data)
    {
        var chars = new char[(data.Length * 8 + 4) / 5];
        var index = 0;
        var buffer = 0;
        var bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                chars[index++] = Base32Alphabet[(buffer >> (bits - 5)) & 0x1F];
                bits -= 5;
            }
        }

        if (bits > 0)
        {
            chars[index++] = Base32Alphabet[(buffer << (5 - bits)) & 0x1F];
        }

        var text = new string(chars, 0, index);
        Array.Clear(chars);
        return text;
    }
}

/// <summary>How storing a confirmed authenticator app ended (Story 6.5b).</summary>
public enum TotpFactorAddStatus
{
    /// <summary>Stored, with <see cref="IdentityEvents.TotpFactorAdded"/>.</summary>
    Added,

    /// <summary>The User already holds an authenticator app: nothing was written.</summary>
    Duplicate,
}

/// <summary>
/// A User's authenticator app (Story 6.5b, FR-26, AD-24). Identity owns <c>totp_factor</c>, at most one per User. Its 160-bit
/// seed is held only as Transit ciphertext under the Tenant's <c>totp</c> key with the Tenant's ID as associated data, and is
/// decrypted only at the moment of use. Every custody call is bounded by <see cref="SecurityLimits.KeyCustodyCallTimeout"/>, and
/// every plaintext seed byte buffer is zeroed after use. The setup key a reveal derives from it is an immutable string, which
/// can't be zeroed: it lives only for the reveal's response.
/// </summary>
public interface ITotpFactors
{
    /// <summary>
    /// A new seed for the context's Tenant: <see cref="SecurityLimits.TotpSeedBytes"/> random bytes, returned only encrypted under
    /// the Tenant's <c>totp</c> key. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer, or answered with a ciphertext the tables would refuse.</exception>
    Task<KeyCiphertext> NewSeedAsync(CommandContext context, CancellationToken cancellationToken);

    /// <summary>
    /// The seed <paramref name="ciphertext"/> holds, decrypted now, for the moment of use only: the caller zeroes it. It writes
    /// nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer, or the ciphertext isn't a seed (another Tenant's included).</exception>
    Task<Secret<byte[]>> DecryptSeedAsync(CommandContext context, KeyCiphertext ciphertext, CancellationToken cancellationToken);

    /// <summary>
    /// The time step <paramref name="code"/> matches for the seed <paramref name="ciphertext"/> holds at <paramref name="now"/>, by
    /// <see cref="TotpCodes.Match"/> with no step used yet, or null. The seed is decrypted only for the check. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer, or the ciphertext isn't a seed.</exception>
    Task<long?> VerifyAsync(CommandContext context, KeyCiphertext ciphertext, Secret<string> code, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>
    /// Stores the confirmed seed <paramref name="ciphertext"/> as the User <paramref name="userId"/>'s authenticator app, its last
    /// used step <paramref name="usedStep"/>, the step the confirming code matched, and writes
    /// <see cref="IdentityEvents.TotpFactorAdded"/>, the User as Actor and target, with no detail. A User who already holds one is
    /// <see cref="TotpFactorAddStatus.Duplicate"/>, writing nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<TotpFactorAddStatus> AddAsync(CommandContext context, Guid userId, KeyCiphertext ciphertext, long usedStep, CancellationToken cancellationToken);

    /// <summary>
    /// Whether the User <paramref name="userId"/> holds an authenticator app (Story 6.7a), whatever the Tenant allows. It reads no
    /// seed and writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<bool> HoldsAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Story 6.7a's challenge: <paramref name="code"/> checked against the User <paramref name="userId"/>'s stored authenticator app
    /// at <paramref name="now"/>, by <see cref="TotpCodes.Match"/> with the factor's last used step, so a code at or below it is
    /// refused as a wrong one is. The factor's row is locked until the caller's transaction ends, and its seed decrypted only for
    /// the check, its buffer zeroed. A match is recorded by a compare-and-set of the last used step and when it was used, an
    /// operational write with no audit event; a lost race is a miss. The matched step, or null for no factor, a wrong code or a
    /// code already used.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer, or the stored ciphertext isn't a seed. Nothing is written.</exception>
    [StateChanging]
    Task<long?> UseAsync(CommandContext context, Guid userId, Secret<string> code, DateTimeOffset now, CancellationToken cancellationToken);
}
