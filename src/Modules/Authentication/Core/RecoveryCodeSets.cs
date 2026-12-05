using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// A pending set of Recovery Codes as the sign-in transaction keeps it (Story 6.2, AD-24): the normalized codes, one per line,
/// as one Transit ciphertext under the Tenant's <c>totp</c> key with the Tenant's ID as associated data. The byte buffers that
/// hold the joined set are zeroed after use (the code strings themselves can't be), and every custody call is bounded by <see cref="SecurityLimits.KeyCustodyCallTimeout"/>: one that
/// doesn't answer in time is a <see cref="KeyCustodyFailure.Unavailable"/> failure.
/// </summary>
internal static partial class RecoveryCodeSets
{
    private const char Separator = '\n';

    /// <summary><paramref name="codes"/>, normalized, as the ciphertext the transaction stores.</summary>
    /// <exception cref="KeyCustodyException">Custody failed, didn't answer, or answered with a ciphertext the table would refuse.</exception>
    public static async Task<KeyCiphertext> EncryptAsync(IKeyCustody? custody, Guid tenantId, Secret<string[]> codes, CancellationToken cancellationToken)
    {
        var key = KeyName.ForTenant(TenantKeyClass.Totp, tenantId);
        if (custody is null)
        {
            throw new KeyCustodyException(key.Value, KeyOperation.Encrypt, KeyCustodyFailure.Unavailable);
        }

        var plaintext = codes.Use(static set => Encoding.ASCII.GetBytes(string.Join(Separator, set)));
        try
        {
            var ciphertext = await BoundedAsync(
                key,
                KeyOperation.Encrypt,
                token => custody.EncryptAsync(key, tenantId, new Secret<byte[]>(plaintext), token),
                cancellationToken);

            // The table's CHECK would abort the caller's whole transaction instead.
            return ciphertext.Value.Length <= SecurityLimits.MaxRecoveryCodesCiphertextLength && CiphertextPattern().IsMatch(ciphertext.Value)
                ? ciphertext
                : throw new KeyCustodyException(key.Value, KeyOperation.Encrypt, KeyCustodyFailure.Rejected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>The set <paramref name="ciphertext"/> holds, each code as it is shown (<c>XXXX-XXXX</c>), in order.</summary>
    /// <exception cref="KeyCustodyException">Custody failed or didn't answer, or the set isn't one this class wrote.</exception>
    public static async Task<Secret<string[]>> DecryptAsync(IKeyCustody? custody, Guid tenantId, KeyCiphertext ciphertext, CancellationToken cancellationToken)
    {
        var key = KeyName.ForTenant(TenantKeyClass.Totp, tenantId);
        if (custody is null)
        {
            throw new KeyCustodyException(key.Value, KeyOperation.Decrypt, KeyCustodyFailure.Unavailable);
        }

        var decrypted = await BoundedAsync(
            key,
            KeyOperation.Decrypt,
            token => custody.DecryptAsync(key, tenantId, ciphertext, token),
            cancellationToken);
        return decrypted.Use(plaintext =>
        {
            try
            {
                var codes = Encoding.ASCII.GetString(plaintext).Split(Separator);
                if (codes.Length != UserRecoveryCode.SetSize || codes.Any(code => UserRecoveryCode.Normalize(code) != code))
                {
                    throw new KeyCustodyException(key.Value, KeyOperation.Decrypt, KeyCustodyFailure.Rejected);
                }

                return new Secret<string[]>([.. codes.Select(UserRecoveryCode.Display)]);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        });
    }

    private static async Task<T> BoundedAsync<T>(KeyName key, KeyOperation operation, Func<CancellationToken, Task<T>> call, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(SecurityLimits.KeyCustodyCallTimeout);
        try
        {
            return await call(limit.Token).WaitAsync(limit.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // The bound, not the caller: custody didn't answer in time.
            throw new KeyCustodyException(key.Value, operation, KeyCustodyFailure.Unavailable);
        }
    }

    [GeneratedRegex("^vault:v[0-9]+:[A-Za-z0-9+/=]+$", RegexOptions.CultureInvariant)]
    private static partial Regex CiphertextPattern();
}
