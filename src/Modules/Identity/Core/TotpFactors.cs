using System.Data.Common;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Identity.Core;

/// <summary>
/// A User's authenticator app over <c>totp_factor</c> (Story 6.5b), in the caller's Tenant context. The seed is Transit
/// ciphertext under the Tenant's <c>totp</c> key with the Tenant's ID as associated data, as <c>RecoveryCodeSets</c> keeps a
/// pending set: the seed's plaintext byte buffers are zeroed after use, and every custody call is bounded by
/// <see cref="SecurityLimits.KeyCustodyCallTimeout"/>, one that doesn't answer in time being a
/// <see cref="KeyCustodyFailure.Unavailable"/> failure.
/// </summary>
internal sealed partial class TotpFactors(IAuditAppender audit, IKeyCustody? custody) : ITotpFactors
{
    // A User who already holds one inserts nothing, and never reaches the unique violation that would abort the caller's
    // transaction.
    private const string Insert =
        """
        INSERT INTO totp_factor (tenant_id, id, user_id, seed_ciphertext, key_version, created_at, last_used_step, last_used_at)
        VALUES (@tenant_id, @id, @user_id, @ciphertext, @key_version, clock_timestamp(), @used_step, clock_timestamp())
        ON CONFLICT (tenant_id, user_id) DO NOTHING
        """;

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));

    public async Task<KeyCiphertext> NewSeedAsync(CommandContext context, CancellationToken cancellationToken)
    {
        var tenantId = TenantOf(context);
        var key = KeyName.ForTenant(TenantKeyClass.Totp, tenantId);
        var available = custody ?? throw new KeyCustodyException(key.Value, KeyOperation.Encrypt, KeyCustodyFailure.Unavailable);

        var seed = RandomNumberGenerator.GetBytes(SecurityLimits.TotpSeedBytes);
        try
        {
            var ciphertext = await BoundedAsync(
                key,
                KeyOperation.Encrypt,
                token => available.EncryptAsync(key, tenantId, new Secret<byte[]>(seed), token),
                cancellationToken);

            // The tables' CHECKs would abort the caller's whole transaction instead.
            return VersionOf(ciphertext) is not null
                ? ciphertext
                : throw new KeyCustodyException(key.Value, KeyOperation.Encrypt, KeyCustodyFailure.Rejected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    public async Task<Secret<byte[]>> DecryptSeedAsync(CommandContext context, KeyCiphertext ciphertext, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        var tenantId = TenantOf(context);
        var key = KeyName.ForTenant(TenantKeyClass.Totp, tenantId);
        var available = custody ?? throw new KeyCustodyException(key.Value, KeyOperation.Decrypt, KeyCustodyFailure.Unavailable);

        var decrypted = await BoundedAsync(
            key,
            KeyOperation.Decrypt,
            token => available.DecryptAsync(key, tenantId, ciphertext, token),
            cancellationToken);
        var seed = decrypted.Use(static plaintext => plaintext.Length == SecurityLimits.TotpSeedBytes);
        if (!seed)
        {
            decrypted.Use(static plaintext =>
            {
                CryptographicOperations.ZeroMemory(plaintext);
                return 0;
            });
            throw new KeyCustodyException(key.Value, KeyOperation.Decrypt, KeyCustodyFailure.Rejected);
        }

        return decrypted;
    }

    public async Task<long?> VerifyAsync(
        CommandContext context, KeyCiphertext ciphertext, Secret<string> code, DateTimeOffset now, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(code);
        var seed = await DecryptSeedAsync(context, ciphertext, cancellationToken);
        return seed.Use(bytes =>
        {
            try
            {
                return code.Use(value => TotpCodes.Match(bytes, value, now, lastUsedStep: null));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        });
    }

    public async Task<TotpFactorAddStatus> AddAsync(
        CommandContext context, Guid userId, KeyCiphertext ciphertext, long usedStep, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentOutOfRangeException.ThrowIfNegative(usedStep);
        var tenantId = TenantOf(context);
        var version = VersionOf(ciphertext)
            ?? throw new ArgumentException("The seed isn't a ciphertext the table holds.", nameof(ciphertext));

        await using (var command = context.CreateCommand())
        {
            command.CommandText = Insert;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", Guid.CreateVersion7());
            Add(command, "user_id", userId);
            Add(command, "ciphertext", ciphertext.Value);
            Add(command, "key_version", version);
            Add(command, "used_step", usedStep);
            if (await command.ExecuteNonQueryAsync(cancellationToken) == 0)
            {
                return TotpFactorAddStatus.Duplicate;
            }
        }

        // No detail: never the seed, its ciphertext or a code.
        await _audit.AppendAsync(
            context,
            new AuditEvent(IdentityEvents.TotpFactorAdded.Code, Actor.User(userId), AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);
        return TotpFactorAddStatus.Added;
    }

    /// <summary>The key version a ciphertext the tables accept was made with, or null for one they would refuse.</summary>
    private static int? VersionOf(KeyCiphertext ciphertext)
    {
        if (ciphertext.Value.Length > SecurityLimits.MaxTotpSeedCiphertextLength
            || CiphertextPattern().Match(ciphertext.Value) is not { Success: true } match
            || !int.TryParse(match.Groups["version"].ValueSpan, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var version)
            || version < 1)
        {
            return null;
        }

        return version;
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

    private static Guid TenantOf(CommandContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.TenantId ?? throw new InvalidOperationException("A User's authenticator app is reached only in a Tenant context.");
    }

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }

    [GeneratedRegex("^vault:v(?<version>[0-9]{1,9}):[A-Za-z0-9+/=]+$", RegexOptions.CultureInvariant)]
    private static partial Regex CiphertextPattern();
}
