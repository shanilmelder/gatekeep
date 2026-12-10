using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Identity.Core;

/// <summary>
/// A User's Recovery Codes over <c>recovery_code</c> (Story 6.2), in the caller's Tenant context. A code is stored only as its
/// HMAC under the Tenant's <c>hmac</c> key, with domain separation, so the code alone finds its row with one keyed lookup
/// (Story 6.8). Custody comes first: every HMAC of an issue is computed before anything is written.
/// </summary>
internal sealed class RecoveryCodes(IAuditAppender audit, IKeyCustody? custody) : IRecoveryCodes
{
    /// <summary>How many times one code is drawn again after its HMAC was already the Tenant's, before the issue gives up.</summary>
    private const int MaxRedraws = 16;

    private static ReadOnlySpan<byte> Label => "gatekeep-recovery-code\0"u8;

    private const string SelectUnused =
        "SELECT EXISTS (SELECT 1 FROM recovery_code WHERE tenant_id = @tenant_id AND user_id = @user_id AND confirmed_at IS NOT NULL AND used_at IS NULL)";

    // Story 6.8a: one keyed lookup, only this User's confirmed, unused code; a second use of it matches nothing.
    private const string Use =
        """
        UPDATE recovery_code SET used_at = clock_timestamp()
        WHERE tenant_id = @tenant_id AND user_id = @user_id AND code_hmac = @hmac AND confirmed_at IS NOT NULL AND used_at IS NULL
        RETURNING id
        """;

    private const string DeleteUnconfirmed =
        "DELETE FROM recovery_code WHERE tenant_id = @tenant_id AND user_id = @user_id AND confirmed_at IS NULL";

    // An HMAC the Tenant already holds inserts nothing, and never reaches the unique violation that would abort the caller's
    // transaction: the code is drawn again.
    private const string Insert =
        """
        INSERT INTO recovery_code (tenant_id, id, user_id, code_hmac, hmac_key_version, created_at)
        VALUES (@tenant_id, @id, @user_id, @hmac, @version, clock_timestamp())
        ON CONFLICT (tenant_id, code_hmac) DO NOTHING
        """;

    private const string Confirm =
        """
        UPDATE recovery_code SET confirmed_at = clock_timestamp()
        WHERE tenant_id = @tenant_id AND user_id = @user_id AND confirmed_at IS NULL AND used_at IS NULL
        """;

    // Story 6.8a: a confirmed new set replaces the User's used codes of earlier sets; an unused code is never deleted here.
    private const string DeleteUsed =
        "DELETE FROM recovery_code WHERE tenant_id = @tenant_id AND user_id = @user_id AND used_at IS NOT NULL";

    // Story 6.8b: a recovery from Login retires every code the User has left before a new set is issued.
    private const string DeleteAll =
        "DELETE FROM recovery_code WHERE tenant_id = @tenant_id AND user_id = @user_id";

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));

    public async Task<int> RetireAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = DeleteAll;
        Add(command, "tenant_id", tenantId);
        Add(command, "user_id", userId);
        return await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<bool> HoldsUnusedAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = SelectUnused;
        Add(command, "tenant_id", tenantId);
        Add(command, "user_id", userId);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    public async Task<bool> UseAsync(CommandContext context, Guid userId, Secret<string> code, CancellationToken cancellationToken)
    {
        var tenantId = TenantOf(context);
        ArgumentNullException.ThrowIfNull(code);

        // Input that isn't a code once normalized is refused unread: no HMAC is computed for it.
        if (code.Use(UserRecoveryCode.Normalize) is not { } normalized)
        {
            return false;
        }

        // The issue stores each code's HMAC under the key's version current then; one keyed lookup finds it.
        var hmac = await HmacAsync(KeyName.ForTenant(TenantKeyClass.Hmac, tenantId), normalized, cancellationToken);

        await using (var command = context.CreateCommand())
        {
            command.CommandText = Use;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_id", userId);
            Add(command, "hmac", hmac.Value);

            // Wrong, used, unconfirmed, another User's or another Tenant's: the same refusal, and nothing written. The HMAC is
            // unique per Tenant, so no more than one row matches.
            if (await command.ExecuteScalarAsync(cancellationToken) is not Guid)
            {
                return false;
            }
        }

        // No detail: never the code, its HMAC or which code of the set it was.
        await _audit.AppendAsync(
            context,
            new AuditEvent(IdentityEvents.RecoveryCodeUsed.Code, Actor.User(userId), AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);
        return true;
    }

    public async Task<Secret<string[]>> IssueAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        var tenantId = TenantOf(context);
        var key = KeyName.ForTenant(TenantKeyClass.Hmac, tenantId);

        // Custody first: if any HMAC fails, nothing is written and the caller rolls back.
        var codes = UserRecoveryCode.GenerateSet();
        var hmacs = new KeyHmac[codes.Length];
        for (var i = 0; i < codes.Length; i++)
        {
            hmacs[i] = await HmacAsync(key, codes[i], cancellationToken);
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = DeleteUnconfirmed;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_id", userId);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        for (var i = 0; i < codes.Length; i++)
        {
            var redraws = 0;
            while (!await InsertAsync(context, tenantId, userId, hmacs[i], cancellationToken))
            {
                // 40 bits per code: another of the Tenant's codes may share this one's HMAC. Draw it again, never a code already in the set.
                if (++redraws > MaxRedraws)
                {
                    throw new InvalidOperationException("No Recovery Code the Tenant doesn't already hold could be drawn.");
                }

                string redrawn;
                do
                {
                    redrawn = UserRecoveryCode.Generate();
                }
                while (codes.Contains(redrawn, StringComparer.Ordinal));

                codes[i] = redrawn;
                hmacs[i] = await HmacAsync(key, redrawn, cancellationToken);
            }
        }

        return new Secret<string[]>(codes);
    }

    public async Task<int> ConfirmAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        var tenantId = TenantOf(context);

        int confirmed;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = Confirm;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_id", userId);
            confirmed = await command.ExecuteNonQueryAsync(cancellationToken);
        }

        if (confirmed > 0)
        {
            await using (var command = context.CreateCommand())
            {
                command.CommandText = DeleteUsed;
                Add(command, "tenant_id", tenantId);
                Add(command, "user_id", userId);
                await command.ExecuteNonQueryAsync(cancellationToken);
            }

            // No detail: never a code, an HMAC or a ciphertext.
            await _audit.AppendAsync(
                context,
                new AuditEvent(IdentityEvents.RecoveryCodesIssued.Code, Actor.User(userId), AuditTargetKind.User, userId),
                detail: null,
                cancellationToken);
        }

        return confirmed;
    }

    private static async Task<bool> InsertAsync(CommandContext context, Guid tenantId, Guid userId, KeyHmac hmac, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Insert;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", Guid.CreateVersion7());
        Add(command, "user_id", userId);
        Add(command, "hmac", hmac.Value);
        Add(command, "version", hmac.KeyVersion);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    /// <summary>
    /// The stored form of a normalized code: its HMAC under the Tenant's hmac key, with domain separation, bounded by
    /// <see cref="SecurityLimits.KeyCustodyCallTimeout"/>. The input byte buffer is zeroed after the call; the code string itself can't be.
    /// </summary>
    private async Task<KeyHmac> HmacAsync(KeyName key, string normalized, CancellationToken cancellationToken)
    {
        if (custody is null)
        {
            throw new KeyCustodyException(key.Value, KeyOperation.Hmac, KeyCustodyFailure.Unavailable);
        }

        var input = new byte[Label.Length + Encoding.ASCII.GetByteCount(normalized)];
        try
        {
            Label.CopyTo(input);
            Encoding.ASCII.GetBytes(normalized, input.AsSpan(Label.Length));
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(SecurityLimits.KeyCustodyCallTimeout);
            try
            {
                return await custody.HmacAsync(key, new Secret<byte[]>(input), limit.Token).WaitAsync(limit.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // The bound, not the caller: custody didn't answer in time.
                throw new KeyCustodyException(key.Value, KeyOperation.Hmac, KeyCustodyFailure.Unavailable);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private static Guid TenantOf(CommandContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.TenantId ?? throw new InvalidOperationException("A User's Recovery Codes are reached only in a Tenant context.");
    }

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
