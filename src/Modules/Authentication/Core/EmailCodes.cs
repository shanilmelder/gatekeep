using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// One-time email codes over <c>email_code</c> (Story 6.5a), in the caller's Tenant context. A code is stored only as its HMAC
/// under the Tenant's <c>hmac</c> key, its purpose and User bound into the input, so one keyed comparison checks it. Custody
/// comes first: every HMAC is computed before anything is written.
/// </summary>
internal sealed class EmailCodes(IAuditAppender audit, TimeProvider time, IKeyCustody? custody) : IEmailCodes
{
    private static ReadOnlySpan<byte> Label => "gatekeep-email-code\0"u8;

    private static readonly int CodeSpace = (int)Math.Pow(10, SecurityLimits.EmailCodeDigits);

    // The most attempts any of the User's unexpired codes for this purpose counted, across every transaction: a restarted
    // sign-in can't reset them, and once they are used up no code is issued until the exhausted one's life ends.
    private const string CarriedAttempts =
        """
        SELECT coalesce(max(attempts), 0) FROM email_code
        WHERE tenant_id = @tenant_id AND user_id = @user_id AND purpose = @purpose AND expires_at > @now
        """;

    // The User's unspent codes for this purpose, in any transaction, are spent by a new one.
    private const string SpendEarlier =
        """
        UPDATE email_code SET consumed_at = clock_timestamp()
        WHERE tenant_id = @tenant_id AND user_id = @user_id AND purpose = @purpose AND consumed_at IS NULL
        """;

    private const string Insert =
        """
        INSERT INTO email_code (tenant_id, id, user_id, purpose, transaction_id, code_hmac, key_version, created_at, expires_at, attempts)
        VALUES (@tenant_id, @id, @user_id, @purpose, @transaction_id, @hmac, @version, @created_at, @expires_at, @attempts)
        """;

    // The code that counts for this purpose and transaction: the one unspent code when there is one, else the spent one with the
    // most attempts (a new code may have spent it from another transaction), locked until the caller's transaction ends, so two checks of one code run one at a time.
    private const string SelectNewest =
        """
        SELECT id, user_id, code_hmac, expires_at, attempts, consumed_at
        FROM email_code
        WHERE tenant_id = @tenant_id AND transaction_id = @transaction_id AND purpose = @purpose
        ORDER BY (consumed_at IS NULL) DESC, attempts DESC, created_at DESC, id DESC
        LIMIT 1
        FOR UPDATE
        """;

    private const string Spend =
        "UPDATE email_code SET consumed_at = clock_timestamp() WHERE tenant_id = @tenant_id AND id = @id AND consumed_at IS NULL";

    // A wrong code counts one attempt; the last one spends the code with it.
    private const string CountAttempt =
        """
        UPDATE email_code
        SET attempts = attempts + 1, consumed_at = CASE WHEN attempts + 1 >= @max THEN clock_timestamp() ELSE consumed_at END
        WHERE tenant_id = @tenant_id AND id = @id AND consumed_at IS NULL
        RETURNING attempts
        """;

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));

    public async Task<Secret<string>?> IssueAsync(
        CommandContext context, EmailCodePurpose purpose, Guid userId, Guid transactionId, CancellationToken cancellationToken)
    {
        var tenantId = TenantOf(context);
        var stored = Stored(purpose);

        var attempts = await CarriedAsync(context, tenantId, stored, userId, cancellationToken);
        if (attempts >= SecurityLimits.EmailCodeAttempts)
        {
            // Used up: a code that could never verify is neither issued nor sent.
            return null;
        }

        // Uniform over 000000-999999: GetInt32 draws by rejection, with no modulo bias.
        var code = RandomNumberGenerator.GetInt32(CodeSpace).ToString(new string('0', SecurityLimits.EmailCodeDigits), CultureInfo.InvariantCulture);

        // Custody first: if the HMAC fails, nothing is written and the caller rolls back.
        var hmac = await HmacAsync(tenantId, stored, userId, code, cancellationToken);

        await using (var command = context.CreateCommand())
        {
            command.CommandText = SpendEarlier;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_id", userId);
            Add(command, "purpose", stored);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        var now = _time.GetUtcNow();
        await using (var command = context.CreateCommand())
        {
            command.CommandText = Insert;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", Guid.CreateVersion7());
            Add(command, "user_id", userId);
            Add(command, "purpose", stored);
            Add(command, "transaction_id", transactionId);
            Add(command, "hmac", hmac.Value);
            Add(command, "version", hmac.KeyVersion);
            Add(command, "created_at", now);
            Add(command, "expires_at", now + SecurityLimits.EmailCodeLifetime);
            Add(command, "attempts", attempts);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        return new Secret<string>(code);
    }

    public async Task<EmailCodeCheck> VerifyAsync(
        CommandContext context,
        EmailCodePurpose purpose,
        Guid userId,
        Guid transactionId,
        Secret<string> code,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(code);
        var tenantId = TenantOf(context);
        var stored = Stored(purpose);

        // Used up across the User's codes for this purpose, whichever transaction counted them.
        if (await CarriedAsync(context, tenantId, stored, userId, cancellationToken) >= SecurityLimits.EmailCodeAttempts)
        {
            return new EmailCodeCheck(EmailCodeStatus.Exhausted);
        }

        Guid id;
        Guid owner;
        byte[] expected;
        DateTimeOffset expiresAt;
        int attempts;
        bool spent;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectNewest;
            Add(command, "tenant_id", tenantId);
            Add(command, "transaction_id", transactionId);
            Add(command, "purpose", stored);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return new EmailCodeCheck(EmailCodeStatus.Expired);
            }

            id = reader.GetGuid(0);
            owner = reader.GetGuid(1);
            expected = reader.GetFieldValue<byte[]>(2);
            expiresAt = reader.GetFieldValue<DateTimeOffset>(3);
            attempts = reader.GetInt32(4);
            spent = !reader.IsDBNull(5);
        }

        if (attempts >= SecurityLimits.EmailCodeAttempts)
        {
            return new EmailCodeCheck(EmailCodeStatus.Exhausted);
        }

        if (spent || owner != userId || expiresAt <= _time.GetUtcNow())
        {
            return new EmailCodeCheck(EmailCodeStatus.Expired);
        }

        // Whitespace of any kind is a typing habit, not part of the code. Anything but six digits isn't a code: it is answered
        // as incorrect with nothing counted and no custody call.
        var typed = code.Use(static value => string.Concat(value.Where(c => !char.IsWhiteSpace(c))));
        if (typed.Length != SecurityLimits.EmailCodeDigits || !typed.All(char.IsAsciiDigit))
        {
            return new EmailCodeCheck(EmailCodeStatus.Incorrect, SecurityLimits.EmailCodeAttempts - attempts, Counted: false);
        }

        var presented = await HmacAsync(tenantId, stored, userId, typed, cancellationToken);
        var matched = CryptographicOperations.FixedTimeEquals(presented.Value, expected);

        if (matched)
        {
            await using var command = context.CreateCommand();
            command.CommandText = Spend;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", id);
            return await command.ExecuteNonQueryAsync(cancellationToken) == 1
                ? new EmailCodeCheck(EmailCodeStatus.Verified)
                : new EmailCodeCheck(EmailCodeStatus.Expired);
        }

        int counted;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = CountAttempt;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", id);
            Add(command, "max", SecurityLimits.EmailCodeAttempts);
            if (await command.ExecuteScalarAsync(cancellationToken) is not int after)
            {
                return new EmailCodeCheck(EmailCodeStatus.Expired);
            }

            counted = after;
        }

        if (counted < SecurityLimits.EmailCodeAttempts)
        {
            return new EmailCodeCheck(EmailCodeStatus.Incorrect, SecurityLimits.EmailCodeAttempts - counted);
        }

        // Only the attempt that spends the code is logged: no code, HMAC or count in it.
        await _audit.AppendAsync(
            context,
            new AuditEvent(AuthenticationEvents.EmailCodeFailed.Code, Actor.Anonymous, AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);
        return new EmailCodeCheck(EmailCodeStatus.Exhausted);
    }

    private async Task<int> CarriedAsync(CommandContext context, Guid tenantId, string purpose, Guid userId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = CarriedAttempts;
        Add(command, "tenant_id", tenantId);
        Add(command, "user_id", userId);
        Add(command, "purpose", purpose);
        Add(command, "now", _time.GetUtcNow());
        return await command.ExecuteScalarAsync(cancellationToken) is int carried ? carried : 0;
    }

    /// <summary>The stored spelling of <paramref name="purpose"/>, which the table's CHECK allows.</summary>
    internal static string Stored(EmailCodePurpose purpose) => purpose switch
    {
        EmailCodePurpose.Enrolment => "enrolment",
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    /// <summary>
    /// The stored form of a code: <c>HMAC(hmac-{tenant}, "gatekeep-email-code\0" || purpose || "\0" || user || "\0" || code)</c>,
    /// the User as its 16 bytes, bounded by <see cref="SecurityLimits.KeyCustodyCallTimeout"/>. The input buffer is zeroed after
    /// the call; the code string itself can't be.
    /// </summary>
    private async Task<KeyHmac> HmacAsync(Guid tenantId, string purpose, Guid userId, string code, CancellationToken cancellationToken)
    {
        var key = KeyName.ForTenant(TenantKeyClass.Hmac, tenantId);
        if (custody is null)
        {
            throw new KeyCustodyException(key.Value, KeyOperation.Hmac, KeyCustodyFailure.Unavailable);
        }

        var purposeBytes = Encoding.ASCII.GetBytes(purpose);
        var input = new byte[Label.Length + purposeBytes.Length + 1 + 16 + 1 + code.Length];
        try
        {
            var span = input.AsSpan();
            Label.CopyTo(span);
            var at = Label.Length;
            purposeBytes.CopyTo(span[at..]);
            at += purposeBytes.Length;
            span[at++] = 0;
            userId.TryWriteBytes(span.Slice(at, 16));
            at += 16;
            span[at++] = 0;
            Encoding.ASCII.GetBytes(code, span[at..]);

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
        return context.TenantId ?? throw new InvalidOperationException("Email codes are reached only in a Tenant context.");
    }

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
