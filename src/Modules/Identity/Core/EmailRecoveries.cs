using System.Data.Common;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Identity.Core;

/// <summary>
/// A Passkey-only User's email recovery (Story 6.9b, FR-27) over <c>email_recovery</c> and the <c>one_time_token</c> purposes
/// <c>email_recovery_offer</c>, <c>email_recovery_cancel</c> and <c>email_recovery_enrol</c>, in the caller's Tenant context.
/// Every time is <paramref name="time"/>'s.
/// </summary>
internal sealed class EmailRecoveries(TimeProvider time) : IEmailRecoveries
{
    private const string OfferPurpose = "email_recovery_offer";
    private const string CancelPurpose = "email_recovery_cancel";
    private const string EnrolPurpose = "email_recovery_enrol";
    private const string PasskeyKind = "passkey";

    // Story 6.8b's Passkey-only definition, as one statement with no lock, so a Forgot password request never waits.
    private const string SelectEligibleUser =
        """
        SELECT u.id
        FROM "user" u
        WHERE u.tenant_id = @tenant_id AND lower(u.email) = lower(@email) AND u.deleted_at IS NULL AND u.blocked_at IS NULL
          AND NOT EXISTS (
            SELECT 1 FROM password_credential c WHERE c.tenant_id = u.tenant_id AND c.user_id = u.id AND c.status = 'active')
          AND EXISTS (
            SELECT 1 FROM webauthn_credential w WHERE w.tenant_id = u.tenant_id AND w.user_id = u.id AND w.kind = @passkey_kind)
        ORDER BY u.id
        LIMIT 1
        """;

    // The same, by ID, from only the columns gk_worker may read.
    private const string SelectEligible =
        """
        SELECT EXISTS (
          SELECT 1 FROM "user" u
          WHERE u.tenant_id = @tenant_id AND u.id = @user_id AND u.deleted_at IS NULL AND u.blocked_at IS NULL AND u.email IS NOT NULL
            AND NOT EXISTS (
              SELECT 1 FROM password_credential c WHERE c.tenant_id = u.tenant_id AND c.user_id = u.id AND c.status = 'active')
            AND EXISTS (
              SELECT 1 FROM webauthn_credential w WHERE w.tenant_id = u.tenant_id AND w.user_id = u.id AND w.kind = @passkey_kind))
        """;

    private const string DeleteUnusedOffers =
        """
        DELETE FROM one_time_token
        WHERE tenant_id = @tenant_id AND user_id = @user_id AND purpose = @purpose AND used_at IS NULL
        """;

    private const string InsertLink =
        """
        INSERT INTO one_time_token (tenant_id, id, user_id, purpose, token_hash, application_id, email_recovery_id, expires_at, created_at)
        VALUES (@tenant_id, @id, @user_id, @purpose, @token_hash, @application_id, @email_recovery_id, @expires_at, @now)
        """;

    // Found by the hash alone, whatever its state, with whether its User may recover by email now.
    private const string SelectLink =
        """
        SELECT t.id, t.user_id, t.application_id, t.email_recovery_id, t.expires_at, t.used_at,
               u.blocked_at IS NULL AND u.email IS NOT NULL
               AND NOT EXISTS (
                 SELECT 1 FROM password_credential c WHERE c.tenant_id = u.tenant_id AND c.user_id = u.id AND c.status = 'active')
               AND EXISTS (
                 SELECT 1 FROM webauthn_credential w WHERE w.tenant_id = u.tenant_id AND w.user_id = u.id AND w.kind = @passkey_kind)
        FROM one_time_token t
        JOIN "user" u ON u.tenant_id = t.tenant_id AND u.id = t.user_id
        WHERE t.tenant_id = @tenant_id AND t.token_hash = @token_hash AND t.purpose = @purpose AND u.deleted_at IS NULL
        """;

    // Locked with its User, as a reset link is; FOR NO KEY UPDATE, so a Block's or a Delete's update waits, but the ready job's
    // foreign key check on the User, which takes FOR KEY SHARE while it holds the recovery's row, doesn't. FOR NO KEY UPDATE
    // needs gk_hosted's UPDATE on some column of each table, which it holds (used_at, and email_verified_at).
    private const string LockLink = SelectLink + " FOR NO KEY UPDATE OF t, u";

    private const string UseLink =
        """
        UPDATE one_time_token SET used_at = @now
        WHERE tenant_id = @tenant_id AND id = @id AND used_at IS NULL AND expires_at > @now
        """;

    // With whether its User's email is still the address it started under, read from only the columns gk_worker may read. A
    // lock takes the recovery's row alone.
    private const string RecoveryColumns =
        """
        SELECT r.id, r.user_id, r.application_id, r.ready_at, r.ready_sent_at, r.cancelled_at, r.completed_at, r.ended_at,
               r.passkey_challenge_sha256, r.passkey_challenge_expires_at,
               EXISTS (
                 SELECT 1 FROM "user" u
                 WHERE u.tenant_id = r.tenant_id AND u.id = r.user_id AND u.email IS NOT NULL
                   AND sha256(convert_to(lower(u.email), 'UTF8')) = r.email_sha256)
        FROM email_recovery r
        """;

    private const string SelectRecovery = RecoveryColumns + "\nWHERE r.tenant_id = @tenant_id AND r.id = @id";

    private const string LockRecovery = SelectRecovery + "\nFOR UPDATE OF r";

    private const string LockLive =
        RecoveryColumns
        + "\nWHERE r.tenant_id = @tenant_id AND r.user_id = @user_id AND r.cancelled_at IS NULL AND r.completed_at IS NULL AND r.ended_at IS NULL"
        + "\nFOR UPDATE OF r";

    // At most one live recovery per User: a concurrent start that won inserts nothing here. Bound to the User's email as it is
    // now, by its SHA-256, lower-cased; a User with none inserts nothing.
    private const string InsertRecovery =
        """
        INSERT INTO email_recovery (tenant_id, id, user_id, application_id, created_at, ready_at, email_sha256)
        SELECT @tenant_id::uuid, @id::uuid, u.id, @application_id::uuid, @now::timestamptz, @ready_at::timestamptz,
               sha256(convert_to(lower(u.email), 'UTF8'))
        FROM "user" u
        WHERE u.tenant_id = @tenant_id::uuid AND u.id = @user_id::uuid AND u.email IS NOT NULL
        ON CONFLICT (tenant_id, user_id) WHERE ended_at IS NULL AND cancelled_at IS NULL AND completed_at IS NULL DO NOTHING
        """;

    // A cancelled or completed recovery takes its User's unused offer links with it, so an older offer can't start another.
    private const string DeleteRecoveryOffers =
        """
        DELETE FROM one_time_token
        WHERE tenant_id = @tenant_id AND purpose = @purpose AND used_at IS NULL
          AND user_id = (SELECT r.user_id FROM email_recovery r WHERE r.tenant_id = @tenant_id AND r.id = @id)
        """;

    private const string Cancel =
        """
        UPDATE email_recovery SET cancelled_at = @now, passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL
        WHERE tenant_id = @tenant_id AND id = @id AND cancelled_at IS NULL AND completed_at IS NULL AND ended_at IS NULL
        """;

    // Every unused link the recovery sent stops working: its enrol link, if it was sent, included.
    private const string UseRecoveryLinks =
        """
        UPDATE one_time_token SET used_at = @now
        WHERE tenant_id = @tenant_id AND email_recovery_id = @id AND used_at IS NULL
        """;

    private const string End =
        """
        UPDATE email_recovery SET ended_at = @now, ended_reason = @reason
        WHERE tenant_id = @tenant_id AND id = @id AND cancelled_at IS NULL AND completed_at IS NULL AND ended_at IS NULL
        """;

    // gk_worker updates only ready_sent_at, ended_at and ended_reason.
    private const string MarkReady =
        """
        UPDATE email_recovery SET ready_sent_at = @now
        WHERE tenant_id = @tenant_id AND id = @id AND ready_sent_at IS NULL
          AND cancelled_at IS NULL AND completed_at IS NULL AND ended_at IS NULL
        """;

    private const string SetChallenge =
        """
        UPDATE email_recovery SET passkey_challenge_sha256 = @challenge, passkey_challenge_expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND cancelled_at IS NULL AND completed_at IS NULL AND ended_at IS NULL
        """;

    private const string ClearChallenge =
        """
        UPDATE email_recovery SET passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL
        WHERE tenant_id = @tenant_id AND id = @id AND passkey_challenge_sha256 IS NOT NULL
        """;

    private const string Complete =
        """
        UPDATE email_recovery SET completed_at = @now, passkey_challenge_sha256 = NULL, passkey_challenge_expires_at = NULL
        WHERE tenant_id = @tenant_id AND id = @id AND ready_sent_at IS NOT NULL
          AND cancelled_at IS NULL AND completed_at IS NULL AND ended_at IS NULL
        """;

    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));

    public async Task<Guid?> FindEligibleUserAsync(CommandContext context, string email, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);

        // An address no account can have still runs the statement, so it costs what any other does.
        var address = string.IsNullOrWhiteSpace(email) || email.Length > SecurityLimits.MaxEmailLength ? string.Empty : email;
        await using var command = context.CreateCommand();
        command.CommandText = SelectEligibleUser;
        Add(command, "tenant_id", tenantId);
        Add(command, "email", address);
        Add(command, "passkey_kind", PasskeyKind);
        return await command.ExecuteScalarAsync(cancellationToken) is Guid userId ? userId : null;
    }

    public async Task<bool> IsEligibleAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = SelectEligible;
        Add(command, "tenant_id", tenantId);
        Add(command, "user_id", userId);
        Add(command, "passkey_kind", PasskeyKind);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    public async Task<Secret<string>> IssueOfferLinkAsync(
        CommandContext context, Guid userId, Guid? applicationId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);

        await using (var command = context.CreateCommand())
        {
            command.CommandText = DeleteUnusedOffers;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_id", userId);
            Add(command, "purpose", OfferPurpose);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        var now = _time.GetUtcNow();
        return await InsertLinkAsync(
            context, tenantId, userId, OfferPurpose, applicationId, recoveryId: null, now + SecurityLimits.PasswordResetLinkLifetime, now, cancellationToken);
    }

    public async Task<EmailRecoveryLink?> FindLinkAsync(
        CommandContext context, Secret<string> token, EmailRecoveryLinkPurpose purpose, bool lockRows, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(token);
        var tenantId = TenantOf(context);

        // A foreign or malformed value is never looked up.
        if (token.Use(value => VerificationLinks.OwnHash(tenantId, value)) is not { } hash)
        {
            return null;
        }

        await using var command = context.CreateCommand();
        command.CommandText = lockRows ? LockLink : SelectLink;
        Add(command, "tenant_id", tenantId);
        Add(command, "token_hash", hash);
        Add(command, "purpose", PurposeOf(purpose));
        Add(command, "passkey_kind", PasskeyKind);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new EmailRecoveryLink(
            reader.GetGuid(0),
            reader.GetGuid(1),
            reader.IsDBNull(2) ? null : reader.GetGuid(2),
            reader.IsDBNull(3) ? null : reader.GetGuid(3),
            reader.GetFieldValue<DateTimeOffset>(4),
            reader.IsDBNull(5) ? null : reader.GetFieldValue<DateTimeOffset>(5),
            reader.GetBoolean(6));
    }

    public async Task<bool> UseLinkAsync(CommandContext context, Guid tokenId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = UseLink;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", tokenId);
        Add(command, "now", _time.GetUtcNow());
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    public async Task<EmailRecovery?> FindAsync(CommandContext context, Guid recoveryId, bool lockRow, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = lockRow ? LockRecovery : SelectRecovery;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", recoveryId);
        return await ReadRecoveryAsync(command, cancellationToken);
    }

    public async Task<EmailRecovery?> LockLiveAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = LockLive;
        Add(command, "tenant_id", tenantId);
        Add(command, "user_id", userId);
        return await ReadRecoveryAsync(command, cancellationToken);
    }

    public async Task<StartedEmailRecovery?> StartAsync(
        CommandContext context, Guid userId, Guid? applicationId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);

        var now = _time.GetUtcNow();
        var readyAt = now + SecurityLimits.EmailRecoveryDelay;
        var recoveryId = Guid.CreateVersion7();
        await using (var command = context.CreateCommand())
        {
            command.CommandText = InsertRecovery;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", recoveryId);
            Add(command, "user_id", userId);
            Add(command, "application_id", applicationId);
            Add(command, "now", now);
            Add(command, "ready_at", readyAt);
            if (await command.ExecuteNonQueryAsync(cancellationToken) == 0)
            {
                return null;
            }
        }

        // Both links outlive any recovery that can still complete: a ready job later than ready_at plus the enrol link's
        // lifetime ends the recovery unsent, so it is marked ready by then at the latest, and its enrol link's window closes
        // by ready_at plus twice that lifetime. The recovery's own state decides what each does: the cancel link works while
        // it is live, and the enrol link only once it is ready, for the enrol link's lifetime from then.
        var storedUntil = readyAt + (2 * SecurityLimits.EmailRecoveryEnrolLinkLifetime);
        var cancelLink = await InsertLinkAsync(
            context, tenantId, userId, CancelPurpose, applicationId, recoveryId, storedUntil, now, cancellationToken);
        var enrolLink = await InsertLinkAsync(
            context, tenantId, userId, EnrolPurpose, applicationId, recoveryId, storedUntil, now, cancellationToken);
        return new StartedEmailRecovery(recoveryId, readyAt, cancelLink, enrolLink);
    }

    public async Task<bool> CancelAsync(CommandContext context, Guid recoveryId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        var now = _time.GetUtcNow();

        await using (var command = context.CreateCommand())
        {
            command.CommandText = Cancel;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", recoveryId);
            Add(command, "now", now);
            if (await command.ExecuteNonQueryAsync(cancellationToken) == 0)
            {
                return false;
            }
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = UseRecoveryLinks;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", recoveryId);
            Add(command, "now", now);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await DeleteOffersAsync(context, tenantId, recoveryId, cancellationToken);
        return true;
    }

    public async Task<bool> EndAsync(
        CommandContext context, Guid recoveryId, EmailRecoveryEndReason reason, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = End;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", recoveryId);
        Add(command, "now", _time.GetUtcNow());
        Add(command, "reason", reason switch
        {
            EmailRecoveryEndReason.Ineligible => "ineligible",
            EmailRecoveryEndReason.Expired => "expired",
            EmailRecoveryEndReason.Undelivered => "undelivered",
            EmailRecoveryEndReason.AddressChanged => "address_changed",
            _ => throw new ArgumentOutOfRangeException(nameof(reason)),
        });
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    public async Task<bool> MarkReadyAsync(CommandContext context, Guid recoveryId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = MarkReady;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", recoveryId);
        Add(command, "now", _time.GetUtcNow());
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    public async Task SetChallengeAsync(
        CommandContext context, Guid recoveryId, byte[] challengeSha256, DateTimeOffset expiresAt, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(challengeSha256);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = SetChallenge;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", recoveryId);
        Add(command, "challenge", challengeSha256);
        Add(command, "expires_at", expiresAt);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task ClearChallengeAsync(CommandContext context, Guid recoveryId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = ClearChallenge;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", recoveryId);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<bool> CompleteAsync(CommandContext context, Guid recoveryId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = Complete;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", recoveryId);
        Add(command, "now", _time.GetUtcNow());
        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return false;
        }

        await DeleteOffersAsync(context, tenantId, recoveryId, cancellationToken);
        return true;
    }

    private static async Task DeleteOffersAsync(CommandContext context, Guid tenantId, Guid recoveryId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = DeleteRecoveryOffers;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", recoveryId);
        Add(command, "purpose", OfferPurpose);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<Secret<string>> InsertLinkAsync(
        CommandContext context,
        Guid tenantId,
        Guid userId,
        string purpose,
        Guid? applicationId,
        Guid? recoveryId,
        DateTimeOffset expiresAt,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var (token, hash) = VerificationLinks.New(tenantId);
        await using var command = context.CreateCommand();
        command.CommandText = InsertLink;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", Guid.CreateVersion7());
        Add(command, "user_id", userId);
        Add(command, "purpose", purpose);
        Add(command, "token_hash", hash);
        Add(command, "application_id", applicationId);
        Add(command, "email_recovery_id", recoveryId);
        Add(command, "expires_at", expiresAt);
        Add(command, "now", now);
        await command.ExecuteNonQueryAsync(cancellationToken);
        return token;
    }

    private static async Task<EmailRecovery?> ReadRecoveryAsync(DbCommand command, CancellationToken cancellationToken)
    {
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new EmailRecovery(
            reader.GetGuid(0),
            reader.GetGuid(1),
            reader.IsDBNull(2) ? null : reader.GetGuid(2),
            reader.GetFieldValue<DateTimeOffset>(3),
            reader.IsDBNull(4) ? null : reader.GetFieldValue<DateTimeOffset>(4),
            reader.IsDBNull(5) ? null : reader.GetFieldValue<DateTimeOffset>(5),
            reader.IsDBNull(6) ? null : reader.GetFieldValue<DateTimeOffset>(6),
            reader.IsDBNull(7) ? null : reader.GetFieldValue<DateTimeOffset>(7),
            reader.IsDBNull(8) ? null : reader.GetFieldValue<byte[]>(8),
            reader.IsDBNull(9) ? null : reader.GetFieldValue<DateTimeOffset>(9),
            reader.GetBoolean(10));
    }

    private static string PurposeOf(EmailRecoveryLinkPurpose purpose) => purpose switch
    {
        EmailRecoveryLinkPurpose.Offer => OfferPurpose,
        EmailRecoveryLinkPurpose.Cancel => CancelPurpose,
        EmailRecoveryLinkPurpose.Enrol => EnrolPurpose,
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    private static Guid TenantOf(CommandContext context) =>
        context.TenantId ?? throw new InvalidOperationException("An email recovery is reached only in a Tenant context.");

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
