using System.Data.Common;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Identity.Core;

/// <summary>
/// A User's WebAuthn credentials over <c>webauthn_credential</c> (Story 6.1), in the caller's Tenant context. It reads a
/// live User's handle, email and credential IDs, and inserts a verified Passkey with its event, never anything secret. From
/// Story 6.3 it locks a Passkey and its User for a sign-in's assertion, and advances its counter, audit-exempt. From Story 6.6
/// it inserts a security key the same way, with its own kind and event; only a Passkey ever signs in on its own. From Story 6.7b
/// it reads the methods a User holds, lists a User's credentials of one kind, and locks one of them for a second factor's
/// assertion, only as that User's own and of that kind.
/// </summary>
internal sealed class Passkeys(IAuditAppender audit) : IPasskeys
{
    /// <summary>The kind a Passkey is stored as; a security key (Story 6.6) is the other.</summary>
    private const string PasskeyKind = "passkey";

    /// <summary>The kind a security key is stored as (Story 6.6): a second factor, never a first.</summary>
    private const string SecurityKeyKind = "security_key";

    // webauthn_credential's CHECKs, refused here before they're reached.
    private const int MaxCredentialIdBytes = 1023;

    private const int MaxPublicKeyBytes = 2048;

    private static readonly HashSet<string> KnownTransports =
        new(StringComparer.Ordinal) { "usb", "nfc", "ble", "smart-card", "hybrid", "internal" };

    // A live User only: a deleted one is unknown everywhere.
    private const string SelectUser =
        """
        SELECT webauthn_handle, email FROM "user"
        WHERE tenant_id = @tenant_id AND id = @id AND deleted_at IS NULL
        """;

    private const string SelectCredentials =
        """
        SELECT credential_id, transports FROM webauthn_credential
        WHERE tenant_id = @tenant_id AND user_id = @id
        ORDER BY created_at, id
        """;

    private const string InsertCredential =
        """
        INSERT INTO webauthn_credential
          (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, transports, backup_eligible, backed_up)
        VALUES
          (@tenant_id, @id, @user_id, @kind, @credential, @public_key, @sign_count, @aaguid, @transports, @backup_eligible, @backed_up)
        ON CONFLICT (tenant_id, credential_id) DO NOTHING
        """;

    // Story 6.3: a sign-in's lookup, then the locks in the order a User's removal would take them: the User's row first.
    private const string FindOwner =
        """
        SELECT user_id FROM webauthn_credential
        WHERE tenant_id = @tenant_id AND credential_id = @credential AND kind = @kind
        """;

    // FOR UPDATE needs gk_hosted's UPDATE on some column of "user", which it holds (email_verified_at and the terms columns).
    private const string LockUser =
        """
        SELECT webauthn_handle FROM "user"
        WHERE tenant_id = @tenant_id AND id = @id AND deleted_at IS NULL
        FOR UPDATE
        """;

    private const string LockCredential =
        """
        SELECT id, public_key, sign_count, backup_eligible FROM webauthn_credential
        WHERE tenant_id = @tenant_id AND credential_id = @credential AND user_id = @id AND kind = @kind
        FOR UPDATE
        """;

    // A compare-and-set on the counter that was verified; the row lock makes a miss defence in depth only.
    private const string AdvanceCounter =
        """
        UPDATE webauthn_credential
        SET sign_count = @new, last_used_at = clock_timestamp()
        WHERE tenant_id = @tenant_id AND id = @id AND sign_count = @stored
        """;

    // Story 6.5a: a Passkey always counts. Story 6.6: a security key and (Story 6.5b) an authenticator app count only while the
    // Tenant allows them, so the Users of a disallowed Factor enrol a replacement.
    private const string SelectHoldsMethod =
        """
        SELECT EXISTS (
            SELECT 1 FROM webauthn_credential
            WHERE tenant_id = @tenant_id AND user_id = @id
              AND (kind = @passkey_kind OR (@security_key_allowed AND kind = @security_key_kind)))
          OR (@totp_allowed AND EXISTS (SELECT 1 FROM totp_factor WHERE tenant_id = @tenant_id AND user_id = @id))
        """;

    // Story 6.7b: the methods a second-factor challenge may ask for, counted as SelectHoldsMethod counts them.
    private const string SelectHeldMethods =
        """
        SELECT
          EXISTS (SELECT 1 FROM webauthn_credential WHERE tenant_id = @tenant_id AND user_id = @id AND kind = @passkey_kind),
          @security_key_allowed AND EXISTS (
            SELECT 1 FROM webauthn_credential WHERE tenant_id = @tenant_id AND user_id = @id AND kind = @security_key_kind),
          @totp_allowed AND EXISTS (SELECT 1 FROM totp_factor WHERE tenant_id = @tenant_id AND user_id = @id)
        """;

    // Story 6.7b: a live User's credentials of one kind, the only ones a second factor's assertion lists.
    private const string SelectCredentialsOfKind =
        """
        SELECT c.credential_id, c.transports FROM webauthn_credential c
        JOIN "user" u ON u.tenant_id = c.tenant_id AND u.id = c.user_id AND u.deleted_at IS NULL
        WHERE c.tenant_id = @tenant_id AND c.user_id = @id AND c.kind = @kind
        ORDER BY c.created_at, c.id
        """;

    // Story 6.8b: the live User with an address, whatever their credentials, held FOR SHARE until the transaction ends as a
    // sign-in holds its User, so a Block's or a Delete's update waits for it, or it waits for theirs and reads the result. The
    // same statement says whether that User may use a Recovery Code from Login: not blocked, no active password, and at least
    // one Passkey. Any live account waits alike; only an address no live User has takes no lock. FOR SHARE needs gk_hosted's
    // UPDATE on some column of "user", which it holds (email_verified_at and the terms columns).
    private const string HoldPasskeyOnly =
        """
        SELECT u.id,
          u.blocked_at IS NULL
          AND NOT EXISTS (
            SELECT 1 FROM password_credential c WHERE c.tenant_id = u.tenant_id AND c.user_id = u.id AND c.status = 'active')
          AND EXISTS (
            SELECT 1 FROM webauthn_credential w WHERE w.tenant_id = u.tenant_id AND w.user_id = u.id AND w.kind = @passkey_kind)
        FROM "user" u
        WHERE u.tenant_id = @tenant_id AND lower(u.email) = lower(@email) AND u.deleted_at IS NULL
        ORDER BY u.id
        FOR SHARE OF u
        """;

    // Story 6.8b: every WebAuthn credential of the User but the one kept, so a lost device no longer signs in.
    private const string DeleteOthers =
        """
        DELETE FROM webauthn_credential
        WHERE tenant_id = @tenant_id AND user_id = @user_id AND credential_id <> @kept
        RETURNING kind
        """;

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));

    public async Task<Guid?> HoldPasskeyOnlyUserAsync(CommandContext context, string email, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);

        // An address no account can have still runs the statement, so it costs what any other does.
        var address = string.IsNullOrWhiteSpace(email) || email.Length > SecurityLimits.MaxEmailLength ? string.Empty : email;
        await using var command = context.CreateCommand();
        command.CommandText = HoldPasskeyOnly;
        Add(command, "tenant_id", tenantId);
        Add(command, "email", address);
        Add(command, "passkey_kind", PasskeyKind);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        Guid? eligible = null;
        while (await reader.ReadAsync(cancellationToken))
        {
            // Every matching row is read, so each is locked; the first eligible one is the User.
            if (eligible is null && reader.GetBoolean(1))
            {
                eligible = reader.GetGuid(0);
            }
        }

        return eligible;
    }

    public async Task<int> RemoveAllExceptAsync(CommandContext context, Guid userId, byte[] keptCredentialId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(keptCredentialId);
        var tenantId = TenantOf(context);

        var removed = new List<string>();
        await using (var command = context.CreateCommand())
        {
            command.CommandText = DeleteOthers;
            Add(command, "tenant_id", tenantId);
            Add(command, "user_id", userId);
            Add(command, "kept", keptCredentialId);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                removed.Add(reader.GetString(0));
            }
        }

        // One event per credential, by its kind, with no detail: never the credential ID, public key or any other byte.
        foreach (var kind in removed)
        {
            var definition = kind == SecurityKeyKind ? IdentityEvents.SecurityKeyRemoved : IdentityEvents.PasskeyRemoved;
            await _audit.AppendAsync(
                context,
                new AuditEvent(definition.Code, Actor.User(userId), AuditTargetKind.User, userId),
                detail: null,
                cancellationToken);
        }

        return removed.Count;
    }

    public async Task<HeldMethods> MethodsAsync(
        CommandContext context, Guid userId, bool totpAllowed, bool securityKeyAllowed, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = SelectHeldMethods;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", userId);
        Add(command, "passkey_kind", PasskeyKind);
        Add(command, "security_key_kind", SecurityKeyKind);
        Add(command, "security_key_allowed", securityKeyAllowed);
        Add(command, "totp_allowed", totpAllowed);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new HeldMethods(reader.GetBoolean(0), reader.GetBoolean(1), reader.GetBoolean(2))
            : new HeldMethods(false, false, false);
    }

    public async Task<IReadOnlyList<WebAuthnCredentialDescriptor>> CredentialsAsync(
        CommandContext context, Guid userId, WebAuthnCredentialUse kind, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        var stored = KindOf(kind);
        var credentials = new List<WebAuthnCredentialDescriptor>();
        await using var command = context.CreateCommand();
        command.CommandText = SelectCredentialsOfKind;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", userId);
        Add(command, "kind", stored);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            credentials.Add(new WebAuthnCredentialDescriptor("public-key", reader.GetFieldValue<byte[]>(0), reader.GetFieldValue<string[]>(1)));
        }

        return credentials;
    }

    public async Task<PasskeySignInCredential?> LockForSecondFactorAsync(
        CommandContext context, Guid userId, byte[] credentialId, WebAuthnCredentialUse kind, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        var stored = KindOf(kind);
        if (credentialId is not { Length: >= 1 and <= MaxCredentialIdBytes })
        {
            return null;
        }

        // The User's row first, as a sign-in's lock and a removal take them; a deleted User is unknown everywhere.
        byte[] handle;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = LockUser;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", userId);
            if (await command.ExecuteScalarAsync(cancellationToken) is not byte[] found)
            {
                return null;
            }

            handle = found;
        }

        // Then the credential, only as this User's own and of this kind: another User's, or the other kind, is none.
        await using (var command = context.CreateCommand())
        {
            command.CommandText = LockCredential;
            Add(command, "tenant_id", tenantId);
            Add(command, "credential", credentialId);
            Add(command, "id", userId);
            Add(command, "kind", stored);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return null;
            }

            return new PasskeySignInCredential(
                reader.GetGuid(0),
                userId,
                reader.GetFieldValue<byte[]>(1),
                checked((uint)reader.GetInt64(2)),
                reader.GetBoolean(3),
                handle);
        }
    }

    /// <summary>The <c>kind</c> a credential of <paramref name="kind"/> is stored as.</summary>
    private static string KindOf(WebAuthnCredentialUse kind) => kind switch
    {
        WebAuthnCredentialUse.Passkey => PasskeyKind,
        WebAuthnCredentialUse.SecurityKey => SecurityKeyKind,
        _ => throw new ArgumentException("A credential is a Passkey or a security key.", nameof(kind)),
    };

    public async Task<bool> HoldsPasskeyOrFactorAsync(
        CommandContext context, Guid userId, bool totpAllowed, bool securityKeyAllowed, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        await using var command = context.CreateCommand();
        command.CommandText = SelectHoldsMethod;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", userId);
        Add(command, "passkey_kind", PasskeyKind);
        Add(command, "security_key_kind", SecurityKeyKind);
        Add(command, "security_key_allowed", securityKeyAllowed);
        Add(command, "totp_allowed", totpAllowed);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    public async Task<PasskeyAccount?> FindAccountAsync(CommandContext context, Guid userId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);

        byte[] handle;
        string? email;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectUser;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", userId);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return null;
            }

            handle = reader.GetFieldValue<byte[]>(0);
            email = reader.IsDBNull(1) ? null : reader.GetString(1);
        }

        var credentials = new List<WebAuthnCredentialDescriptor>();
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectCredentials;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", userId);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                credentials.Add(new WebAuthnCredentialDescriptor("public-key", reader.GetFieldValue<byte[]>(0), reader.GetFieldValue<string[]>(1)));
            }
        }

        return new PasskeyAccount(userId, handle, email, credentials);
    }

    public async Task<PasskeyAddStatus> AddAsync(
        CommandContext context, Guid userId, WebAuthnRegisteredCredential credential, WebAuthnCredentialUse kind, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(credential);
        var tenantId = TenantOf(context);
        var (stored, added) = kind switch
        {
            WebAuthnCredentialUse.Passkey => (PasskeyKind, IdentityEvents.PasskeyCreated),
            WebAuthnCredentialUse.SecurityKey => (SecurityKeyKind, IdentityEvents.SecurityKeyAdded),
            _ => throw new ArgumentException("A credential is a Passkey or a security key.", nameof(kind)),
        };

        if (credential.CredentialId is not { Length: >= 1 and <= MaxCredentialIdBytes })
        {
            throw new ArgumentException("A credential ID is 1 to 1023 bytes.", nameof(credential));
        }

        if (credential.PublicKey is not { Length: >= 1 and <= MaxPublicKeyBytes })
        {
            throw new ArgumentException("A public key is 1 to 2048 bytes.", nameof(credential));
        }

        if (await FindAccountAsync(context, userId, cancellationToken) is null)
        {
            return PasskeyAddStatus.Missing;
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = InsertCredential;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", Guid.CreateVersion7());
            Add(command, "user_id", userId);
            Add(command, "kind", stored);
            Add(command, "credential", credential.CredentialId);
            Add(command, "public_key", credential.PublicKey);
            Add(command, "sign_count", (long)credential.SignCount);
            Add(command, "aaguid", credential.Aaguid);
            Add(command, "transports", credential.Transports.Where(KnownTransports.Contains).Distinct(StringComparer.Ordinal).ToArray());
            Add(command, "backup_eligible", credential.BackupEligible);
            // BS without BE is no state a credential can be in: it is stored as not backed up.
            Add(command, "backed_up", credential.BackedUp && credential.BackupEligible);
            // A credential ID already in the Tenant inserts nothing, even when a concurrent insert wins the race, and never
            // reaches the unique violation that would abort the caller's transaction.
            if (await command.ExecuteNonQueryAsync(cancellationToken) == 0)
            {
                return PasskeyAddStatus.Duplicate;
            }
        }

        // No detail: never the credential ID, public key or any other credential byte.
        await _audit.AppendAsync(
            context,
            new AuditEvent(added.Code, Actor.User(userId), AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);
        return PasskeyAddStatus.Added;
    }

    public async Task<PasskeySignInCredential?> LockForSignInAsync(CommandContext context, byte[] credentialId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);
        if (credentialId is not { Length: >= 1 and <= MaxCredentialIdBytes })
        {
            return null;
        }

        Guid userId;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = FindOwner;
            Add(command, "tenant_id", tenantId);
            Add(command, "credential", credentialId);
            // Only a Passkey signs in on its own: a security key (Story 6.6) is a second factor, never a first.
            Add(command, "kind", PasskeyKind);
            if (await command.ExecuteScalarAsync(cancellationToken) is not Guid found)
            {
                return null;
            }

            userId = found;
        }

        byte[] handle;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = LockUser;
            Add(command, "tenant_id", tenantId);
            Add(command, "id", userId);
            if (await command.ExecuteScalarAsync(cancellationToken) is not byte[] found)
            {
                // A deleted User is unknown everywhere.
                return null;
            }

            handle = found;
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = LockCredential;
            Add(command, "tenant_id", tenantId);
            Add(command, "credential", credentialId);
            Add(command, "id", userId);
            Add(command, "kind", PasskeyKind);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                // Removed while this waited for the User's lock: the same as an unknown one.
                return null;
            }

            return new PasskeySignInCredential(
                reader.GetGuid(0),
                userId,
                reader.GetFieldValue<byte[]>(1),
                checked((uint)reader.GetInt64(2)),
                reader.GetBoolean(3),
                handle);
        }
    }

    public async Task<bool> AdvanceSignCountAsync(
        CommandContext context, Guid credentialRow, uint storedSignCount, uint signCount, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var tenantId = TenantOf(context);

        // Operational, as AD-24 has it: no event. Only the counter and the time of use change.
        await using var command = context.CreateCommand();
        command.CommandText = AdvanceCounter;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", credentialRow);
        Add(command, "stored", (long)storedSignCount);
        Add(command, "new", (long)signCount);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    private static Guid TenantOf(CommandContext context) =>
        context.TenantId ?? throw new InvalidOperationException("A User's Passkeys are reached only in a Tenant context.");

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
