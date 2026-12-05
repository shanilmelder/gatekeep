using System.Data.Common;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Identity.Core;

/// <summary>
/// A User's WebAuthn credentials over <c>webauthn_credential</c> (Story 6.1), in the caller's Tenant context. It reads a
/// live User's handle, email and credential IDs, and inserts a verified Passkey with its event, never anything secret.
/// </summary>
internal sealed class Passkeys(IAuditAppender audit) : IPasskeys
{
    /// <summary>The kind a Passkey is stored as; a security key (Story 6.6) is the other.</summary>
    private const string PasskeyKind = "passkey";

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

    private readonly IAuditAppender _audit = audit ?? throw new ArgumentNullException(nameof(audit));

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
        CommandContext context, Guid userId, WebAuthnRegisteredCredential credential, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(credential);
        var tenantId = TenantOf(context);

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
            Add(command, "kind", PasskeyKind);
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
            new AuditEvent(IdentityEvents.PasskeyCreated.Code, Actor.User(userId), AuditTargetKind.User, userId),
            detail: null,
            cancellationToken);
        return PasskeyAddStatus.Added;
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
