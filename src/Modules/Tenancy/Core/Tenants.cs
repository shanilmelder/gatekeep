using System.Data.Common;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Tenancy.Contracts;

namespace Gatekeep.Modules.Tenancy.Core;

/// <summary>The SQL on <c>tenant</c>, <c>tenant_host</c> and <c>tenant_settings</c> (AD-27).</summary>
internal sealed class Tenants(IAuditAppender appender) : ITenants
{
    private const string UniqueViolation = "23505";

    /// <summary>The host guard's own SQLSTATE: a host for a Tenant that isn't creating, or a second one of its kind.</summary>
    private const string HostRefused = "GK002";

    private const string Savepoint = "tenant_insert";

    private const string InsertTenant =
        """
        INSERT INTO tenant (id, name, label, status, issuer, rp_id, email_link_base)
        VALUES (@id, @name, @label, 'creating', @issuer, @rp_id, @email_link_base)
        RETURNING created_at
        """;

    private const string InsertHost =
        """
        INSERT INTO tenant_host (host, tenant_id, kind)
        VALUES (@host, @tenant_id, 'subdomain')
        """;

    private const string SelectPage =
        """
        SELECT t.id, t.name, t.label, t.status, h.host, t.created_at
        FROM tenant t
        JOIN tenant_host h ON h.tenant_id = t.id AND h.kind = 'subdomain'
        WHERE t.status <> 'deleted'
          AND (@after::uuid IS NULL
               OR (t.created_at, t.id) > (SELECT a.created_at, a.id FROM tenant a WHERE a.id = @after))
        ORDER BY t.created_at, t.id
        LIMIT @limit
        """;

    private const string InsertSettings =
        """
        INSERT INTO tenant_settings (tenant_id) VALUES (@tenant_id)
        ON CONFLICT DO NOTHING
        """;

    private const string Activate = "UPDATE tenant SET status = 'active' WHERE id = @id AND status = 'creating'";

    private const string SelectActive =
        """
        SELECT t.id, t.name, t.label, t.status, h.host, t.created_at
        FROM tenant t
        JOIN tenant_host h ON h.tenant_id = t.id AND h.kind = 'subdomain'
        WHERE t.id = ANY(@ids) AND t.status = 'active'
        ORDER BY t.created_at, t.id
        """;

    /// <summary>
    /// <c>FOR NO KEY UPDATE</c>, not <c>FOR UPDATE</c>: it still serialises label changes, but it
    /// doesn't conflict with the <c>FOR KEY SHARE</c> every foreign-key insert referencing the Tenant
    /// takes, so its audit appends, sessions, roles, jobs and sign-ins go on while a change holds it.
    /// </summary>
    private const string LockLabel = "SELECT label, status FROM tenant WHERE id = @id FOR NO KEY UPDATE";

    private const string ReadLabel = "SELECT label, status FROM tenant WHERE id = @id";

    private const string ReadIssuer = "SELECT issuer FROM tenant WHERE id = @id";

    private const string ReadEmailIdentity = "SELECT name, email_link_base, status FROM tenant WHERE id = @id";

    private const string SetLabel = "UPDATE tenant SET label = @label WHERE id = @id AND status = 'active'";

    /// <summary>
    /// A creation's completion locks the Tenant first (Story 1.29), so a deletion's start, which takes
    /// the same lock, either finds it active or makes it deleting before this reads it.
    /// </summary>
    private const string LockStatus = "SELECT status FROM tenant WHERE id = @id FOR NO KEY UPDATE";

    // NO KEY UPDATE, not UPDATE: other tables reference tenant, and their inserts' FOR KEY SHARE goes on.
    private const string LockForDeletion =
        """
        SELECT t.status, h.host
        FROM tenant t
        LEFT JOIN tenant_host h ON h.tenant_id = t.id AND h.kind = 'subdomain'
        WHERE t.id = @id
        FOR NO KEY UPDATE OF t
        """;

    private const string BeginDeletion = "UPDATE tenant SET status = 'deleting' WHERE id = @id AND status IN ('creating', 'active')";

    /// <summary>
    /// <c>FOR SHARE</c>: two stages of one deletion read it together, while it conflicts with a
    /// deletion's start and a creation's completion, which take <c>FOR NO KEY UPDATE</c>.
    /// </summary>
    private const string ShareStatus = "SELECT status FROM tenant WHERE id = @id FOR SHARE";

    private const string PurgeLock = "SELECT status FROM tenant WHERE id = @id FOR UPDATE";

    private const string MarkDeleted = "UPDATE tenant SET status = 'deleted' WHERE id = @id AND status = 'deleting'";

    // Story 4.6: the settings with the label they're judged by. A Tenant with no settings row yet reads the defaults.
    private const string ReadSettings =
        """
        SELECT t.label, t.status, s.terms_url, coalesce(s.email_verification_off, false), s.default_audience
        FROM tenant t
        LEFT JOIN tenant_settings s ON s.tenant_id = t.id
        WHERE t.id = @id
        """;

    // The label's own lock (FOR NO KEY UPDATE), so a label change waits for the save that judged the label, and the
    // save for it.
    private const string LockSettings = ReadSettings + " FOR NO KEY UPDATE OF t";

    // Verification off counts only while the Tenant is Dev, whatever is stored.
    private const string ReadSignupSettings =
        """
        SELECT s.terms_url, coalesce(s.email_verification_off, false) AND t.label = 'dev', s.default_audience,
               coalesce(s.passkey_prompt_off, false)
        FROM tenant t
        LEFT JOIN tenant_settings s ON s.tenant_id = t.id
        WHERE t.id = @id
        """;

    // Story 6.1: the Passkey offer switch, with its Tenant's status. A Tenant with no settings row yet offers it.
    private const string ReadPasskeyPrompt =
        """
        SELECT t.status, coalesce(s.passkey_prompt_off, false)
        FROM tenant t
        LEFT JOIN tenant_settings s ON s.tenant_id = t.id
        WHERE t.id = @id
        """;

    // Only the Passkey offer switch: a Tenant with no settings row yet gets one, the other settings at their defaults.
    private const string SavePasskeyPrompt =
        """
        INSERT INTO tenant_settings (tenant_id, passkey_prompt_off)
        VALUES (@tenant_id, @passkey_prompt_off)
        ON CONFLICT (tenant_id) DO UPDATE
        SET passkey_prompt_off = EXCLUDED.passkey_prompt_off, updated_at = now()
        """;

    // Story 6.4: the MFA policy and allowed Factors, with their Tenant's status. A Tenant with no settings row yet reads
    // Never with both Factors allowed. Story 6.9a: and email recovery not allowed until a Tenant Owner allows it.
    private const string ReadMfa =
        """
        SELECT t.status, coalesce(s.mfa_policy, 'never'), coalesce(s.mfa_totp_allowed, true), coalesce(s.mfa_security_key_allowed, true),
               coalesce(s.email_recovery_allowed, false)
        FROM tenant t
        LEFT JOIN tenant_settings s ON s.tenant_id = t.id
        WHERE t.id = @id
        """;

    // Only the MFA settings: a Tenant with no settings row yet gets one, the other settings at their defaults.
    private const string SaveMfa =
        """
        INSERT INTO tenant_settings (tenant_id, mfa_policy, mfa_totp_allowed, mfa_security_key_allowed, email_recovery_allowed)
        VALUES (@tenant_id, @mfa_policy, @mfa_totp_allowed, @mfa_security_key_allowed, @email_recovery_allowed)
        ON CONFLICT (tenant_id) DO UPDATE
        SET mfa_policy = EXCLUDED.mfa_policy,
            mfa_totp_allowed = EXCLUDED.mfa_totp_allowed,
            mfa_security_key_allowed = EXCLUDED.mfa_security_key_allowed,
            email_recovery_allowed = EXCLUDED.email_recovery_allowed,
            updated_at = now()
        """;

    // Story 4.14: the conformance Tenant counts only while it is Dev, read on the request that asks. A subdomain host is
    // {subdomain}.{zone}, and a subdomain holds no dot, so its first label is the subdomain.
    private const string ReadConformanceTenant =
        """
        SELECT EXISTS (
          SELECT 1
          FROM tenant t
          JOIN tenant_host h ON h.tenant_id = t.id AND h.kind = 'subdomain'
          WHERE t.id = @id AND t.label = 'dev' AND t.status = 'active' AND split_part(h.host, '.', 1) = @subdomain)
        """;

    // A Tenant whose creation wrote its row has one; one inserted as a test fixture may not, and gets it now.
    private const string SaveSettings =
        """
        INSERT INTO tenant_settings (tenant_id, terms_url, email_verification_off, default_audience)
        VALUES (@tenant_id, @terms_url, @email_verification_off, @default_audience)
        ON CONFLICT (tenant_id) DO UPDATE
        SET terms_url = EXCLUDED.terms_url, email_verification_off = EXCLUDED.email_verification_off,
            default_audience = EXCLUDED.default_audience, updated_at = now()
        """;

    private readonly IAuditAppender _appender = appender ?? throw new ArgumentNullException(nameof(appender));

    public async Task<TenantInsertResult> InsertAsync(CommandContext context, TenantDraft draft, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(draft);

        if (context.TenantId is not null)
        {
            throw new InvalidOperationException("A Tenant is created in a Deployment context.");
        }

        if (draft.Id == Guid.Empty)
        {
            throw new ArgumentException("A Tenant needs an ID.", nameof(draft));
        }

        // A taken host leaves the caller's transaction usable, with nothing of this Tenant in it.
        await ExecuteAsync(context, $"SAVEPOINT {Savepoint}", cancellationToken);
        DateTimeOffset createdAt;
        try
        {
            await using (var command = context.CreateCommand())
            {
                command.CommandText = InsertTenant;
                Add(command, "id", draft.Id);
                Add(command, "name", draft.Name);
                Add(command, "label", TenantValues.Stored(draft.Label));
                Add(command, "issuer", draft.Address.Issuer);
                Add(command, "rp_id", draft.Address.RpId);
                Add(command, "email_link_base", draft.Address.EmailLinkBase);
                await using var reader = await command.ExecuteReaderAsync(cancellationToken);
                await reader.ReadAsync(cancellationToken);
                createdAt = reader.GetFieldValue<DateTimeOffset>(0);
            }

            await using (var command = context.CreateCommand())
            {
                command.CommandText = InsertHost;
                Add(command, "host", draft.Address.Host);
                Add(command, "tenant_id", draft.Id);
                await command.ExecuteNonQueryAsync(cancellationToken);
            }
        }
        catch (DbException e) when (e.SqlState is UniqueViolation or HostRefused)
        {
            // The host's primary key, or the issuer or RP ID derived from it: one outcome, so
            // nothing tells a taken host from any other clash.
            await ExecuteAsync(context, $"ROLLBACK TO SAVEPOINT {Savepoint}", cancellationToken);
            return new TenantInsertResult(TenantInsertStatus.SubdomainTaken);
        }

        await ExecuteAsync(context, $"RELEASE SAVEPOINT {Savepoint}", cancellationToken);
        return new TenantInsertResult(TenantInsertStatus.Inserted, createdAt);
    }

    public async Task<IReadOnlyList<TenantRecord>> ListAsync(CommandContext context, Guid? after, int limit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);

        var tenants = new List<TenantRecord>();
        await using var command = context.CreateCommand();
        command.CommandText = SelectPage;
        Add(command, "after", after);
        Add(command, "limit", limit);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            tenants.Add(new TenantRecord(
                reader.GetGuid(0),
                reader.GetString(1),
                TenantValues.ParseLabel(reader.GetString(2)),
                TenantValues.ParseStatus(reader.GetString(3)),
                reader.GetString(4),
                reader.GetFieldValue<DateTimeOffset>(5)));
        }

        return tenants;
    }

    public async Task<bool> ActivateAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (tenantId == Guid.Empty || context.TenantId != tenantId)
        {
            throw new InvalidOperationException("A Tenant is activated in its own context.");
        }

        // Only a creating Tenant: a deleting or deleted one never gets settings back (Story 1.29).
        await using (var command = context.CreateCommand())
        {
            command.CommandText = LockStatus;
            Add(command, "id", tenantId);
            if (await command.ExecuteScalarAsync(cancellationToken) is not string status
                || TenantValues.ParseStatus(status) != TenantStatus.Creating)
            {
                return false;
            }
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = InsertSettings;
            Add(command, "tenant_id", tenantId);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = Activate;
            Add(command, "id", tenantId);
            if (await command.ExecuteNonQueryAsync(cancellationToken) == 0)
            {
                return false;
            }
        }

        await _appender.AppendAsync(context, new AuditEvent(TenancyEvents.TenantActivated.Code, Actor.System), null, cancellationToken);
        return true;
    }

    public async Task<IReadOnlyList<TenantRecord>> ListActiveAsync(CommandContext context, IReadOnlyCollection<Guid> ids, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(ids);

        var tenants = new List<TenantRecord>();
        if (ids.Count == 0)
        {
            return tenants;
        }

        await using var command = context.CreateCommand();
        command.CommandText = SelectActive;
        Add(command, "ids", ids.ToArray());

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            tenants.Add(new TenantRecord(
                reader.GetGuid(0),
                reader.GetString(1),
                TenantValues.ParseLabel(reader.GetString(2)),
                TenantValues.ParseStatus(reader.GetString(3)),
                reader.GetString(4),
                reader.GetFieldValue<DateTimeOffset>(5)));
        }

        return tenants;
    }

    public Task<TenantLabelState?> LockLabelAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken) =>
        LabelAsync(context, tenantId, LockLabel, cancellationToken);

    public Task<TenantLabelState?> GetLabelAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken) =>
        LabelAsync(context, tenantId, ReadLabel, cancellationToken);

    public async Task<string?> GetIssuerAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);

        await using var command = context.CreateCommand();
        command.CommandText = ReadIssuer;
        Add(command, "id", tenantId);
        return await command.ExecuteScalarAsync(cancellationToken) as string;
    }

    public async Task<TenantEmailIdentity?> GetEmailIdentityAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);

        await using var command = context.CreateCommand();
        command.CommandText = ReadEmailIdentity;
        Add(command, "id", tenantId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new TenantEmailIdentity(reader.GetString(0), reader.GetString(1), TenantValues.ParseStatus(reader.GetString(2)));
    }

    private static async Task<TenantLabelState?> LabelAsync(CommandContext context, Guid tenantId, string sql, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);

        await using var command = context.CreateCommand();
        command.CommandText = sql;
        Add(command, "id", tenantId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new TenantLabelState(TenantValues.ParseLabel(reader.GetString(0)), TenantValues.ParseStatus(reader.GetString(1)));
    }

    public async Task SetLabelAsync(CommandContext context, Guid tenantId, TenantLabel label, Actor actor, bool removedProd, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);
        ArgumentNullException.ThrowIfNull(actor);

        await using (var command = context.CreateCommand())
        {
            command.CommandText = SetLabel;
            Add(command, "label", TenantValues.Stored(label));
            Add(command, "id", tenantId);
            if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                // The caller holds the row lock and saw it active: nothing else can have changed it.
                throw new InvalidOperationException("No active Tenant's label was changed.");
            }
        }

        var code = removedProd ? TenancyEvents.ProdLabelRemoved.Code : TenancyEvents.LabelChanged.Code;
        await _appender.AppendAsync(context, new AuditEvent(code, actor, AuditTargetKind.Tenant, tenantId), null, cancellationToken);
    }

    public async Task<TenantDeletionState?> LockForDeletionAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        RequireDeployment(context);

        await using var command = context.CreateCommand();
        command.CommandText = LockForDeletion;
        Add(command, "id", tenantId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new TenantDeletionState(TenantValues.ParseStatus(reader.GetString(0)), reader.IsDBNull(1) ? null : reader.GetString(1));
    }

    public async Task BeginDeletionAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        RequireDeployment(context);

        await using var command = context.CreateCommand();
        command.CommandText = BeginDeletion;
        Add(command, "id", tenantId);
        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            // The caller holds the row lock and saw it creating or active: nothing else can have changed it.
            throw new InvalidOperationException("No creating or active Tenant was set deleting.");
        }
    }

    public async Task<TenantStatus?> LockStatusAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        RequireOwnScope(context, tenantId);

        await using var command = context.CreateCommand();
        command.CommandText = ShareStatus;
        Add(command, "id", tenantId);
        return await command.ExecuteScalarAsync(cancellationToken) is string status ? TenantValues.ParseStatus(status) : null;
    }

    public async Task<TenantStatus?> LockForPurgeAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        RequireOwnScope(context, tenantId);

        await using var command = context.CreateCommand();
        command.CommandText = PurgeLock;
        Add(command, "id", tenantId);
        return await command.ExecuteScalarAsync(cancellationToken) is string status ? TenantValues.ParseStatus(status) : null;
    }

    public async Task<bool> MarkDeletedAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        RequireOwnScope(context, tenantId);

        TenantStatus? status;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = LockStatus;
            Add(command, "id", tenantId);
            status = await command.ExecuteScalarAsync(cancellationToken) is string stored ? TenantValues.ParseStatus(stored) : null;
        }

        switch (status)
        {
            case TenantStatus.Deleted:
                // Repeated: already done, and nothing is written twice.
                return false;

            case TenantStatus.Deleting:
                break;

            default:
                throw new InvalidOperationException("Only a deleting Tenant is marked deleted.");
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = MarkDeleted;
            Add(command, "id", tenantId);
            if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                throw new InvalidOperationException("No deleting Tenant was marked deleted.");
            }
        }

        await _appender.AppendAsync(context, new AuditEvent(TenancyEvents.TenantDeleted.Code, Actor.System, AuditTargetKind.Tenant, tenantId), null, cancellationToken);
        return true;
    }

    public Task<TenantSettingsState?> GetSettingsAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken) =>
        SettingsAsync(context, tenantId, ReadSettings, cancellationToken);

    public Task<TenantSettingsState?> LockSettingsAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken) =>
        SettingsAsync(context, tenantId, LockSettings, cancellationToken);

    public async Task<TenantSignupSettings?> GetSignupSettingsAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);

        await using var command = context.CreateCommand();
        command.CommandText = ReadSignupSettings;
        Add(command, "id", tenantId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new TenantSignupSettings(
            reader.IsDBNull(0) ? null : reader.GetString(0),
            reader.GetBoolean(1),
            reader.IsDBNull(2) ? null : reader.GetString(2),
            reader.GetBoolean(3));
    }

    public async Task<bool?> GetPasskeyPromptOffAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken) =>
        (await PasskeyPromptAsync(context, tenantId, cancellationToken))?.PromptOff;

    public async Task<bool> SavePasskeyPromptOffAsync(
        CommandContext context, Guid tenantId, bool promptOff, Actor actor, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);
        ArgumentNullException.ThrowIfNull(actor);

        // The caller holds the lock; this decides only whether anything changes.
        var stored = await PasskeyPromptAsync(context, tenantId, cancellationToken)
            ?? throw new InvalidOperationException("No Tenant's settings were found.");
        if (stored.Status != TenantStatus.Active)
        {
            throw new InvalidOperationException("Only an active Tenant's settings change.");
        }

        if (stored.PromptOff == promptOff)
        {
            return false;
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = SavePasskeyPrompt;
            Add(command, "tenant_id", tenantId);
            Add(command, "passkey_prompt_off", promptOff);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await _appender.AppendAsync(
            context, new AuditEvent(TenancyEvents.SettingsUpdated.Code, actor, AuditTargetKind.Tenant, tenantId), null, cancellationToken);
        return true;
    }

    public async Task<TenantMfaSettings?> GetMfaSettingsAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken) =>
        (await MfaAsync(context, tenantId, cancellationToken))?.Settings;

    public async Task<bool> SaveMfaSettingsAsync(
        CommandContext context, Guid tenantId, TenantMfaSettings settings, Actor actor, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(actor);

        // The caller holds the lock; this decides only whether anything changes, and which event it is.
        var stored = await MfaAsync(context, tenantId, cancellationToken)
            ?? throw new InvalidOperationException("No Tenant's settings were found.");
        if (stored.Status != TenantStatus.Active)
        {
            throw new InvalidOperationException("Only an active Tenant's settings change.");
        }

        if (stored.Settings == settings)
        {
            return false;
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = SaveMfa;
            Add(command, "tenant_id", tenantId);
            Add(command, "mfa_policy", MfaPolicyValues.Stored(settings.Policy));
            Add(command, "mfa_totp_allowed", settings.TotpAllowed);
            Add(command, "mfa_security_key_allowed", settings.SecurityKeyAllowed);
            Add(command, "email_recovery_allowed", settings.EmailRecoveryAllowed);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        var code = TenantMfaSettings.Lowers(stored.Settings, settings) ? TenancyEvents.MfaPolicyLowered.Code : TenancyEvents.MfaPolicyUpdated.Code;
        await _appender.AppendAsync(context, new AuditEvent(code, actor, AuditTargetKind.Tenant, tenantId), null, cancellationToken);
        return true;
    }

    private static async Task<(TenantStatus Status, TenantMfaSettings Settings)?> MfaAsync(
        CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);

        await using var command = context.CreateCommand();
        command.CommandText = ReadMfa;
        Add(command, "id", tenantId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        if (!MfaPolicyValues.TryParse(reader.GetString(1), out var policy))
        {
            throw new InvalidOperationException("A stored MFA policy isn't one of its spellings.");
        }

        return (TenantValues.ParseStatus(reader.GetString(0)), new TenantMfaSettings(policy, reader.GetBoolean(2), reader.GetBoolean(3), reader.GetBoolean(4)));
    }

    private static async Task<(TenantStatus Status, bool PromptOff)?> PasskeyPromptAsync(
        CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);

        await using var command = context.CreateCommand();
        command.CommandText = ReadPasskeyPrompt;
        Add(command, "id", tenantId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return (TenantValues.ParseStatus(reader.GetString(0)), reader.GetBoolean(1));
    }

    public async Task<bool> IsDevTenantWithSubdomainAsync(
        CommandContext context, Guid tenantId, string subdomain, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);
        ArgumentException.ThrowIfNullOrEmpty(subdomain);

        await using var command = context.CreateCommand();
        command.CommandText = ReadConformanceTenant;
        Add(command, "id", tenantId);
        Add(command, "subdomain", subdomain);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    public async Task<bool> SaveSettingsAsync(
        CommandContext context, Guid tenantId, TenantSettings settings, Actor actor, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(actor);

        // The caller holds the lock and has checked the rules; this decides only whether anything changes.
        var stored = await SettingsAsync(context, tenantId, ReadSettings, cancellationToken)
            ?? throw new InvalidOperationException("No Tenant's settings were found.");
        if (stored.Status != TenantStatus.Active)
        {
            throw new InvalidOperationException("Only an active Tenant's settings change.");
        }

        if (stored.Settings == settings)
        {
            return false;
        }

        await using (var command = context.CreateCommand())
        {
            command.CommandText = SaveSettings;
            Add(command, "tenant_id", tenantId);
            Add(command, "terms_url", settings.TermsUrl);
            Add(command, "email_verification_off", settings.EmailVerificationOff);
            Add(command, "default_audience", settings.DefaultAudience);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await _appender.AppendAsync(
            context, new AuditEvent(TenancyEvents.SettingsUpdated.Code, actor, AuditTargetKind.Tenant, tenantId), null, cancellationToken);
        return true;
    }

    private static async Task<TenantSettingsState?> SettingsAsync(CommandContext context, Guid tenantId, string sql, CancellationToken cancellationToken)
    {
        RequireOwnContext(context, tenantId);

        await using var command = context.CreateCommand();
        command.CommandText = sql;
        Add(command, "id", tenantId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new TenantSettingsState(
            new TenantSettings(
                reader.IsDBNull(2) ? null : reader.GetString(2),
                reader.GetBoolean(3),
                reader.IsDBNull(4) ? null : reader.GetString(4)),
            TenantValues.ParseLabel(reader.GetString(0)),
            TenantValues.ParseStatus(reader.GetString(1)));
    }

    private static void RequireDeployment(CommandContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.TenantId is not null)
        {
            throw new InvalidOperationException("A Tenant's deletion starts in a Deployment context.");
        }
    }

    /// <summary>A deletion's stages and completion read and change the Tenant in its own scope only.</summary>
    private static void RequireOwnScope(CommandContext context, Guid tenantId)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (tenantId == Guid.Empty || context.TenantId != tenantId)
        {
            throw new InvalidOperationException("A Tenant's status is read under lock and marked deleted in its own context.");
        }
    }

    /// <summary>A Tenant's label and issuer are read, and its label written, in that Tenant's own context only.</summary>
    private static void RequireOwnContext(CommandContext context, Guid tenantId)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (tenantId == Guid.Empty || context.TenantId != tenantId)
        {
            throw new InvalidOperationException("A Tenant's label is read and changed in its own context.");
        }
    }

    private static async Task ExecuteAsync(CommandContext context, string sql, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}
