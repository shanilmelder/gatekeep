using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Cli;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Keys.Contracts;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Npgsql;
using Xunit;

namespace Gatekeep.Tests.Isolation.Restore;

/// <summary>
/// Story 12.3 (AD-18 steps 1 and 3): <see cref="ReconcileSigningKeysStep"/> and <see cref="EndStaleAccessStep"/>, each
/// run as <c>gatekeep restore</c> runs it, as <c>gk_cli</c> with the real <c>cli</c> custody policy, against PostgreSQL
/// and OpenBao. A Transit key is made "missing" by deleting it through the Worker's custody login, as a snapshot that
/// never had it would leave it. Every step is run twice: the second run changes nothing. No assertion prints a key name,
/// a version or key material.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class RestoreStepsTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string Label = "20261201-023000F";
    private const string Reconciled = "keys.signing_key.reconciled";
    private const string Rotated = "keys.signing_key.rotated";
    private const string Promoted = "keys.signing_key.promoted";
    private const string PromotedUnaged = "keys.signing_key.promoted_unaged";
    private const string Created = "keys.signing_key.created";
    private const string OpenRows = "management/current,management/next,signing/current,signing/next";

    private static readonly DateTimeOffset TakenAt = new(2026, 12, 1, 2, 30, 0, TimeSpan.Zero);

    private static readonly BackupManifest Manifest = new(Label, "0.1.0-test", TakenAt, 3, [], TakenAt.AddMinutes(5));

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public void Restore_runs_the_reconcile_then_the_end_of_stale_access()
    {
        Assert.Equal(
            [typeof(ReconcileSigningKeysStep), typeof(EndStaleAccessStep)],
            RestoreSteps.Ordered.Select(s => s.GetType()));
    }

    [Fact]
    public async Task Missing_current_is_revoked_next_promoted_and_a_new_next_created_out_of_JWKS()
    {
        var (database, tenant) = await ProvisionedAsync();
        var current = await IdAsync(database, tenant, "signing", "current");
        var next = await IdAsync(database, tenant, "signing", "next");
        var currentKid = await KeyIdAsync(database, current);
        var management = await SnapshotAsync(database, tenant, "management");
        await DeleteTransitKeyAsync(KeyName.Signing(tenant, current));
        var since = await PendingAsync(database);

        var output = await ReconcileAsync(database, since);

        Assert.Equal("revoked", await StateAsync(database, current));
        Assert.Equal("current", await StateAsync(database, next));
        var fresh = await IdAsync(database, tenant, "signing", "next");
        Assert.NotEqual(next, fresh);
        await AssertOneCurrentAndNextAsync(database, tenant);
        Assert.Equal(management, await SnapshotAsync(database, tenant, "management"));
        Assert.DoesNotContain(currentKid, await PublishedAsync(database, tenant));
        Assert.Contains(await KeyIdAsync(database, fresh), await PublishedAsync(database, tenant));

        // The next was published at provisioning, under the 15-minute JWKS cache limit: recorded unaged.
        Assert.Equal("1/0/1/1", await EventsAsync(database, tenant, Reconciled, Promoted, PromotedUnaged, Created));
        Assert.Contains("Signing Key reconcile: Tenants: 1, rows without a Transit key revoked: 1, replacement keys created: 1.", output, StringComparison.Ordinal);
        Assert.DoesNotContain("sig-", output, StringComparison.Ordinal);

        // A rerun finds every key present and changes nothing.
        var after = await SnapshotAsync(database, tenant);
        await ReconcileAsync(database, since);
        Assert.Equal(after, await SnapshotAsync(database, tenant));
        Assert.Equal("1/0/1/1", await EventsAsync(database, tenant, Reconciled, Promoted, PromotedUnaged, Created));
    }

    [Fact]
    public async Task Missing_next_is_revoked_and_a_new_next_created_with_current_unchanged()
    {
        var (database, tenant) = await ProvisionedAsync();
        var current = await IdAsync(database, tenant, "management", "current");
        var next = await IdAsync(database, tenant, "management", "next");
        var currentBefore = await RowAsync(database, current);
        var signing = await SnapshotAsync(database, tenant, "signing");
        await DeleteTransitKeyAsync(KeyName.Management(tenant, next));
        var since = await PendingAsync(database);

        await ReconcileAsync(database, since);

        Assert.Equal("revoked", await StateAsync(database, next));
        Assert.Equal(currentBefore, await RowAsync(database, current));
        Assert.NotEqual(next, await IdAsync(database, tenant, "management", "next"));
        await AssertOneCurrentAndNextAsync(database, tenant);
        Assert.Equal(signing, await SnapshotAsync(database, tenant, "signing"));
        Assert.Equal("1/0/0/1", await EventsAsync(database, tenant, Reconciled, Promoted, PromotedUnaged, Created));
    }

    [Fact]
    public async Task Every_key_present_changes_nothing()
    {
        var (database, tenant) = await ProvisionedAsync();
        var before = await SnapshotAsync(database, tenant);
        var since = await PendingAsync(database);

        var output = await ReconcileAsync(database, since);

        Assert.Equal(before, await SnapshotAsync(database, tenant));
        Assert.Equal("0/0/0/0", await EventsAsync(database, tenant, Reconciled, Promoted, PromotedUnaged, Created));
        Assert.Contains("Signing Key reconcile: Tenants: 1, rows without a Transit key revoked: 0, replacement keys created: 0.", output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(KeyCustodyFailure.Refused)]
    [InlineData(KeyCustodyFailure.Unavailable)]
    public async Task Custody_that_refuses_or_is_unavailable_stops_the_reconcile_and_changes_nothing(KeyCustodyFailure failure)
    {
        var (database, tenant) = await ProvisionedAsync();
        var before = await SnapshotAsync(database, tenant);
        var since = await PendingAsync(database);
        using var custody = new ControlledCustody(bao.Custody(OpenBaoFixture.Cli));
        custody.FailingWith[KeyOperation.ReadPublicKey] = failure;

        var thrown = await Assert.ThrowsAsync<KeyCustodyException>(() => ReconcileAsync(database, since, custody));

        Assert.Equal(failure, thrown.Failure);
        Assert.Equal(before, await SnapshotAsync(database, tenant));
        Assert.Equal(0, custody.Calls(KeyOperation.Create));
    }

    [Fact]
    public async Task Default_restore_ends_all_access_rotates_both_purposes_and_a_rerun_changes_nothing()
    {
        var database = await ProtocolDatabase.CreateAsync(postgres);
        var a = await AddProvisionedAsync(database);
        var b = await AddProvisionedAsync(database);
        var deleting = await AddProvisionedAsync(database);
        foreach (var tenant in new[] { a, b, deleting })
        {
            await SeedAccessAsync(database, tenant);
        }

        await database.BackdateAsync($"UPDATE tenant SET status = 'deleting' WHERE id = '{deleting}'");
        var (live, ended, expired) = await SeedAdminSessionsAsync(database);
        var expiredBefore = await database.ScalarAsync<string>($"SELECT to_jsonb(s)::text FROM admin_session s WHERE id = '{expired}'");
        var deletingBefore = await TenantSnapshotAsync(database, deleting);

        // The deleting Tenant's key is missing too, and still the reconcile leaves it alone.
        await DeleteTransitKeyAsync(KeyName.Signing(deleting, await IdAsync(database, deleting, "signing", "current")));

        var before = new Dictionary<Guid, (Guid Current, Guid Next, Guid ManagementCurrent, Guid ManagementNext, string Kid)>();
        foreach (var tenant in new[] { a, b })
        {
            var current = await IdAsync(database, tenant, "signing", "current");
            before[tenant] = (
                current,
                await IdAsync(database, tenant, "signing", "next"),
                await IdAsync(database, tenant, "management", "current"),
                await IdAsync(database, tenant, "management", "next"),
                await KeyIdAsync(database, current));
        }

        var since = await PendingAsync(database);
        await ReconcileAsync(database, since);
        var output = await EndStaleAccessAsync(database, since);

        foreach (var tenant in new[] { a, b })
        {
            var (current, next, managementCurrent, managementNext, kid) = before[tenant];

            // Both purposes rotated: the backup-time current is previous, still in JWKS, and current is another key.
            Assert.Equal("previous", await StateAsync(database, current));
            Assert.Equal("current", await StateAsync(database, next));
            Assert.Equal("previous", await StateAsync(database, managementCurrent));
            Assert.Equal("current", await StateAsync(database, managementNext));
            await AssertOneCurrentAndNextAsync(database, tenant);
            var published = await PublishedAsync(database, tenant);
            Assert.Contains(kid, published);
            Assert.Equal(3, published.Count);
            // The Signing Key's next was published under the JWKS cache limit ago, so it is recorded unaged; a
            // Management key is never published, so it has nothing to wait for.
            Assert.Equal("2/1/1/2", await EventsAsync(database, tenant, Rotated, Promoted, PromotedUnaged, Created));

            // Every Session, Token Family and token ended.
            Assert.Equal("restore", await database.ScalarAsync<string>(
                $"SELECT string_agg(DISTINCT coalesce(end_reason, 'live'), ',') FROM user_session WHERE tenant_id = '{tenant}'"));
            Assert.Equal("revoked", await database.ScalarAsync<string>(
                $"SELECT string_agg(DISTINCT status, ',') FROM \"authorization\" WHERE tenant_id = '{tenant}'"));
            Assert.Equal("revoked", await database.ScalarAsync<string>(
                $"SELECT string_agg(DISTINCT status, ',') FROM token WHERE tenant_id = '{tenant}'"));
            Assert.Equal(1L, await database.ScalarAsync<long>(
                $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = 'sessions.access.revoked' AND actor_kind = 'system'"));
        }

        // The deleting Tenant is left to its purge.
        Assert.Equal(deletingBefore, await TenantSnapshotAsync(database, deleting));

        // Every live Admin Session ended as revoked, each with its event; the one already ended is unchanged.
        Assert.Equal("revoked,revoked", await database.ScalarAsync<string>(
            $"SELECT string_agg(end_reason, ',') FROM admin_session WHERE id IN ('{live[0]}', '{live[1]}')"));
        Assert.Equal("signed_out", await database.ScalarAsync<string>($"SELECT end_reason FROM admin_session WHERE id = '{ended}'"));

        // One idle-expired but never ended isn't live: it is left as it was, and neither logged nor counted.
        Assert.Equal(expiredBefore, await database.ScalarAsync<string>($"SELECT to_jsonb(s)::text FROM admin_session s WHERE id = '{expired}'"));
        Assert.Equal(2L, await database.ScalarAsync<long>(
            "SELECT count(*) FROM deployment_audit_event WHERE type_code = 'admin.session.revoked' AND actor_kind = 'system' AND target_kind = 'admin'"));

        Assert.Contains("Signing Key rotation: Tenants: 2, keys rotated: 4.", output, StringComparison.Ordinal);
        Assert.Contains("Access ended: Sessions: 2, Token Families: 2, tokens: 4, Admin Sessions: 2.", output, StringComparison.Ordinal);
        Assert.DoesNotContain("sig-", output, StringComparison.Ordinal);
        Assert.DoesNotContain("mgmt-", output, StringComparison.Ordinal);

        // A rerun after a later step failed rotates and ends nothing more.
        var keys = await database.ScalarAsync<string>("SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY id) FROM signing_key s");
        var sessions = await AccessSnapshotAsync(database);
        var again = await EndStaleAccessAsync(database, since);
        Assert.Equal(keys, await database.ScalarAsync<string>("SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY id) FROM signing_key s"));
        Assert.Equal(sessions, await AccessSnapshotAsync(database));
        Assert.Contains("Signing Key rotation: Tenants: 2, keys rotated: 0.", again, StringComparison.Ordinal);
        Assert.Contains("Access ended: Sessions: 0, Token Families: 0, tokens: 0, Admin Sessions: 0.", again, StringComparison.Ordinal);
        Assert.Equal(2L, await database.ScalarAsync<long>(
            "SELECT count(*) FROM audit_event WHERE type_code = 'sessions.access.revoked'"));
        Assert.Equal(2L, await database.ScalarAsync<long>(
            "SELECT count(*) FROM deployment_audit_event WHERE type_code = 'admin.session.revoked'"));
    }

    [Fact]
    public async Task Planned_rollback_ends_and_rotates_nothing_and_logs_that_access_was_kept()
    {
        var database = await ProtocolDatabase.CreateAsync(postgres);
        var tenant = await AddProvisionedAsync(database);
        await SeedAccessAsync(database, tenant);
        await SeedAdminSessionsAsync(database);
        var keys = await SnapshotAsync(database, tenant);
        var access = await AccessSnapshotAsync(database);
        var since = await PendingAsync(database);

        var output = await EndStaleAccessAsync(database, since, plannedRollback: true);

        Assert.Equal(EndStaleAccessStep.AccessKept, output.Trim());
        Assert.Equal(keys, await SnapshotAsync(database, tenant));
        Assert.Equal(access, await AccessSnapshotAsync(database));
        Assert.Equal(1L, await database.ScalarAsync<long>(
            "SELECT count(*) FROM deployment_audit_event WHERE type_code = 'deployment.restore.access_kept' AND actor_kind = 'system'"));
        Assert.Equal(0L, await database.ScalarAsync<long>(
            "SELECT count(*) FROM audit_event WHERE type_code IN ('sessions.access.revoked', 'keys.signing_key.rotated')"));
    }

    [Fact]
    public async Task Planned_rollback_after_a_default_run_ended_access_is_refused_and_logs_nothing()
    {
        // A default run that failed after step 3 (its alert unanswered), then rerun as a planned rollback.
        var database = await ProtocolDatabase.CreateAsync(postgres);
        var tenant = await AddProvisionedAsync(database);
        await SeedAccessAsync(database, tenant);
        var since = await PendingAsync(database);
        await EndStaleAccessAsync(database, since);

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(() => EndStaleAccessAsync(database, since, plannedRollback: true));

        Assert.Equal(EndStaleAccessStep.AlreadyEnded, thrown.Message);
        Assert.Equal(0L, await database.ScalarAsync<long>(
            "SELECT count(*) FROM deployment_audit_event WHERE type_code = 'deployment.restore.access_kept'"));
    }

    [Fact]
    public async Task A_current_the_reconcile_promoted_is_still_rotated_by_the_end_of_stale_access()
    {
        var (database, tenant) = await ProvisionedAsync();
        await DeleteTransitKeyAsync(KeyName.Signing(tenant, await IdAsync(database, tenant, "signing", "current")));
        var since = await PendingAsync(database);
        await ReconcileAsync(database, since);
        var promoted = await IdAsync(database, tenant, "signing", "current");

        await EndStaleAccessAsync(database, since);

        Assert.Equal("previous", await StateAsync(database, promoted));
        Assert.NotEqual(promoted, await IdAsync(database, tenant, "signing", "current"));
        await AssertOneCurrentAndNextAsync(database, tenant);

        // One rotation for each purpose, so exactly one signing row was retired by it.
        Assert.Equal(2L, await database.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Rotated}'"));
        Assert.Equal(1L, await database.ScalarAsync<long>(
            $"SELECT count(*) FROM signing_key WHERE tenant_id = '{tenant}' AND purpose = 'signing' AND rotated_at IS NOT NULL"));
    }

    [Fact]
    public async Task Missing_current_and_next_are_revoked_and_a_new_current_and_next_created()
    {
        var (database, tenant) = await ProvisionedAsync();
        var current = await IdAsync(database, tenant, "signing", "current");
        var next = await IdAsync(database, tenant, "signing", "next");
        await DeleteTransitKeyAsync(KeyName.Signing(tenant, current));
        await DeleteTransitKeyAsync(KeyName.Signing(tenant, next));
        var since = await PendingAsync(database);

        var output = await ReconcileAsync(database, since);

        Assert.Equal("revoked", await StateAsync(database, current));
        Assert.Equal("revoked", await StateAsync(database, next));
        var fresh = await IdAsync(database, tenant, "signing", "current");
        Assert.DoesNotContain(fresh, new[] { current, next });
        Assert.True(await database.ScalarAsync<bool>($"SELECT promoted_at IS NOT NULL FROM signing_key WHERE id = '{fresh}'"));
        Assert.DoesNotContain(await IdAsync(database, tenant, "signing", "next"), new[] { current, next });
        await AssertOneCurrentAndNextAsync(database, tenant);
        Assert.Equal("2/2/1", await EventsAsync(database, tenant, Reconciled, Created, PromotedUnaged));
        Assert.Contains("rows without a Transit key revoked: 2, replacement keys created: 2.", output, StringComparison.Ordinal);

        await EndStaleAccessAsync(database, since);
        await AssertOneCurrentAndNextAsync(database, tenant);
        Assert.Equal("previous", await StateAsync(database, fresh));
    }

    [Fact]
    public async Task Missing_previous_is_revoked_and_leaves_JWKS_with_current_and_next_unchanged()
    {
        var (database, tenant) = await ProvisionedAsync();
        var since = await PendingAsync(database);
        await EndStaleAccessAsync(database, since);
        var previous = await IdAsync(database, tenant, "signing", "previous");
        var kid = await KeyIdAsync(database, previous);
        Assert.Contains(kid, await PublishedAsync(database, tenant));
        var open = await database.ScalarAsync<string>(
            $"SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY id) FROM signing_key s WHERE tenant_id = '{tenant}' AND state IN ('current', 'next')");
        var reconciledBefore = await EventsAsync(database, tenant, Reconciled);
        await DeleteTransitKeyAsync(KeyName.Signing(tenant, previous));

        await ReconcileAsync(database, since);

        Assert.Equal("0", reconciledBefore);
        Assert.Equal("revoked", await StateAsync(database, previous));
        Assert.DoesNotContain(kid, await PublishedAsync(database, tenant));
        Assert.Equal("1", await EventsAsync(database, tenant, Reconciled));
        Assert.Equal(open, await database.ScalarAsync<string>(
            $"SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY id) FROM signing_key s WHERE tenant_id = '{tenant}' AND state IN ('current', 'next')"));
    }

    private async Task<(ProtocolDatabase Database, Guid Tenant)> ProvisionedAsync()
    {
        var database = await ProtocolDatabase.CreateAsync(postgres);
        return (database, await AddProvisionedAsync(database));
    }

    private async Task<Guid> AddProvisionedAsync(ProtocolDatabase database)
    {
        var tenant = (await database.AddTenantAsync($"t{Guid.NewGuid():N}.restore.test")).TenantId;
        Assert.True(await database.ProvisionAsync(bao, tenant));
        return tenant;
    }

    /// <summary>Marks the restore gate pending, as <c>postgres-restore</c> does, and returns its <c>pending_since</c>.</summary>
    private static async Task<DateTimeOffset> PendingAsync(ProtocolDatabase database)
    {
        await database.ExecuteAsync(
            $"UPDATE deployment_restore SET pending = true, label = '{Label}', pending_since = now(), finished_at = NULL WHERE id = 1");
        var since = await database.ScalarAsync<DateTime>("SELECT pending_since FROM deployment_restore WHERE id = 1");
        return new DateTimeOffset(DateTime.SpecifyKind(since, DateTimeKind.Utc));
    }

    /// <summary>A key deleted from custody, as a snapshot that never had it would leave it.</summary>
    private async Task DeleteTransitKeyAsync(KeyName key)
    {
        using var worker = bao.Custody(OpenBaoFixture.Worker);
        await worker.DeleteAsync(key, Cancellation);
    }

    private Task<string> ReconcileAsync(ProtocolDatabase database, DateTimeOffset since, IKeyCustody? custody = null) =>
        RunAsync(new ReconcileSigningKeysStep(), database, since, plannedRollback: false, custody);

    private Task<string> EndStaleAccessAsync(ProtocolDatabase database, DateTimeOffset since, bool plannedRollback = false) =>
        RunAsync(new EndStaleAccessStep(), database, since, plannedRollback, custody: null);

    /// <summary>One step as <c>gatekeep restore</c> runs it: as <c>gk_cli</c>, with the cli custody login. Returns its output.</summary>
    private async Task<string> RunAsync(IRestoreStep step, ProtocolDatabase database, DateTimeOffset since, bool plannedRollback, IKeyCustody? custody)
    {
        using var cli = bao.Custody(OpenBaoFixture.Cli);
        await using var source = NpgsqlDataSource.Create(database.Role(TableRegistry.Cli));
        var output = new StringWriter();
        await step.RunAsync(
            new RestoreStepContext(source, custody ?? cli, Manifest, [], TimeProvider.System, output, plannedRollback, since),
            Cancellation);
        return output.ToString();
    }

    /// <summary>A User with one live Session, one Token Family anchored to it with a refresh and an access token.</summary>
    private static Task SeedAccessAsync(ProtocolDatabase database, Guid tenant)
    {
        var user = Guid.CreateVersion7();
        var application = Guid.CreateVersion7();
        var session = Guid.CreateVersion7();
        var family = Guid.CreateVersion7();
        return database.ExecuteAsync(
            $"""
            INSERT INTO "user" (tenant_id, id) VALUES ('{tenant}', '{user}');
            {TestTenants.ApplicationSql(tenant, application)};
            INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at)
            VALUES ('{tenant}', '{session}', '{user}', sha256('{session}'::bytea), ARRAY['pwd'],
                    now(), now() + interval '3 days', now() + interval '7 days', now());
            INSERT INTO "authorization" (tenant_id, id, application_id, user_session_id, status, type, concurrency_token)
            VALUES ('{tenant}', '{family}', '{application}', '{session}', 'valid', 'ad-hoc', gen_random_uuid());
            INSERT INTO token (tenant_id, id, application_id, authorization_id, type, status, concurrency_token)
            VALUES ('{tenant}', gen_random_uuid(), '{application}', '{family}', 'refresh_token', 'valid', gen_random_uuid()),
                   ('{tenant}', gen_random_uuid(), '{application}', '{family}', 'access_token', 'valid', gen_random_uuid());
            """);
    }

    /// <summary>
    /// Two Admins, each with a live Session, a third Session already signed out, and a fourth past its idle expiry but
    /// never ended. Returns the live IDs, the ended one and the expired one.
    /// </summary>
    private static async Task<(Guid[] Live, Guid Ended, Guid Expired)> SeedAdminSessionsAsync(ProtocolDatabase database)
    {
        var owner = Guid.CreateVersion7();
        var other = Guid.CreateVersion7();
        Guid[] live = [Guid.CreateVersion7(), Guid.CreateVersion7()];
        var ended = Guid.CreateVersion7();
        var expired = Guid.CreateVersion7();
        await database.ExecuteAsync(
            $"""
            INSERT INTO admin (id, deployment_owner) VALUES ('{owner}', true), ('{other}', false);
            INSERT INTO admin_session (id, id_hash, admin_id, kind, created_at, idle_expires_at, absolute_expires_at)
            VALUES ('{live[0]}', sha256('{live[0]}'::bytea), '{owner}', 'setup', now(), now() + interval '30 minutes', now() + interval '8 hours'),
                   ('{live[1]}', sha256('{live[1]}'::bytea), '{other}', 'setup', now(), now() + interval '30 minutes', now() + interval '8 hours'),
                   ('{ended}', sha256('{ended}'::bytea), '{other}', 'setup', now(), now() + interval '30 minutes', now() + interval '8 hours'),
                   ('{expired}', sha256('{expired}'::bytea), '{other}', 'setup', now() - interval '2 hours', now() - interval '1 hour', now() + interval '5 hours');
            UPDATE admin_session SET ended_at = clock_timestamp(), end_reason = 'signed_out' WHERE id = '{ended}';
            """);
        return (live, ended, expired);
    }

    private static Task<Guid> IdAsync(ProtocolDatabase database, Guid tenant, string purpose, string state) =>
        database.ScalarAsync<Guid>(
            $"SELECT id FROM signing_key WHERE tenant_id = '{tenant}' AND purpose = '{purpose}' AND state = '{state}' ORDER BY created_at DESC LIMIT 1");

    private static Task<string> StateAsync(ProtocolDatabase database, Guid id) =>
        database.ScalarAsync<string>($"SELECT state FROM signing_key WHERE id = '{id}'");

    private static Task<string> RowAsync(ProtocolDatabase database, Guid id) =>
        database.ScalarAsync<string>($"SELECT to_jsonb(s)::text FROM signing_key s WHERE id = '{id}'");

    private static Task<string> KeyIdAsync(ProtocolDatabase database, Guid id) =>
        database.ScalarAsync<string>($"SELECT transit_name || '.v' || transit_version FROM signing_key WHERE id = '{id}'");

    /// <summary>The kids the Tenant's JWKS serves, read the one way Host.Hosted reads them, as <c>gk_hosted</c>.</summary>
    private static async Task<IReadOnlyList<string>> PublishedAsync(ProtocolDatabase database, Guid tenant)
    {
        await using var source = NpgsqlDataSource.Create(database.Hosted);
        await using var scope = await TenantScope.BeginAsync(source, tenant, Cancellation);
        var keys = await KeysContract.ReadPublishedSigningKeysAsync(scope.CreateCommandContext(), Cancellation);
        return [.. keys.Select(k => k.KeyId)];
    }

    private static async Task AssertOneCurrentAndNextAsync(ProtocolDatabase database, Guid tenant) =>
        Assert.Equal(
            OpenRows,
            await database.ScalarAsync<string>(
                $"SELECT string_agg(purpose || '/' || state, ',' ORDER BY purpose, state) FROM signing_key WHERE tenant_id = '{tenant}' AND state IN ('current', 'next')"));

    /// <summary>Every column of the Tenant's key rows (of one purpose, if given), so any change shows.</summary>
    private static Task<string> SnapshotAsync(ProtocolDatabase database, Guid tenant, string? purpose = null) =>
        database.ScalarAsync<string>(
            $"SELECT coalesce(string_agg(to_jsonb(s)::text, ',' ORDER BY id), '') FROM signing_key s WHERE tenant_id = '{tenant}'"
            + (purpose is null ? string.Empty : $" AND purpose = '{purpose}'"));

    /// <summary>Every key, Session, family and token row of one Tenant, and its events.</summary>
    private static Task<string> TenantSnapshotAsync(ProtocolDatabase database, Guid tenant) =>
        database.ScalarAsync<string>(
            $"""
            SELECT concat_ws('|',
              (SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY id) FROM signing_key s WHERE tenant_id = '{tenant}'),
              (SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY id) FROM user_session s WHERE tenant_id = '{tenant}'),
              (SELECT string_agg(to_jsonb(a)::text, ',' ORDER BY id) FROM "authorization" a WHERE tenant_id = '{tenant}'),
              (SELECT string_agg(to_jsonb(t)::text, ',' ORDER BY id) FROM token t WHERE tenant_id = '{tenant}'),
              (SELECT count(*)::text FROM audit_event WHERE tenant_id = '{tenant}'))
            """);

    /// <summary>Every Session, family, token and Admin Session row.</summary>
    private static Task<string> AccessSnapshotAsync(ProtocolDatabase database) =>
        database.ScalarAsync<string>(
            """
            SELECT concat_ws('|',
              (SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY tenant_id, id) FROM user_session s),
              (SELECT string_agg(to_jsonb(a)::text, ',' ORDER BY tenant_id, id) FROM "authorization" a),
              (SELECT string_agg(to_jsonb(t)::text, ',' ORDER BY tenant_id, id) FROM token t),
              (SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY id) FROM admin_session s))
            """);

    private static Task<string> EventsAsync(ProtocolDatabase database, Guid tenant, params string[] codes) =>
        database.ScalarAsync<string>(
            "SELECT " + string.Join(
                " || '/' || ",
                codes.Select(c => $"(SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{c}')::text")));
}
