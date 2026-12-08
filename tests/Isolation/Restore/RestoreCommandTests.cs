using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Gatekeep.Adapters.AlertChannel;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Cli;
using Gatekeep.Kernel.Alerts;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.OffServer;
using Gatekeep.Tests.Isolation.Protocol;
using Xunit;

namespace Gatekeep.Tests.Isolation.Restore;

/// <summary>
/// Story 12.2: <c>gatekeep restore</c>, the last stage, in process as <c>gk_cli</c> against PostgreSQL, the
/// AlertSink and, for the happy path, OpenBao's <c>dep-records</c>. It runs only on a database whose restore
/// gate is pending for the one fetched set; it verifies the manifest and each head; it applies the
/// bootstrap guard; it runs the ordered steps; it alerts, then logs <c>deployment.restore.completed</c> and
/// clears the gate in one transaction. Every refusal leaves the gate set.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class RestoreCommandTests(PostgresFixture postgres, OpenBaoFixture bao) : IDisposable
{
    private const string Version = "0.1.0-test";
    private const string Label = "20261201-023000F";
    private const string Deployment = "admin.gatekeep-admin.test";

    private static readonly DateTimeOffset TakenAt = new(2026, 12, 1, 2, 30, 0, TimeSpan.Zero);

    private readonly string _directory = Directory.CreateTempSubdirectory("gatekeep-restore-").FullName;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task Happy_path_verifies_with_dep_records_alerts_logs_and_clears_the_gate()
    {
        var database = await PendingDatabaseAsync();
        using var custody = bao.Custody(OpenBaoFixture.Cli);
        var set = await WriteSetAsync(custody);
        await WriteHeadAsync(set, custody, "deployment", 1, 7, TakenAt.AddHours(1));
        await using var sink = await AlertSinkFixture.StartAsync();

        var run = await RestoreAsync(database, set, sink, custody);

        Assert.True(run.Exit == 0, run.Error);
        Assert.Empty(run.Error);
        Assert.Contains("  deployment: epoch 1, seq 7", run.Output, StringComparison.Ordinal);
        Assert.Contains("The restore gate is cleared", run.Output, StringComparison.Ordinal);
        Assert.Contains("since the fetch began.", run.Output, StringComparison.Ordinal);

        Assert.Equal("false|20261201-023000F|true", await GateAsync(database));
        Assert.Equal(
            "system",
            await PostgresFixture.ScalarAsync<string>(
                postgres.SuperuserConnection(database),
                "SELECT string_agg(actor_kind, ',') FROM deployment_audit_event WHERE type_code = 'deployment.restore.completed'"));

        var alert = JsonNode.Parse(Assert.Single(sink.Requests).Body)!;
        Assert.Equal("deployment.restore.completed", (string?)alert["code"]);
        Assert.Equal(SecurityAlertCode.RestoreCompleted.Summary, (string?)alert["summary"]);
        Assert.Equal(Deployment, (string?)alert["deployment"]);

        // A second run finds nothing pending.
        await using var second = await AlertSinkFixture.StartAsync();
        var again = await RestoreAsync(database, set, second, custody);
        Assert.Equal(1, again.Exit);
        Assert.Equal(RestoreCommand.NotPending, again.Error.Trim());
        Assert.Empty(second.Requests);
    }

    [Fact]
    public async Task Live_deployment_is_refused_as_not_pending()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var custody = new SigningCustody();
        var set = await WriteSetAsync(custody);
        await using var sink = await AlertSinkFixture.StartAsync();

        var run = await RestoreAsync(database, set, sink, custody);

        Assert.Equal(1, run.Exit);
        Assert.Contains("no restore is pending", run.Error, StringComparison.Ordinal);
        Assert.Empty(sink.Requests);
        Assert.Equal("false||false", await GateAsync(database));
    }

    [Fact]
    public async Task Pending_for_another_label_or_no_complete_set_is_refused()
    {
        var database = await PendingDatabaseAsync(label: "20261130-023000F");
        var custody = new SigningCustody();
        await using var sink = await AlertSinkFixture.StartAsync();

        var empty = await RestoreAsync(database, _directory, sink, custody);
        Assert.Equal(1, empty.Exit);
        Assert.Contains("no complete backup set", empty.Error, StringComparison.Ordinal);

        // A fetch that never completed doesn't count.
        Directory.CreateDirectory(Path.Combine(_directory, Label + RestoreFetcher.PartialSuffix));
        Assert.Equal(1, (await RestoreAsync(database, _directory, sink, custody)).Exit);

        var set = await WriteSetAsync(custody);
        var other = await RestoreAsync(database, set, sink, custody);
        Assert.Equal(1, other.Exit);
        Assert.Contains("20261130-023000F", other.Error, StringComparison.Ordinal);
        Assert.Contains(Label, other.Error, StringComparison.Ordinal);

        await WriteSetAsync(custody, label: "20261130-023000F");
        var two = await RestoreAsync(database, _directory, sink, custody);
        Assert.Equal(1, two.Exit);
        Assert.Contains("2 backup sets", two.Error, StringComparison.Ordinal);

        Assert.Empty(sink.Requests);
        Assert.Equal("true|20261130-023000F|false", await GateAsync(database));
    }

    [Fact]
    public async Task Bad_manifest_signature_is_refused_and_the_gate_stays()
    {
        var database = await PendingDatabaseAsync();
        var set = await WriteSetAsync(new SigningCustody());
        await using var sink = await AlertSinkFixture.StartAsync();

        // Verified with a key that didn't sign it.
        var run = await RestoreAsync(database, set, sink, new SigningCustody());

        Assert.Equal(1, run.Exit);
        Assert.Contains("fails verification with dep-records", run.Error, StringComparison.Ordinal);
        Assert.Contains(RestoreCommand.GateStays, run.Error, StringComparison.Ordinal);
        Assert.Empty(sink.Requests);
        Assert.Equal("true|20261201-023000F|false", await GateAsync(database));
        Assert.Equal(0L, await CompletedEventsAsync(database));
    }

    [Fact]
    public async Task Other_release_is_refused_naming_both_versions()
    {
        var database = await PendingDatabaseAsync();
        var custody = new SigningCustody();
        var set = await WriteSetAsync(custody, version: "9.9.9-other");
        await using var sink = await AlertSinkFixture.StartAsync();

        var run = await RestoreAsync(database, set, sink, custody);

        Assert.Equal(1, run.Exit);
        Assert.Contains("9.9.9-other", run.Error, StringComparison.Ordinal);
        Assert.Contains(Version, run.Error, StringComparison.Ordinal);
        Assert.Equal("true|20261201-023000F|false", await GateAsync(database));
    }

    [Fact]
    public async Task Head_that_fails_verification_is_reported_and_left_out()
    {
        var database = await PendingDatabaseAsync();
        var custody = new SigningCustody();
        var set = await WriteSetAsync(custody);
        await WriteHeadAsync(set, custody, "deployment", 1, 5, TakenAt.AddHours(1));
        var forged = await WriteHeadAsync(set, new SigningCustody(), "deployment", 1, 9, TakenAt.AddHours(2));
        await using var sink = await AlertSinkFixture.StartAsync();

        var run = await RestoreAsync(database, set, sink, custody);

        Assert.True(run.Exit == 0, run.Error);
        Assert.Contains($"Head record {forged} doesn't verify with dep-records", run.Output, StringComparison.Ordinal);
        Assert.Contains("  deployment: epoch 1, seq 5", run.Output, StringComparison.Ordinal);
        Assert.DoesNotContain("seq 9", run.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Incomplete_bootstrap_is_refused_without_the_flag_and_alerted_with_it()
    {
        var database = await PendingDatabaseAsync(bootstrapComplete: false);
        var custody = new SigningCustody();
        var set = await WriteSetAsync(custody);
        await using var sink = await AlertSinkFixture.StartAsync();

        var refused = await RestoreAsync(database, set, sink, custody);

        Assert.Equal(1, refused.Exit);
        Assert.Contains(RestoreCommand.AllowIncompleteBootstrapFlag, refused.Error, StringComparison.Ordinal);
        Assert.Empty(sink.Requests);
        Assert.Equal("true|20261201-023000F|false", await GateAsync(database));

        var allowed = await RestoreAsync(database, set, sink, custody, allowIncompleteBootstrap: true);

        Assert.True(allowed.Exit == 0, allowed.Error);
        Assert.Equal(
            ["deployment.restore.incomplete_bootstrap", "deployment.restore.completed"],
            sink.Requests.Select(r => (string?)JsonNode.Parse(r.Body)!["code"]));
        Assert.Equal("false|20261201-023000F|true", await GateAsync(database));
    }

    [Fact]
    public async Task Refused_incomplete_bootstrap_alert_stops_before_any_step()
    {
        var database = await PendingDatabaseAsync(bootstrapComplete: false);
        var custody = new SigningCustody();
        var set = await WriteSetAsync(custody);
        await using var sink = await AlertSinkFixture.StartAsync();
        sink.Status = 500;
        var step = new RecordingStep("first", sink);

        var run = await RestoreAsync(database, set, sink, custody, allowIncompleteBootstrap: true, steps: [step]);

        Assert.Equal(1, run.Exit);
        Assert.Contains(RestoreCommand.AlertRejected, run.Error, StringComparison.Ordinal);
        Assert.Equal(0, step.Runs);
        Assert.Equal("true|20261201-023000F|false", await GateAsync(database));
    }

    [Theory]
    [InlineData(500)]
    [InlineData(null)]
    public async Task Refused_or_unreachable_completed_alert_leaves_the_gate_set_and_logs_nothing(int? status)
    {
        var database = await PendingDatabaseAsync();
        var custody = new SigningCustody();
        var set = await WriteSetAsync(custody);
        var sink = await AlertSinkFixture.StartAsync();
        if (status is { } code)
        {
            sink.Status = code;
        }
        else
        {
            await sink.DisposeAsync();
        }

        var run = await RestoreAsync(database, set, sink, custody);

        Assert.Equal(1, run.Exit);
        Assert.Contains(status is null ? RestoreCommand.AlertUnavailable : RestoreCommand.AlertRejected, run.Error, StringComparison.Ordinal);
        Assert.Contains(RestoreCommand.GateStays, run.Error, StringComparison.Ordinal);
        Assert.Equal("true|20261201-023000F|false", await GateAsync(database));
        Assert.Equal(0L, await CompletedEventsAsync(database));
        if (status is not null)
        {
            await sink.DisposeAsync();
        }
    }

    [Fact]
    public async Task Steps_run_in_order_before_the_alert_and_a_failing_step_names_itself()
    {
        var database = await PendingDatabaseAsync();
        var custody = new SigningCustody();
        var set = await WriteSetAsync(custody);
        await using var sink = await AlertSinkFixture.StartAsync();
        var first = new RecordingStep("first", sink);
        var failing = new RecordingStep("second", sink, fail: true);
        var third = new RecordingStep("third", sink);

        var run = await RestoreAsync(database, set, sink, custody, steps: [first, failing, third]);

        Assert.Equal(1, run.Exit);
        Assert.Contains("at restore step second", run.Error, StringComparison.Ordinal);
        Assert.Contains(RestoreCommand.GateStays, run.Error, StringComparison.Ordinal);
        Assert.Equal([1, 1, 0], new[] { first.Runs, failing.Runs, third.Runs });
        Assert.Empty(sink.Requests);
        Assert.Equal("true|20261201-023000F|false", await GateAsync(database));

        // Fixed and run again: every step runs again, then the alert.
        failing.Fail = false;
        var again = await RestoreAsync(database, set, sink, custody, steps: [first, failing, third]);

        Assert.True(again.Exit == 0, again.Error);
        Assert.Equal([2, 2, 1], new[] { first.Runs, failing.Runs, third.Runs });
        Assert.Single(sink.Requests);
        Assert.Equal("false|20261201-023000F|true", await GateAsync(database));
    }

    [Fact]
    public async Task Custody_refusal_at_the_reconcile_step_exits_1_naming_it_and_the_gate_stays()
    {
        // Story 12.3: a Refused key lookup is not "missing": the restore stops at the step, nothing is alerted.
        var database = await PendingDatabaseAsync();
        var protocol = new ProtocolDatabase(postgres, database);
        var tenant = (await protocol.AddTenantAsync($"t{Guid.NewGuid():N}.restore.test")).TenantId;
        Assert.True(await protocol.ProvisionAsync(bao, tenant));
        var keys = await protocol.ScalarAsync<string>($"SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY id) FROM signing_key s WHERE tenant_id = '{tenant}'");
        using var custody = new ControlledCustody(bao.Custody(OpenBaoFixture.Cli));
        custody.FailingWith[KeyOperation.ReadPublicKey] = KeyCustodyFailure.Refused;
        var set = await WriteSetAsync(custody);
        await using var sink = await AlertSinkFixture.StartAsync();

        var run = await RestoreAsync(database, set, sink, custody);

        Assert.Equal(1, run.Exit);
        Assert.Contains("key custody Refused at restore step reconcile Signing Keys", run.Error, StringComparison.Ordinal);
        Assert.Contains(RestoreCommand.GateStays, run.Error, StringComparison.Ordinal);
        Assert.Empty(sink.Requests);
        Assert.Equal("true|20261201-023000F|false", await GateAsync(database));
        Assert.Equal(keys, await protocol.ScalarAsync<string>($"SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY id) FROM signing_key s WHERE tenant_id = '{tenant}'"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_ordered_steps_keep_access_on_a_planned_rollback_and_end_it_otherwise(bool plannedRollback)
    {
        // Story 12.3: the whole command, with RestoreSteps.Ordered, the real cli custody and pending_since from the gate.
        var database = await PendingDatabaseAsync();
        var protocol = new ProtocolDatabase(postgres, database);
        var tenant = (await protocol.AddTenantAsync($"t{Guid.NewGuid():N}.restore.test")).TenantId;
        Assert.True(await protocol.ProvisionAsync(bao, tenant));
        var user = await protocol.AddUserAsync(tenant);
        await protocol.ExecuteAsync(
            $"""
            INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at)
            VALUES ('{tenant}', gen_random_uuid(), '{user}', sha256(gen_random_uuid()::text::bytea), ARRAY['pwd'],
                    now(), now() + interval '3 days', now() + interval '7 days', now())
            """);
        var current = await protocol.ScalarAsync<Guid>($"SELECT id FROM signing_key WHERE tenant_id = '{tenant}' AND purpose = 'signing' AND state = 'current'");
        using var custody = bao.Custody(OpenBaoFixture.Cli);
        var set = await WriteSetAsync(custody);
        await using var sink = await AlertSinkFixture.StartAsync();

        var run = await RestoreAsync(database, set, sink, custody, plannedRollback: plannedRollback);

        Assert.True(run.Exit == 0, run.Error);
        Assert.Contains("Restore step: reconcile Signing Keys.", run.Output, StringComparison.Ordinal);
        Assert.Contains("Restore step: end stale access.", run.Output, StringComparison.Ordinal);
        Assert.Equal("false|20261201-023000F|true", await GateAsync(database));
        Assert.Equal(plannedRollback, run.Output.Contains(EndStaleAccessStep.AccessKept, StringComparison.Ordinal));
        Assert.Equal(plannedRollback ? 1L : 0L, await protocol.ScalarAsync<long>(
            "SELECT count(*) FROM deployment_audit_event WHERE type_code = 'deployment.restore.access_kept'"));
        Assert.Equal(plannedRollback ? "live" : "restore", await protocol.ScalarAsync<string>(
            $"SELECT coalesce(end_reason, 'live') FROM user_session WHERE tenant_id = '{tenant}'"));
        Assert.Equal(plannedRollback ? "current" : "previous", await protocol.ScalarAsync<string>(
            $"SELECT state FROM signing_key WHERE id = '{current}'"));
    }

    [Fact]
    public async Task Open_generate_root_on_the_socket_is_refused_before_the_alert_and_the_gate_stays()
    {
        // Review pass 1: OpenBao still in restore mode never sees the gate clear.
        var database = await PendingDatabaseAsync();
        var custody = new SigningCustody();
        var set = await WriteSetAsync(custody);
        await using var sink = await AlertSinkFixture.StartAsync();

        var run = await RestoreAsync(database, set, sink, custody, generateRootOpen: _ => Task.FromResult(true));

        Assert.Equal(1, run.Exit);
        Assert.Equal(RestoreCommand.GenerateRootOpen, run.Error.Trim());
        Assert.Empty(sink.Requests);
        Assert.Equal("true|20261201-023000F|false", await GateAsync(database));
        Assert.Equal(0L, await CompletedEventsAsync(database));
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    public async Task As_a_process_the_incomplete_bootstrap_flag_takes_the_restore_past_the_guard()
    {
        // Review pass 1: the Cli's routing. Without the flag the guard refuses; with it the restore goes on to
        // the incomplete-bootstrap alert, whose channel (alerts.invalid) never answers. The gate stays either way.
        var database = await PendingDatabaseAsync(bootstrapComplete: false);
        using var custody = bao.Custody(OpenBaoFixture.Cli);
        var directory = await WriteSetAsync(custody, version: BackupShipCommand.ReleaseVersion());
        using var socket = new Gatekeep.Tests.Isolation.Bootstrap.OpenBaoSocketProxy(bao.Address);
        var options = bao.Options(OpenBaoFixture.Cli);
        string Secret(string text)
        {
            var path = Path.Combine(_directory, $"secret-{Guid.NewGuid():N}");
            File.WriteAllText(path, text);
            return path;
        }

        var environment = new Dictionary<string, string>
        {
            ["GATEKEEP_CLI_CONNECTION_FILE"] = Secret(
                new Npgsql.NpgsqlConnectionStringBuilder(postgres.RoleConnection(TableRegistry.Cli, database)) { Password = null }.ConnectionString),
            ["GATEKEEP_CLI_PASSWORD_FILE"] = Secret(PostgresFixture.Password + "\n"),
            ["GATEKEEP_CUSTODY_SOCKET"] = socket.Path,
            ["GATEKEEP_CUSTODY_ROLE_ID_FILE"] = options.RoleIdFile,
            ["GATEKEEP_CUSTODY_SECRET_ID_FILE"] = options.SecretIdFile,
            [OffServerSettings.AlertUrlVariable] = "https://alerts.invalid/gatekeep",
            [OffServerSettings.AlertTokenFileVariable] = Secret("tok-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)) + "\n"),
            [OffServerSettings.AlertDeploymentVariable] = Deployment,
            [RestoreFetchCommand.RestoreDirectoryVariable] = directory,
        };

        var refused = await CliProcess.RunCapturedAsync(environment, "restore");
        Assert.Equal(1, refused.ExitCode);
        Assert.Contains(RestoreCommand.IncompleteBootstrap, refused.StandardError, StringComparison.Ordinal);

        var flagged = await CliProcess.RunCapturedAsync(environment, "restore", RestoreCommand.AllowIncompleteBootstrapFlag);
        Assert.Equal(1, flagged.ExitCode);
        Assert.DoesNotContain(RestoreCommand.IncompleteBootstrap, flagged.StandardError, StringComparison.Ordinal);
        Assert.Contains("Alert channel", flagged.StandardError, StringComparison.Ordinal);

        Assert.Equal("true|20261201-023000F|false", await GateAsync(database));

        // Story 12.3: --planned-rollback is accepted alone or with --allow-incomplete-bootstrap, in either order.
        var rollback = await CliProcess.RunCapturedAsync(environment, "restore", RestoreCommand.PlannedRollbackFlag);
        Assert.Equal(1, rollback.ExitCode);
        Assert.Contains(RestoreCommand.IncompleteBootstrap, rollback.StandardError, StringComparison.Ordinal);

        foreach (var flags in new[]
        {
            new[] { "restore", RestoreCommand.PlannedRollbackFlag, RestoreCommand.AllowIncompleteBootstrapFlag },
            new[] { "restore", RestoreCommand.AllowIncompleteBootstrapFlag, RestoreCommand.PlannedRollbackFlag },
        })
        {
            var both = await CliProcess.RunCapturedAsync(environment, flags);
            Assert.Equal(1, both.ExitCode);
            Assert.DoesNotContain(RestoreCommand.IncompleteBootstrap, both.StandardError, StringComparison.Ordinal);
            Assert.Contains("Alert channel", both.StandardError, StringComparison.Ordinal);
        }

        Assert.Equal("true|20261201-023000F|false", await GateAsync(database));

        // A flag it doesn't know, or one given twice, is a usage error.
        var usage = await CliProcess.RunCapturedAsync(environment, "restore", "--allow");
        Assert.Equal(2, usage.ExitCode);
        var twice = await CliProcess.RunCapturedAsync(environment, "restore", RestoreCommand.PlannedRollbackFlag, RestoreCommand.PlannedRollbackFlag);
        Assert.Equal(2, twice.ExitCode);
    }

    private sealed record Run(int Exit, string Output, string Error);

    /// <summary>A step that counts its runs, checks no alert went before it, and fails while told to.</summary>
    private sealed class RecordingStep(string name, AlertSinkFixture sink, bool fail = false) : IRestoreStep
    {
        public string Name => name;

        public int Runs { get; private set; }

        public bool Fail { get; set; } = fail;

        public Task RunAsync(RestoreStepContext context, CancellationToken cancellationToken)
        {
            Runs++;
            Assert.DoesNotContain(sink.Requests, r => ((string?)JsonNode.Parse(r.Body)!["code"]) == "deployment.restore.completed");
            Assert.Equal(Label, context.Manifest.Label);
            return Fail ? throw new InvalidOperationException("The step failed.") : Task.CompletedTask;
        }
    }

    /// <summary>A migrated database as <c>postgres-restore</c> leaves it: the gate pending for <paramref name="label"/>.</summary>
    private async Task<string> PendingDatabaseAsync(string label = Label, bool bootstrapComplete = true)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var superuser = postgres.SuperuserConnection(database);
        if (bootstrapComplete)
        {
            await PostgresFixture.ExecuteAsync(
                superuser,
                "INSERT INTO bootstrap_state VALUES (1, sha256('x'::bytea), now() - interval '1 hour', now() - interval '45 minutes', now() - interval '50 minutes')");
        }

        await PostgresFixture.ExecuteAsync(
            superuser,
            $"UPDATE deployment_restore SET pending = true, label = '{label}', pending_since = now(), finished_at = NULL WHERE id = 1");
        return database;
    }

    /// <summary>The gate as <c>pending|label|finished</c>.</summary>
    private Task<string> GateAsync(string database) =>
        PostgresFixture.ScalarAsync<string>(
            postgres.SuperuserConnection(database),
            "SELECT pending::text || '|' || coalesce(label, '') || '|' || (finished_at IS NOT NULL)::text FROM deployment_restore WHERE id = 1");

    private Task<long> CompletedEventsAsync(string database) =>
        PostgresFixture.ScalarAsync<long>(
            postgres.SuperuserConnection(database),
            "SELECT count(*) FROM deployment_audit_event WHERE type_code = 'deployment.restore.completed'");

    /// <summary>A set as <c>gatekeep restore fetch</c> completes it: the signed manifest and the report. Returns the restore directory.</summary>
    private async Task<string> WriteSetAsync(IKeyCustody custody, string label = Label, string version = Version)
    {
        var set = Directory.CreateDirectory(Path.Combine(_directory, label)).FullName;
        var taken = TakenAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
        var payload = new JsonObject
        {
            ["version"] = version,
            ["takenAt"] = taken,
            ["snapshotTakenAt"] = taken,
            ["masterKeyGeneration"] = 3,
            ["label"] = label,
            ["pgbackrest"] = new JsonObject { ["label"] = label, ["start"] = taken, ["stop"] = taken },
            ["objects"] = new JsonArray(new JsonObject
            {
                ["key"] = BackupShipper.Prefix(label) + BackupShipper.SnapshotObject,
                ["size"] = 32,
                ["sha256"] = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)),
            }),
        };

        var record = await RestoreRecords.WriteAsync(custody, BackupShipper.ManifestKind, payload, TakenAt.AddMinutes(5), Cancellation);
        await File.WriteAllBytesAsync(Path.Combine(set, RestoreFetcher.ManifestFile), record.Content, Cancellation);

        var started = DateTimeOffset.UtcNow.AddMinutes(-10);
        var report = new RestoreReport(label, version, TakenAt, started, started.AddMinutes(1), 3, 0, []);
        await File.WriteAllBytesAsync(Path.Combine(set, RestoreReport.FileName), report.ToJson(), Cancellation);
        Directory.CreateDirectory(Path.Combine(set, RestoreFetcher.HeadsDirectory));
        return _directory;
    }

    /// <summary>One saved head record, signed by <paramref name="custody"/>. Returns its file name.</summary>
    private async Task<string> WriteHeadAsync(string directory, IKeyCustody custody, string chain, long epoch, long seq, DateTimeOffset writtenAt)
    {
        var record = await RestoreRecords.WriteAsync(
            custody,
            HeadRecord.Kind,
            new JsonObject
            {
                ["chain"] = chain,
                ["epoch"] = epoch,
                ["first_seq"] = 1,
                ["last_seq"] = seq,
                ["head"] = new JsonObject { ["epoch"] = epoch, ["seq"] = seq, ["hash"] = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)) },
            },
            writtenAt,
            Cancellation);
        var name = record.Key[(record.Key.LastIndexOf('/') + 1)..];
        await File.WriteAllBytesAsync(Path.Combine(directory, Label, RestoreFetcher.HeadsDirectory, name), record.Content, Cancellation);
        return name;
    }

    private async Task<Run> RestoreAsync(
        string database,
        string directory,
        AlertSinkFixture sink,
        IKeyCustody custody,
        bool allowIncompleteBootstrap = false,
        IReadOnlyList<IRestoreStep>? steps = null,
        Func<CancellationToken, Task<bool>>? generateRootOpen = null,
        bool plannedRollback = false)
    {
        // A file beside the sets: the command takes only directories as sets.
        var token = Path.Combine(_directory, $"alert-token-{Guid.NewGuid():N}");
        await File.WriteAllTextAsync(token, "tok-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)) + "\n", Cancellation);
        try
        {
            var output = new StringWriter();
            var error = new StringWriter();
            var exit = await RestoreCommand.RunAsync(
                new RestoreOptions
                {
                    ConnectionString = postgres.RoleConnection(TableRegistry.Cli, database),
                    RestoreDirectory = directory,
                    Alerts = new WebhookAlertOptions { Url = sink.Url, TokenFile = token },
                    AllowIncompleteBootstrap = allowIncompleteBootstrap,
                    PlannedRollback = plannedRollback,
                    Version = Version,
                },
                new AlertDeployment(Deployment),
                ObjectLockFixture.Permitted(),
                custody,
                steps ?? RestoreSteps.Ordered,
                TimeProvider.System,
                output,
                error,
                Cancellation,
                generateRootOpen);
            return new Run(exit, output.ToString(), error.ToString());
        }
        finally
        {
            File.Delete(token);
        }
    }
}
