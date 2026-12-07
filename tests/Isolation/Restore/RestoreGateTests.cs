using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Gatekeep.Adapters.Hosting;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Xunit;

namespace Gatekeep.Tests.Isolation.Restore;

/// <summary>
/// Story 12.2: the restore gate. While <c>deployment_restore</c> says a restore is pending, the real
/// <c>Host.Hosted</c> and <c>Host.Admin</c> answer every public request <c>503</c> with
/// <c>Retry-After: 30</c> and the problem <c>restore_in_progress</c>, their health ports unchanged, and
/// a Host.Worker loop skips its passes; once the gate clears, each resumes within one recheck. Only the
/// superuser sets the gate; <c>gk_cli</c> may only clear it, and every other role may only read it.
/// </summary>
public sealed class RestoreGateTests(PostgresFixture postgres) : IDisposable
{
    private const string Label = "20261201-023000F";

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    /// <summary>One recheck, and room for a request in flight.</summary>
    private static readonly TimeSpan LiftWithin = RestoreGate.RecheckInterval + TimeSpan.FromSeconds(3);

    private readonly string _directory = Directory.CreateTempSubdirectory("gatekeep-restore-gate-").FullName;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task Hosted_answers_503_while_pending_and_serves_again_once_cleared()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        // Resolution runs first (TenantRuleTests), so the gate is seen on an active Tenant's host.
        await PostgresFixture.ExecuteAsync(
            postgres.SuperuserConnection(database),
            """
            SET session_replication_role = replica;
            INSERT INTO tenant (id, name, label, status, issuer, rp_id, email_link_base) VALUES
              ('5d1c7a52-2f0e-4c55-9a43-6c0f3b1e9a01', 'Acme Dev', 'dev', 'active', 'https://acme.gatekeep.test/', 'acme.gatekeep.test', 'https://acme.gatekeep.test/');
            INSERT INTO tenant_host (host, tenant_id, kind) VALUES ('acme.gatekeep.test', '5d1c7a52-2f0e-4c55-9a43-6c0f3b1e9a01', 'subdomain');
            SET session_replication_role = DEFAULT;
            """);
        await SetPendingAsync(database, pending: true);

        using var socket = new FakeOpenBaoSocket();
        var (health, port) = HostProcess.FreePorts();
        using var process = HostProcess.Start(
            "Hosted",
            $"--ConnectionStrings:Hosted={postgres.RoleConnection(TableRegistry.Hosted, database)}",
            $"--Custody:SocketPath={socket.Path}",
            $"--Custody:RoleIdFile={SecretFile("role-id")}",
            $"--Custody:SecretIdFile={SecretFile("secret-id")}",
            $"--Gatekeep:HealthPort={health}",
            $"--Gatekeep:PublicPort={port}");
        Assert.Equal(HttpStatusCode.OK, (await process.GetAsync(health, "/healthz", Timeout, Cancellation)).Status);

        using var http = Client();
        foreach (var (host, method, path) in new[]
        {
            ("acme.gatekeep.test", HttpMethod.Get, "/.well-known/openid-configuration"),
            ("acme.gatekeep.test", HttpMethod.Post, "/connect/token"),
            ("acme.gatekeep.test", HttpMethod.Get, "/no-such-path"),
        })
        {
            await AssertRefusedAsync(http, method, new Uri($"http://127.0.0.1:{port}{path}"), host);
        }

        // The health port is unchanged.
        Assert.Equal(HttpStatusCode.OK, (await process.GetAsync(health, "/healthz", Timeout, Cancellation)).Status);

        await SetPendingAsync(database, pending: false);
        // A path nothing serves: refused while pending, the fallback 404 once the gate lifts.
        var status = await LiftedAsync(http, new Uri($"http://127.0.0.1:{port}/no-such-path"), "acme.gatekeep.test");
        Assert.Equal(HttpStatusCode.NotFound, status);
    }

    [Fact]
    public async Task Admin_answers_503_while_pending_and_serves_again_once_cleared()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        await SetPendingAsync(database, pending: true);
        await using var host = await AdminHost.StartAsync(postgres, database);

        using var http = Client();
        foreach (var (method, path) in new[]
        {
            (HttpMethod.Get, "/"),
            (HttpMethod.Get, "/api/v1/deployment/session"),
            (HttpMethod.Post, "/api/v1/deployment/bootstrap"),
        })
        {
            await AssertRefusedAsync(http, method, new Uri($"http://127.0.0.1:{host.Port}{path}"), host: null);
        }

        await SetPendingAsync(database, pending: false);
        var status = await LiftedAsync(http, new Uri($"http://127.0.0.1:{host.Port}/api/v1/deployment/session"), host: null);
        Assert.NotEqual(HttpStatusCode.ServiceUnavailable, status);
    }

    [Fact]
    public async Task Worker_schedule_skips_its_ticks_while_pending_and_logs_each_change_once()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        await SetPendingAsync(database, pending: true);
        var worker = postgres.RoleConnection(TableRegistry.Worker, database);
        var logger = new ListLogger();
        await using var gate = new RestoreGate(() => worker, "the job schedule", logger);
        await using var schedule = OperationsContract.CreateScheduleRunner(
            OperationsContract.ProductionRegistry,
            [new ScheduleEntry(OperationsContract.PurgeJobs, TimeSpan.FromDays(1))],
            worker,
            logger: null,
            gate.IsPendingAsync);
        var jobs = () => PostgresFixture.ScalarAsync<long>(
            postgres.SuperuserConnection(database), $"SELECT count(*) FROM job WHERE type = '{OperationsContract.PurgeJobs.Value}'");

        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);
        var running = schedule.RunAsync(TimeSpan.FromMilliseconds(100), cancellation.Token);
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(2), Cancellation);
            Assert.Equal(0L, await jobs());

            await SetPendingAsync(database, pending: false);
            var watch = Stopwatch.StartNew();
            while (await jobs() == 0 && watch.Elapsed < LiftWithin)
            {
                await Task.Delay(100, Cancellation);
            }

            Assert.Equal(1L, await jobs());
        }
        finally
        {
            await cancellation.CancelAsync();
            await running;
        }

        Assert.Equal(
            ["A restore is pending: the job schedule refuses traffic and pauses until gatekeep restore ends.", "The restore finished: the job schedule resumes."],
            logger.Messages);
    }

    [Fact]
    public async Task Gate_that_cant_reach_the_database_before_any_read_is_open()
    {
        // Nothing behind the gate works without the database, and the browser tests' Host.Admin runs with none.
        var logger = new ListLogger();
        await using var gate = new RestoreGate(
            () => "Host=127.0.0.1;Port=1;Username=gk_worker;Password=unused-password-1;Timeout=2",
            "the audit seal loop",
            logger);

        Assert.False(await gate.IsPendingAsync(Cancellation));
        Assert.Contains(logger.Messages, m => m.StartsWith("the audit seal loop couldn't read the restore gate", StringComparison.Ordinal));
        Assert.DoesNotContain(logger.Messages, m => m.Contains("unused-password-1", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Gate_the_database_refuses_to_answer_before_any_read_holds_as_pending()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var superuser = postgres.SuperuserConnection(database);
        await PostgresFixture.ExecuteAsync(superuser, $"REVOKE SELECT ON deployment_restore FROM {TableRegistry.Worker}");
        try
        {
            var logger = new ListLogger();
            await using var gate = new RestoreGate(() => postgres.RoleConnection(TableRegistry.Worker, database), "the job runner", logger);

            Assert.True(await gate.IsPendingAsync(Cancellation));
            Assert.Contains(logger.Messages, m => m.StartsWith("the job runner couldn't read the restore gate", StringComparison.Ordinal));
        }
        finally
        {
            await PostgresFixture.ExecuteAsync(superuser, $"GRANT SELECT ON deployment_restore TO {TableRegistry.Worker}");
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Failed_read_after_a_known_state_keeps_that_state(bool pending)
    {
        // Review pass 1: once a gate has read the row, a read that fails holds the last answer.
        var database = await postgres.NewMigratedDatabaseAsync();
        await SetPendingAsync(database, pending);
        var logger = new ListLogger();
        await using var gate = new RestoreGate(() => postgres.RoleConnection(TableRegistry.Worker, database), "the job schedule", logger);
        Assert.Equal(pending, await gate.IsPendingAsync(Cancellation));

        var superuser = postgres.SuperuserConnection(database);
        await PostgresFixture.ExecuteAsync(superuser, $"REVOKE SELECT ON deployment_restore FROM {TableRegistry.Worker}");
        try
        {
            await Task.Delay(RestoreGate.RecheckInterval + TimeSpan.FromMilliseconds(500), Cancellation);

            Assert.Equal(pending, await gate.IsPendingAsync(Cancellation));
            Assert.Contains(logger.Messages, m => m.StartsWith("the job schedule couldn't read the restore gate", StringComparison.Ordinal));
        }
        finally
        {
            await PostgresFixture.ExecuteAsync(superuser, $"GRANT SELECT ON deployment_restore TO {TableRegistry.Worker}");
        }
    }

    [Theory]
    [InlineData(TableRegistry.Hosted)]
    [InlineData(TableRegistry.Admin)]
    [InlineData(TableRegistry.Worker)]
    [InlineData(TableRegistry.Dispatch)]
    [InlineData(TableRegistry.Sealer)]
    [InlineData(TableRegistry.Cli)]
    public async Task Each_reading_role_reads_the_gate_through_its_own_connection(string role)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        await SetPendingAsync(database, pending: true);
        await using var gate = new RestoreGate(() => postgres.RoleConnection(role, database), role, logger: null);

        Assert.True(await gate.IsPendingAsync(Cancellation));
    }

    [Theory]
    [InlineData(TableRegistry.Hosted)]
    [InlineData(TableRegistry.Admin)]
    [InlineData(TableRegistry.Worker)]
    [InlineData(TableRegistry.Dispatch)]
    [InlineData(TableRegistry.Sealer)]
    [InlineData(TableRegistry.Retention)]
    [InlineData(TableRegistry.Cli)]
    public async Task Only_the_superuser_sets_the_gate_and_only_gk_cli_clears_it(string role)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var connection = postgres.RoleConnection(role, database);
        var reads = role != TableRegistry.Retention;

        if (reads)
        {
            Assert.False(await PostgresFixture.ScalarAsync<bool>(connection, "SELECT pending FROM deployment_restore WHERE id = 1"));
        }
        else
        {
            await AssertDeniedAsync(connection, "SELECT pending FROM deployment_restore");
        }

        await AssertDeniedAsync(connection, $"UPDATE deployment_restore SET pending = true, label = '{Label}', pending_since = now() WHERE id = 1");
        await AssertDeniedAsync(connection, $"UPDATE deployment_restore SET label = '{Label}' WHERE id = 1");
        await AssertDeniedAsync(connection, "INSERT INTO deployment_restore (id, pending) VALUES (2, false)");
        await AssertDeniedAsync(connection, "DELETE FROM deployment_restore");

        await SetPendingAsync(database, pending: true);
        const string clear = "UPDATE deployment_restore SET pending = false, finished_at = now() WHERE id = 1";
        if (role == TableRegistry.Cli)
        {
            await PostgresFixture.ExecuteAsync(connection, clear);
            Assert.Equal("false|" + Label, await PostgresFixture.ScalarAsync<string>(
                postgres.SuperuserConnection(database), "SELECT pending::text || '|' || label FROM deployment_restore"));
        }
        else
        {
            await AssertDeniedAsync(connection, clear);
        }
    }

    [Fact]
    public async Task Table_holds_one_row_and_a_pending_row_names_its_label()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var superuser = postgres.SuperuserConnection(database);

        Assert.Equal("1|false", await PostgresFixture.ScalarAsync<string>(superuser, "SELECT count(*) || '|' || bool_and(pending) FROM deployment_restore"));
        await Assert.ThrowsAsync<PostgresException>(() => PostgresFixture.ExecuteAsync(superuser, "INSERT INTO deployment_restore (id, pending) VALUES (2, false)"));
        await Assert.ThrowsAsync<PostgresException>(() => PostgresFixture.ExecuteAsync(superuser, "UPDATE deployment_restore SET pending = true WHERE id = 1"));
        await Assert.ThrowsAsync<PostgresException>(() => PostgresFixture.ExecuteAsync(superuser, "UPDATE deployment_restore SET pending = true, label = 'not-a-label', pending_since = now() WHERE id = 1"));
    }

    private static HttpClient Client() =>
        new(new SocketsHttpHandler { UseCookies = false, AllowAutoRedirect = false, UseProxy = false }) { Timeout = TimeSpan.FromSeconds(30) };

    private static async Task AssertRefusedAsync(HttpClient http, HttpMethod method, Uri uri, string? host)
    {
        using var request = new HttpRequestMessage(method, uri);
        if (host is not null)
        {
            request.Headers.Host = host;
        }

        if (method == HttpMethod.Post)
        {
            request.Content = new StringContent("{}");
        }

        using var response = await http.SendAsync(request, Cancellation);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(RestoreGateMiddleware.RetryAfterSeconds), response.Headers.RetryAfter?.Delta);
        Assert.True(response.Headers.CacheControl?.NoStore, "A refusal is never cached.");
        Assert.Equal(RestoreGateMiddleware.ProblemContentType, response.Content.Headers.ContentType?.MediaType);

        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(["code", "traceId"], body.RootElement.EnumerateObject().Select(p => p.Name));
        Assert.Equal(RestoreGateMiddleware.ProblemCode, body.RootElement.GetProperty("code").GetString());
    }

    /// <summary>Polls until the request isn't refused, within one recheck, and returns what it got.</summary>
    private static async Task<HttpStatusCode> LiftedAsync(HttpClient http, Uri uri, string? host)
    {
        var watch = Stopwatch.StartNew();
        while (true)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            if (host is not null)
            {
                request.Headers.Host = host;
            }

            using var response = await http.SendAsync(request, Cancellation);
            if (response.StatusCode != HttpStatusCode.ServiceUnavailable)
            {
                return response.StatusCode;
            }

            Assert.True(watch.Elapsed < LiftWithin, $"Still refused {watch.Elapsed} after the gate cleared.");
            await Task.Delay(200, Cancellation);
        }
    }

    /// <summary>Sets the gate as <c>postgres-restore</c> does, as superuser, or clears it.</summary>
    private Task SetPendingAsync(string database, bool pending) =>
        PostgresFixture.ExecuteAsync(
            postgres.SuperuserConnection(database),
            pending
                ? $"UPDATE deployment_restore SET pending = true, label = '{Label}', pending_since = now(), finished_at = NULL WHERE id = 1"
                : "UPDATE deployment_restore SET pending = false, finished_at = now() WHERE id = 1");

    private static async Task AssertDeniedAsync(string connection, string sql)
    {
        var error = await Assert.ThrowsAsync<PostgresException>(() => PostgresFixture.ExecuteAsync(connection, sql));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, error.SqlState);
    }

    private string SecretFile(string name)
    {
        var path = Path.Combine(_directory, $"{name}-{Guid.NewGuid():N}");
        File.WriteAllText(path, Guid.NewGuid().ToString());
        return path;
    }

    /// <summary>Every message logged, formatted.</summary>
    private sealed class ListLogger : ILogger
    {
        private readonly Lock _lock = new();
        private readonly List<string> _messages = [];

        public IReadOnlyList<string> Messages
        {
            get
            {
                lock (_lock)
                {
                    return [.. _messages];
                }
            }
        }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (_lock)
            {
                _messages.Add(formatter(state, exception));
            }
        }
    }
}
