using System.Collections.Concurrent;
using Gatekeep.Adapters.Hosting;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Adapters.OpenBao;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Keys.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;
using Gatekeep.Tests.Isolation.Custody;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using Xunit;
using OpenIddict.Server;

namespace Gatekeep.Tests.Isolation.Protocol;

/// <summary>
/// Host.Hosted's public pipeline as <c>Program.cs</c> builds it (Tenant resolution, then Hosted Login's
/// files, the Protocol module, routing, the theme stylesheet, Hosted Login's sign-in surface and the fixed 404), on a TestServer, with
/// step pages over the built Hosted Login bundle (<see cref="TestStepPages"/>), with the real Protocol
/// registration over a migrated database as <c>gk_hosted</c> and the real OpenBao through the
/// <c>host-hosted</c> login, wrapped so a test can count or fail custody calls. Logs are captured
/// so a test can check that no key material or ciphertext reaches them.
/// </summary>
internal sealed class ProtocolHost : IAsyncDisposable
{
    private readonly WebApplication _app;

    private ProtocolHost(WebApplication app, ControlledCustody custody, CapturingLoggerProvider logs, Gatekeep.Tests.Isolation.Identity.CapturingEnqueuer jobs)
    {
        _app = app;
        Custody = custody;
        Logs = logs;
        Jobs = jobs;
        Http = app.GetTestClient();
    }

    /// <summary>Every job the host enqueued (Story 4.7), each verification link in the clear, for a test to open.</summary>
    public Gatekeep.Tests.Isolation.Identity.CapturingEnqueuer Jobs { get; }

    public HttpClient Http { get; }

    public ControlledCustody Custody { get; }

    public CapturingLoggerProvider Logs { get; }

    public IServiceProvider Services => _app.Services;

    /// <summary>The options OpenIddict built at startup: the ones no Tenant request may use.</summary>
    public OpenIddictServerOptions GlobalOptions =>
        _app.Services.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue;

    public ITenantServerOptions TenantOptions => _app.Services.GetRequiredService<ITenantServerOptions>();

    /// <summary>The header a test names a request's source address in, as Caddy's forwarding would set it.</summary>
    public const string SourceHeader = "X-Test-Source";

    /// <summary>
    /// Starts the host. <paramref name="limits"/> replaces the token request limits, for a test that
    /// can't send a thousand requests; <paramref name="logging"/> replaces the capturing logger, for a
    /// test that needs the production scrubbing pipeline. The step after Login's email is the test-only
    /// <see cref="TestOnlyCredentialStep"/> (Story 4.2), which authenticates only an identifier of its own form,
    /// so any other email gets the release build's answer; <paramref name="releaseSignIn"/> leaves Authentication's
    /// release default in place instead. <paramref name="configure"/> changes the services once Protocol
    /// registered its own, for a test that wraps one. <paramref name="hashLimits"/> replaces the hashing budget (Story 4.7),
    /// for a test of its overflow. <paramref name="signUpLimits"/> replaces the sign-up and verification send limits
    /// (Story 4.8), for a test that sends more than they allow or wants to reach them sooner, and
    /// <paramref name="signInLimits"/> the password submit limits (Story 4.9), and <paramref name="resetLimits"/> the reset
    /// request limits (Story 4.11). <paramref name="conformanceTenant"/> is <c>GATEKEEP_CONFORMANCE_TENANT</c> as Host.Hosted
    /// passes it (Story 4.14): null is off.
    /// </summary>
    public static async Task<ProtocolHost> StartAsync(
        string hostedConnection,
        OpenBaoFixture bao,
        TimeProvider? time = null,
        TokenRequestLimits? limits = null,
        Action<ILoggingBuilder>? logging = null,
        bool releaseSignIn = false,
        Action<IServiceCollection>? configure = null,
        Gatekeep.Modules.Authentication.Contracts.PasswordHashLimits? hashLimits = null,
        SignUpLimits? signUpLimits = null,
        SignInLimits? signInLimits = null,
        PasswordResetLimits? resetLimits = null,
        string? conformanceTenant = null)
    {
        var custody = new ControlledCustody(bao.Custody(OpenBaoFixture.Hosted));
        var logs = new CapturingLoggerProvider();

        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Trace);
        if (logging is null)
        {
            builder.Logging.AddProvider(logs);
        }
        else
        {
            logging(builder.Logging);
        }

        if (time is not null)
        {
            builder.Services.AddSingleton(time);
        }

        if (limits is not null)
        {
            builder.Services.AddSingleton(limits);
        }

        builder.Services.AddSingleton<IKeyCustody>(custody);
        builder.Services.AddSingleton(AuditContract.CreateAppender());
        // Story 4.7: Host.Hosted's enqueuer, through its custody, for the verification email, keeping what it enqueued.
        var jobs = new Gatekeep.Tests.Isolation.Identity.CapturingEnqueuer(
            Gatekeep.Modules.Operations.Contracts.OperationsContract.CreateEnqueuer(
                Gatekeep.Modules.Operations.Contracts.OperationsContract.ProductionRegistry, custody));
        builder.Services.AddSingleton<Gatekeep.Kernel.Jobs.IJobEnqueuer>(jobs);
        // Story 6.1: Host.Hosted's WebAuthn adapter, for the Passkey offer.
        builder.Services.AddSingleton(Gatekeep.Adapters.Fido2.Fido2WebAuthn.Create());
        if (hashLimits is not null)
        {
            builder.Services.AddSingleton(hashLimits);
        }

        if (signUpLimits is not null)
        {
            builder.Services.AddSingleton(signUpLimits);
        }

        if (signInLimits is not null)
        {
            builder.Services.AddSingleton(signInLimits);
        }

        if (resetLimits is not null)
        {
            builder.Services.AddSingleton(resetLimits);
        }
        // With none, Authentication's release default stands, as on Host.Hosted.
        if (!releaseSignIn)
        {
            builder.Services.AddSingleton<Gatekeep.Modules.Authentication.Contracts.ICredentialStep>(
                provider => new TestOnlyCredentialStep(provider.GetRequiredService<TimeProvider>()));
        }

        builder.Services.AddGatekeepProtocol(_ => hostedConnection, TestStepPages.Create, conformanceTenant);
        configure?.Invoke(builder.Services);

        var app = builder.Build();

        // TestServer has no remote address: a test names one, as Caddy's forwarded client would be.
        app.Use((context, next) =>
        {
            if (context.Request.Headers.TryGetValue(SourceHeader, out var source) && System.Net.IPAddress.TryParse(source, out var address))
            {
                context.Connection.RemoteIpAddress = address;
            }

            return next(context);
        });

        app.UseTenantResolution(() => hostedConnection);
        app.UseHostedLoginFiles(TestStepPages.Bundle);
        app.UseGatekeepProtocol();
        app.UseRouting();
        app.MapThemeStylesheet();
        app.MapGatekeepLogin();
        app.MapFallback(TenancyContract.NotFoundAsync);

        await app.StartAsync(TestContext.Current.CancellationToken);
        return new ProtocolHost(app, custody, logs, jobs);
    }

    public async ValueTask DisposeAsync()
    {
        Http.Dispose();
        await _app.StopAsync(CancellationToken.None);
        await _app.DisposeAsync();
        Custody.Dispose();
    }
}

/// <summary>A database with Tenants on their own hosts, and their keys provisioned the way Host.Worker does.</summary>
internal sealed class ProtocolDatabase(PostgresFixture postgres, string name)
{
    public string Name { get; } = name;

    public string Hosted => postgres.RoleConnection(TableRegistry.Hosted, Name);

    public string Superuser => postgres.SuperuserConnection(Name);

    /// <summary>The display name every Tenant <see cref="AddTenantAsync"/> adds has: <see cref="TestTenants"/>' default.</summary>
    public const string TestTenantName = "Test Tenant";

    public static async Task<ProtocolDatabase> CreateAsync(PostgresFixture postgres) =>
        new(postgres, await postgres.NewMigratedDatabaseAsync());

    /// <summary>
    /// The identifier of the API every Tenant <see cref="AddTenantAsync"/> adds has (Story 3.7): a Client Credentials request
    /// must name an API, and <c>ClientCredentialsTests.TokenAsync</c> names this one unless a test names its own.
    /// </summary>
    public const string TestApi = "https://api.test";

    /// <summary>
    /// An active Tenant on <paramref name="host"/>, with its stored issuer <c>https://{host}/</c> unless one is given, and
    /// from Story 3.7 an API identified by <see cref="TestApi"/>, with the default lifetimes and offline access off. It is
    /// labelled <paramref name="label"/>, Dev unless a test names another (Story 4.14).
    /// </summary>
    public async Task<ResolvedTenant> AddTenantAsync(string host, string? issuer = null, string label = "dev")
    {
        var id = Guid.CreateVersion7();
        await TestTenants.InsertAsync(Superuser, id, host, label: label);
        await PostgresFixture.ExecuteAsync(
            Superuser,
            $"INSERT INTO api (tenant_id, id, name, identifier, created_at) VALUES ('{id}', '{Guid.CreateVersion7()}', 'Test API', '{TestApi}', now())");
        if (issuer is not null)
        {
            await PostgresFixture.ExecuteAsync(
                Superuser,
                $"SET session_replication_role = replica; UPDATE tenant SET issuer = '{issuer}' WHERE id = '{id}'; SET session_replication_role = DEFAULT");
        }

        return new ResolvedTenant(id, issuer ?? $"https://{host}/", host, issuer ?? $"https://{host}/", TestTenantName);
    }

    /// <summary>
    /// A machine client in the Tenant, created the one Directory way, as <c>gk_admin</c> (Story 2.5),
    /// with its secret as the caller got it, once.
    /// </summary>
    public async Task<(Guid ApplicationId, string ClientId, string Secret)> CreateClientAsync(Guid tenantId, string name = "Machine client")
    {
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, Name));
        await using var scope = await TenantScope.BeginAsync(source, tenantId, TestContext.Current.CancellationToken);
        var created = await DirectoryContract.CreateDirectory(AuditContract.CreateAppender(), TimeProvider.System)
            .CreateMachineClientAsync(scope.CreateCommandContext(), name, TestContext.Current.CancellationToken);
        await scope.CommitAsync(TestContext.Current.CancellationToken);
        return (created.ApplicationId, created.ClientId, created.Secret.Use(static s => s));
    }

    /// <summary>
    /// A web client in the Tenant (Story 2.9), created the one Directory way, as <c>gk_admin</c>, with
    /// <paramref name="redirectUris"/> registered and its secret as the caller got it, once.
    /// </summary>
    public async Task<(Guid ApplicationId, string ClientId, string Secret)> CreateWebClientAsync(
        Guid tenantId, IReadOnlyList<string> redirectUris, string name = "Web client")
    {
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, Name));
        await using var scope = await TenantScope.BeginAsync(source, tenantId, TestContext.Current.CancellationToken);
        var created = await DirectoryContract.CreateDirectory(AuditContract.CreateAppender(), TimeProvider.System)
            .CreateWebClientAsync(scope.CreateCommandContext(), name, redirectUris, TestContext.Current.CancellationToken);
        await scope.CommitAsync(TestContext.Current.CancellationToken);
        return (created.ApplicationId, created.ClientId, created.Secret.Use(static s => s));
    }

    /// <summary>
    /// An Application an Admin registers (Story 3.1), created the one Directory way the Admin API uses,
    /// as <c>gk_admin</c>: <paramref name="kind"/>'s default grants and no secret.
    /// </summary>
    public async Task<(Guid ApplicationId, string ClientId)> CreateApplicationAsync(Guid tenantId, string kind, string name = "Admin's client")
    {
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, Name));
        await using var scope = await TenantScope.BeginAsync(source, tenantId, TestContext.Current.CancellationToken);
        var created = await DirectoryContract.CreateDirectory(AuditContract.CreateAppender(), TimeProvider.System)
            .CreateApplicationAsync(scope.CreateCommandContext(), Gatekeep.Kernel.Audit.Actor.Admin(Guid.CreateVersion7()), name, kind, TestContext.Current.CancellationToken);
        await scope.CommitAsync(TestContext.Current.CancellationToken);
        return (created.Id, created.ClientId);
    }

    /// <summary>A User row in the Tenant, as the superuser: Identity writes none yet (Story 2.9).</summary>
    public async Task<Guid> AddUserAsync(Guid tenantId)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(Superuser, $"INSERT INTO \"user\" (tenant_id, id) VALUES ('{tenantId}', '{id}')");
        return id;
    }

    /// <summary>The Tenant's hidden system Application (Story 2.8), written the one Directory way, as <c>gk_worker</c> as Tenant creation does.</summary>
    public async Task<Guid> EnsureSystemApplicationAsync(Guid tenantId)
    {
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Worker, Name));
        await using var scope = await TenantScope.BeginAsync(source, tenantId, TestContext.Current.CancellationToken);
        var id = await DirectoryContract.CreateDirectory(AuditContract.CreateAppender(), TimeProvider.System)
            .EnsureSystemApplicationAsync(scope.CreateCommandContext(), TestContext.Current.CancellationToken);
        await scope.CommitAsync(TestContext.Current.CancellationToken);
        return id;
    }

    /// <summary>Runs the one Keys provisioning path as <c>gk_worker</c>, with the Worker's custody login.</summary>
    public async Task<bool> ProvisionAsync(OpenBaoFixture bao, Guid tenantId, IKeyCustody? custody = null)
    {
        using var worker = bao.Custody(OpenBaoFixture.Worker);
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Worker, Name));
        await using var scope = await TenantScope.BeginAsync(source, tenantId, TestContext.Current.CancellationToken);

        var created = await KeysContract.EnsureTenantKeysAsync(
            scope.CreateCommandContext(), custody ?? worker, AuditContract.CreateAppender(), tenantId, TestContext.Current.CancellationToken);
        await scope.CommitAsync(TestContext.Current.CancellationToken);
        return created;
    }

    /// <summary>
    /// Creates the Tenant's six secret class keys through the Worker's custody login, as Tenant creation's first stage does
    /// (Story 1.27): sign-up (Story 4.7) encrypts its verification link under the <c>payload</c> one.
    /// </summary>
    public static async Task ProvisionSecretClassesAsync(OpenBaoFixture bao, Guid tenantId)
    {
        using var worker = bao.Custody(OpenBaoFixture.Worker);
        await KeysContract.CreateSecretClassKeysAsync(worker, tenantId, TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// Runs one Tenant's rotation as <c>gk_worker</c>, as the daily job does for each Tenant, with the
    /// production destroy job type and enqueuer, and commits it when anything changed.
    /// </summary>
    public async Task<bool> RotateAsync(OpenBaoFixture bao, Guid tenantId, IKeyCustody? custody = null)
    {
        using var worker = bao.Custody(OpenBaoFixture.Worker);
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Worker, Name));
        await using var scope = await TenantScope.BeginAsync(source, tenantId, TestContext.Current.CancellationToken);

        var changed = await KeysContract.RotateTenantKeysAsync(
            scope.CreateCommandContext(),
            custody ?? worker,
            AuditContract.CreateAppender(),
            Gatekeep.Modules.Operations.Contracts.OperationsContract.CreateEnqueuer(
                Gatekeep.Modules.Operations.Contracts.OperationsContract.ProductionRegistry, custody: null),
            Gatekeep.Modules.Operations.Contracts.OperationsContract.DestroySigningKey,
            tenantId,
            TestContext.Current.CancellationToken);
        if (changed)
        {
            await scope.CommitAsync(TestContext.Current.CancellationToken);
        }

        return changed;
    }

    public string Role(string role) => postgres.RoleConnection(role, Name);

    /// <summary>A production job runner over this database, with short retry timings.</summary>
    public Gatekeep.Modules.Operations.Contracts.IJobRunner Runner(IKeyCustody? custody, ILogger? logger = null) =>
        Gatekeep.Modules.Operations.Contracts.OperationsContract.CreateRunner(
            Gatekeep.Modules.Operations.Contracts.OperationsContract.ProductionRegistry,
            new Gatekeep.Modules.Operations.Contracts.JobDatabases(
                Role(TableRegistry.Dispatch), Role(TableRegistry.Worker), Role(TableRegistry.Sealer), Role(TableRegistry.Retention)),
            Gatekeep.Tests.Isolation.Jobs.JobDatabase.FastOptions,
            custody,
            logger);

    /// <summary>
    /// Runs <paramref name="sql"/> as the superuser with triggers off, so a test can age a row by
    /// moving its times back instead of waiting.
    /// </summary>
    public Task BackdateAsync(string sql) =>
        PostgresFixture.ExecuteAsync(Superuser, $"SET session_replication_role = replica; {sql}; SET session_replication_role = DEFAULT");

    public Task<T> ScalarAsync<T>(string sql) => PostgresFixture.ScalarAsync<T>(Superuser, sql);

    public Task ExecuteAsync(string sql) => PostgresFixture.ExecuteAsync(Superuser, sql);

    /// <summary>The Tenant's <c>signing_key</c> rows as <c>{transit_name}.v{version}</c>, the <c>kid</c> each would carry.</summary>
    public async Task<IReadOnlyList<string>> KeyIdsAsync(Guid tenantId, string purpose)
    {
        await using var connection = new NpgsqlConnection(Superuser);
        await connection.OpenAsync(TestContext.Current.CancellationToken);
        await using var command = new NpgsqlCommand(
            $"SELECT transit_name || '.v' || transit_version FROM signing_key WHERE tenant_id = '{tenantId}' AND purpose = '{purpose}' ORDER BY transit_name COLLATE \"C\"",
            connection);
        await using var reader = await command.ExecuteReaderAsync(TestContext.Current.CancellationToken);

        var ids = new List<string>();
        while (await reader.ReadAsync(TestContext.Current.CancellationToken))
        {
            ids.Add(reader.GetString(0));
        }

        return ids;
    }
}

/// <summary>
/// A real custody login, wrapped: it counts each operation, and can fail or hang the operations a
/// test names, as an unreachable or stalled OpenBao would. Failures name no value.
/// </summary>
internal sealed class ControlledCustody(OpenBaoKeyCustody inner) : IKeyCustody, IDisposable
{
    private readonly ConcurrentDictionary<KeyOperation, int> _calls = new();
    private readonly ConcurrentQueue<string> _deleted = new();

    /// <summary>Operations that throw <see cref="KeyCustodyFailure.Unavailable"/> while listed.</summary>
    public HashSet<KeyOperation> Failing { get; } = [];

    /// <summary>Operations that wait until cancelled while listed.</summary>
    public HashSet<KeyOperation> Hanging { get; } = [];

    /// <summary>Called before each create, with the name: a test may throw from it to stop partway.</summary>
    public Action<KeyName>? BeforeCreate { get; set; }

    /// <summary>Awaited before each create, with the name: a test may hold a create there.</summary>
    public Func<KeyName, Task>? BeforeCreateAsync { get; set; }

    public int Calls(KeyOperation operation) => _calls.GetValueOrDefault(operation);

    public int TotalCalls => _calls.Values.Sum();

    public async Task<IReadOnlyList<KeyPublicVersion>> CreateKeyAsync(KeyName key, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.Create, cancellationToken);
        BeforeCreate?.Invoke(key);
        if (BeforeCreateAsync is { } gate)
        {
            await gate(key);
        }

        return await inner.CreateKeyAsync(key, cancellationToken);
    }

    public async Task<KeySignature> SignAsync(KeyName key, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.Sign, cancellationToken);
        return await inner.SignAsync(key, data, cancellationToken);
    }

    public async Task<bool> VerifyAsync(KeyName key, ReadOnlyMemory<byte> data, KeySignature signature, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.Verify, cancellationToken);
        return await inner.VerifyAsync(key, data, signature, cancellationToken);
    }

    public async Task<KeyCiphertext> EncryptAsync(KeyName key, Guid? tenantId, Secret<byte[]> plaintext, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.Encrypt, cancellationToken);
        return await inner.EncryptAsync(key, tenantId, plaintext, cancellationToken);
    }

    public async Task<Secret<byte[]>> DecryptAsync(KeyName key, Guid? tenantId, KeyCiphertext ciphertext, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.Decrypt, cancellationToken);
        return await inner.DecryptAsync(key, tenantId, ciphertext, cancellationToken);
    }

    public async Task<KeyHmac> HmacAsync(KeyName key, Secret<byte[]> input, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.Hmac, cancellationToken);
        return await inner.HmacAsync(key, input, cancellationToken);
    }

    public async Task<KeyCiphertext> CreateWrappedDataKeyAsync(KeyName key, Guid tenantId, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.WrapDataKey, cancellationToken);
        return await inner.CreateWrappedDataKeyAsync(key, tenantId, cancellationToken);
    }

    public async Task RotateAsync(KeyName key, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.Rotate, cancellationToken);
        await inner.RotateAsync(key, cancellationToken);
    }

    public async Task<KeyCiphertext> RewrapAsync(KeyName key, Guid? tenantId, KeyCiphertext ciphertext, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.Rewrap, cancellationToken);
        return await inner.RewrapAsync(key, tenantId, ciphertext, cancellationToken);
    }

    public async Task DeleteAsync(KeyName key, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.Delete, cancellationToken);
        await inner.DeleteAsync(key, cancellationToken);
        _deleted.Enqueue(key.Value);
    }

    public async Task<IReadOnlyList<KeyPublicVersion>> GetPublicKeysAsync(KeyName key, CancellationToken cancellationToken)
    {
        await EnterAsync(key, KeyOperation.ReadPublicKey, cancellationToken);
        return await inner.GetPublicKeysAsync(key, cancellationToken);
    }

    /// <summary>
    /// The real list, with each key in <see cref="Backdated"/> reported that much older: Transit's
    /// creation time can't be moved, and a test never waits a day.
    /// </summary>
    public async Task<IReadOnlyList<ListedKey>> ListRowKeysAsync(CancellationToken cancellationToken)
    {
        _calls.AddOrUpdate(KeyOperation.List, 1, (_, n) => n + 1);
        if (Failing.Contains(KeyOperation.List))
        {
            throw new KeyCustodyException("transit/keys", KeyOperation.List, KeyCustodyFailure.Unavailable);
        }

        var listed = await inner.ListRowKeysAsync(cancellationToken);
        return [.. listed.Select(k => Backdated.TryGetValue(k.Key.Value, out var by) ? k with { CreatedAt = k.CreatedAt - by } : k)];
    }

    /// <summary>Keys <see cref="ListRowKeysAsync"/> reports as older than they are, by name.</summary>
    public ConcurrentDictionary<string, TimeSpan> Backdated { get; } = new();

    /// <summary>Key names on which every operation throws <see cref="KeyCustodyFailure.Unavailable"/>.</summary>
    public ConcurrentDictionary<string, bool> FailingKeys { get; } = new();

    /// <summary>Operations that throw the given failure while listed, before reaching custody.</summary>
    public ConcurrentDictionary<KeyOperation, KeyCustodyFailure> FailingWith { get; } = new();

    /// <summary>Every key this wrapper deleted, in order.</summary>
    public IReadOnlyList<string> Deleted => [.. _deleted];

    public void Dispose() => inner.Dispose();

    private async Task EnterAsync(KeyName key, KeyOperation operation, CancellationToken cancellationToken)
    {
        _calls.AddOrUpdate(operation, 1, (_, n) => n + 1);

        if (FailingWith.TryGetValue(operation, out var failure))
        {
            throw new KeyCustodyException(key.Value, operation, failure);
        }

        if (Failing.Contains(operation) || FailingKeys.ContainsKey(key.Value))
        {
            throw new KeyCustodyException(key.Value, operation, KeyCustodyFailure.Unavailable);
        }

        if (Hanging.Contains(operation))
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        }
    }
}

/// <summary>A clock a test moves by hand, timers included, so no test waits on the wall clock.</summary>
internal sealed class ManualTimeProvider : TimeProvider
{
    private readonly Lock _lock = new();
    private readonly List<ManualTimer> _timers = [];
    private long _ticks = TimeSpan.FromDays(1).Ticks;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp() => Interlocked.Read(ref _ticks);

    public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddTicks(GetTimestamp());

    /// <summary>Moves the clock on, then fires every one-shot timer now due, on this thread.</summary>
    public void Advance(TimeSpan by)
    {
        var now = Interlocked.Add(ref _ticks, by.Ticks);
        List<ManualTimer> due;
        lock (_lock)
        {
            due = [.. _timers.Where(t => t.DueAt <= now)];
            _timers.RemoveAll(due.Contains);
        }

        foreach (var timer in due)
        {
            timer.Fire();
        }
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = new ManualTimer(this, callback, state, GetTimestamp() + dueTime.Ticks);
        if (dueTime <= TimeSpan.Zero)
        {
            timer.Fire();
        }
        else
        {
            lock (_lock)
            {
                _timers.Add(timer);
            }
        }

        return timer;
    }

    private void Remove(ManualTimer timer)
    {
        lock (_lock)
        {
            _timers.Remove(timer);
        }
    }

    private sealed class ManualTimer(ManualTimeProvider owner, TimerCallback callback, object? state, long dueAt) : ITimer
    {
        public long DueAt { get; } = dueAt;

        public void Fire() => callback(state);

        public bool Change(TimeSpan dueTime, TimeSpan period) => throw new NotSupportedException();

        public void Dispose() => owner.Remove(this);

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

/// <summary>Every formatted log line and exception, from every category.</summary>
internal sealed class CapturingLoggerProvider : ILoggerProvider
{
    private readonly ConcurrentQueue<string> _lines = new();

    public IReadOnlyList<string> Lines => [.. _lines];

    public ILogger CreateLogger(string categoryName) => new Logger(this, categoryName);

    public void Dispose()
    {
    }

    private sealed class Logger(CapturingLoggerProvider owner, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            owner._lines.Enqueue($"{category}: {formatter(state, exception)} {exception}");
    }
}
