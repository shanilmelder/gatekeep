using System.Net;
using System.Net.Sockets;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Secrets;
using Xunit;

namespace Gatekeep.Tests.Isolation.Hosting;

/// <summary>
/// Story 1.10: each real host refuses a missing or default setting naming only the setting,
/// reads passwords from Compose-style secret files, needs key custody, and answers
/// <c>/healthz</c> on its private port only, with 503 naming the failed check.
/// </summary>
public sealed class HostStartupTests(PostgresFixture postgres) : IDisposable
{
    private const string Canary = "canary-startup-value-5f3a";
    private const string HealthEndpoint = "/healthz";

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    private static readonly string[] CustodySettings = ["Custody:SocketPath", "Custody:RoleIdFile", "Custody:SecretIdFile"];

    private readonly string _directory = Directory.CreateTempSubdirectory("gatekeep-host-").FullName;
    private readonly List<FakeOpenBaoSocket> _sockets = [];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static TheoryData<string> Hosts => ["Hosted", "Admin", "Worker"];

    [Theory]
    [MemberData(nameof(Hosts))]
    public async Task Host_with_no_settings_refuses_naming_each_missing_setting(string host)
    {
        using var process = HostProcess.Start(host, $"--Gatekeep:HealthPort={HostProcess.FreePort()}");
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains($"Host.{host} refuses to start", output);
        foreach (var (name, _) in Databases(host))
        {
            Assert.Contains($"ConnectionStrings:{name}", output);
        }

        // Custody isn't optional: every host uses it (AD-10).
        foreach (var setting in CustodySettings)
        {
            Assert.Contains(setting, output);
        }
    }

    /// <summary>
    /// Story 4.1: Host.Hosted without the built Hosted Login bundle, a web root with no index.html, one
    /// whose index.html lacks a marker, or one with no assets folder, refuses to start naming the web
    /// root, rather than answering its first step with a 500.
    /// </summary>
    [Theory]
    [InlineData("none")]
    [InlineData("no-marker")]
    [InlineData("no-assets")]
    public async Task Hosted_without_a_valid_bundle_refuses_naming_the_web_root(string bundle)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var root = Directory.CreateDirectory(Path.Combine(_directory, $"webroot-{Guid.NewGuid():N}")).FullName;
        if (bundle != "no-assets")
        {
            Directory.CreateDirectory(Path.Combine(root, "assets"));
        }

        if (bundle != "none")
        {
            var index = "<!doctype html><html><head><!--gk-head--></head><body><!--gk-step--></body></html>";
            await File.WriteAllTextAsync(
                Path.Combine(root, "index.html"),
                bundle == "no-marker" ? index.Replace("<!--gk-step-->", string.Empty, StringComparison.Ordinal) : index,
                Cancellation);
        }

        using var process = HostProcess.Start(
            "Hosted",
            Connections(Databases("Hosted"), database)
                .Concat(Custody())
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}")
                .Append($"--webroot={root}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("Host.Hosted refuses to start", output);
        Assert.Contains("webroot", output);
    }

    [Theory]
    [MemberData(nameof(Hosts))]
    public async Task Host_without_custody_settings_refuses_naming_them(string host)
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        using var process = HostProcess.Start(
            host,
            Connections(Databases(host), database).Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        foreach (var setting in CustodySettings)
        {
            Assert.Contains(setting, output);
        }

        Assert.DoesNotContain("ConnectionStrings:", output);
    }

    [Theory]
    [InlineData("Hosted", "changeme")]
    [InlineData("Admin", "CHANGEME")]
    [InlineData("Worker", "isolation-test-only")]
    [InlineData("Hosted", "gatekeep")]
    [InlineData("Admin", "short-but-new-1")]
    public async Task Host_with_a_default_or_short_password_refuses_naming_only_the_setting(string host, string password)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var databases = Databases(host);
        var (first, _) = databases[0];

        // Every other setting is valid, so the refusal names exactly one.
        var arguments = Connections(databases, database)
            .Concat(Custody())
            .Append($"--Database:{first}:Password={password}")
            .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}");

        using var process = HostProcess.Start(host, arguments);
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains($"Host.{host} refuses to start", output);
        Assert.Contains($"Database:{first}:Password", output);
        if (password.Length >= 10)
        {
            // Short words such as "gatekeep" also appear in category names.
            Assert.DoesNotContain(password, output, StringComparison.OrdinalIgnoreCase);
        }

        Assert.DoesNotContain(PostgresFixture.Password, output);
        Assert.DoesNotContain("ConnectionStrings:", output);
        Assert.DoesNotContain("Custody:", output);
    }

    [Fact]
    public async Task Default_password_in_the_connection_string_refuses_without_echoing_it()
    {
        using var process = HostProcess.Start(
            "Hosted",
            Custody()
                .Append($"--ConnectionStrings:Hosted=Host=localhost;Username=gk_hosted;Password=postgres;Application Name={Canary}")
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("ConnectionStrings:Hosted", output);
        Assert.DoesNotContain(Canary, output);
        Assert.DoesNotContain("Password=", output);
    }

    [Fact]
    public async Task Missing_password_file_refuses_naming_the_password_setting()
    {
        using var process = HostProcess.Start(
            "Admin",
            Custody()
                .Append("--ConnectionStrings:Admin=Host=localhost;Username=gk_admin")
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("Database:Admin:Password", output);
        Assert.DoesNotContain("ConnectionStrings:Admin", output);
    }

    [Theory]
    [InlineData("")]
    [InlineData("admin.gatekeep-admin.test")]
    [InlineData("ftp://admin.gatekeep-admin.test")]
    [InlineData("https://admin.gatekeep-admin.test/path")]
    [InlineData("https://admin.gatekeep-admin.test?x=1")]
    [InlineData("https://user@admin.gatekeep-admin.test")]
    public async Task Admin_with_a_missing_or_malformed_origin_refuses_naming_it(string origin)
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        using var process = HostProcess.Start(
            "Admin",
            Connections(Databases("Admin"), database)
                .Concat(Custody())
                .Append($"--Gatekeep:PublicOrigin={origin}")
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("Host.Admin refuses to start", output);
        Assert.Contains("Gatekeep:PublicOrigin", output);
        Assert.DoesNotContain("ConnectionStrings:", output);
        Assert.DoesNotContain("Custody:", output);
    }

    [Theory]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("60001")]
    [InlineData("-5")]
    [InlineData("5s")]
    public async Task Admin_with_a_malformed_lock_timeout_refuses_naming_it(string timeout)
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        // Refused at startup with the other settings, not per claim with a 500.
        using var process = HostProcess.Start(
            "Admin",
            Connections(Databases("Admin"), database)
                .Concat(Custody())
                .Append($"--Gatekeep:BootstrapLockTimeoutMs={timeout}")
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("Host.Admin refuses to start", output);
        Assert.Contains("Gatekeep:BootstrapLockTimeoutMs", output);
        Assert.DoesNotContain("ConnectionStrings:", output);
        Assert.DoesNotContain("Custody:", output);
        Assert.DoesNotContain("Gatekeep:PublicOrigin", output);
    }

    /// <summary>
    /// Story 1.27: the Tenant zone is required and lower-case LDH labels, at least two, and the
    /// Admin hostname sits outside it (AD-6); the Tenant HTTPS port is optional, 1 to 65535. Each is
    /// refused at startup by name, never per request with a 500.
    /// </summary>
    [Theory]
    [InlineData("--Gatekeep:TenantZone=", "Gatekeep:TenantZone")]
    [InlineData("--Gatekeep:TenantZone=localhost", "Gatekeep:TenantZone")]
    [InlineData("--Gatekeep:TenantZone=Gatekeep.Test", "Gatekeep:TenantZone")]
    [InlineData("--Gatekeep:TenantZone=-gatekeep.test", "Gatekeep:TenantZone")]
    [InlineData("--Gatekeep:TenantZone=gatekeep.test.", "Gatekeep:TenantZone")]
    [InlineData("--Gatekeep:TenantZone=https://gatekeep.test", "Gatekeep:TenantZone")]
    [InlineData("--Gatekeep:TenantZone=admin.gatekeep-admin.test", "Gatekeep:TenantZone")]
    [InlineData("--Gatekeep:TenantZone=gatekeep-admin.test", "Gatekeep:TenantZone")]
    [InlineData("--Gatekeep:TenantHttpsPort=0", "Gatekeep:TenantHttpsPort")]
    [InlineData("--Gatekeep:TenantHttpsPort=65536", "Gatekeep:TenantHttpsPort")]
    [InlineData("--Gatekeep:TenantHttpsPort=443s", "Gatekeep:TenantHttpsPort")]
    [InlineData("--Gatekeep:TenantHttpsPort=", "Gatekeep:TenantHttpsPort")]
    public async Task Admin_with_a_malformed_Tenant_zone_or_port_refuses_naming_it(string setting, string name)
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        using var process = HostProcess.Start(
            "Admin",
            Connections(Databases("Admin"), database)
                .Concat(Custody())
                .Append(setting)
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("Host.Admin refuses to start", output);
        Assert.Contains(name, output);
        Assert.DoesNotContain("Gatekeep:PublicOrigin", output);
        Assert.DoesNotContain("ConnectionStrings:", output);
    }

    [Theory]
    [InlineData("10.201.2.0/33")]
    [InlineData("")]
    [InlineData("None")]
    [InlineData("caddy")]
    public async Task Missing_or_malformed_forwarding_network_refuses_naming_it(string network)
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        // Unset isn't "none": Host.Admin must be told whether a proxy forwards to it.
        using var process = HostProcess.Start(
            "Admin",
            Connections(Databases("Admin"), database)
                .Concat(Custody())
                .Append($"--Gatekeep:ForwardedBy={network}")
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("Gatekeep:ForwardedBy", output);
        Assert.DoesNotContain("Gatekeep:PublicOrigin", output);
    }

    [Fact]
    public async Task Partial_custody_settings_refuse_naming_the_missing_ones()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var roleId = SecretFile("role-id", Guid.NewGuid().ToString());

        using var process = HostProcess.Start(
            "Admin",
            Connections(Databases("Admin"), database)
                .Append($"--Custody:RoleIdFile={roleId}")
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("Custody:SocketPath", output);
        Assert.Contains("Custody:SecretIdFile", output);
        Assert.DoesNotContain("Custody:RoleIdFile", output);
    }

    [Fact]
    public async Task Custody_secret_file_holding_a_default_refuses()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var socket = Socket();

        using var process = HostProcess.Start(
            "Worker",
            Connections(Databases("Worker"), database)
                .Append($"--Custody:SocketPath={socket.Path}")
                .Append($"--Custody:RoleIdFile={SecretFile("role-id", Guid.NewGuid().ToString())}")
                .Append($"--Custody:SecretIdFile={SecretFile("secret-id", "changeme\n")}")
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("Custody:SecretIdFile", output);
        Assert.DoesNotContain("Custody:RoleIdFile", output);
    }

    /// <summary>Story 1.30: every alert and bucket setting Host.Worker requires.</summary>
    private static readonly string[] OffServerSettings =
    [
        "Alerts:Url", "Alerts:TokenFile", "Alerts:Deployment",
        "Records:Endpoint", "Records:Region", "Records:Bucket", "Records:AccessKeyIdFile", "Records:SecretAccessKeyFile",
    ];

    public static TheoryData<string, string> UnsafeOffServerSettings => new()
    {
        { "Alerts:Url", $"http://alerts.example.com/{Canary}" },
        { "Alerts:Url", $"https://{Canary}:x@alerts.example.com/hook" },
        { "Alerts:Url", $"/hooks/{Canary}" },
        { "Alerts:TokenFile", "file:" },
        { "Alerts:TokenFile", "file:changeme\n" },
        { "Alerts:TokenFile", "missing" },
        { "Alerts:Deployment", $"https://{Canary}.example.com" },
        { "Records:Endpoint", $"http://{Canary}.example.com" },
        { "Records:Endpoint", $"https://{Canary}:x@s3.example.com" },
        { "Records:Endpoint", $"https://s3.example.com/{Canary}" },
        { "Records:Region", $"EU_{Canary}" },
        { "Records:Bucket", $"Bad_{Canary}" },
        { "Records:Bucket", "a" },
        { "Records:Bucket", "10.0.0.1" },
        { "Records:AccessKeyIdFile", "file:  \n" },
        { "Records:SecretAccessKeyFile", "file:password" },
        { "Records:SecretAccessKeyFile", "missing" },
        // Startup refuses by the rule the adapters do, so a file that starts the Worker is never refused at the first send.
        { "Alerts:TokenFile", "file:alert token" },
        { "Alerts:TokenFile", "file:alert\u0007token" },
        { "Records:AccessKeyIdFile", "file:ak\u00e9123" },
        // Each setting blank on its own.
        { "Alerts:Url", "" },
        { "Alerts:TokenFile", "" },
        { "Alerts:Deployment", "" },
        { "Records:Endpoint", "" },
        { "Records:Region", "" },
        { "Records:Bucket", "" },
        { "Records:AccessKeyIdFile", "" },
        { "Records:SecretAccessKeyFile", "" },
    };

    [Fact]
    public async Task Worker_without_its_alert_and_bucket_settings_refuses_naming_each_and_only_those()
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        using var process = HostProcess.Start(
            "Worker",
            Connections(Databases("Worker"), database)
                .Concat(Custody())
                .Concat(OffServerSettings.Select(s => $"--{s}="))
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("Host.Worker refuses to start", output);
        Assert.All(OffServerSettings, s => Assert.Contains(s, output, StringComparison.Ordinal));
        Assert.DoesNotContain("ConnectionStrings:", output);
        Assert.DoesNotContain("Custody:", output);
    }

    [Theory]
    [MemberData(nameof(UnsafeOffServerSettings))]
    public async Task Worker_with_one_unsafe_alert_or_bucket_setting_refuses_naming_only_it_and_never_its_value(string setting, string value)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var resolved = value switch
        {
            "missing" => Path.Combine(_directory, "missing-" + Guid.NewGuid().ToString("N")),
            _ when value.StartsWith("file:", StringComparison.Ordinal) => SecretFile("off-server", value["file:".Length..]),
            _ => value,
        };

        using var process = HostProcess.Start(
            "Worker",
            Connections(Databases("Worker"), database)
                .Concat(Custody())
                .Append($"--{setting}={resolved}")
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains($"Missing or unsafe settings: {setting}.", output, StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Hosted")]
    [InlineData("Admin")]
    public async Task Hosted_and_Admin_need_no_alert_or_bucket_setting(string host)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var health = HostProcess.FreePort();

        using var process = HostProcess.Start(
            host,
            Connections(Databases(host), database)
                .Concat(Custody())
                .Append($"--Gatekeep:HealthPort={health}")
                .Append($"--Gatekeep:PublicPort={HostProcess.FreePort()}"));
        var (status, _) = await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.All(OffServerSettings, s => Assert.DoesNotContain(s, process.Output, StringComparison.Ordinal));
    }

    [Theory]
    [MemberData(nameof(Hosts))]
    public async Task Host_reads_passwords_from_secret_files_and_reports_healthy(string host)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var secrets = Directory.CreateDirectory(Path.Combine(_directory, "secrets-" + host)).FullName;
        var arguments = Custody().ToList();
        foreach (var (name, role) in Databases(host))
        {
            // The connection string carries no password: Compose mounts it as a file.
            var connection = postgres.RoleConnection(role, database).Replace($"Password={PostgresFixture.Password};", string.Empty);
            Assert.DoesNotContain(PostgresFixture.Password, connection);
            arguments.Add($"--ConnectionStrings:{name}={connection}");
            await File.WriteAllTextAsync(Path.Combine(secrets, $"Database__{name}__Password"), PostgresFixture.Password + "\n", Cancellation);
        }

        // A file the host must not read as a setting.
        await File.WriteAllTextAsync(Path.Combine(secrets, "ConnectionStrings__Hosted"), "Host=nowhere", Cancellation);

        var health = HostProcess.FreePort();
        arguments.Add($"--Gatekeep:SecretsDirectory={secrets}");
        arguments.Add($"--Gatekeep:HealthPort={health}");
        if (host != "Worker")
        {
            arguments.Add($"--Gatekeep:PublicPort={HostProcess.FreePort()}");
        }

        using var process = HostProcess.Start(host, arguments);
        var (status, body) = await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("healthy", body);
        Assert.DoesNotContain(PostgresFixture.Password, process.Output);
    }

    [Theory]
    [MemberData(nameof(Hosts))]
    public async Task Unreachable_database_answers_503_naming_database(string host)
    {
        var (health, closed) = HostProcess.FreePorts();
        var arguments = Databases(host)
            .Select(d => $"--ConnectionStrings:{d.Name}=Host=127.0.0.1;Port={closed};Database=gatekeep;Username={d.Role};Password={Canary}")
            .Concat(Custody())
            .Append($"--Gatekeep:HealthPort={health}")
            .Append($"--Gatekeep:PublicPort={HostProcess.FreePort()}");

        using var process = HostProcess.Start(host, arguments);
        var (status, body) = await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        Assert.Equal("unhealthy: database", body);
        Assert.DoesNotContain(Canary, process.Output);
    }

    [Fact]
    public async Task Custody_up_then_gone_answers_200_then_503_naming_custody()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var socket = Socket();
        var health = HostProcess.FreePort();

        using var process = HostProcess.Start(
            "Hosted",
            Connections(Databases("Hosted"), database)
                .Concat(Custody(socket))
                .Append($"--Gatekeep:HealthPort={health}")
                .Append($"--Gatekeep:PublicPort={HostProcess.FreePort()}"));

        var up = await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation);
        Assert.Equal((HttpStatusCode.OK, "healthy"), up);

        socket.Dispose();

        var gone = await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation);
        Assert.Equal((HttpStatusCode.ServiceUnavailable, "unhealthy: custody"), gone);
    }

    [Theory]
    [InlineData(503)]
    [InlineData(501)]
    [InlineData(429)]
    public async Task Sealed_uninitialized_or_standby_OpenBao_answers_503_naming_custody(int openBaoStatus)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var socket = Socket(openBaoStatus);
        var health = HostProcess.FreePort();

        using var process = HostProcess.Start(
            "Admin",
            Connections(Databases("Admin"), database)
                .Concat(Custody(socket))
                .Append($"--Gatekeep:HealthPort={health}")
                .Append($"--Gatekeep:PublicPort={HostProcess.FreePort()}"));

        var answer = await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation);
        Assert.Equal((HttpStatusCode.ServiceUnavailable, "unhealthy: custody"), answer);

        // Once OpenBao is active the same host is healthy, so the status decided it.
        socket.Status = 200;
        Assert.Equal((HttpStatusCode.OK, "healthy"), await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation));
    }

    [Fact]
    public async Task Health_is_served_only_on_the_health_port()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var (health, publicPort) = HostProcess.FreePorts();

        using var process = HostProcess.Start(
            "Hosted",
            Connections(Databases("Hosted"), database)
                .Concat(Custody())
                .Append($"--Gatekeep:HealthPort={health}")
                .Append($"--Gatekeep:PublicPort={publicPort}"));

        Assert.Equal(HttpStatusCode.OK, (await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await process.GetAsync(publicPort, HealthEndpoint, Timeout, Cancellation)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await process.GetAsync(health, "/", Timeout, Cancellation)).Status);
    }

    [Fact]
    public async Task Health_port_listens_on_loopback_only()
    {
        // Story 1.11: no other container, Caddy included, can reach health. The public port,
        // on every address, shows the non-loopback address itself is reachable.
        var address = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(a => a.Address)
            .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));
        // The test container always has one: its address on the Docker network.
        Assert.NotNull(address);

        var database = await postgres.NewMigratedDatabaseAsync();
        var (health, publicPort) = HostProcess.FreePorts();

        using var process = HostProcess.Start(
            "Admin",
            Connections(Databases("Admin"), database)
                .Concat(Custody())
                .Append($"--Gatekeep:HealthPort={health}")
                .Append($"--Gatekeep:PublicPort={publicPort}"));

        // Health answering means Kestrel has bound every endpoint it will.
        Assert.Equal(HttpStatusCode.OK, (await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation)).Status);

        using (var reachable = new TcpClient())
        {
            await reachable.ConnectAsync(address, publicPort, Cancellation);
        }

        using var client = new TcpClient();
        var refused = await Assert.ThrowsAsync<SocketException>(
            async () => await client.ConnectAsync(address, health, Cancellation));
        Assert.Equal(SocketError.ConnectionRefused, refused.SocketErrorCode);
    }

    [Fact]
    public async Task Worker_listens_on_no_port_but_health_even_when_given_a_public_port()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var (health, publicPort) = HostProcess.FreePorts();

        using var process = HostProcess.Start(
            "Worker",
            Connections(Databases("Worker"), database)
                .Concat(Custody())
                .Append($"--Gatekeep:HealthPort={health}")
                .Append($"--Gatekeep:PublicPort={publicPort}"));

        // Health answering means Kestrel has bound every endpoint it will.
        Assert.Equal(HttpStatusCode.OK, (await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation)).Status);

        using var client = new TcpClient();
        var refused = await Assert.ThrowsAsync<SocketException>(
            async () => await client.ConnectAsync(IPAddress.Loopback, publicPort, Cancellation));
        Assert.Equal(SocketError.ConnectionRefused, refused.SocketErrorCode);
    }

    [Fact]
    public async Task Health_port_equal_to_the_public_port_refuses()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var port = HostProcess.FreePort();

        using var process = HostProcess.Start(
            "Admin",
            Connections(Databases("Admin"), database)
                .Concat(Custody())
                .Append($"--Gatekeep:HealthPort={port}")
                .Append($"--Gatekeep:PublicPort={port}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains("Gatekeep:HealthPort", output);
    }

    private const string ConformanceSetting = "--Gatekeep:ConformanceTenant=conformance";

    /// <summary>Story 4.14 (AD-25): with GATEKEEP_CONFORMANCE_TENANT set, a Prod Tenant anywhere refuses the start.</summary>
    [Theory]
    [InlineData("Hosted")]
    [InlineData("Admin")]
    public async Task Host_with_the_conformance_Tenant_set_and_a_Prod_Tenant_refuses_to_start(string host)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        await TestTenants.InsertAsync(postgres.SuperuserConnection(database), Guid.CreateVersion7(), label: "prod");

        using var process = HostProcess.Start(
            host,
            Connections(Databases(host), database)
                .Concat(Custody())
                .Append(ConformanceSetting)
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}")
                .Append($"--Gatekeep:PublicPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains($"Host.{host} refuses to start: GATEKEEP_CONFORMANCE_TENANT is set and a Prod Tenant exists.", output, StringComparison.Ordinal);
    }

    /// <summary>Story 4.14: a label the host can't read is never taken for "no Prod".</summary>
    [Theory]
    [InlineData("Hosted")]
    [InlineData("Admin")]
    public async Task Host_with_the_conformance_Tenant_set_and_an_unreadable_database_refuses_to_start(string host)
    {
        var (name, role) = Databases(host)[0];

        using var process = HostProcess.Start(
            host,
            Custody()
                .Append($"--ConnectionStrings:{name}=Host=127.0.0.1;Port={HostProcess.FreePort()};Database=gatekeep;Username={role};Password={PostgresFixture.Password};Timeout=2")
                .Append(ConformanceSetting)
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}")
                .Append($"--Gatekeep:PublicPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains($"Host.{host} refuses to start: GATEKEEP_CONFORMANCE_TENANT is set and whether a Prod Tenant exists couldn't be read", output, StringComparison.Ordinal);
        Assert.DoesNotContain(PostgresFixture.Password, output, StringComparison.Ordinal);
    }

    /// <summary>Story 4.14: a value that isn't a usable Tenant Subdomain is a refused setting, named and never echoed.</summary>
    [Theory]
    [InlineData("Hosted", "Bad_Name")]
    [InlineData("Admin", "Bad_Name")]
    [InlineData("Hosted", "admin")]
    [InlineData("Admin", "-conformance")]
    public async Task Host_with_a_malformed_conformance_Tenant_refuses_naming_the_setting(string host, string value)
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        using var process = HostProcess.Start(
            host,
            Connections(Databases(host), database)
                .Concat(Custody())
                .Append($"--Gatekeep:ConformanceTenant={value}")
                .Append($"--Gatekeep:HealthPort={HostProcess.FreePort()}"));
        var output = await process.WaitForExitAsync(Timeout, Cancellation);

        Assert.Equal(1, process.ExitCode);
        Assert.Contains($"Host.{host} refuses to start. Missing or unsafe settings: Gatekeep:ConformanceTenant.", output, StringComparison.Ordinal);
    }

    /// <summary>Story 4.14: with the conformance Tenant set and no Prod Tenant, the host starts, and says so.</summary>
    [Theory]
    [InlineData("Hosted")]
    [InlineData("Admin")]
    public async Task Host_with_the_conformance_Tenant_set_and_no_Prod_Tenant_starts(string host)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        await TestTenants.InsertAsync(postgres.SuperuserConnection(database), Guid.CreateVersion7(), label: "staging");
        var health = HostProcess.FreePort();

        using var process = HostProcess.Start(
            host,
            Connections(Databases(host), database)
                .Concat(Custody())
                .Append(ConformanceSetting)
                .Append($"--Gatekeep:HealthPort={health}")
                .Append($"--Gatekeep:PublicPort={HostProcess.FreePort()}"));
        var (status, _) = await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Contains("GATEKEEP_CONFORMANCE_TENANT set", process.Output, StringComparison.Ordinal);
    }

    /// <summary>Story 4.14: a deleted Tenant is no Tenant, whatever its label was, so a deleted Prod Tenant doesn't block the start.</summary>
    [Theory]
    [InlineData("Hosted")]
    [InlineData("Admin")]
    public async Task Host_with_the_conformance_Tenant_set_and_only_a_deleted_Prod_Tenant_starts(string host)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        await TestTenants.InsertAsync(postgres.SuperuserConnection(database), Guid.CreateVersion7(), status: "deleted", label: "prod");
        var health = HostProcess.FreePort();

        using var process = HostProcess.Start(
            host,
            Connections(Databases(host), database)
                .Concat(Custody())
                .Append(ConformanceSetting)
                .Append($"--Gatekeep:HealthPort={health}")
                .Append($"--Gatekeep:PublicPort={HostProcess.FreePort()}"));
        var (status, _) = await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Contains("GATEKEEP_CONFORMANCE_TENANT set", process.Output, StringComparison.Ordinal);
        Assert.DoesNotContain("refuses to start", process.Output, StringComparison.Ordinal);
    }

    /// <summary>Story 4.14: an empty GATEKEEP_CONFORMANCE_TENANT, as Compose passes it by default, is off: a Prod Tenant is fine.</summary>
    [Theory]
    [InlineData("Hosted")]
    [InlineData("Admin")]
    public async Task Host_with_an_empty_conformance_Tenant_and_a_Prod_Tenant_starts_normally(string host)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        await TestTenants.InsertAsync(postgres.SuperuserConnection(database), Guid.CreateVersion7(), label: "prod");
        var health = HostProcess.FreePort();

        using var process = HostProcess.Start(
            host,
            Connections(Databases(host), database)
                .Concat(Custody())
                .Append("--Gatekeep:ConformanceTenant=")
                .Append($"--Gatekeep:HealthPort={health}")
                .Append($"--Gatekeep:PublicPort={HostProcess.FreePort()}"));
        var (status, _) = await process.GetAsync(health, HealthEndpoint, Timeout, Cancellation);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.DoesNotContain("GATEKEEP_CONFORMANCE_TENANT", process.Output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("  ", true)]
    [InlineData("ChangeMe", true)]
    [InlineData(" postgres ", true)]
    [InlineData("isolation-test-only", true)]
    [InlineData("fifteen-chars-x", true)]
    [InlineData("sixteen-chars-xy", false)]
    public void Password_check_uses_the_one_defaults_list(string? password, bool unsafePassword)
    {
        Assert.Equal(unsafePassword, SecretDefaults.IsUnsafePassword(password));
    }

    public void Dispose()
    {
        foreach (var socket in _sockets)
        {
            socket.Dispose();
        }

        Directory.Delete(_directory, recursive: true);
    }

    private static IReadOnlyList<(string Name, string Role)> Databases(string host) => host switch
    {
        "Hosted" => [("Hosted", TableRegistry.Hosted)],
        "Admin" => [("Admin", TableRegistry.Admin)],
        "Worker" =>
        [
            ("Dispatch", TableRegistry.Dispatch),
            ("Worker", TableRegistry.Worker),
            ("Sealer", TableRegistry.Sealer),
            ("Retention", TableRegistry.Retention),
        ],
        _ => throw new ArgumentOutOfRangeException(nameof(host)),
    };

    private IEnumerable<string> Connections(IReadOnlyList<(string Name, string Role)> databases, string database) =>
        databases.Select(d => $"--ConnectionStrings:{d.Name}={postgres.RoleConnection(d.Role, database)}");

    /// <summary>Custody settings for an OpenBao stand-in that answers 200, or for <paramref name="socket"/>.</summary>
    private IEnumerable<string> Custody(FakeOpenBaoSocket? socket = null) =>
    [
        $"--Custody:SocketPath={(socket ?? Socket()).Path}",
        $"--Custody:RoleIdFile={SecretFile("role-id", Guid.NewGuid().ToString())}",
        $"--Custody:SecretIdFile={SecretFile("secret-id", Guid.NewGuid().ToString())}",
    ];

    private FakeOpenBaoSocket Socket(int status = 200)
    {
        var socket = new FakeOpenBaoSocket(status);
        _sockets.Add(socket);
        return socket;
    }

    private string SecretFile(string name, string contents)
    {
        var path = Path.Combine(_directory, $"{name}-{Guid.NewGuid():N}");
        File.WriteAllText(path, contents);
        return path;
    }
}
