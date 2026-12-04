using System.Net;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Npgsql;
using Xunit;
using static Gatekeep.Tests.Isolation.Tenancy.TenantRequests;

namespace Gatekeep.Tests.Isolation.Users;

/// <summary>
/// Story 5.2 (FR-30, AD-5) on the real Host.Admin and PostgreSQL: <c>GET /api/v1/tenants/{tenantId}/users/{userId}</c>.
/// Every Tenant Role reads one of the path Tenant's Users with its last login and up to 50 live Sessions, newest first, in
/// its own scope; the body holds exactly the named members at both levels, each Session's public ses_ ID (Story 5.4) but never its row ID or identifier hash; a
/// malformed, unknown or other Tenant's ID is the same 404, and another Tenant's Admin is 403. One test or more per row of
/// the story's I/O matrix; the canary row is <c>admin.tenant-users</c> in <c>CanaryFlows</c>.
/// </summary>
public sealed class UserDetailApiTests(PostgresFixture postgres)
{
    private static readonly string[] Members =
        ["connection", "createdAt", "email", "emailVerified", "id", "lastLoginAt", "moreSessions", "sessions", "status"];

    private static readonly string[] SessionMembers = ["authenticatedAt", "connection", "expiresAt", "id", "methods", "startedAt"];

    private const string Timestamp = @"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static TheoryData<string> Roles => ["owner", "editor", "viewer"];

    [Theory]
    [MemberData(nameof(Roles))]
    public async Task A_signed_in_User_shows_its_profile_last_login_and_live_Session_to_any_Tenant_Role(string role)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var database = await InsertConnectionAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "signed.in@b.test", verified: true, database);
        var authTime = DateTimeOffset.UtcNow.AddMinutes(-5);
        var session = await InsertSessionAsync(host, tenant, user, authTime, idle: TimeSpan.FromHours(1), absolute: TimeSpan.FromDays(1), connection: database);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, role);

        using var response = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(user)), cookie);
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        var detail = Detail(response, body);

        Assert.Equal(Public(user), detail.GetProperty("id").GetString());
        Assert.Equal("signed.in@b.test", detail.GetProperty("email").GetString());
        Assert.True(detail.GetProperty("emailVerified").GetBoolean());
        Assert.Equal("database", detail.GetProperty("connection").GetString());
        Assert.Equal("active", detail.GetProperty("status").GetString());
        Assert.Matches(Timestamp, detail.GetProperty("createdAt").GetString()!);
        Assert.Equal(Iso(authTime), detail.GetProperty("lastLoginAt").GetString());
        Assert.False(detail.GetProperty("moreSessions").GetBoolean());

        var only = Assert.Single(detail.GetProperty("sessions").EnumerateArray());
        Assert.Equal(Iso(authTime), only.GetProperty("authenticatedAt").GetString());
        Assert.Equal(Iso(session.CreatedAt), only.GetProperty("startedAt").GetString());
        Assert.Equal(["pwd"], only.GetProperty("methods").EnumerateArray().Select(m => m.GetString()));
        Assert.Equal("database", only.GetProperty("connection").GetString());
        // The earlier of its idle and absolute expiry.
        Assert.Equal(Iso(session.IdleExpiresAt), only.GetProperty("expiresAt").GetString());

        // Story 5.4: its public ses_ ID, for Revoke, and never its row ID or its identifier's hash.
        Assert.Equal(PublicId.Format(PublicIdType.Session, session.Id), only.GetProperty("id").GetString());
        AssertNoSessionSecret(body, session);
        Assert.DoesNotContain(user.ToString("D"), body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(tenant.ToString("D"), body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(database.ToString("D"), body, StringComparison.OrdinalIgnoreCase);

        // A read: nothing is written.
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
    }

    [Fact]
    public async Task A_re_authenticated_Session_shows_its_start_and_its_sign_in_apart()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "again@b.test", verified: true, connection: null);
        // Started two hours ago and re-authenticated five minutes ago. (user_session CHECKs idle <= absolute, so a live
        // Session's expiry is always its idle one; no row can have the absolute first.)
        var started = DateTimeOffset.UtcNow.AddHours(-2);
        var authTime = DateTimeOffset.UtcNow.AddMinutes(-5);
        var session = await InsertSessionAsync(host, tenant, user, authTime, idle: TimeSpan.FromHours(4), absolute: TimeSpan.FromDays(1), createdAt: started);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");

        using var response = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(user)), cookie);
        var detail = Detail(response, await response.Content.ReadAsStringAsync(Cancellation));

        var only = Assert.Single(detail.GetProperty("sessions").EnumerateArray());
        Assert.Equal(Iso(started), only.GetProperty("startedAt").GetString());
        Assert.Equal(Iso(authTime), only.GetProperty("authenticatedAt").GetString());
        Assert.Equal(Iso(session.IdleExpiresAt), only.GetProperty("expiresAt").GetString());
        Assert.Equal(Iso(authTime), detail.GetProperty("lastLoginAt").GetString());
    }

    [Fact]
    public async Task A_User_that_never_signed_in_has_no_last_login_and_no_Sessions()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "never@b.test", verified: false, connection: null);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");

        using var response = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(user)), cookie);
        var detail = Detail(response, await response.Content.ReadAsStringAsync(Cancellation));

        Assert.Equal(JsonValueKind.Null, detail.GetProperty("lastLoginAt").ValueKind);
        Assert.Empty(detail.GetProperty("sessions").EnumerateArray());
        Assert.False(detail.GetProperty("moreSessions").GetBoolean());
        Assert.False(detail.GetProperty("emailVerified").GetBoolean());
        Assert.Equal("unverified", detail.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, detail.GetProperty("connection").ValueKind);
    }

    [Fact]
    public async Task Ended_and_expired_Sessions_arent_listed_but_still_give_the_last_login()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "gone@b.test", verified: true, connection: null);
        var now = DateTimeOffset.UtcNow;
        // Ended by logout, the newest sign-in; past its idle expiry; and past both expiries.
        var ended = await InsertSessionAsync(host, tenant, user, now.AddMinutes(-2), TimeSpan.FromHours(1), TimeSpan.FromDays(1), ended: true);
        var idle = await InsertSessionAsync(host, tenant, user, now.AddHours(-3), TimeSpan.FromHours(-1), TimeSpan.FromDays(1));
        var absolute = await InsertSessionAsync(host, tenant, user, now.AddDays(-3), TimeSpan.FromDays(-2), TimeSpan.FromDays(-1));
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");

        using var response = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(user)), cookie);
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        var detail = Detail(response, body);

        Assert.Empty(detail.GetProperty("sessions").EnumerateArray());
        Assert.False(detail.GetProperty("moreSessions").GetBoolean());
        Assert.Equal(Iso(now.AddMinutes(-2)), detail.GetProperty("lastLoginAt").GetString());
        foreach (var session in new[] { ended, idle, absolute })
        {
            AssertNoSessionSecret(body, session);
            Assert.DoesNotContain(PublicId.Format(PublicIdType.Session, session.Id), body, StringComparison.Ordinal);
        }

        Assert.DoesNotContain("logout", body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Fifty_one_live_Sessions_list_the_fifty_newest_and_say_more_exist()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "busy@b.test", verified: true, connection: null);
        var start = DateTimeOffset.UtcNow.AddHours(-2);
        var sessions = new List<InsertedSession>();
        for (var i = 0; i < 51; i++)
        {
            sessions.Add(await InsertSessionAsync(host, tenant, user, start.AddMinutes(i), TimeSpan.FromHours(4), TimeSpan.FromDays(1), createdAt: start.AddMinutes(i)));
        }

        // Another User's live Session is never listed.
        var other = await InsertUserAsync(host, tenant, "other@b.test", verified: true, connection: null);
        await InsertSessionAsync(host, tenant, other, DateTimeOffset.UtcNow.AddMinutes(-1), TimeSpan.FromHours(1), TimeSpan.FromDays(1));
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");

        using var response = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(user)), cookie);
        var detail = Detail(response, await response.Content.ReadAsStringAsync(Cancellation));

        var listed = detail.GetProperty("sessions").EnumerateArray().Select(s => s.GetProperty("startedAt").GetString()).ToList();
        Assert.Equal(sessions.Skip(1).Reverse().Select(s => Iso(s.CreatedAt)), listed);
        Assert.True(detail.GetProperty("moreSessions").GetBoolean());
        Assert.Equal(Iso(start.AddMinutes(50)), detail.GetProperty("lastLoginAt").GetString());
        Assert.All(detail.GetProperty("sessions").EnumerateArray(), s => Assert.Equal(JsonValueKind.Null, s.GetProperty("connection").ValueKind));
    }

    /// <summary>
    /// Story 5.4: two live Sessions started at the same instant are listed by their row ID, highest first, so the order is
    /// stable from one read to the next and a revoked row's neighbour is always the same one.
    /// </summary>
    [Fact]
    public async Task Live_Sessions_started_at_the_same_instant_are_listed_by_ID_highest_first()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "twins@b.test", verified: true, connection: null);
        var started = DateTimeOffset.UtcNow.AddMinutes(-30);
        var first = await InsertSessionAsync(host, tenant, user, started, TimeSpan.FromHours(4), TimeSpan.FromDays(1), createdAt: started);
        var second = await InsertSessionAsync(host, tenant, user, started, TimeSpan.FromHours(4), TimeSpan.FromDays(1), createdAt: started);
        Assert.Equal(first.CreatedAt, second.CreatedAt);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");

        using var response = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(user)), cookie);
        var detail = Detail(response, await response.Content.ReadAsStringAsync(Cancellation));

        // PostgreSQL orders a uuid by its bytes, as the ordinal order of its lower-case text.
        var expected = new[] { first.Id, second.Id }
            .OrderByDescending(id => id.ToString("D"), StringComparer.Ordinal)
            .Select(id => PublicId.Format(PublicIdType.Session, id));
        var listed = detail.GetProperty("sessions").EnumerateArray().Select(s => s.GetProperty("id").GetString()).ToList();
        Assert.Equal(expected, listed);
    }

    [Fact]
    public async Task Another_Tenants_User_an_unknown_one_and_a_malformed_ID_are_the_same_404()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        var ofB = await InsertUserAsync(host, b, "theirs@b.test", verified: true, connection: null);
        await InsertSessionAsync(host, b, ofB, DateTimeOffset.UtcNow.AddMinutes(-1), TimeSpan.FromHours(1), TimeSpan.FromDays(1));
        var (viewerA, _, _) = await RoleSessionAsync(host, a, "viewer");

        var bodies = new List<string>();
        foreach (var id in new[]
        {
            Public(ofB),
            Public(Guid.CreateVersion7()),
            "abc",
            PublicId.Format(PublicIdType.Application, Guid.CreateVersion7()),
            PublicId.Format(PublicIdType.Session, Guid.CreateVersion7()),
            "usr_" + new string('a', 25),
            "usr_" + new string('a', 27),
            Public(ofB).ToUpperInvariant(),
        })
        {
            using var response = await host.SendAsync(HttpMethod.Get, UserPath(a, Uri.EscapeDataString(id)), viewerA);
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal("not_found", await CodeAsync(response));
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            var body = await response.Content.ReadAsStringAsync(Cancellation);
            Assert.DoesNotContain("theirs", body, StringComparison.Ordinal);
            bodies.Add(WithoutTraceId(body));
        }

        // Another Tenant's User answers exactly as an unknown one: only the trace ID differs.
        Assert.Single(bodies.Distinct(StringComparer.Ordinal));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{a}'"));
    }

    [Fact]
    public async Task An_Admin_without_a_role_in_the_path_Tenant_is_403_and_reads_nothing()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        var user = await InsertUserAsync(host, a, "hidden@b.test", verified: true, connection: null);
        var (ownerB, _, _) = await RoleSessionAsync(host, b, "owner");

        foreach (var id in new[] { Public(user), "abc" })
        {
            using var response = await host.SendAsync(HttpMethod.Get, UserPath(a, id), ownerB);
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Equal("access_denied", await CodeAsync(response));
            Assert.DoesNotContain("hidden", await response.Content.ReadAsStringAsync(Cancellation), StringComparison.Ordinal);
        }

        // Each refusal is audited as every Tenant capability refusal is.
        Assert.Equal(2L, await host.ScalarAsync<long>($"SELECT count(*) FROM deployment_audit_event WHERE type_code = 'admin.access.denied' AND target_id = '{a}'"));
    }

    [Fact]
    public async Task No_Session_is_401()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);

        using var response = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(Guid.CreateVersion7())));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    /// <summary>Management decides again (AD-5): a machine of another Tenant and an Admin with no grant are refused; one of the path Tenant reads.</summary>
    [Fact]
    public async Task Management_refuses_a_principal_without_the_capability()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var a = Guid.CreateVersion7();
        var b = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(postgres.SuperuserConnection(database), TestTenants.InsertSql(a, b));
        var user = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            postgres.SuperuserConnection(database), $"INSERT INTO \"user\" (tenant_id, id, email, created_at) VALUES ('{a}', '{user}', 'm@b.test', now())");
        var users = ManagementContract.CreateUsers(AuditContract.CreateAppender());

        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, database));
        await using var scope = await TenantScope.BeginAsync(source, a, Cancellation);
        var context = scope.CreateCommandContext();
        Assert.Equal(UserDetailStatus.Forbidden, (await users.GetAsync(context, TestOnlyMachinePrincipal.For(b), null, a, user, 50, Cancellation)).Status);

        var admin = new Gatekeep.Modules.Admins.Contracts.AdminPrincipal(Guid.CreateVersion7(), DeploymentOwner: true);
        Assert.Equal(UserDetailStatus.Forbidden, (await users.GetAsync(context, admin, null, a, user, 50, Cancellation)).Status);

        var own = await users.GetAsync(context, TestOnlyMachinePrincipal.For(a), null, a, user, 50, Cancellation);
        Assert.Equal(UserDetailStatus.Done, own.Status);
        Assert.Equal(user, own.Detail!.User.Id);
        Assert.Empty(own.Detail.Sessions);
        Assert.Null(own.Detail.LastLoginAt);

        Assert.Equal(UserDetailStatus.NotFound, (await users.GetAsync(context, TestOnlyMachinePrincipal.For(a), null, a, Guid.CreateVersion7(), 50, Cancellation)).Status);
        await scope.CommitAsync(Cancellation);
    }

    /// <summary>
    /// gk_admin reads a Session's metadata and, since Story 5.4, its row ID for Revoke, but never its identifier's hash or its
    /// end reason: the grant, not the query, keeps them out.
    /// </summary>
    [Theory]
    [InlineData("id_hash")]
    [InlineData("end_reason")]
    public async Task Admin_cant_read_a_Sessions_identifier_hash_or_end_reason(string column)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var a = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(postgres.SuperuserConnection(database), TestTenants.InsertSql(a, Guid.CreateVersion7()));

        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, database));
        await using var scope = await TenantScope.BeginAsync(source, a, Cancellation);
        await using var command = scope.CreateCommandContext().CreateCommand();
        command.CommandText = $"SELECT {column} FROM user_session LIMIT 1";

        var error = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(Cancellation));
        Assert.Contains("permission denied", error.MessageText);
    }

    private sealed record InsertedSession(Guid Id, byte[] IdHash, DateTimeOffset CreatedAt, DateTimeOffset IdleExpiresAt);

    private static async Task<Guid> InsertUserAsync(AdminHost host, Guid tenant, string email, bool verified, Guid? connection)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at, created_at) VALUES ('{tenant}', '{id}', '{email}', {(verified ? "now()" : "NULL")}, now())");
        if (connection is { } database)
        {
            const string Hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$detailhashdetailhashdet";
            await PostgresFixture.ExecuteAsync(
                host.Superuser,
                $"INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status) VALUES ('{tenant}', gen_random_uuid(), '{id}', '{database}', '{Hash}', 'active')");
        }

        return id;
    }

    /// <summary>
    /// A Session row as the superuser writes it: <paramref name="authTime"/>, idle and absolute expiry that far from now, a
    /// random identifier hash, and ended by logout when <paramref name="ended"/>.
    /// </summary>
    private static async Task<InsertedSession> InsertSessionAsync(
        AdminHost host,
        Guid tenant,
        Guid user,
        DateTimeOffset authTime,
        TimeSpan idle,
        TimeSpan absolute,
        Guid? connection = null,
        bool ended = false,
        DateTimeOffset? createdAt = null)
    {
        var id = Guid.CreateVersion7();
        var hash = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var now = Micro(DateTimeOffset.UtcNow);
        var created = Micro(createdAt ?? authTime);
        var idleAt = Micro(now + idle);
        var absoluteAt = Micro(now + absolute);
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, connection_id, idle_expires_at, absolute_expires_at, created_at, ended_at, end_reason)
            VALUES ('{tenant}', '{id}', '{user}', '\x{Convert.ToHexString(hash)}', ARRAY['pwd'], '{Sql(Micro(authTime))}',
                    {(connection is { } c ? $"'{c}'" : "NULL")}, '{Sql(idleAt)}', '{Sql(absoluteAt)}', '{Sql(created)}',
                    {(ended ? "now(), 'logout'" : "NULL, NULL")})
            """);
        return new InsertedSession(id, hash, created, idleAt <= absoluteAt ? idleAt : absoluteAt);
    }

    /// <summary>Story 5.4: a Session's public ses_ ID may show, but never its raw row ID or any encoding of its identifier's hash.</summary>
    private static void AssertNoSessionSecret(string body, InsertedSession session)
    {
        Assert.DoesNotContain(session.Id.ToString("D"), body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(session.Id.ToString("N"), body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToHexString(session.IdHash), body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(session.IdHash), body, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(session.IdHash).TrimEnd('=').Replace('+', '-').Replace('/', '_'), body, StringComparison.Ordinal);
    }

    /// <summary>The body's members at both levels are exactly the named ones, and it is no-store.</summary>
    private static JsonElement Detail(HttpResponseMessage response, string body)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(body);
        var root = json.RootElement.Clone();
        Assert.Equal(Members, root.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.All(root.GetProperty("sessions").EnumerateArray(), s =>
        {
            Assert.Equal(SessionMembers, s.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
            Assert.Matches(Timestamp, s.GetProperty("startedAt").GetString()!);
            Assert.Matches(Timestamp, s.GetProperty("authenticatedAt").GetString()!);
            Assert.Matches(Timestamp, s.GetProperty("expiresAt").GetString()!);
        });
        return root;
    }

    private static string WithoutTraceId(string body)
    {
        using var json = JsonDocument.Parse(body);
        return JsonSerializer.Serialize(json.RootElement.EnumerateObject()
            .Where(p => p.Name != "traceId")
            .ToDictionary(p => p.Name, p => p.Value.Clone()));
    }

    private static string UserPath(Guid tenant, string userId) => $"/api/v1/tenants/{Id(tenant)}/users/{userId}";

    private static string Public(Guid id) => PublicId.Format(PublicIdType.User, id);

    /// <summary>As the API writes a time: UTC, milliseconds.</summary>
    private static string Iso(DateTimeOffset instant) =>
        instant.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture);

    private static DateTimeOffset Micro(DateTimeOffset value) =>
        new DateTimeOffset(value.UtcTicks - (value.UtcTicks % TimeSpan.TicksPerMicrosecond), TimeSpan.Zero);

    private static string Sql(DateTimeOffset value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.ffffff+00", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>The Tenant's database Connection, as Tenant creation writes it, as the superuser.</summary>
    private static async Task<Guid> InsertConnectionAsync(AdminHost host, Guid tenant)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(host.Superuser, $"INSERT INTO connection (tenant_id, id, kind) VALUES ('{tenant}', '{id}', 'database')");
        return id;
    }
}
