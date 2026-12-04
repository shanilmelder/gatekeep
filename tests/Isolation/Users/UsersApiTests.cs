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
/// Story 5.1 (FR-30, UX-DR12, AD-5) on the real Host.Admin and PostgreSQL: <c>GET /api/v1/tenants/{tenantId}/users</c>.
/// Every Tenant Role lists and searches the path Tenant's Users by one field, 50 a page, newest first, in its own scope; a
/// row holds only its five credential-free members; a malformed search is 400, another Tenant's Admin is 403. One test or
/// more per row of the story's I/O matrix; the canary row is <c>admin.tenant-users</c> in <c>CanaryFlows</c>.
/// </summary>
public sealed class UsersApiTests(PostgresFixture postgres)
{
    private static readonly string[] Members = ["connection", "createdAt", "email", "id", "status"];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static TheoryData<string> Roles => ["owner", "editor", "viewer"];

    [Theory]
    [MemberData(nameof(Roles))]
    public async Task Any_Tenant_Role_lists_an_empty_Tenant_as_an_empty_list(string role)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, role);

        using var response = await host.SendAsync(HttpMethod.Get, UsersPath(tenant), cookie);
        var (users, next) = await ListAsync(response);

        Assert.Empty(users);
        Assert.Null(next);
    }

    [Fact]
    public async Task Fifty_one_Users_list_as_the_fifty_newest_then_the_oldest_with_only_their_five_members()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);

        // Oldest first, each a millisecond after the last, so the order by UUIDv7 is the order made.
        var start = DateTimeOffset.UtcNow.AddMinutes(-10);
        var ids = Enumerable.Range(0, 51).Select(i => Guid.CreateVersion7(start.AddMilliseconds(i))).ToList();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            "INSERT INTO \"user\" (tenant_id, id, email, created_at, terms_accepted_url, terms_accepted_at) VALUES "
            + string.Join(", ", ids.Select((id, i) => $"('{tenant}', '{id}', 'user{i}@example.test', now(), 'https://terms.example.test/t', now())")));
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");

        using var first = await host.SendAsync(HttpMethod.Get, UsersPath(tenant), cookie);
        var (page, next) = await ListAsync(first);
        Assert.Equal(50, page.Count);
        Assert.Equal(ids.Skip(1).Reverse().Select(Public), page.Select(u => u.GetProperty("id").GetString()));
        Assert.Equal(Public(ids[1]), next);
        Assert.All(page, u =>
        {
            Assert.Equal(Members, u.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
            Assert.Matches(@"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$", u.GetProperty("createdAt").GetString()!);
            Assert.Equal("unverified", u.GetProperty("status").GetString());
            Assert.Equal(JsonValueKind.Null, u.GetProperty("connection").ValueKind);
        });
        Assert.Equal("user50@example.test", page[0].GetProperty("email").GetString());

        using var second = await host.SendAsync(HttpMethod.Get, $"{UsersPath(tenant)}?cursor={next}", cookie);
        var (last, end) = await ListAsync(second);
        Assert.Equal([Public(ids[0])], last.Select(u => u.GetProperty("id").GetString()));
        Assert.Null(end);

        // No internal UUID and no terms field reaches a response, and the read writes nothing.
        foreach (var body in new[] { await first.Content.ReadAsStringAsync(Cancellation), await second.Content.ReadAsStringAsync(Cancellation) })
        {
            Assert.All(ids, id => Assert.DoesNotContain(id.ToString("D"), body, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain("terms", body, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
    }

    [Fact]
    public async Task Each_field_finds_only_the_path_Tenants_matching_Users()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        var databaseA = await InsertConnectionAsync(host, a);
        var databaseB = await InsertConnectionAsync(host, b);

        var start = DateTimeOffset.UtcNow.AddMinutes(-10);
        var verified = Guid.CreateVersion7(start);
        var pending = Guid.CreateVersion7(start.AddMilliseconds(1));
        var bare = Guid.CreateVersion7(start.AddMilliseconds(2));
        var elsewhere = Guid.CreateVersion7(start.AddMilliseconds(3));
        var theirs = Guid.CreateVersion7(start.AddMilliseconds(4));
        var both = Guid.CreateVersion7(start.AddMilliseconds(5));
        const string Hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$cnryhashcnryhashcnryhash";
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            INSERT INTO "user" (tenant_id, id, email, email_verified_at, created_at) VALUES
              ('{a}', '{verified}', 'a@b.test', now(), now()),
              ('{a}', '{pending}', 'pending@b.test', NULL, now()),
              ('{a}', '{bare}', 'bare@b.test', NULL, now()),
              ('{a}', '{elsewhere}', 'elsewhere@b.test', now(), now()),
              ('{b}', '{theirs}', 'a@b.test', now(), now()),
              ('{a}', '{both}', 'both@b.test', now(), now());
            INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status) VALUES
              ('{a}', gen_random_uuid(), '{verified}', '{databaseA}', '{Hash}', 'active'),
              ('{a}', gen_random_uuid(), '{pending}', '{databaseA}', '{Hash}', 'pending'),
              ('{a}', gen_random_uuid(), '{elsewhere}', gen_random_uuid(), '{Hash}', 'active'),
              ('{b}', gen_random_uuid(), '{theirs}', '{databaseB}', '{Hash}', 'active'),
              ('{a}', gen_random_uuid(), '{both}', '00000000-0000-0000-0000-000000000001', '{Hash}', 'pending'),
              ('{a}', gen_random_uuid(), '{both}', '{databaseA}', '{Hash}', 'active');
            """);
        var (cookie, _, _) = await RoleSessionAsync(host, a, "viewer");

        // Exact, ignoring case, and only this Tenant's: B's User with the same address is never listed.
        var byEmail = await SearchAsync(host, cookie, a, "field=email&value=A%40B.test");
        var only = Assert.Single(byEmail);
        Assert.Equal(Public(verified), only.GetProperty("id").GetString());
        Assert.Equal("a@b.test", only.GetProperty("email").GetString());
        Assert.Equal("database", only.GetProperty("connection").GetString());
        Assert.Equal("active", only.GetProperty("status").GetString());

        // No pattern: a wildcard is the character it is, and matches no address.
        Assert.Empty(await SearchAsync(host, cookie, a, "field=email&value=a%25%40b.test"));
        Assert.Empty(await SearchAsync(host, cookie, a, "field=email&value=_%40b.test"));

        // Another Tenant's User ID is an empty list, as an unknown one is.
        Assert.Empty(await SearchAsync(host, cookie, a, $"field=user&value={Public(theirs)}"));
        Assert.Empty(await SearchAsync(host, cookie, a, $"field=user&value={Public(Guid.CreateVersion7())}"));
        Assert.Equal([Public(pending)], Ids(await SearchAsync(host, cookie, a, $"field=user&value={Public(pending)}")));

        Assert.Equal([Public(bare), Public(pending)], Ids(await SearchAsync(host, cookie, a, "field=status&value=unverified")));
        Assert.Equal([Public(both), Public(elsewhere), Public(verified)], Ids(await SearchAsync(host, cookie, a, "field=status&value=active")));

        // The database Connection: a password made under it, pending or active; one under another Connection isn't it. A
        // User holding both shows the database one, though the other's ID sorts first.
        var byConnection = await SearchAsync(host, cookie, a, "field=connection&value=database");
        Assert.Equal([Public(both), Public(pending), Public(verified)], Ids(byConnection));
        Assert.All(byConnection, u => Assert.Equal("database", u.GetProperty("connection").GetString()));

        var all = await SearchAsync(host, cookie, a, string.Empty);
        Assert.Equal([Public(both), Public(elsewhere), Public(bare), Public(pending), Public(verified)], Ids(all));
        Assert.Equal("database", all[0].GetProperty("connection").GetString());
        Assert.Equal(JsonValueKind.Null, all[1].GetProperty("connection").ValueKind);
        Assert.Equal(JsonValueKind.Null, all[2].GetProperty("connection").ValueKind);
        Assert.Equal("unverified", all[3].GetProperty("status").GetString());

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{a}'"));
    }

    [Fact]
    public async Task A_filtered_search_pages_fifty_then_the_rest_keeping_its_filter()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);

        // 51 unverified Users, oldest first, and a newer verified one the filter leaves out.
        var start = DateTimeOffset.UtcNow.AddMinutes(-10);
        var ids = Enumerable.Range(0, 51).Select(i => Guid.CreateVersion7(start.AddMilliseconds(i))).ToList();
        var active = Guid.CreateVersion7(start.AddMilliseconds(100));
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            "INSERT INTO \"user\" (tenant_id, id, email, email_verified_at, created_at) VALUES "
            + string.Join(", ", ids.Select((id, i) => $"('{tenant}', '{id}', 'user{i}@example.test', NULL, now())"))
            + $", ('{tenant}', '{active}', 'active@example.test', now(), now())");
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");
        const string Filter = "field=status&value=unverified";

        using var first = await host.SendAsync(HttpMethod.Get, $"{UsersPath(tenant)}?{Filter}", cookie);
        var (page, next) = await ListAsync(first);
        Assert.Equal(ids.Skip(1).Reverse().Select(Public), Ids(page));
        Assert.Equal(Public(ids[1]), next);

        using var second = await host.SendAsync(HttpMethod.Get, $"{UsersPath(tenant)}?{Filter}&cursor={next}", cookie);
        var (last, end) = await ListAsync(second);
        Assert.Equal([Public(ids[0])], Ids(last));
        Assert.Null(end);
    }

    [Fact]
    public async Task The_Connection_search_in_a_Tenant_with_no_database_Connection_is_an_empty_list()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO \"user\" (tenant_id, id, email, created_at) VALUES ('{tenant}', '{Guid.CreateVersion7()}', 'one@b.test', now()), ('{tenant}', '{Guid.CreateVersion7()}', 'two@b.test', now())");
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");

        Assert.Empty(await SearchAsync(host, cookie, tenant, "field=connection&value=database"));
        Assert.Equal(2, (await SearchAsync(host, cookie, tenant, string.Empty)).Count);
    }

    [Fact]
    public async Task No_response_holds_a_hash_a_credential_or_an_internal_ID()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var database = await InsertConnectionAsync(host, tenant);
        var user = Guid.CreateVersion7();
        var credential = Guid.CreateVersion7();
        const string Hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$cnryshapecnryshapecnry";
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            INSERT INTO "user" (tenant_id, id, email, email_verified_at, created_at) VALUES ('{tenant}', '{user}', 'shape@b.test', now(), now());
            INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status)
              VALUES ('{tenant}', '{credential}', '{user}', '{database}', '{Hash}', 'active');
            """);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");

        foreach (var query in new[] { string.Empty, "field=email&value=shape%40b.test", $"field=user&value={Public(user)}", "field=connection&value=database", "field=status&value=active" })
        {
            using var response = await host.SendAsync(HttpMethod.Get, $"{UsersPath(tenant)}?{query}", cookie);
            var body = await response.Content.ReadAsStringAsync(Cancellation);
            var (users, _) = await ListAsync(response);
            var row = Assert.Single(users);
            Assert.Equal(Members, row.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
            foreach (var hidden in new[] { Hash, "argon2", user.ToString("D"), credential.ToString("D"), database.ToString("D"), tenant.ToString("D"), "password" })
            {
                Assert.DoesNotContain(hidden, body, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    /// <summary>Every malformed search: a NUL, a control character, a space or an over-length address among them.</summary>
    public static TheoryData<string> Malformed => new()
    {
        "field=name&value=x",
        "value=a%40b.test",
        "field=email",
        "field=&value=",
        "field=email&value=",
        "field=status&value=suspended",
        "field=status&value=Active",
        "field=user&value=abc",
        "field=user&value=app_aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "field=connection&value=google",
        "field=connection&value=Username-Password",
        "field=email&field=email&value=a%40b.test",
        "field=email&value=a%40b.test&value=c%40d.test",
        "cursor=abc",
        "cursor=",
        "cursor=app_aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "cursor=usr_aaaaaaaaaaaaaaaaaaaaaaaaaa&cursor=usr_aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "field=email&value=a%00%40b.test",
        "field=email&value=a%07%40b.test",
        "field=email&value=%20a%40b.test",
        "field=email&value=a%40b.test%0A",
        "field=email&value=a",
        // One character over the longest address stored: 248 and "@b.test" make 255.
        "field=email&value=" + new string('a', 248) + "%40b.test",
    };

    [Theory]
    [MemberData(nameof(Malformed))]
    public async Task A_malformed_search_is_400_invalid_request(string query)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");

        using var response = await host.SendAsync(HttpMethod.Get, $"{UsersPath(tenant)}?{query}", cookie);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", await CodeAsync(response));
    }

    [Fact]
    public async Task An_Admin_without_a_role_in_the_path_Tenant_is_403_and_reads_nothing()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        await PostgresFixture.ExecuteAsync(
            host.Superuser, $"INSERT INTO \"user\" (tenant_id, id, email, created_at) VALUES ('{a}', '{Guid.CreateVersion7()}', 'hidden@b.test', now())");
        var (ownerB, _, _) = await RoleSessionAsync(host, b, "owner");

        foreach (var query in new[] { string.Empty, "field=email&value=hidden%40b.test" })
        {
            using var response = await host.SendAsync(HttpMethod.Get, $"{UsersPath(a)}?{query}", ownerB);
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

        using var response = await host.SendAsync(HttpMethod.Get, UsersPath(tenant));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    /// <summary>Management decides again (AD-5): a machine of another Tenant and an Admin with no grant are refused; one of the path Tenant lists.</summary>
    [Fact]
    public async Task Management_refuses_a_principal_without_the_capability()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var a = Guid.CreateVersion7();
        var b = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(postgres.SuperuserConnection(database), TestTenants.InsertSql(a, b));
        var users = ManagementContract.CreateUsers(AuditContract.CreateAppender());

        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, database));
        await using var scope = await TenantScope.BeginAsync(source, a, Cancellation);
        var context = scope.CreateCommandContext();
        Assert.Equal(UserListStatus.Forbidden, (await users.ListAsync(context, TestOnlyMachinePrincipal.For(b), null, a, UserSearch.All, null, 50, Cancellation)).Status);

        var admin = new Gatekeep.Modules.Admins.Contracts.AdminPrincipal(Guid.CreateVersion7(), DeploymentOwner: true);
        Assert.Equal(UserListStatus.Forbidden, (await users.ListAsync(context, admin, null, a, UserSearch.All, null, 50, Cancellation)).Status);

        var own = await users.ListAsync(context, TestOnlyMachinePrincipal.For(a), null, a, UserSearch.All, null, 50, Cancellation);
        Assert.Equal(UserListStatus.Done, own.Status);
        Assert.Empty(own.Users);
        await scope.CommitAsync(Cancellation);
    }

    private static string UsersPath(Guid tenant) => $"/api/v1/tenants/{Id(tenant)}/users";

    private static string Public(Guid id) => PublicId.Format(PublicIdType.User, id);

    private static IEnumerable<string?> Ids(IEnumerable<JsonElement> users) => users.Select(u => u.GetProperty("id").GetString());

    /// <summary>The Tenant's database Connection, as Tenant creation writes it, as the superuser.</summary>
    private static async Task<Guid> InsertConnectionAsync(AdminHost host, Guid tenant)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(host.Superuser, $"INSERT INTO connection (tenant_id, id, kind) VALUES ('{tenant}', '{id}', 'database')");
        return id;
    }

    private static async Task<List<JsonElement>> SearchAsync(AdminHost host, string cookie, Guid tenant, string query)
    {
        using var response = await host.SendAsync(HttpMethod.Get, query.Length == 0 ? UsersPath(tenant) : $"{UsersPath(tenant)}?{query}", cookie);
        var (users, next) = await ListAsync(response);
        Assert.Null(next);
        Assert.All(users, u => Assert.Equal(Members, u.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal)));
        return users;
    }

    private static async Task<(List<JsonElement> Users, string? Next)> ListAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(["nextCursor", "users"], json.RootElement.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        return (
            [.. json.RootElement.GetProperty("users").EnumerateArray().Select(u => u.Clone())],
            json.RootElement.GetProperty("nextCursor").GetString());
    }
}
