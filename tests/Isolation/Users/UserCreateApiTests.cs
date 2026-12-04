using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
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
/// Story 5.3 (FR-31, AD-5) on the real Host.Admin and PostgreSQL: <c>POST /api/v1/tenants/{tenantId}/users</c> creates a
/// User with an email, unverified, with no password and marked as an Admin's; <c>POST …/users/{userId}/verification</c>
/// issues an account setup link, stored as its SHA-256 only, and queues the verification email carrying it, encrypted under
/// the Tenant's payload key. Neither answers, audits or logs the link. One test or more per Admin row of the story's I/O
/// matrix; the Hosted Login rows are <c>AccountSetupTests</c>, and the canary row is <c>admin.tenant-users</c> in
/// <c>CanaryFlows</c>.
/// </summary>
public sealed class UserCreateApiTests(PostgresFixture postgres)
{
    private static readonly string[] Members = ["connection", "createdAt", "email", "id", "status"];

    private const string Created = "identity.user.created";

    private const string Sent = "identity.user.verification_sent";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static TheoryData<string> Managers => ["owner", "editor"];

    [Theory]
    [MemberData(nameof(Managers))]
    public async Task An_Editor_or_Owner_creates_an_unverified_User_with_the_email_trimmed_as_entered(string role)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, role);

        using var response = await CreateAsync(host, cookie, csrf, tenant, """{"email":" New@X.test "}""");
        var body = await response.Content.ReadAsStringAsync(Cancellation);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(body);
        var root = json.RootElement;
        Assert.Equal(Members, root.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal("New@X.test", root.GetProperty("email").GetString());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("connection").ValueKind);
        Assert.Equal("unverified", root.GetProperty("status").GetString());
        Assert.Matches(@"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$", root.GetProperty("createdAt").GetString()!);

        var publicId = root.GetProperty("id").GetString()!;
        Assert.True(PublicId.TryParse(PublicIdType.User, publicId, out var user));
        Assert.Equal($"/api/v1/tenants/{Id(tenant)}/users/{publicId}", response.Headers.Location?.OriginalString);
        Assert.DoesNotContain(user.ToString("D"), body, StringComparison.OrdinalIgnoreCase);

        // Stored as entered, but trimmed; unverified, with no credential, and an Admin's.
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM \"user\" WHERE tenant_id = '{tenant}' AND id = '{user}' AND email = 'New@X.test' "
            + "AND email_verified_at IS NULL AND created_by_admin_at IS NOT NULL AND created_by_admin_at = created_at"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM password_credential WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM one_time_token WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM job WHERE tenant_id = '{tenant}'"));

        // Its event names the Admin as Actor and the User as target, and holds no email.
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Created}' AND actor_kind = 'admin' "
            + $"AND actor_id = '{admin}' AND target_kind = 'user' AND target_id = '{user}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND to_jsonb(audit_event)::text ILIKE '%new@x.test%'"));
    }

    [Fact]
    public async Task An_address_the_Tenant_has_in_any_case_is_409_with_nothing_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        await InsertUserAsync(host, tenant, "taken@x.test", verified: true);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var users = await UsersAsync(host, tenant);

        foreach (var email in new[] { "taken@x.test", "TAKEN@X.TEST", " Taken@x.test " })
        {
            using var response = await CreateAsync(host, cookie, csrf, tenant, JsonSerializer.Serialize(new { email }));
            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
            Assert.Equal("user_email_taken", await CodeAsync(response));
        }

        // A second Admin create of the same new address is the same 409.
        using (var first = await CreateAsync(host, cookie, csrf, tenant, """{"email":"fresh@x.test"}"""))
        {
            Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        }

        using (var again = await CreateAsync(host, cookie, csrf, tenant, """{"email":"Fresh@X.test"}"""))
        {
            Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
            Assert.Equal("user_email_taken", await CodeAsync(again));
        }

        Assert.Equal(users + 1, await UsersAsync(host, tenant));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Created));
    }

    [Fact]
    public async Task The_same_address_in_another_Tenant_is_created()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        await InsertUserAsync(host, b, "shared@x.test", verified: true);
        var (cookie, csrf, _) = await RoleSessionAsync(host, a, "editor");

        using var response = await CreateAsync(host, cookie, csrf, a, """{"email":"shared@x.test"}""");

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{a}' AND email = 'shared@x.test'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{b}' AND email = 'shared@x.test'"));
    }

    public static TheoryData<string, string> BadBodies => new()
    {
        { """{"email":""}""", "required" },
        { """{"email":"   "}""", "required" },
        { "{}", "required" },
        { """{"email":null}""", "required" },
        { """{"email":5}""", "required" },
        { "not json", "required" },
        { """{"email":"x"}""", "invalid" },
        { """{"email":"a b@x.test"}""", "invalid" },
        { """{"email":"a@b@x.test"}""", "invalid" },
        { """{"email":"a\u0001@x.test"}""", "invalid" },
        // Story 5.3: an address the email worker would refuse, so it could never get a link.
        { """{"email":"a,b@c.test"}""", "invalid" },
        { """{"email":"a<b>@c.test"}""", "invalid" },
        { JsonSerializer.Serialize(new { email = new string('a', 245) + "@x.test.yy" }), "too_long" },
    };

    [Theory]
    [MemberData(nameof(BadBodies))]
    public async Task A_bad_email_or_body_is_400_user_invalid_naming_the_email_field(string body, string reason)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");

        using var response = await CreateAsync(host, cookie, csrf, tenant, body);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("user_invalid", await CodeAsync(response));
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        var error = Assert.Single(json.RootElement.GetProperty("errors").EnumerateArray());
        Assert.Equal("email", error.GetProperty("field").GetString());
        Assert.Equal(JsonValueKind.Null, error.GetProperty("index").ValueKind);
        Assert.Equal(reason, error.GetProperty("reason").GetString());
        Assert.Equal(0L, await UsersAsync(host, tenant));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Created));
    }

    [Fact]
    public async Task An_email_of_254_characters_is_created_and_an_extra_field_is_ignored()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var email = new string('a', 244) + "@x.test.yy";
        Assert.Equal(254, email.Length);

        using var response = await CreateAsync(host, cookie, csrf, tenant, JsonSerializer.Serialize(new { email, password = "never-taken", name = "x" }));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM password_credential WHERE tenant_id = '{tenant}'"));
    }

    [Fact]
    public async Task A_Viewer_is_403_on_both_POSTs_and_nothing_is_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "pending@x.test", verified: false);
        var transit = new PayloadTransit(host);
        var (cookie, csrf, viewer) = await RoleSessionAsync(host, tenant, "viewer");

        using (var create = await CreateAsync(host, cookie, csrf, tenant, """{"email":"viewer.made@x.test"}"""))
        {
            Assert.Equal(HttpStatusCode.Forbidden, create.StatusCode);
            Assert.Equal("access_denied", await CodeAsync(create));
        }

        using (var send = await SendAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.Forbidden, send.StatusCode);
            Assert.Equal("access_denied", await CodeAsync(send));
        }

        Assert.Equal(1L, await UsersAsync(host, tenant));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM one_time_token WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM job WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.Empty(transit.Encrypted);
        Assert.Equal(2L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM deployment_audit_event WHERE type_code = 'admin.access.denied' AND actor_id = '{viewer}' AND target_id = '{tenant}'"));
    }

    [Fact]
    public async Task An_Admin_without_a_role_in_the_path_Tenant_is_403_and_No_Session_is_401()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        var user = await InsertUserAsync(host, a, "hidden@x.test", verified: false);
        var (ownerB, csrfB, _) = await RoleSessionAsync(host, b, "owner");

        using (var create = await host.SendAsync(
                   HttpMethod.Post, UsersPath(a), ownerB, csrfB, AdminHost.Origin, """{"email":"x@x.test"}""", [(Header, Id(a))]))
        {
            Assert.Equal(HttpStatusCode.Forbidden, create.StatusCode);
        }

        using (var send = await host.SendAsync(HttpMethod.Post, VerificationPath(a, Public(user)), ownerB, csrfB, AdminHost.Origin, headers: [(Header, Id(a))]))
        {
            Assert.Equal(HttpStatusCode.Forbidden, send.StatusCode);
        }

        using (var anonymous = await host.SendAsync(HttpMethod.Post, UsersPath(a), origin: AdminHost.Origin, body: """{"email":"x@x.test"}""", headers: [(Header, Id(a))]))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        }

        Assert.Equal(1L, await UsersAsync(host, a));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM one_time_token WHERE tenant_id = '{a}'"));
    }

    [Fact]
    public async Task Send_issues_one_hashed_setup_link_and_queues_the_verification_email_carrying_it_encrypted()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var transit = new PayloadTransit(host);
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, "editor");
        var user = await CreatedUserAsync(host, cookie, csrf, tenant, "setup.me@x.test");

        using var response = await SendAsync(host, cookie, csrf, tenant, Public(user));
        var body = await response.Content.ReadAsStringAsync(Cancellation);

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal("{}", body);

        // The link went only to custody, under the Tenant's payload key, in the Tenant-prefixed link shape.
        var encryption = Assert.Single(transit.Encrypted);
        Assert.StartsWith("payload-", encryption.Key, StringComparison.Ordinal);
        var link = encryption.Plaintext;
        Assert.StartsWith(Id(tenant) + ".", link, StringComparison.Ordinal);

        // One unused link, stored as its SHA-256 only, with no credential or Application, for 24 hours.
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM one_time_token WHERE tenant_id = '{tenant}' AND user_id = '{user}' AND purpose = 'account_setup' "
            + $"AND token_hash = '\\x{Hash(link)}' AND credential_id IS NULL AND application_id IS NULL AND used_at IS NULL "
            + "AND expires_at = created_at + interval '24 hours'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM one_time_token WHERE tenant_id = '{tenant}'"));

        // One email job, its credential the ciphertext custody answered.
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM job WHERE tenant_id = '{tenant}' AND type = 'notifications.email.send'"));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM job_payload WHERE tenant_id = '{tenant}' AND ciphertext = '{encryption.Ciphertext}'"));

        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Sent}' AND actor_kind = 'admin' "
            + $"AND actor_id = '{admin}' AND target_kind = 'user' AND target_id = '{user}'"));

        // No row, response or log holds the link or any part of it.
        var random = link[(link.IndexOf('.', StringComparison.Ordinal) + 1)..];
        Assert.DoesNotContain(random, body, StringComparison.Ordinal);
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND to_jsonb(audit_event)::text LIKE '%{random}%'"));
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM job_payload WHERE tenant_id = '{tenant}' AND to_jsonb(job_payload)::text LIKE '%{random}%'"));
        await host.StopAsync();
        Assert.DoesNotContain(random, host.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sending_again_deletes_the_first_link_so_only_the_second_is_usable()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var transit = new PayloadTransit(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var user = await CreatedUserAsync(host, cookie, csrf, tenant, "twice@x.test");

        foreach (var _ in new[] { 1, 2 })
        {
            using var response = await SendAsync(host, cookie, csrf, tenant, Public(user));
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        }

        Assert.Equal(2, transit.Encrypted.Count);
        var (first, second) = (transit.Encrypted[0].Plaintext, transit.Encrypted[1].Plaintext);
        Assert.NotEqual(first, second);
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM one_time_token WHERE tenant_id = '{tenant}' AND token_hash = '\\x{Hash(first)}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM one_time_token WHERE tenant_id = '{tenant}' AND token_hash = '\\x{Hash(second)}'"));
        Assert.Equal(2L, await host.ScalarAsync<long>($"SELECT count(*) FROM job WHERE tenant_id = '{tenant}' AND type = 'notifications.email.send'"));
        Assert.Equal(2L, await TenantEventsAsync(host, tenant, Sent));
    }

    [Fact]
    public async Task A_verified_User_is_409_user_already_verified_and_one_with_a_password_409_user_has_password()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var transit = new PayloadTransit(host);
        var verified = await InsertUserAsync(host, tenant, "done@x.test", verified: true);
        // A Dev Tenant with verification off leaves an unverified User with an active password.
        var withPassword = await InsertUserAsync(host, tenant, "unverified.active@x.test", verified: false, password: "active");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");

        using (var response = await SendAsync(host, cookie, csrf, tenant, Public(verified)))
        {
            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
            Assert.Equal("user_already_verified", await CodeAsync(response));
        }

        using (var response = await SendAsync(host, cookie, csrf, tenant, Public(withPassword)))
        {
            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
            Assert.Equal("user_has_password", await CodeAsync(response));
        }

        Assert.Empty(transit.Encrypted);
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM one_time_token WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM job WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Sent));
    }

    [Fact]
    public async Task A_User_with_only_a_pending_password_from_sign_up_gets_a_link()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var transit = new PayloadTransit(host);
        var user = await InsertUserAsync(host, tenant, "signed.up@x.test", verified: false, password: "pending");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");

        using var response = await SendAsync(host, cookie, csrf, tenant, Public(user));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Single(transit.Encrypted);
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM one_time_token WHERE tenant_id = '{tenant}' AND user_id = '{user}' AND purpose = 'account_setup'"));
    }

    [Fact]
    public async Task Another_Tenants_User_an_unknown_one_and_a_malformed_ID_are_the_same_404()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        var transit = new PayloadTransit(host);
        var ofB = await InsertUserAsync(host, b, "theirs@x.test", verified: false);
        var (editorA, csrf, _) = await RoleSessionAsync(host, a, "editor");

        foreach (var id in new[] { Public(ofB), Public(Guid.CreateVersion7()), "abc", PublicId.Format(PublicIdType.Session, Guid.CreateVersion7()) })
        {
            using var response = await SendAsync(host, editorA, csrf, a, Uri.EscapeDataString(id));
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal("not_found", await CodeAsync(response));
        }

        Assert.Empty(transit.Encrypted);
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM one_time_token"));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM job WHERE type = 'notifications.email.send'"));
    }

    [Fact]
    public async Task Custody_refusing_the_link_is_503_and_rolls_back_the_link_and_its_event()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var transit = new PayloadTransit(host) { Refuse = true };
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var user = await CreatedUserAsync(host, cookie, csrf, tenant, "sealed@x.test");

        using var response = await SendAsync(host, cookie, csrf, tenant, Public(user));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM one_time_token WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM job WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Sent));
    }

    /// <summary>Management decides again (AD-5): a machine of another Tenant and an Admin with no grant are refused; one of the path Tenant creates.</summary>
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
        var admin = new Gatekeep.Modules.Admins.Contracts.AdminPrincipal(Guid.CreateVersion7(), DeploymentOwner: true);

        Assert.Equal(UserCreateStatus.Forbidden, (await users.CreateAsync(context, TestOnlyMachinePrincipal.For(b), null, a, "m@x.test", Cancellation)).Status);
        Assert.Equal(UserCreateStatus.Forbidden, (await users.CreateAsync(context, admin, null, a, "m@x.test", Cancellation)).Status);
        Assert.Equal(UserVerificationStatus.Forbidden, await users.SendVerificationAsync(context, null, TestOnlyMachinePrincipal.For(b), null, a, Guid.CreateVersion7(), Cancellation));
        Assert.Equal(UserVerificationStatus.Forbidden, await users.SendVerificationAsync(context, null, admin, null, a, Guid.CreateVersion7(), Cancellation));

        var own = await users.CreateAsync(context, TestOnlyMachinePrincipal.For(a), null, a, " m@x.test ", Cancellation);
        Assert.Equal(UserCreateStatus.Done, own.Status);
        Assert.Equal("m@x.test", own.User!.Email);

        // With no custody, no email can be queued: Unavailable, and the caller rolls the link back.
        Assert.Equal(UserVerificationStatus.Unavailable, await users.SendVerificationAsync(context, null, TestOnlyMachinePrincipal.For(a), null, a, own.User.Id, Cancellation));
        await scope.CommitAsync(Cancellation);
    }

    /// <summary>gk_admin inserts a setup link's hash but never reads one: the grant, not the query, keeps it out.</summary>
    [Theory]
    [InlineData("SELECT token_hash FROM one_time_token")]
    [InlineData("SELECT id FROM one_time_token")]
    [InlineData("SELECT password_hash FROM password_credential")]
    [InlineData("UPDATE one_time_token SET used_at = now()")]
    public async Task Admin_cant_read_a_links_hash_or_use_one(string sql)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var a = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(postgres.SuperuserConnection(database), TestTenants.InsertSql(a, Guid.CreateVersion7()));

        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, database));
        await using var scope = await TenantScope.BeginAsync(source, a, Cancellation);
        await using var command = scope.CreateCommandContext().CreateCommand();
        command.CommandText = sql;

        var error = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(Cancellation));
        Assert.Contains("permission denied", error.MessageText);
    }

    private static Task<HttpResponseMessage> CreateAsync(AdminHost host, string cookie, string csrf, Guid tenant, string body) =>
        host.SendAsync(HttpMethod.Post, UsersPath(tenant), cookie, csrf, AdminHost.Origin, body, [(Header, Id(tenant))]);

    private static Task<HttpResponseMessage> SendAsync(AdminHost host, string cookie, string csrf, Guid tenant, string userId) =>
        host.SendAsync(HttpMethod.Post, VerificationPath(tenant, userId), cookie, csrf, AdminHost.Origin, headers: [(Header, Id(tenant))]);

    /// <summary>A User the API created, by its ID.</summary>
    private static async Task<Guid> CreatedUserAsync(AdminHost host, string cookie, string csrf, Guid tenant, string email)
    {
        using var response = await CreateAsync(host, cookie, csrf, tenant, JsonSerializer.Serialize(new { email }));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        Assert.True(PublicId.TryParse(PublicIdType.User, json.RootElement.GetProperty("id").GetString(), out var id));
        return id;
    }

    /// <summary>A User as the superuser writes one, with a password credential of <paramref name="password"/>'s status when given.</summary>
    private static async Task<Guid> InsertUserAsync(AdminHost host, Guid tenant, string email, bool verified, string? password = null)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at, created_at) VALUES ('{tenant}', '{id}', '{email}', {(verified ? "now()" : "NULL")}, now())");
        if (password is not null)
        {
            const string Hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$createhashcreatehashcre";
            await PostgresFixture.ExecuteAsync(
                host.Superuser,
                $"INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status) VALUES ('{tenant}', gen_random_uuid(), '{id}', gen_random_uuid(), '{Hash}', '{password}')");
        }

        return id;
    }

    private static Task<long> UsersAsync(AdminHost host, Guid tenant) =>
        host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{tenant}'");

    private static string UsersPath(Guid tenant) => $"/api/v1/tenants/{Id(tenant)}/users";

    private static string VerificationPath(Guid tenant, string userId) => $"/api/v1/tenants/{Id(tenant)}/users/{userId}/verification";

    private static string Public(Guid id) => PublicId.Format(PublicIdType.User, id);

    /// <summary>The hex of the SHA-256 of a link's ASCII bytes, as one is stored.</summary>
    private static string Hash(string link) => Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(link)));

    /// <summary>
    /// The OpenBao stand-in's Transit encrypt for <c>payload-</c> keys: each request's key and plaintext are recorded, and it
    /// answers a ciphertext that holds neither, or 503 while <see cref="Refuse"/> is set.
    /// </summary>
    internal sealed class PayloadTransit
    {
        private readonly ConcurrentQueue<Encryption> _encrypted = new();

        public PayloadTransit(AdminHost host)
        {
            host.OpenBao.RespondToBody = (path, body) =>
            {
                const string Encrypt = "/transit/encrypt/";
                var at = path.IndexOf(Encrypt, StringComparison.Ordinal);
                if (at < 0)
                {
                    return AdminHost.Custody(path, body);
                }

                var key = path[(at + Encrypt.Length)..].Split('?')[0];
                if (!key.StartsWith("payload-", StringComparison.Ordinal))
                {
                    return (403, """{"errors":["permission denied"]}""");
                }

                if (Refuse)
                {
                    return (503, """{"errors":["sealed"]}""");
                }

                using var json = JsonDocument.Parse(body);
                var ciphertext = "vault:v1:" + Convert.ToBase64String(Guid.NewGuid().ToByteArray());
                _encrypted.Enqueue(new Encryption(
                    key,
                    Encoding.UTF8.GetString(Convert.FromBase64String(json.RootElement.GetProperty("plaintext").GetString()!)),
                    ciphertext));
                return (200, JsonSerializer.Serialize(new { data = new { ciphertext } }));
            };
        }

        public bool Refuse { get; set; }

        public IReadOnlyList<Encryption> Encrypted => [.. _encrypted];
    }

    internal sealed record Encryption(string Key, string Plaintext, string Ciphertext);
}
