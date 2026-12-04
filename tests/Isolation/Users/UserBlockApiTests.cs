using System.Net;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Identity;
using Gatekeep.Tests.Isolation.Protocol;
using Npgsql;
using SignInSteps = Gatekeep.Modules.Authentication.Contracts.SignInSteps;
using Xunit;
using static Gatekeep.Tests.Isolation.Tenancy.TenantRequests;

namespace Gatekeep.Tests.Isolation.Users;

/// <summary>
/// Story 5.4 (FR-31, FR-48, AD-5, AD-13) on the real Host.Admin and PostgreSQL: <c>POST …/users/{userId}/block</c> sets when
/// the User was blocked and ends every one of its Sessions and Token Families through <c>RevokeAccess</c> with
/// <c>user_blocked</c>, in one command; <c>POST …/unblock</c> clears it; <c>DELETE …/sessions/{sessionId}</c> and
/// <c>DELETE …/sessions</c> end one live Session by its <c>ses_</c> ID, or all of them, with <c>admin_revoke</c>. Each is a
/// 204 for an Editor or Owner; a Viewer is 403 and a malformed, unknown or other Tenant's ID 404, with nothing written. The
/// <c>blocked</c> status wins over the others in the list, its search and the detail. One test or more per Admin row of the
/// story's I/O matrix; the Hosted Login and refresh rows are <see cref="UserBlockSignInTests"/>, and the canary row is
/// <c>admin.tenant-users</c> in <c>CanaryFlows</c>.
/// </summary>
public sealed class UserBlockApiTests(PostgresFixture postgres)
{
    private const string Blocked = "identity.user.blocked";

    private const string Unblocked = "identity.user.unblocked";

    private const string Revoked = "sessions.access.revoked";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static TheoryData<string> Managers => ["owner", "editor"];

    /// <summary>
    /// FR-48 "User blocked": the block ends both of the User's live Sessions with <c>user_blocked</c> and revokes their
    /// families and refresh tokens, through <c>RevokeAccess</c>, and leaves another User's untouched.
    /// </summary>
    [Theory]
    [MemberData(nameof(Managers))]
    [Trait("FR-48", "User blocked")]
    public async Task Blocking_ends_every_Session_and_Token_Family_of_the_User_and_names_the_Admin(string role)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "blocked.me@x.test");
        var other = await InsertUserAsync(host, tenant, "bystander@x.test");
        var first = await InsertSessionAsync(host, tenant, user, application);
        var second = await InsertSessionAsync(host, tenant, user, application);
        var spared = await InsertSessionAsync(host, tenant, other, application);
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, role);

        using var response = await ActionAsync(host, cookie, csrf, HttpMethod.Post, BlockPath(tenant, Public(user)), tenant);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{tenant}' AND id = '{user}' AND blocked_at IS NOT NULL"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{tenant}' AND id = '{other}' AND blocked_at IS NOT NULL"));

        foreach (var session in new[] { first, second })
        {
            await AssertEndedAsync(host, tenant, session, "user_blocked");
        }

        await AssertLiveAsync(host, tenant, spared);

        // Both events name the Admin, and the User as their target.
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Blocked}' AND actor_kind = 'admin' "
            + $"AND actor_id = '{admin}' AND target_kind = 'user' AND target_id = '{user}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Revoked}' AND actor_kind = 'admin' AND actor_id = '{admin}'"));

        // The detail and the list say blocked, with no live Session.
        using var detail = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(user)), cookie);
        using var json = JsonDocument.Parse(await detail.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal("blocked", json.RootElement.GetProperty("status").GetString());
        Assert.Empty(json.RootElement.GetProperty("sessions").EnumerateArray());
    }

    [Fact]
    public async Task Blocking_twice_is_409_user_already_blocked_with_nothing_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "twice@x.test");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");

        using (var first = await ActionAsync(host, cookie, csrf, HttpMethod.Post, BlockPath(tenant, Public(user)), tenant))
        {
            Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        }

        var at = await host.ScalarAsync<DateTime>($"SELECT blocked_at FROM \"user\" WHERE tenant_id = '{tenant}' AND id = '{user}'");
        var events = await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'");

        using var again = await ActionAsync(host, cookie, csrf, HttpMethod.Post, BlockPath(tenant, Public(user)), tenant);

        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        Assert.Equal("user_already_blocked", await CodeAsync(again));
        Assert.Equal(at, await host.ScalarAsync<DateTime>($"SELECT blocked_at FROM \"user\" WHERE tenant_id = '{tenant}' AND id = '{user}'"));
        Assert.Equal(events, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
    }

    [Fact]
    public async Task Unblocking_clears_the_block_names_the_Admin_and_revokes_nothing_and_a_User_not_blocked_is_409()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "unblock.me@x.test", blocked: true);
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, "owner");

        using (var response = await ActionAsync(host, cookie, csrf, HttpMethod.Post, UnblockPath(tenant, Public(user)), tenant))
        {
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        }

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{tenant}' AND id = '{user}' AND blocked_at IS NULL"));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Unblocked}' AND actor_kind = 'admin' "
            + $"AND actor_id = '{admin}' AND target_kind = 'user' AND target_id = '{user}'"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Revoked));

        var events = await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'");
        using var again = await ActionAsync(host, cookie, csrf, HttpMethod.Post, UnblockPath(tenant, Public(user)), tenant);

        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        Assert.Equal("user_not_blocked", await CodeAsync(again));
        Assert.Equal(events, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
    }

    /// <summary>
    /// FR-48 "Admin revoke": revoking one Session by its <c>ses_</c> ID ends it with <c>admin_revoke</c> and revokes its
    /// family and refresh token through <c>RevokeAccess</c>; the User's other Session is untouched.
    /// </summary>
    [Fact]
    [Trait("FR-48", "Admin revoke")]
    public async Task Revoking_one_Session_ends_it_and_its_Token_Family_and_spares_the_others()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "revoke.one@x.test");
        var target = await InsertSessionAsync(host, tenant, user, application);
        var kept = await InsertSessionAsync(host, tenant, user, application);
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, "editor");

        using var response = await ActionAsync(
            host, cookie, csrf, HttpMethod.Delete, SessionPath(tenant, Public(user), PublicId.Format(PublicIdType.Session, target.Id)), tenant);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        await AssertEndedAsync(host, tenant, target, "admin_revoke");
        await AssertLiveAsync(host, tenant, kept);
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Revoked}' AND actor_kind = 'admin' AND actor_id = '{admin}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{tenant}' AND blocked_at IS NOT NULL"));
    }

    [Fact]
    public async Task Revoking_all_Sessions_ends_each_with_admin_revoke_and_a_User_with_none_is_204_too()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "revoke.all@x.test");
        var quiet = await InsertUserAsync(host, tenant, "no.sessions@x.test");
        var sessions = new[] { await InsertSessionAsync(host, tenant, user, application), await InsertSessionAsync(host, tenant, user, application) };
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, "editor");

        using (var response = await ActionAsync(host, cookie, csrf, HttpMethod.Delete, SessionsPath(tenant, Public(user)), tenant))
        {
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        }

        foreach (var session in sessions)
        {
            await AssertEndedAsync(host, tenant, session, "admin_revoke");
        }

        using (var none = await ActionAsync(host, cookie, csrf, HttpMethod.Delete, SessionsPath(tenant, Public(quiet)), tenant))
        {
            Assert.Equal(HttpStatusCode.NoContent, none.StatusCode);
        }

        // One sessions.access.revoked per call, by the Admin, about its User: the User with no Session's call too.
        Assert.Equal(2L, await TenantEventsAsync(host, tenant, Revoked));
        foreach (var target in new[] { user, quiet })
        {
            Assert.Equal(1L, await host.ScalarAsync<long>(
                $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Revoked}' AND actor_kind = 'admin' "
                + $"AND actor_id = '{admin}' AND target_kind = 'user' AND target_id = '{target}'"));
        }

        // Revoking isn't blocking.
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{tenant}' AND blocked_at IS NOT NULL"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Blocked));
    }

    [Fact]
    public async Task Another_Users_an_ended_another_Tenants_or_a_malformed_Session_is_404_with_nothing_ended()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, a);
        var applicationB = await InsertApplicationAsync(host, b);
        var user = await InsertUserAsync(host, a, "mine@x.test");
        var other = await InsertUserAsync(host, a, "theirs@x.test");
        var ofOther = await InsertSessionAsync(host, a, other, application);
        var ended = await InsertSessionAsync(host, a, user, application, ended: true);
        var userB = await InsertUserAsync(host, b, "elsewhere@x.test");
        var ofB = await InsertSessionAsync(host, b, userB, applicationB);
        var (cookie, csrf, _) = await RoleSessionAsync(host, a, "editor");

        foreach (var id in new[]
        {
            PublicId.Format(PublicIdType.Session, ofOther.Id),
            PublicId.Format(PublicIdType.Session, ended.Id),
            PublicId.Format(PublicIdType.Session, ofB.Id),
            PublicId.Format(PublicIdType.Session, Guid.CreateVersion7()),
            Public(user),
            "abc",
        })
        {
            using var response = await ActionAsync(host, cookie, csrf, HttpMethod.Delete, SessionPath(a, Public(user), Uri.EscapeDataString(id)), a);
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal("not_found", await CodeAsync(response));
        }

        await AssertLiveAsync(host, a, ofOther);
        await AssertLiveAsync(host, b, ofB);
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code = '{Revoked}'"));
    }

    public static TheoryData<string, string> Actions => new()
    {
        { "POST", "block" },
        { "POST", "unblock" },
        { "DELETE", "sessions/ses_aaaaaaaaaaaaaaaaaaaaaaaaaa" },
        { "DELETE", "sessions" },
    };

    [Theory]
    [MemberData(nameof(Actions))]
    public async Task Another_Tenants_User_an_unknown_one_and_a_malformed_ID_are_the_same_404(string method, string action)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        var ofB = await InsertUserAsync(host, b, "theirs@x.test", blocked: action == "unblock");
        var (editorA, csrf, _) = await RoleSessionAsync(host, a, "editor");

        foreach (var id in new[] { Public(ofB), Public(Guid.CreateVersion7()), "abc", PublicId.Format(PublicIdType.Session, Guid.CreateVersion7()) })
        {
            using var response = await ActionAsync(host, editorA, csrf, new HttpMethod(method), $"{UserPath(a, Uri.EscapeDataString(id))}/{action}", a);
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal("not_found", await CodeAsync(response));
        }

        Assert.Equal(action == "unblock" ? 1L : 0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{ofB}' AND blocked_at IS NOT NULL"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code IN ('{Blocked}', '{Unblocked}', '{Revoked}')"));
    }

    [Theory]
    [MemberData(nameof(Actions))]
    public async Task A_Viewer_is_403_and_nothing_is_written(string method, string action)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "viewed@x.test", blocked: action == "unblock");
        var session = await InsertSessionAsync(host, tenant, user, application);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "viewer");
        var path = action.StartsWith("sessions/", StringComparison.Ordinal)
            ? SessionPath(tenant, Public(user), PublicId.Format(PublicIdType.Session, session.Id))
            : $"{UserPath(tenant, Public(user))}/{action}";

        using var response = await ActionAsync(host, cookie, csrf, new HttpMethod(method), path, tenant);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("access_denied", await CodeAsync(response));
        Assert.Equal(action == "unblock" ? 1L : 0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{user}' AND blocked_at IS NOT NULL"));
        await AssertLiveAsync(host, tenant, session);
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code IN ('{Blocked}', '{Unblocked}', '{Revoked}')"));
    }

    [Fact]
    public async Task Blocked_wins_over_the_other_statuses_in_the_list_and_its_search()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var active = await InsertUserAsync(host, tenant, "active@x.test");
        var unverified = await InsertUserAsync(host, tenant, "unverified@x.test", verified: false);
        var blockedActive = await InsertUserAsync(host, tenant, "blocked.active@x.test", blocked: true);
        var blockedUnverified = await InsertUserAsync(host, tenant, "blocked.unverified@x.test", verified: false, blocked: true);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");

        Assert.Equal(
            new[] { Public(blockedActive), Public(blockedUnverified) }.Order(StringComparer.Ordinal),
            (await SearchAsync(host, cookie, tenant, "field=status&value=blocked")).Order(StringComparer.Ordinal));
        Assert.Equal([Public(active)], await SearchAsync(host, cookie, tenant, "field=status&value=active"));
        Assert.Equal([Public(unverified)], await SearchAsync(host, cookie, tenant, "field=status&value=unverified"));

        using var list = await host.SendAsync(HttpMethod.Get, UsersPath(tenant), cookie);
        using var json = JsonDocument.Parse(await list.Content.ReadAsStringAsync(Cancellation));
        var statuses = json.RootElement.GetProperty("users").EnumerateArray()
            .ToDictionary(u => u.GetProperty("id").GetString()!, u => u.GetProperty("status").GetString());
        Assert.Equal("blocked", statuses[Public(blockedActive)]);
        Assert.Equal("blocked", statuses[Public(blockedUnverified)]);
        Assert.Equal("active", statuses[Public(active)]);
        Assert.Equal("unverified", statuses[Public(unverified)]);
    }

    /// <summary>Management decides again (AD-5): a machine of another Tenant and an Admin with no grant are refused; one of the path Tenant acts.</summary>
    [Fact]
    public async Task Management_refuses_a_principal_without_the_capability()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var a = Guid.CreateVersion7();
        var b = Guid.CreateVersion7();
        var user = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            postgres.SuperuserConnection(database),
            $"{TestTenants.InsertSql(a, b)}; INSERT INTO \"user\" (tenant_id, id, email, email_verified_at, created_at) VALUES ('{a}', '{user}', 'm@x.test', now(), now())");
        var users = ManagementContract.CreateUsers(AuditContract.CreateAppender());

        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, database));
        await using var scope = await TenantScope.BeginAsync(source, a, Cancellation);
        var context = scope.CreateCommandContext();
        var admin = new Gatekeep.Modules.Admins.Contracts.AdminPrincipal(Guid.CreateVersion7(), DeploymentOwner: true);

        foreach (var principal in new Gatekeep.Modules.Admins.Contracts.Principal[] { TestOnlyMachinePrincipal.For(b), admin })
        {
            Assert.Equal(UserBlockActionStatus.Forbidden, await users.BlockAsync(context, principal, null, a, user, Cancellation));
            Assert.Equal(UserBlockActionStatus.Forbidden, await users.UnblockAsync(context, principal, null, a, user, Cancellation));
            Assert.Equal(UserSessionRevokeStatus.Forbidden, await users.RevokeSessionAsync(context, principal, null, a, user, Guid.CreateVersion7(), Cancellation));
            Assert.Equal(UserSessionRevokeStatus.Forbidden, await users.RevokeSessionsAsync(context, principal, null, a, user, Cancellation));
        }

        // As gk_admin, the path Tenant's machine blocks, revokes and unblocks: the grants cover RevokeAccess's reads.
        var own = TestOnlyMachinePrincipal.For(a);
        Assert.Equal(UserBlockActionStatus.Done, await users.BlockAsync(context, own, null, a, user, Cancellation));
        Assert.Equal(UserBlockActionStatus.AlreadyBlocked, await users.BlockAsync(context, own, null, a, user, Cancellation));
        Assert.Equal(UserSessionRevokeStatus.Done, await users.RevokeSessionsAsync(context, own, null, a, user, Cancellation));
        Assert.Equal(UserSessionRevokeStatus.NotFound, await users.RevokeSessionAsync(context, own, null, a, user, Guid.CreateVersion7(), Cancellation));
        Assert.Equal(UserBlockActionStatus.Done, await users.UnblockAsync(context, own, null, a, user, Cancellation));
        Assert.Equal(UserBlockActionStatus.NotBlocked, await users.UnblockAsync(context, own, null, a, user, Cancellation));
        Assert.Equal(UserBlockActionStatus.NotFound, await users.BlockAsync(context, own, null, a, Guid.CreateVersion7(), Cancellation));
        await scope.CommitAsync(Cancellation);
    }

    private sealed record InsertedSession(Guid Id, Guid Authorization, Guid RefreshToken);

    /// <summary>The Session has ended with <paramref name="reason"/>, and its family and refresh token are revoked.</summary>
    private static async Task AssertEndedAsync(AdminHost host, Guid tenant, InsertedSession session, string reason)
    {
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM user_session WHERE tenant_id = '{tenant}' AND id = '{session.Id}' AND ended_at IS NOT NULL AND end_reason = '{reason}'"));
        Assert.Equal("revoked", await host.ScalarAsync<string>($"SELECT status FROM \"authorization\" WHERE tenant_id = '{tenant}' AND id = '{session.Authorization}'"));
        Assert.Equal("revoked", await host.ScalarAsync<string>($"SELECT status FROM token WHERE tenant_id = '{tenant}' AND id = '{session.RefreshToken}'"));
    }

    /// <summary>The Session is live, and its family and refresh token valid.</summary>
    private static async Task AssertLiveAsync(AdminHost host, Guid tenant, InsertedSession session)
    {
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_session WHERE tenant_id = '{tenant}' AND id = '{session.Id}' AND ended_at IS NULL"));
        Assert.Equal("valid", await host.ScalarAsync<string>($"SELECT status FROM \"authorization\" WHERE tenant_id = '{tenant}' AND id = '{session.Authorization}'"));
        Assert.Equal("valid", await host.ScalarAsync<string>($"SELECT status FROM token WHERE tenant_id = '{tenant}' AND id = '{session.RefreshToken}'"));
    }

    private static async Task<Guid> InsertApplicationAsync(AdminHost host, Guid tenant)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(host.Superuser, TestTenants.ApplicationSql(tenant, id));
        return id;
    }

    /// <summary>A User as the superuser writes one, blocked when <paramref name="blocked"/>.</summary>
    private static async Task<Guid> InsertUserAsync(AdminHost host, Guid tenant, string email, bool verified = true, bool blocked = false)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at, created_at, blocked_at) "
            + $"VALUES ('{tenant}', '{id}', '{email}', {(verified ? "now()" : "NULL")}, now(), {(blocked ? "now()" : "NULL")})");
        return id;
    }

    /// <summary>A live Session, or one ended by logout, with one Token Family of <paramref name="application"/> holding a refresh token.</summary>
    private static async Task<InsertedSession> InsertSessionAsync(AdminHost host, Guid tenant, Guid user, Guid application, bool ended = false)
    {
        var session = new InsertedSession(Guid.CreateVersion7(), Guid.CreateVersion7(), Guid.CreateVersion7());
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at, ended_at, end_reason)
            VALUES ('{tenant}', '{session.Id}', '{user}', sha256('{session.Id}'::bytea), ARRAY['pwd'], now(), now() + interval '3 days',
                    now() + interval '7 days', now(), {(ended ? "now(), 'logout'" : "NULL, NULL")});
            INSERT INTO "authorization" (tenant_id, id, application_id, user_session_id, status, type, concurrency_token)
            VALUES ('{tenant}', '{session.Authorization}', '{application}', '{session.Id}', 'valid', 'ad-hoc', gen_random_uuid());
            INSERT INTO token (tenant_id, id, application_id, authorization_id, type, status, concurrency_token)
            VALUES ('{tenant}', '{session.RefreshToken}', '{application}', '{session.Authorization}', 'refresh_token', 'valid', gen_random_uuid());
            """);
        return session;
    }

    private static Task<HttpResponseMessage> ActionAsync(AdminHost host, string cookie, string csrf, HttpMethod method, string path, Guid tenant) =>
        host.SendAsync(method, path, cookie, csrf, AdminHost.Origin, headers: [(Header, Id(tenant))]);

    /// <summary>The IDs a search answers, in its order.</summary>
    private static async Task<string[]> SearchAsync(AdminHost host, string cookie, Guid tenant, string query)
    {
        using var response = await host.SendAsync(HttpMethod.Get, $"{UsersPath(tenant)}?{query}", cookie);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return [.. json.RootElement.GetProperty("users").EnumerateArray().Select(u => u.GetProperty("id").GetString()!)];
    }

    private static string UsersPath(Guid tenant) => $"/api/v1/tenants/{Id(tenant)}/users";

    private static string UserPath(Guid tenant, string userId) => $"{UsersPath(tenant)}/{userId}";

    private static string BlockPath(Guid tenant, string userId) => $"{UserPath(tenant, userId)}/block";

    private static string UnblockPath(Guid tenant, string userId) => $"{UserPath(tenant, userId)}/unblock";

    private static string SessionsPath(Guid tenant, string userId) => $"{UserPath(tenant, userId)}/sessions";

    private static string SessionPath(Guid tenant, string userId, string sessionId) => $"{SessionsPath(tenant, userId)}/{sessionId}";

    private static string Public(Guid id) => PublicId.Format(PublicIdType.User, id);
}

/// <summary>
/// Story 5.4's Hosted Login and refresh rows (FR-31, FR-48), through the real Hosted Login surface, PostgreSQL as
/// <c>gk_hosted</c> and OpenBao: a blocked User's correct password is the <c>blocked</c> step, with no Session, code or
/// event of a sign-in; its wrong password is the same Incorrect as any User's; once unblocked the same sign-in succeeds; and
/// a refresh token issued before the block is <c>invalid_grant</c>.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class UserBlockSignInTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.user-block.test";
    private const string HostB = "beta.user-block.test";
    private const string Known = "blocked.user@example.com";
    private const string WrongPassword = "Wrong-Horse-9battery";

    [Fact]
    public async Task A_blocked_Users_correct_password_is_the_blocked_step_and_after_unblock_it_signs_in()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Known);
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE id = '{user}'");
        await using var host = await flow.StartHostAsync();

        var browser = await flow.BeginAsync(host, HostA);
        using (var password = await browser.IdentifyAsync(Known))
        using (var blocked = await browser.LogInAsync(password, SignUpFlow.Password))
        {
            Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
            Assert.False(string.IsNullOrEmpty(SignUpFlow.Data(blocked).GetProperty("tenant").GetString()));
            Assert.Equal(JsonValueKind.Null, blocked.RootElement.GetProperty("csrfToken").ValueKind);
        }

        // No Session, code or completed transaction, and no sign-in event of either kind about the User.
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("authorization"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "completed_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("audit_event", $"type_code = 'authentication.signin.succeeded' AND target_id = '{user}'"));
        Assert.Equal(0L, await flow.RowsAsync("audit_event", $"type_code = 'authentication.signin.failed' AND target_id = '{user}'"));
        // The transaction is still at the Password step: only the identifier is done.
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"completed_steps = ARRAY['{SignInSteps.Identifier}']::text[]"));

        // A wrong password stays the uniform Incorrect: Blocked is never shown before the password is right.
        var wrong = await flow.BeginAsync(host, HostA);
        using (var password = await wrong.IdentifyAsync(Known))
        using (var refused = await wrong.LogInAsync(password, WrongPassword))
        {
            Assert.Equal(StepNames.Password, SignUpFlow.Name(refused));
            Assert.Equal(PasswordErrors.Incorrect, SignUpFlow.Data(refused).GetProperty("error").GetString());
        }

        // Unblocked, the same sign-in succeeds.
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = NULL WHERE id = '{user}'");
        var again = await flow.BeginAsync(host, HostA);
        using (var password = await again.IdentifyAsync(Known))
        using (var redirect = await again.LogInAsync(password, SignUpFlow.Password))
        {
            Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        }

        Assert.Equal(1L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task A_refresh_token_issued_before_the_block_is_invalid_grant()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, CodeFlowSetup.Callback, pkce, flow.UserA, scope: "openid offline_access");
        using var issued = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, CodeFlowSetup.Callback, pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, issued.Status);

        // Blocked in the race before its family was revoked: the refresh itself refuses.
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE id = '{flow.UserA}'");

        using var refused = await CodeFlow.RefreshAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, issued.RefreshToken);

        Assert.Equal("invalid_grant", refused.Error);
        Assert.False(refused.Body.RootElement.TryGetProperty("access_token", out _));

        // The refused token was burnt: unblocking the User doesn't make it usable again.
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = NULL WHERE id = '{flow.UserA}'");
        using var again = await CodeFlow.RefreshAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, issued.RefreshToken);

        Assert.Equal("invalid_grant", again.Error);
        Assert.False(again.Body.RootElement.TryGetProperty("access_token", out _));
    }

    /// <summary>
    /// T1: a blocked User whose email isn't verified gets the <c>blocked</c> step for its correct password, before Email
    /// verification required: no link, no email job and no move to Registered.
    /// </summary>
    [Fact]
    public async Task A_blocked_unverified_Users_correct_password_is_the_blocked_step_and_sends_no_link()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Known, verified: false);
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE id = '{user}'");
        await using var host = await flow.StartHostAsync();
        var jobs = host.Jobs.Jobs.Count;

        var browser = await flow.BeginAsync(host, HostA);
        using (var password = await browser.IdentifyAsync(Known))
        using (var blocked = await browser.LogInAsync(password, SignUpFlow.Password))
        {
            Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        }

        Assert.Equal(0L, await flow.RowsAsync("one_time_token"));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(0L, await flow.EmailJobsAsync());
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", $"('{SignInSteps.Registered}' = ANY(completed_steps) OR signup_user_id IS NOT NULL)"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    /// <summary>
    /// P1: a sign-up waiting at Email verification required whose User an Admin then blocks gets no Session from "I've
    /// verified — continue", even with the email verified in another browser: the <c>blocked</c> step, no Session, no code.
    /// </summary>
    [Fact]
    public async Task Continue_after_a_block_is_the_blocked_step_and_starts_no_Session()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(signUpLimits: SignUpFlow.Generous);
        var (browser, verify) = await flow.SignUpAsync(host, HostA, Known);
        using (verify)
        {
            Assert.Equal(StepNames.VerifyEmail, SignUpFlow.Name(verify));
            var link = host.Jobs.LastLink();
            var user = await flow.UserAsync(Known);

            // Verified in another browser, which starts no Session, then blocked.
            var other = new SignUpBrowser(new HostedBrowser(host, HostA), Pkce.New());
            using (var verified = await other.OpenLinkAsync(link))
            {
                Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
            }

            await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE id = '{user}'");

            using (var continued = await browser.ContinueAsync(verify))
            {
                Assert.Equal(StepNames.Blocked, SignUpFlow.Name(continued));
            }

            Assert.Equal(0L, await flow.RowsAsync("user_session"));
            Assert.Equal(0L, await flow.RowsAsync("authorization"));
            Assert.Equal(0L, await flow.RowsAsync("signin_transaction", $"'{SignInSteps.Authenticated}' = ANY(completed_steps)"));
        }
    }

    /// <summary>
    /// P1: the verification link of a sign-up whose User an Admin blocked meanwhile, opened in the browser that signed up,
    /// still verifies the email but starts no Session: the <c>blocked</c> step, no Session, no code.
    /// </summary>
    [Fact]
    public async Task The_verification_link_after_a_block_is_the_blocked_step_and_starts_no_Session()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(signUpLimits: SignUpFlow.Generous);
        var (browser, verify) = await flow.SignUpAsync(host, HostA, Known);
        using (verify)
        {
            Assert.Equal(StepNames.VerifyEmail, SignUpFlow.Name(verify));
            var link = host.Jobs.LastLink();
            var user = await flow.UserAsync(Known);
            await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE id = '{user}'");

            using (var opened = await browser.OpenLinkAsync(link))
            {
                Assert.Equal(StepNames.Blocked, SignUpFlow.Name(opened));
            }

            Assert.Equal(0L, await flow.RowsAsync("user_session"));
            Assert.Equal(0L, await flow.RowsAsync("authorization"));
            Assert.Equal(0L, await flow.RowsAsync("signin_transaction", $"'{SignInSteps.Authenticated}' = ANY(completed_steps)"));
            Assert.Equal(1L, await flow.RowsAsync("user", $"id = '{user}' AND email_verified_at IS NOT NULL"));
        }
    }
}
