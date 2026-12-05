using System.Net;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Jobs;
using Npgsql;
using Xunit;
using static Gatekeep.Tests.Isolation.Tenancy.TenantRequests;

namespace Gatekeep.Tests.Isolation.Users;

/// <summary>
/// Story 5.9 (FR-49, FR-48, NFR-14, AD-5, AD-13, AD-30) on the real Host.Admin and PostgreSQL:
/// <c>POST /api/v1/tenants/{tenantId}/users/{userId}/erase</c>. A Tenant Owner erases a User: in one Tenant-scope command it
/// is marked deleted and for erasure at one instant, every Session and Token Family of it ends through <c>RevokeAccess</c>
/// with <c>user_deleted</c>, and <c>identity.user.erased</c> is written; then the Tenant's <c>identity.user.purge</c>
/// Operation starts and answers 202. The purge, run here by the real job runner as <c>gk_worker</c>, removes the User's rows
/// and every <c>audit_detail</c> row about it (as Actor, as target, or by its email), and no <c>audit_event</c> row changes,
/// so the chain still verifies. Editors and Viewers are 403; a deleted, unknown, malformed or other Tenant's User is the same
/// 404; a refused event is 503 with nothing kept. One test or more per row of the story's I/O matrix; the registry row is
/// <see cref="UserEraseRegistryTests"/>.
/// </summary>
public sealed class UserEraseApiTests(PostgresFixture postgres)
{
    private const string Erased = "identity.user.erased";

    private const string Deleted = "identity.user.deleted";

    private const string Revoked = "sessions.access.revoked";

    private const string Purge = "identity.user.purge";

    private const string Seeded = "identity.user.signed_up";

    private static readonly string[] Stages = ["identity.user.purge"];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>
    /// "Erase", and FR-48 "User deleted" by erasure: 202 with the Tenant's purge Operation; the User is hidden, both marks set
    /// to one instant, its Session and family ended with <c>user_deleted</c>, and <c>identity.user.erased</c> names the Owner
    /// and the User with no detail. Once the Operation has run, the User's rows are gone, its three detail rows (as Actor, as
    /// target, and an anonymous attempt naming its email in another case) are gone, the other User's detail stays, every
    /// <c>audit_event</c> row is exactly as it was, and the chain verifies.
    /// </summary>
    [Fact]
    [Trait("FR-48", "User deleted")]
    public async Task Erasing_deletes_the_User_ends_its_access_and_names_the_Owner()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "erase.me@x.test");
        var other = await InsertUserAsync(host, tenant, "bystander@x.test");
        var session = await SeedUserAsync(host, tenant, user, application);
        var spared = await SeedUserAsync(host, tenant, other, application);
        var (cookie, csrf, owner) = await RoleSessionAsync(host, tenant, "owner");

        // Detail about the User: its own event, an Admin's event on it, and an anonymous attempt naming its address.
        await InsertEventAsync(host, tenant, "user", user, "user", user, "erase.me@x.test", "198.51.100.1");
        await InsertEventAsync(host, tenant, "admin", owner, "user", user, null, "198.51.100.2");
        await InsertEventAsync(host, tenant, "anonymous", null, null, null, "Erase.Me@X.test", "198.51.100.3");
        // Another User's event, whose detail stays.
        var kept = await InsertEventAsync(host, tenant, "user", other, "user", other, "bystander@x.test", "198.51.100.4");
        Assert.Equal(3L, await DetailAboutAsync(host, tenant, user, "erase.me@x.test"));

        using var response = await EraseAsync(host, cookie, csrf, tenant, Public(user));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.DoesNotContain("erase.me", body, StringComparison.OrdinalIgnoreCase);
        using (var json = JsonDocument.Parse(body))
        {
            var operation = json.RootElement;
            Assert.Equal(Purge, operation.GetProperty("type").GetString());
            Assert.Equal(Id(tenant), operation.GetProperty("tenantId").GetString());
            Assert.Equal(Stages, operation.GetProperty("steps").EnumerateArray().Select(s => s.GetProperty("stage").GetString()));
            Assert.Equal(
                $"/api/v1/tenants/{Id(tenant)}/operations/{operation.GetProperty("id").GetString()}",
                response.Headers.Location?.OriginalString);
        }

        // Deleted and marked at the same instant; nothing purged yet, the detail included.
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM \"user\" WHERE id = '{user}' AND deleted_at IS NOT NULL AND erase_requested_at = deleted_at"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{other}' AND (deleted_at IS NOT NULL OR erase_requested_at IS NOT NULL)"));
        Assert.Equal(3L, await DetailAboutAsync(host, tenant, user, "erase.me@x.test"));
        await AssertEndedAsync(host, tenant, session, "user_deleted");
        await AssertLiveAsync(host, tenant, spared);

        // Both events name the Owner; the erasure names the User as its target, with no detail.
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Erased}' AND actor_kind = 'admin' "
            + $"AND actor_id = '{owner}' AND target_kind = 'user' AND target_id = '{user}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_detail d JOIN audit_event e ON e.tenant_id = d.tenant_id AND e.id = d.event_id WHERE e.type_code = '{Erased}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Revoked}' AND actor_kind = 'admin' AND actor_id = '{owner}'"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Deleted));

        // Hidden at once.
        using (var detail = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(user)), cookie))
        {
            Assert.Equal(HttpStatusCode.NotFound, detail.StatusCode);
        }

        // Seal the chain, then take every event as it stands, to hold the purge to it.
        await SealAsync(host, tenant);
        await PostgresFixture.ExecuteAsync(
            host.Superuser, $"CREATE TABLE test_events_before AS SELECT * FROM audit_event WHERE tenant_id = '{tenant}'");
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM test_events_before WHERE seq IS NULL"));

        await DrainAsync(host);

        Assert.Equal("succeeded", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}'"));
        Assert.Equal("0/0/0/0/0", await CountsAsync(host, tenant, user));
        Assert.Equal("1/1/1/1/1", await CountsAsync(host, tenant, other));
        Assert.Equal(0L, await DetailAboutAsync(host, tenant, user, "erase.me@x.test"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_detail WHERE tenant_id = '{tenant}' AND event_id = '{kept}'"));

        // No event deleted or changed: not seq, hash, prev_hash nor any other column.
        Assert.Equal(0L, await host.ScalarAsync<long>(
            """
            SELECT count(*) FROM test_events_before b
            LEFT JOIN audit_event e ON e.tenant_id = b.tenant_id AND e.id = b.id
            WHERE e.id IS NULL OR to_jsonb(e) IS DISTINCT FROM to_jsonb(b)
            """));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Erased}' AND target_id = '{user}'"));
        var report = await VerifyAsync(host, tenant);
        Assert.True(report.Intact, string.Join("; ", report.Problems));
        Assert.True(report.SealedRows > 0);
    }

    [Theory]
    [InlineData("editor")]
    [InlineData("viewer")]
    public async Task An_Editor_or_Viewer_is_403_and_the_User_is_unchanged(string role)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "kept@x.test");
        var session = await SeedUserAsync(host, tenant, user, application);
        await InsertEventAsync(host, tenant, "user", user, "user", user, "kept@x.test", "198.51.100.5");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, role);
        var rows = await UserRowAsync(host, user);

        using var response = await EraseAsync(host, cookie, csrf, tenant, Public(user));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("access_denied", await CodeAsync(response));
        Assert.Equal(rows, await UserRowAsync(host, user));
        await AssertLiveAsync(host, tenant, session);
        Assert.Equal(1L, await DetailAboutAsync(host, tenant, user, "kept@x.test"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code IN ('{Erased}', '{Revoked}')"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
    }

    [Fact]
    public async Task Another_Tenants_User_an_unknown_a_deleted_one_and_a_malformed_ID_are_the_same_404()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        var ofB = await InsertUserAsync(host, b, "theirs@x.test");
        var deleted = await InsertUserAsync(host, a, "deleted@x.test");
        await PostgresFixture.ExecuteAsync(host.Superuser, $"UPDATE \"user\" SET deleted_at = now() WHERE id = '{deleted}'");
        await InsertEventAsync(host, a, "user", deleted, "user", deleted, "deleted@x.test", "198.51.100.6");
        var (ownerA, csrf, _) = await RoleSessionAsync(host, a, "owner");
        var events = await host.ScalarAsync<long>("SELECT count(*) FROM audit_event");

        foreach (var id in new[] { Public(ofB), Public(deleted), Public(Guid.CreateVersion7()), "abc", PublicId.Format(PublicIdType.Session, Guid.CreateVersion7()) })
        {
            using var response = await EraseAsync(host, ownerA, csrf, a, Uri.EscapeDataString(id));
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal("not_found", await CodeAsync(response));
        }

        Assert.Equal(events, await host.ScalarAsync<long>("SELECT count(*) FROM audit_event"));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM \"user\" WHERE erase_requested_at IS NOT NULL"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{ofB}' AND deleted_at IS NOT NULL"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
        Assert.Equal(1L, await DetailAboutAsync(host, a, deleted, "deleted@x.test"));
    }

    /// <summary>"Event fails": the audit append of <c>identity.user.erased</c> throws, so nothing is kept: 503, the User neither deleted nor marked, its Session live.</summary>
    [Fact]
    public async Task A_failed_event_is_503_and_the_User_is_neither_deleted_nor_marked()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "unlogged@x.test");
        var session = await SeedUserAsync(host, tenant, user, application);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            CREATE FUNCTION test_refuse_erase() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              IF NEW.type_code = '{Erased}' THEN RAISE EXCEPTION 'erase event refused'; END IF;
              RETURN NEW;
            END $$;
            CREATE TRIGGER test_refuse_erase BEFORE INSERT ON audit_event FOR EACH ROW EXECUTE FUNCTION test_refuse_erase();
            """);

        using (var response = await EraseAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        }

        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM \"user\" WHERE id = '{user}' AND (deleted_at IS NOT NULL OR erase_requested_at IS NOT NULL)"));
        await AssertLiveAsync(host, tenant, session);
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code IN ('{Erased}', '{Revoked}')"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
    }

    /// <summary>
    /// The erasure commits first. When the purge then doesn't start, the answer is 503 and the User stays deleted and marked,
    /// revoked, with its event, and the hourly sweep purges its rows and its Log detail. Two ways: every start finds the
    /// Tenant's purge already active yet none can be read (<c>PurgeNotStarted</c>), or the Deployment scope's own commit is
    /// refused after the Tenant scope's.
    /// </summary>
    [Theory]
    [InlineData("not-started")]
    [InlineData("deployment-commit")]
    public async Task A_purge_that_didnt_start_is_503_keeps_the_erasure_and_the_sweep_finishes_it(string failure)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "half@x.test");
        var session = await SeedUserAsync(host, tenant, user, application);
        await InsertEventAsync(host, tenant, "user", user, "user", user, "half@x.test", "198.51.100.10");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");
        await PostgresFixture.ExecuteAsync(host.Superuser, failure == "not-started"
            ? """
              CREATE FUNCTION test_purge_wont_start() RETURNS trigger LANGUAGE plpgsql AS $$
              BEGIN
                RAISE EXCEPTION 'an active one appeared' USING ERRCODE = 'unique_violation', CONSTRAINT = 'operation_one_active';
              END
              $$;
              CREATE TRIGGER test_purge_wont_start BEFORE INSERT ON operation FOR EACH ROW EXECUTE FUNCTION test_purge_wont_start();
              """
            : """
              CREATE FUNCTION test_purge_wont_start() RETURNS trigger LANGUAGE plpgsql AS $$
              BEGIN
                RAISE EXCEPTION 'the database went away at the end';
              END
              $$;
              CREATE CONSTRAINT TRIGGER test_purge_wont_start AFTER INSERT ON operation
                DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_purge_wont_start();
              """);

        using (var response = await EraseAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        }

        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM \"user\" WHERE id = '{user}' AND deleted_at IS NOT NULL AND erase_requested_at = deleted_at"));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Erased));
        await AssertEndedAsync(host, tenant, session, "user_deleted");
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
        Assert.Equal(1L, await DetailAboutAsync(host, tenant, user, "half@x.test"));

        await PostgresFixture.ExecuteAsync(
            host.Superuser, "DROP TRIGGER test_purge_wont_start ON operation; DROP FUNCTION test_purge_wont_start()");
        await SweepAsync(host);

        Assert.Equal("succeeded", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}'"));
        Assert.Equal("0/0/0/0/0", await CountsAsync(host, tenant, user));
        Assert.Equal(0L, await DetailAboutAsync(host, tenant, user, "half@x.test"));
    }

    /// <summary>
    /// "Purge conflict": a row the purge doesn't delete that still references the erased User, as a Session started while the
    /// stage ran would, fails the step <c>purge_conflict</c> and keeps none of this User's purge, its Log detail included. Once
    /// the reference is gone, the hourly sweep retries the same Operation, which finishes both.
    /// </summary>
    [Fact]
    public async Task A_conflict_keeps_the_Users_rows_and_detail_and_a_retry_finishes_both()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "stuck@x.test");
        await SeedUserAsync(host, tenant, user, application);
        await InsertEventAsync(host, tenant, "user", user, "user", user, "stuck@x.test", "198.51.100.7");
        await InsertEventAsync(host, tenant, "anonymous", null, null, null, "STUCK@x.test", "198.51.100.8");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");
        await PostgresFixture.ExecuteAsync(host.Superuser, $"""
            CREATE TABLE purge_conflict_ref (tenant_id uuid NOT NULL, user_id uuid NOT NULL,
              FOREIGN KEY (tenant_id, user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT);
            INSERT INTO purge_conflict_ref VALUES ('{tenant}', '{user}');
            """);

        string operation;
        using (var response = await EraseAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            operation = await OperationIdAsync(response);
        }

        await DrainAsync(host);

        Assert.Equal("failed:purge_conflict", await StepsAsync(host));
        Assert.Equal("1/1/1/1/1", await CountsAsync(host, tenant, user));
        Assert.Equal(2L, await DetailAboutAsync(host, tenant, user, "stuck@x.test"));

        await PostgresFixture.ExecuteAsync(host.Superuser, "DROP TABLE purge_conflict_ref");
        await SweepAsync(host);

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
        Assert.Equal(operation, PublicId.Format(PublicIdType.Operation, await host.ScalarAsync<Guid>($"SELECT id FROM operation WHERE type = '{Purge}'")));
        Assert.Equal("succeeded", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}'"));
        Assert.Equal("0/0/0/0/0", await CountsAsync(host, tenant, user));
        Assert.Equal(0L, await DetailAboutAsync(host, tenant, user, "stuck@x.test"));
    }

    /// <summary>
    /// Story 5.5's plain delete is unchanged: a User deleted, not erased, is purged with every row of it gone, but its Log
    /// detail stays. Erasure's detail deletion is idempotent: run again for an erased User, it deletes nothing more.
    /// </summary>
    [Fact]
    public async Task A_deleted_User_who_wasnt_erased_keeps_its_Log_detail_and_erasing_detail_twice_deletes_nothing_more()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var deleted = await InsertUserAsync(host, tenant, "deleted@x.test");
        await SeedUserAsync(host, tenant, deleted, application);
        await InsertEventAsync(host, tenant, "user", deleted, "user", deleted, "deleted@x.test", "198.51.100.9");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");

        using (var response = await host.SendAsync(
            HttpMethod.Delete, UserPath(tenant, Public(deleted)), cookie, csrf, AdminHost.Origin, headers: [(Header, Id(tenant))]))
        {
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        }

        await DrainAsync(host);

        Assert.Equal("0/0/0/0/0", await CountsAsync(host, tenant, deleted));
        Assert.Equal(1L, await DetailAboutAsync(host, tenant, deleted, "deleted@x.test"));

        // The erasure itself, as gk_worker: once deletes the row, twice deletes nothing.
        var erasure = AuditContract.CreateErasure();
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Worker, host.Database));
        foreach (var expected in new[] { 1, 0 })
        {
            await using var scope = await TenantScope.BeginAsync(source, tenant, Cancellation);
            Assert.Equal(expected, await erasure.EraseUserDetailAsync(scope.CreateCommandContext(), deleted, "DELETED@x.test", Cancellation));
            await scope.CommitAsync(Cancellation);
        }

        Assert.Equal(0L, await DetailAboutAsync(host, tenant, deleted, "deleted@x.test"));
    }

    /// <summary>The erase mark is held by the database: never on a live User, and never written by <c>gk_hosted</c>.</summary>
    [Fact]
    public async Task The_erase_mark_needs_a_deleted_User_and_gk_hosted_cant_write_it()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "live@x.test");

        var check = await Assert.ThrowsAsync<PostgresException>(() =>
            PostgresFixture.ExecuteAsync(host.Superuser, $"UPDATE \"user\" SET erase_requested_at = now() WHERE id = '{user}'"));
        Assert.Equal("23514", check.SqlState);
        Assert.Equal("user_erase_requested", check.ConstraintName);

        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Hosted, host.Database));
        await using var scope = await TenantScope.BeginAsync(source, tenant, Cancellation);
        await using var command = scope.CreateCommandContext().CreateCommand();
        command.CommandText = $"UPDATE \"user\" SET erase_requested_at = now() WHERE id = '{user}'";
        var refused = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(Cancellation));
        Assert.Equal("42501", refused.SqlState);
    }

    /// <summary>Management decides again (AD-5): a machine of another Tenant and an Admin with no grant are refused; one of the path Tenant erases.</summary>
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
        await using var deployment = await DeploymentScope.BeginAsync(source, Cancellation);
        var context = scope.CreateCommandContext();
        var deploymentContext = deployment.CreateCommandContext();
        var admin = new Gatekeep.Modules.Admins.Contracts.AdminPrincipal(Guid.CreateVersion7(), DeploymentOwner: true);

        foreach (var principal in new Gatekeep.Modules.Admins.Contracts.Principal[] { TestOnlyMachinePrincipal.For(b), admin })
        {
            var refused = await users.EraseAsync(context, deploymentContext, principal, null, a, user, Cancellation);
            Assert.Equal(UserEraseStatus.Forbidden, refused.Status);
            Assert.Null(refused.Operation);
        }

        var own = TestOnlyMachinePrincipal.For(a);
        var started = await users.EraseAsync(context, deploymentContext, own, null, a, user, Cancellation);
        Assert.Equal(UserEraseStatus.Started, started.Status);
        Assert.NotNull(started.Operation);
        Assert.Equal(UserEraseStatus.NotFound, (await users.EraseAsync(context, deploymentContext, own, null, a, user, Cancellation)).Status);
        Assert.Equal(UserEraseStatus.NotFound, (await users.EraseAsync(context, deploymentContext, own, null, a, Guid.CreateVersion7(), Cancellation)).Status);
        await scope.CommitAsync(Cancellation);
        await deployment.CommitAsync(Cancellation);
    }

    private sealed record InsertedSession(Guid Id, Guid Authorization, Guid RefreshToken);

    /// <summary>A password, a Role and a live Session with a Token Family holding a refresh token.</summary>
    private static async Task<InsertedSession> SeedUserAsync(AdminHost host, Guid tenant, Guid user, Guid application)
    {
        var session = new InsertedSession(Guid.CreateVersion7(), Guid.CreateVersion7(), Guid.CreateVersion7());
        var role = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at)
            VALUES ('{tenant}', '{session.Id}', '{user}', sha256('{session.Id}'::bytea), ARRAY['pwd'], now(), now() + interval '3 days',
                    now() + interval '7 days', now());
            INSERT INTO "authorization" (tenant_id, id, application_id, user_session_id, status, type, concurrency_token)
            VALUES ('{tenant}', '{session.Authorization}', '{application}', '{session.Id}', 'valid', 'ad-hoc', gen_random_uuid());
            INSERT INTO token (tenant_id, id, application_id, authorization_id, type, status, concurrency_token)
            VALUES ('{tenant}', '{session.RefreshToken}', '{application}', '{session.Authorization}', 'refresh_token', 'valid', gen_random_uuid());
            INSERT INTO connection (tenant_id, id, kind)
            SELECT '{tenant}', gen_random_uuid(), 'database'
            WHERE NOT EXISTS (SELECT 1 FROM connection WHERE tenant_id = '{tenant}' AND kind = 'database');
            INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status)
            SELECT '{tenant}', gen_random_uuid(), '{user}', id, '$argon2id$x', 'active' FROM connection WHERE tenant_id = '{tenant}' AND kind = 'database';
            INSERT INTO role (tenant_id, id, name, description, created_at) VALUES ('{tenant}', '{role}', 'Role {role}', 'Seeded', now());
            INSERT INTO user_role (tenant_id, user_id, role_id) VALUES ('{tenant}', '{user}', '{role}');
            """);
        return session;
    }

    /// <summary>One event, sealed later, and its detail row: the Actor and target as given, the email and IP address as given.</summary>
    private static async Task<Guid> InsertEventAsync(
        AdminHost host, Guid tenant, string actorKind, Guid? actor, string? targetKind, Guid? target, string? email, string ip)
    {
        var id = Guid.CreateVersion7();
        static string Value(object? value) => value is null ? "NULL" : $"'{value}'";
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            INSERT INTO audit_event (tenant_id, id, type_code, actor_kind, actor_id, target_kind, target_id)
            VALUES ('{tenant}', '{id}', '{Seeded}', '{actorKind}', {Value(actor)}, {Value(targetKind)}, {Value(target)});
            INSERT INTO audit_detail (tenant_id, event_id, ip_address, user_agent, email)
            VALUES ('{tenant}', '{id}', '{ip}'::inet, 'test-agent', {Value(email)});
            """);
        return id;
    }

    /// <summary>The detail rows about the User: of an event it is Actor or target of, or holding its email in any case.</summary>
    private static Task<long> DetailAboutAsync(AdminHost host, Guid tenant, Guid user, string email) =>
        host.ScalarAsync<long>($"""
            SELECT count(*) FROM audit_detail d JOIN audit_event e ON e.tenant_id = d.tenant_id AND e.id = d.event_id
            WHERE d.tenant_id = '{tenant}' AND ((e.actor_kind = 'user' AND e.actor_id = '{user}')
              OR (e.target_kind = 'user' AND e.target_id = '{user}') OR lower(d.email) = lower('{email}'))
            """);

    /// <summary>The User's own row, Sessions, families, passwords and Roles, counted, as <c>u/s/a/p/r</c>.</summary>
    private static Task<string> CountsAsync(AdminHost host, Guid tenant, Guid user) =>
        host.ScalarAsync<string>($"""
            SELECT concat_ws('/',
              (SELECT count(*) FROM "user" WHERE tenant_id = '{tenant}' AND id = '{user}'),
              (SELECT count(*) FROM user_session WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM "authorization" a JOIN user_session s ON s.tenant_id = a.tenant_id AND s.id = a.user_session_id
                 WHERE s.tenant_id = '{tenant}' AND s.user_id = '{user}'),
              (SELECT count(*) FROM password_credential WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM user_role WHERE tenant_id = '{tenant}' AND user_id = '{user}'))
            """);

    private static Task<string> UserRowAsync(AdminHost host, Guid user) =>
        host.ScalarAsync<string>($"SELECT to_jsonb(u)::text FROM \"user\" u WHERE id = '{user}'");

    private async Task SealAsync(AdminHost host, Guid tenant)
    {
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Sealer, host.Database));
        await using var scope = await TenantScope.BeginAsync(source, tenant, Cancellation);
        await AuditContract.CreateSealer().SealAsync(scope.CreateCommandContext(), 500, Cancellation);
        await scope.CommitAsync(Cancellation);
    }

    private async Task<ChainReport> VerifyAsync(AdminHost host, Guid tenant)
    {
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Cli, host.Database));
        await using var scope = await TenantScope.BeginAsync(source, tenant, Cancellation);
        var report = await AuditContract.CreateVerifier().VerifyAsync(scope.CreateCommandContext(), Cancellation);
        await scope.CommitAsync(Cancellation);
        return report;
    }

    /// <summary>The hourly expired-state sweep, enqueued as Host.Worker's schedule does, then every job it leads to.</summary>
    private async Task SweepAsync(AdminHost host)
    {
        await using (var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Worker, host.Database)))
        await using (var scope = await DeploymentScope.BeginAsync(source, Cancellation))
        {
            await OperationsContract.CreateEnqueuer(OperationsContract.ProductionRegistry, custody: null)
                .EnqueueAsync(scope.CreateCommandContext(), OperationsContract.SweepExpiredState, operationId: null, runAfter: null, Cancellation);
            await scope.CommitAsync(Cancellation);
        }

        await DrainAsync(host);
    }

    /// <summary>Runs every due job on the host's database, as Host.Worker would, until none is left.</summary>
    private async Task DrainAsync(AdminHost host)
    {
        var databases = new JobDatabases(
            postgres.RoleConnection(TableRegistry.Dispatch, host.Database),
            postgres.RoleConnection(TableRegistry.Worker, host.Database),
            postgres.RoleConnection(TableRegistry.Sealer, host.Database),
            postgres.RoleConnection(TableRegistry.Retention, host.Database));
        await using var runner = OperationsContract.CreateRunner(OperationsContract.ProductionRegistry, databases, JobDatabase.FastOptions, custody: null, logger: null);
        while (await runner.RunOnceAsync(Cancellation))
        {
        }
    }

    private static Task<string> StepsAsync(AdminHost host) =>
        host.ScalarAsync<string>(
            "SELECT string_agg(s.status || CASE WHEN s.status = 'failed' THEN ':' || coalesce(s.result_code, '') ELSE '' END, '/' ORDER BY s.position) "
            + $"FROM operation_step s JOIN operation o ON o.id = s.operation_id WHERE o.type = '{Purge}'");

    private static async Task<string> OperationIdAsync(HttpResponseMessage response)
    {
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return json.RootElement.GetProperty("id").GetString()!;
    }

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

    private static async Task<Guid> InsertUserAsync(AdminHost host, Guid tenant, string email)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at, created_at) VALUES ('{tenant}', '{id}', '{email}', now(), now())");
        return id;
    }

    private static Task<HttpResponseMessage> EraseAsync(AdminHost host, string cookie, string csrf, Guid tenant, string userId) =>
        host.SendAsync(HttpMethod.Post, $"{UserPath(tenant, userId)}/erase", cookie, csrf, AdminHost.Origin, headers: [(Header, Id(tenant))]);

    private static string UserPath(Guid tenant, string userId) => $"/api/v1/tenants/{Id(tenant)}/users/{userId}";

    private static string Public(Guid id) => PublicId.Format(PublicIdType.User, id);
}
