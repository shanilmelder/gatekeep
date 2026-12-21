using System.Net;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Identity;
using Gatekeep.Tests.Isolation.Jobs;
using Gatekeep.Tests.Isolation.Protocol;
using Npgsql;
using SignInSteps = Gatekeep.Modules.Authentication.Contracts.SignInSteps;
using Xunit;
using static Gatekeep.Tests.Isolation.Tenancy.TenantRequests;

namespace Gatekeep.Tests.Isolation.Users;

/// <summary>
/// Story 5.5 (FR-31, FR-48, AD-1, AD-5, AD-13, AD-30) on the real Host.Admin and PostgreSQL:
/// <c>DELETE /api/v1/tenants/{tenantId}/users/{userId}</c>. An Editor or Owner deletes a User: in one Tenant-scope command
/// it is marked deleted, every Session and Token Family of it ends through <c>RevokeAccess</c> with <c>user_deleted</c>,
/// and <c>identity.user.deleted</c> is written; then the Tenant's <c>identity.user.purge</c> Operation starts, is found, or
/// is retried when it failed, and answers 202. The purge, run here by the real job runner as <c>gk_worker</c>, removes the
/// User's rows in Sessions, Authentication and Identity, and never the Log's. A deleted, unknown, malformed or other
/// Tenant's User is the same 404; a Viewer is 403; a database failure is 503 with nothing kept. One test or more per Admin
/// and purge row of the story's I/O matrix; the Hosted Login and refresh rows are <see cref="UserDeleteSignInTests"/>, the
/// gk_hosted row is <see cref="PasswordCredentialTableTests"/>, and the canary row is <c>admin.tenant-users</c> in
/// <c>CanaryFlows</c>.
/// </summary>
public sealed class UserDeleteApiTests(PostgresFixture postgres)
{
    private const string Deleted = "identity.user.deleted";

    private const string Revoked = "sessions.access.revoked";

    private const string Purge = "identity.user.purge";

    /// <summary>The User's rows as <see cref="CountsAsync"/> counts them, once <see cref="SeedEverythingAsync"/> has run.</summary>
    private const string Everything = "2/1/1/5/2/1/1/1/8/1/1/1/1";

    private const string Nothing = "0/0/0/0/0/0/0/0/0/0/0/0/0";

    private static readonly string[] Stages = ["identity.user.purge"];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static TheoryData<string> Managers => ["owner", "editor"];

    /// <summary>
    /// FR-48 "User deleted": the deletion hides the User at once, ends both of its live Sessions with <c>user_deleted</c>
    /// and revokes their families and refresh tokens, through <c>RevokeAccess</c>, leaves another User's untouched, names
    /// the Admin in both events, and answers the Tenant's purge Operation with its <c>Location</c>.
    /// </summary>
    [Theory]
    [MemberData(nameof(Managers))]
    [Trait("FR-48", "User deleted")]
    public async Task Deleting_hides_the_User_ends_every_Session_and_Token_Family_and_names_the_Admin(string role)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "delete.me@x.test");
        var other = await InsertUserAsync(host, tenant, "bystander@x.test");
        var first = await InsertSessionAsync(host, tenant, user, application);
        var second = await InsertSessionAsync(host, tenant, user, application);
        var spared = await InsertSessionAsync(host, tenant, other, application);
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, role);

        using var response = await DeleteAsync(host, cookie, csrf, tenant, Public(user));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.DoesNotContain("deletedAt", body, StringComparison.OrdinalIgnoreCase);
        using var json = JsonDocument.Parse(body);
        var operation = json.RootElement;
        Assert.Equal(Purge, operation.GetProperty("type").GetString());
        Assert.Equal(Id(tenant), operation.GetProperty("tenantId").GetString());
        Assert.Equal("running", operation.GetProperty("status").GetString());
        Assert.Equal(Stages, operation.GetProperty("steps").EnumerateArray().Select(s => s.GetProperty("stage").GetString()));
        var operationId = operation.GetProperty("id").GetString()!;
        Assert.Equal($"/api/v1/tenants/{Id(tenant)}/operations/{operationId}", response.Headers.Location?.OriginalString);

        // Marked deleted in the request, and nothing purged yet.
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{tenant}' AND id = '{user}' AND deleted_at IS NOT NULL"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{tenant}' AND id = '{other}' AND deleted_at IS NOT NULL"));
        Assert.Equal(2L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_session WHERE tenant_id = '{tenant}' AND user_id = '{user}'"));

        foreach (var session in new[] { first, second })
        {
            await AssertEndedAsync(host, tenant, session, "user_deleted");
        }

        await AssertLiveAsync(host, tenant, spared);

        // Both events name the Admin; the deletion names the User as its target, with no detail.
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Deleted}' AND actor_kind = 'admin' "
            + $"AND actor_id = '{admin}' AND target_kind = 'user' AND target_id = '{user}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_detail d JOIN audit_event e ON e.id = d.event_id WHERE e.type_code = '{Deleted}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Revoked}' AND actor_kind = 'admin' AND actor_id = '{admin}'"));

        // One running Operation for the Tenant, its one step pending.
        Assert.Equal("running", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}' AND tenant_id = '{tenant}'"));
        Assert.Equal("pending", await host.ScalarAsync<string>(
            $"SELECT string_agg(s.status, '/' ORDER BY s.position) FROM operation_step s JOIN operation o ON o.id = s.operation_id WHERE o.type = '{Purge}'"));

        // Hidden at once: the detail, the list and its search.
        using (var detail = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(user)), cookie))
        {
            Assert.Equal(HttpStatusCode.NotFound, detail.StatusCode);
            Assert.Equal("not_found", await CodeAsync(detail));
        }

        Assert.Equal([Public(other)], await SearchAsync(host, cookie, tenant, string.Empty));
        Assert.Empty(await SearchAsync(host, cookie, tenant, "?field=email&value=delete.me%40x.test"));
        Assert.Empty(await SearchAsync(host, cookie, tenant, $"?field=user&value={Public(user)}"));

        // The Location reads the Operation, in the path Tenant's view.
        using var location = await host.SendAsync(HttpMethod.Get, response.Headers.Location!.OriginalString, cookie);
        Assert.Equal(HttpStatusCode.OK, location.StatusCode);
    }

    /// <summary>A deleted User is unknown to every User route: a second delete and each Story 5.3 and 5.4 action are 404, with nothing written.</summary>
    [Fact]
    public async Task A_deleted_User_is_404_to_a_second_delete_and_to_every_other_action()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "gone@x.test", verified: false);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");

        using (var first = await DeleteAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.Accepted, first.StatusCode);
        }

        var events = await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'");
        var at = await host.ScalarAsync<DateTime>($"SELECT deleted_at FROM \"user\" WHERE id = '{user}'");

        var actions = new (HttpMethod Method, string Path)[]
        {
            (HttpMethod.Delete, UserPath(tenant, Public(user))),
            (HttpMethod.Post, $"{UserPath(tenant, Public(user))}/block"),
            (HttpMethod.Post, $"{UserPath(tenant, Public(user))}/unblock"),
            (HttpMethod.Post, $"{UserPath(tenant, Public(user))}/verification"),
            (HttpMethod.Delete, $"{UserPath(tenant, Public(user))}/sessions"),
            (HttpMethod.Delete, $"{UserPath(tenant, Public(user))}/sessions/{PublicId.Format(PublicIdType.Session, Guid.CreateVersion7())}"),
        };
        foreach (var (method, path) in actions)
        {
            using var response = await ActionAsync(host, cookie, csrf, method, path, tenant);
            Assert.True(response.StatusCode == HttpStatusCode.NotFound, $"{method} {path} answered {response.StatusCode}");
            Assert.Equal("not_found", await CodeAsync(response));
        }

        Assert.Equal(events, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.Equal(at, await host.ScalarAsync<DateTime>($"SELECT deleted_at FROM \"user\" WHERE id = '{user}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{user}' AND blocked_at IS NOT NULL"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM one_time_token WHERE user_id = '{user}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
    }

    [Fact]
    public async Task Another_Tenants_User_an_unknown_one_and_a_malformed_ID_are_the_same_404()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        var ofB = await InsertUserAsync(host, b, "theirs@x.test");
        var (editorA, csrf, _) = await RoleSessionAsync(host, a, "editor");

        foreach (var id in new[] { Public(ofB), Public(Guid.CreateVersion7()), "abc", PublicId.Format(PublicIdType.Session, Guid.CreateVersion7()) })
        {
            using var response = await DeleteAsync(host, editorA, csrf, a, Uri.EscapeDataString(id));
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal("not_found", await CodeAsync(response));
        }

        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM \"user\" WHERE deleted_at IS NOT NULL"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code IN ('{Deleted}', '{Revoked}')"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
    }

    [Fact]
    public async Task A_Viewer_is_403_and_nothing_is_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "viewed@x.test");
        var session = await InsertSessionAsync(host, tenant, user, application);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "viewer");

        using var response = await DeleteAsync(host, cookie, csrf, tenant, Public(user));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("access_denied", await CodeAsync(response));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{user}' AND deleted_at IS NOT NULL"));
        await AssertLiveAsync(host, tenant, session);
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code IN ('{Deleted}', '{Revoked}')"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
    }

    /// <summary>
    /// The database refusing before the deletion commits, here the purge's start, is 503 and keeps nothing: the User isn't
    /// deleted, its Session is live and no event is written. With the database back, the same deletion succeeds.
    /// </summary>
    [Fact]
    public async Task A_database_failure_is_503_and_keeps_nothing()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "unlucky@x.test");
        var session = await InsertSessionAsync(host, tenant, user, application);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        await PostgresFixture.ExecuteAsync(host.Superuser, "ALTER TABLE operation ADD CONSTRAINT test_database_down CHECK (false) NOT VALID");

        using (var response = await DeleteAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{user}' AND deleted_at IS NOT NULL"));
        await AssertLiveAsync(host, tenant, session);
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code IN ('{Deleted}', '{Revoked}')"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));

        await PostgresFixture.ExecuteAsync(host.Superuser, "ALTER TABLE operation DROP CONSTRAINT test_database_down");
        using var again = await DeleteAsync(host, cookie, csrf, tenant, Public(user));
        Assert.Equal(HttpStatusCode.Accepted, again.StatusCode);
    }

    /// <summary>
    /// The purge sweeps: two Users deleted before its job runs share the one Operation, and its one step, run by the real
    /// job runner as <c>gk_worker</c>, removes every row of both in the 9 tables, the token found only by its subject
    /// included. Another User's rows, and the Log's records of the deleted ones, stay.
    /// </summary>
    [Fact]
    public async Task The_purge_removes_every_row_of_the_deleted_Users_and_keeps_the_Log()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var users = new[] { await InsertUserAsync(host, tenant, "one@x.test"), await InsertUserAsync(host, tenant, "two@x.test") };
        var kept = await InsertUserAsync(host, tenant, "kept@x.test");
        foreach (var user in users.Append(kept))
        {
            await SeedEverythingAsync(host, tenant, user, application);
        }

        Assert.Equal(Everything, await CountsAsync(host, tenant, kept));
        var keptRows = await RowsAsync(host, tenant, kept);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");

        var operations = new List<string>();
        foreach (var user in users)
        {
            using var response = await DeleteAsync(host, cookie, csrf, tenant, Public(user));
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            operations.Add(await OperationIdAsync(response));
        }

        Assert.Single(operations.Distinct());
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));

        await DrainAsync(host);

        Assert.Equal("succeeded", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}'"));
        Assert.Equal("succeeded", await StepsAsync(host));
        foreach (var user in users)
        {
            Assert.Equal(Nothing, await CountsAsync(host, tenant, user));
            Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code = '{Deleted}' AND target_id = '{user}'"));
        }

        Assert.Equal(keptRows, await RowsAsync(host, tenant, kept));
    }

    /// <summary>
    /// A row the purge doesn't delete that still references a deleted User is a conflict: here a superuser's table with an
    /// <c>ON DELETE RESTRICT</c> reference. Nothing of the purge is kept, Sessions' and Authentication's deletes included,
    /// and the step fails <c>purge_conflict</c>. The next deletion reopens that same Operation, which reruns its failed step
    /// and purges both Users.
    /// </summary>
    [Fact]
    public async Task A_conflict_fails_the_purge_and_the_next_deletion_retries_the_same_Operation()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var first = await InsertUserAsync(host, tenant, "first@x.test");
        var second = await InsertUserAsync(host, tenant, "second@x.test");
        await SeedEverythingAsync(host, tenant, first, application);
        await SeedEverythingAsync(host, tenant, second, application);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        await PostgresFixture.ExecuteAsync(host.Superuser, $"""
            CREATE TABLE purge_conflict_ref (tenant_id uuid NOT NULL, user_id uuid NOT NULL,
              FOREIGN KEY (tenant_id, user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT);
            INSERT INTO purge_conflict_ref VALUES ('{tenant}', '{first}');
            """);

        string operation;
        using (var response = await DeleteAsync(host, cookie, csrf, tenant, Public(first)))
        {
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            operation = await OperationIdAsync(response);
        }

        await DrainAsync(host);

        Assert.Equal("failed", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}'"));
        Assert.Equal("failed:purge_conflict", await StepsAsync(host, withCodes: true));
        Assert.Equal(Everything, await CountsAsync(host, tenant, first));

        // The referencing row gone, the next deletion answers the same Operation, running again.
        await PostgresFixture.ExecuteAsync(host.Superuser, "DROP TABLE purge_conflict_ref");
        using (var response = await DeleteAsync(host, cookie, csrf, tenant, Public(second)))
        {
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            Assert.Equal(operation, await OperationIdAsync(response));
            Assert.Equal($"/api/v1/tenants/{Id(tenant)}/operations/{operation}", response.Headers.Location?.OriginalString);
        }

        Assert.Equal("running", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}'"));
        await DrainAsync(host);

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
        Assert.Equal("succeeded", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}'"));
        Assert.Equal("succeeded", await StepsAsync(host));
        Assert.Equal(Nothing, await CountsAsync(host, tenant, first));
        Assert.Equal(Nothing, await CountsAsync(host, tenant, second));
    }

    /// <summary>
    /// One bad User doesn't hold up the rest: with one deleted User still referenced and one clean, the clean one is purged
    /// whole, the referenced one keeps every row (its own savepoint undone), and the step fails <c>purge_conflict</c>. Once
    /// the reference is gone, the hourly sweep retries that same Operation, which purges the rest.
    /// </summary>
    [Fact]
    public async Task A_conflict_keeps_only_that_Users_rows_and_the_sweep_retries_the_rest()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var stuck = await InsertUserAsync(host, tenant, "stuck@x.test");
        var clean = await InsertUserAsync(host, tenant, "clean@x.test");
        await SeedEverythingAsync(host, tenant, stuck, application);
        await SeedEverythingAsync(host, tenant, clean, application);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        await PostgresFixture.ExecuteAsync(host.Superuser, $"""
            CREATE TABLE purge_conflict_ref (tenant_id uuid NOT NULL, user_id uuid NOT NULL,
              FOREIGN KEY (tenant_id, user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT);
            INSERT INTO purge_conflict_ref VALUES ('{tenant}', '{stuck}');
            """);

        string operation = string.Empty;
        foreach (var user in new[] { stuck, clean })
        {
            using var response = await DeleteAsync(host, cookie, csrf, tenant, Public(user));
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            operation = await OperationIdAsync(response);
        }

        await DrainAsync(host);

        Assert.Equal("failed:purge_conflict", await StepsAsync(host, withCodes: true));
        Assert.Equal(Everything, await CountsAsync(host, tenant, stuck));
        Assert.Equal(Nothing, await CountsAsync(host, tenant, clean));

        // While the reference stays, the sweep's retry fails the same way and purges nothing more.
        await SweepAsync(host);
        Assert.Equal("failed:purge_conflict", await StepsAsync(host, withCodes: true));
        Assert.Equal(Everything, await CountsAsync(host, tenant, stuck));

        await PostgresFixture.ExecuteAsync(host.Superuser, "DROP TABLE purge_conflict_ref");
        await SweepAsync(host);

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
        Assert.Equal(operation, PublicId.Format(PublicIdType.Operation, await host.ScalarAsync<Guid>($"SELECT id FROM operation WHERE type = '{Purge}'")));
        Assert.Equal("succeeded", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}'"));
        Assert.Equal(Nothing, await CountsAsync(host, tenant, stuck));
    }

    /// <summary>
    /// A User the purge never saw is still purged: one marked deleted after the Tenant's purge Operation last read the marked
    /// set (here once that Operation has succeeded, as a deletion that found it running past its last read leaves it) gets
    /// no purge of its own, so the hourly sweep starts one, which removes it.
    /// </summary>
    [Fact]
    public async Task A_User_the_purge_already_read_past_is_purged_by_the_sweep()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var first = await InsertUserAsync(host, tenant, "early@x.test");
        var late = await InsertUserAsync(host, tenant, "late@x.test");
        await SeedEverythingAsync(host, tenant, first, application);
        await SeedEverythingAsync(host, tenant, late, application);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");

        using (var response = await DeleteAsync(host, cookie, csrf, tenant, Public(first)))
        {
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        }

        await DrainAsync(host);
        Assert.Equal(Nothing, await CountsAsync(host, tenant, first));

        await PostgresFixture.ExecuteAsync(host.Superuser, $"UPDATE \"user\" SET deleted_at = now() WHERE id = '{late}'");
        Assert.Equal(Everything, await CountsAsync(host, tenant, late));

        await SweepAsync(host);

        Assert.Equal(2L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}' AND status = 'succeeded'"));
        Assert.Equal(Nothing, await CountsAsync(host, tenant, late));

        // With no deleted User left, the sweep starts nothing.
        await SweepAsync(host);
        Assert.Equal(2L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
    }

    /// <summary>
    /// The deletion commits first. When the purge then doesn't start, the answer is 503 and the User stays deleted, hidden
    /// and revoked, with its event, and the hourly sweep purges it. Two ways: every start finds the Tenant's purge already
    /// active yet no active one can be read (<c>PurgeNotStarted</c>), or the Deployment scope's own commit is refused after
    /// the Tenant scope's.
    /// </summary>
    [Theory]
    [InlineData("not-started")]
    [InlineData("deployment-commit")]
    public async Task A_purge_that_didnt_start_is_503_keeps_the_deletion_and_the_sweep_purges_it(string failure)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var user = await InsertUserAsync(host, tenant, "half@x.test");
        await SeedEverythingAsync(host, tenant, user, application);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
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

        using (var response = await DeleteAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        }

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{user}' AND deleted_at IS NOT NULL"));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Deleted));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_session WHERE user_id = '{user}' AND ended_at IS NULL"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM operation WHERE type = '{Purge}'"));
        using (var detail = await host.SendAsync(HttpMethod.Get, UserPath(tenant, Public(user)), cookie))
        {
            Assert.Equal(HttpStatusCode.NotFound, detail.StatusCode);
        }

        await PostgresFixture.ExecuteAsync(
            host.Superuser, "DROP TRIGGER test_purge_wont_start ON operation; DROP FUNCTION test_purge_wont_start()");
        await SweepAsync(host);

        Assert.Equal("succeeded", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}'"));
        Assert.Equal(Nothing, await CountsAsync(host, tenant, user));
    }

    /// <summary>
    /// A Token Family found only by its subject, anchored to another User's Session, is purged with its token, and that
    /// other, live User's Session and own family stay. Identity's purge given a live User's ID deletes nothing of it.
    /// </summary>
    [Fact]
    public async Task A_family_found_only_by_its_subject_is_purged_and_a_live_Users_rows_never_are()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var application = await InsertApplicationAsync(host, tenant);
        var deleted = await InsertUserAsync(host, tenant, "subject@x.test");
        var live = await InsertUserAsync(host, tenant, "live@x.test");
        await SeedEverythingAsync(host, tenant, live, application);
        var anchor = await InsertSessionAsync(host, tenant, live, application);
        var family = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            INSERT INTO "authorization" (tenant_id, id, application_id, user_session_id, subject, status, type, concurrency_token)
            VALUES ('{tenant}', '{family}', '{application}', '{anchor.Id}', '{Public(deleted)}', 'valid', 'ad-hoc', gen_random_uuid());
            INSERT INTO token (tenant_id, id, application_id, authorization_id, type, status, concurrency_token)
            VALUES ('{tenant}', gen_random_uuid(), '{application}', '{family}', 'refresh_token', 'valid', gen_random_uuid());
            """);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");

        using (var response = await DeleteAsync(host, cookie, csrf, tenant, Public(deleted)))
        {
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        }

        await DrainAsync(host);

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"authorization\" WHERE id = '{family}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM token WHERE authorization_id = '{family}'"));
        await AssertLiveAsync(host, tenant, anchor);
        Assert.Equal(Nothing, await CountsAsync(host, tenant, deleted));

        // Identity's purge never trusts a list: a live User's ID deletes nothing of it.
        var liveRows = await RowsAsync(host, tenant, live);
        await using (var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Worker, host.Database)))
        await using (var scope = await TenantScope.BeginAsync(source, tenant, Cancellation))
        {
            await (Task)IdentityContractType.GetMethod("PurgeDeletedUsersAsync")!.Invoke(null, [scope.CreateCommandContext(), new[] { live }, Cancellation])!;
            await scope.CommitAsync(Cancellation);
        }

        Assert.Equal(liveRows, await RowsAsync(host, tenant, live));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{live}'"));
    }

    /// <summary>
    /// The documented behaviour: a deleted User's address stays taken until its purge removes it, so Create user with it, in
    /// any case, is the existing 409 <c>user_email_taken</c>; once the purge has run, the same Create user succeeds.
    /// </summary>
    [Fact]
    public async Task Create_user_with_a_deleted_unpurged_Users_email_is_409_until_the_purge_runs()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var user = await InsertUserAsync(host, tenant, "reused@x.test");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");

        using (var response = await DeleteAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        }

        using (var taken = await CreateAsync(host, cookie, csrf, tenant, "REUSED@x.test"))
        {
            Assert.Equal(HttpStatusCode.Conflict, taken.StatusCode);
            Assert.Equal("user_email_taken", await CodeAsync(taken));
        }

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE tenant_id = '{tenant}' AND lower(email) = 'reused@x.test'"));

        await DrainAsync(host);

        using var created = await CreateAsync(host, cookie, csrf, tenant, "reused@x.test");
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
    }

    /// <summary>Management decides again (AD-5): a machine of another Tenant and an Admin with no grant are refused; one of the path Tenant deletes.</summary>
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
            var refused = await users.DeleteAsync(context, deploymentContext, principal, null, a, user, Cancellation);
            Assert.Equal(UserDeleteStatus.Forbidden, refused.Status);
            Assert.Null(refused.Operation);
        }

        // As gk_admin, the path Tenant's machine deletes it once; then it is unknown, as is a User that never was.
        var own = TestOnlyMachinePrincipal.For(a);
        var started = await users.DeleteAsync(context, deploymentContext, own, null, a, user, Cancellation);
        Assert.Equal(UserDeleteStatus.Started, started.Status);
        Assert.NotNull(started.Operation);
        Assert.Equal(UserDeleteStatus.NotFound, (await users.DeleteAsync(context, deploymentContext, own, null, a, user, Cancellation)).Status);
        Assert.Equal(UserDeleteStatus.NotFound, (await users.DeleteAsync(context, deploymentContext, own, null, a, Guid.CreateVersion7(), Cancellation)).Status);
        await scope.CommitAsync(Cancellation);
        await deployment.CommitAsync(Cancellation);
    }

    private sealed record InsertedSession(Guid Id, Guid Authorization, Guid RefreshToken);

    /// <summary>
    /// A row of the User in each of the purge's 9 tables: a Session with a Token Family holding a refresh token, an access
    /// token with no family found only by its <c>usr_</c> subject, three sign-in transactions (one whose sign-up made it, one
    /// that authenticated its Session, and one whose identifier is its email in upper case), a password, its history,
    /// a link, (Story 6.9b) an email recovery with its cancel link, and (Story 6.1) a Passkey, whose user reference is RESTRICT, so the User's row goes only once it is gone. Each transaction carries the User's ID in its parameters, so it can be counted once the User is gone.
    /// </summary>
    private static async Task SeedEverythingAsync(AdminHost host, Guid tenant, Guid user, Guid application)
    {
        var session = await InsertSessionAsync(host, tenant, user, application);
        var credential = Guid.CreateVersion7();
        var recovery = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            INSERT INTO token (tenant_id, id, application_id, authorization_id, subject, type, status, concurrency_token)
            VALUES ('{tenant}', gen_random_uuid(), '{application}', NULL, '{Public(user)}', 'access_token', 'valid', gen_random_uuid());
            INSERT INTO signin_transaction (tenant_id, id, application_id, binding_hash, parameters, created_at, expires_at, signup_user_id)
            VALUES ('{tenant}', gen_random_uuid(), '{application}', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), jsonb_build_object('seed', '{user}'),
                    now(), now() + interval '10 minutes', '{user}');
            INSERT INTO signin_transaction (tenant_id, id, application_id, binding_hash, parameters, created_at, expires_at, authenticated_session_id)
            VALUES ('{tenant}', gen_random_uuid(), '{application}', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), jsonb_build_object('seed', '{user}'),
                    now(), now() + interval '10 minutes', '{session.Id}');
            INSERT INTO signin_transaction (tenant_id, id, application_id, binding_hash, parameters, created_at, expires_at, identifier)
            SELECT '{tenant}', gen_random_uuid(), '{application}', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), jsonb_build_object('seed', '{user}'),
                   now(), now() + interval '10 minutes', upper(email)
            FROM "user" WHERE tenant_id = '{tenant}' AND id = '{user}';
            INSERT INTO signin_transaction (tenant_id, id, application_id, binding_hash, parameters, created_at, expires_at, enrolling_user_id)
            VALUES ('{tenant}', gen_random_uuid(), '{application}', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), jsonb_build_object('seed', '{user}'),
                    now(), now() + interval '10 minutes', '{user}');
            INSERT INTO signin_transaction (tenant_id, id, application_id, binding_hash, parameters, created_at, expires_at, mfa_user_id)
            VALUES ('{tenant}', gen_random_uuid(), '{application}', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), jsonb_build_object('seed', '{user}'),
                    now(), now() + interval '10 minutes', '{user}');
            INSERT INTO email_code (tenant_id, id, user_id, purpose, transaction_id, code_hmac, key_version, created_at, expires_at)
            VALUES ('{tenant}', gen_random_uuid(), '{user}', 'enrolment', gen_random_uuid(), sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 1,
                    now(), now() + interval '10 minutes');
            INSERT INTO totp_factor (tenant_id, id, user_id, seed_ciphertext, key_version)
            VALUES ('{tenant}', gen_random_uuid(), '{user}', 'vault:v1:c2VlZGVk', 1);
            INSERT INTO connection (tenant_id, id, kind)
            SELECT '{tenant}', gen_random_uuid(), 'database'
            WHERE NOT EXISTS (SELECT 1 FROM connection WHERE tenant_id = '{tenant}' AND kind = 'database');
            INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status)
            SELECT '{tenant}', '{credential}', '{user}', id, '$argon2id$x', 'active' FROM connection WHERE tenant_id = '{tenant}' AND kind = 'database';
            INSERT INTO password_history (tenant_id, id, user_id, password_hash) VALUES ('{tenant}', gen_random_uuid(), '{user}', '$argon2id$y');
            INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up)
            VALUES ('{tenant}', gen_random_uuid(), '{user}', 'passkey', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), decode('01', 'hex'), 0,
                    gen_random_uuid(), false, false);
            INSERT INTO recovery_code (tenant_id, id, user_id, code_hmac, hmac_key_version, confirmed_at)
            SELECT '{tenant}', gen_random_uuid(), '{user}', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 1, CASE WHEN n % 2 = 0 THEN now() END
            FROM generate_series(1, 8) AS n;
            INSERT INTO one_time_token (tenant_id, id, user_id, credential_id, purpose, token_hash, expires_at)
            VALUES ('{tenant}', gen_random_uuid(), '{user}', '{credential}', 'password_reset', sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
                    now() + interval '30 minutes');
            INSERT INTO email_recovery (tenant_id, id, user_id, created_at, ready_at, email_sha256)
            VALUES ('{tenant}', '{recovery}', '{user}', now(), now() + interval '1 day', sha256(convert_to('{recovery}', 'UTF8')));
            INSERT INTO one_time_token (tenant_id, id, user_id, purpose, token_hash, email_recovery_id, expires_at)
            VALUES ('{tenant}', gen_random_uuid(), '{user}', 'email_recovery_cancel', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), '{recovery}',
                    now() + interval '2 days');
            """);
    }

    /// <summary>
    /// The User's tokens (by family or subject), families, Sessions, sign-in transactions (by their seed mark), links,
    /// passwords, password history, Passkeys, (Story 6.2) Recovery Codes, (Story 6.5a) email codes, (Story 6.5b) authenticator
    /// apps, (Story 6.9b) email recoveries and its own row, counted, as <c>t/a/s/x/o/p/h/w/r/e/f/m/u</c>. From Story 6.5a one of the transactions holds the User for enrolment,
    /// and from Story 6.7a another holds them only at an MFA challenge (<c>mfa_user_id</c>).
    /// </summary>
    private static Task<string> CountsAsync(AdminHost host, Guid tenant, Guid user) =>
        host.ScalarAsync<string>($"""
            SELECT concat_ws('/',
              (SELECT count(*) FROM token WHERE tenant_id = '{tenant}' AND (subject = '{Public(user)}' OR authorization_id IN (
                 SELECT a.id FROM "authorization" a JOIN user_session s ON s.tenant_id = a.tenant_id AND s.id = a.user_session_id
                 WHERE s.tenant_id = '{tenant}' AND s.user_id = '{user}'))),
              (SELECT count(*) FROM "authorization" a JOIN user_session s ON s.tenant_id = a.tenant_id AND s.id = a.user_session_id
                 WHERE s.tenant_id = '{tenant}' AND s.user_id = '{user}'),
              (SELECT count(*) FROM user_session WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM signin_transaction WHERE tenant_id = '{tenant}' AND parameters ->> 'seed' = '{user}'),
              (SELECT count(*) FROM one_time_token WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM password_credential WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM password_history WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM recovery_code WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM email_code WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM totp_factor WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM email_recovery WHERE tenant_id = '{tenant}' AND user_id = '{user}'),
              (SELECT count(*) FROM "user" WHERE tenant_id = '{tenant}' AND id = '{user}'))
            """);

    /// <summary>Every row of the User in the purged tables, as text, to compare before and after.</summary>
    private static Task<string> RowsAsync(AdminHost host, Guid tenant, Guid user) =>
        host.ScalarAsync<string>($"""
            SELECT concat_ws('|',
              (SELECT string_agg(to_jsonb(t)::text, ',' ORDER BY t.id) FROM token t WHERE t.tenant_id = '{tenant}' AND (t.subject = '{Public(user)}'
                 OR t.authorization_id IN (SELECT a.id FROM "authorization" a JOIN user_session s ON s.id = a.user_session_id WHERE s.user_id = '{user}'))),
              (SELECT string_agg(to_jsonb(a)::text, ',' ORDER BY a.id) FROM "authorization" a JOIN user_session s ON s.id = a.user_session_id
                 WHERE a.tenant_id = '{tenant}' AND s.user_id = '{user}'),
              (SELECT string_agg(to_jsonb(s)::text, ',' ORDER BY s.id) FROM user_session s WHERE s.tenant_id = '{tenant}' AND s.user_id = '{user}'),
              (SELECT string_agg(to_jsonb(x)::text, ',' ORDER BY x.id) FROM signin_transaction x WHERE x.tenant_id = '{tenant}' AND x.parameters ->> 'seed' = '{user}'),
              (SELECT string_agg(to_jsonb(o)::text, ',' ORDER BY o.id) FROM one_time_token o WHERE o.tenant_id = '{tenant}' AND o.user_id = '{user}'),
              (SELECT string_agg(to_jsonb(p)::text, ',' ORDER BY p.id) FROM password_credential p WHERE p.tenant_id = '{tenant}' AND p.user_id = '{user}'),
              (SELECT string_agg(to_jsonb(h)::text, ',' ORDER BY h.id) FROM password_history h WHERE h.tenant_id = '{tenant}' AND h.user_id = '{user}'),
              (SELECT string_agg(to_jsonb(w)::text, ',' ORDER BY w.id) FROM webauthn_credential w WHERE w.tenant_id = '{tenant}' AND w.user_id = '{user}'),
              (SELECT string_agg(to_jsonb(r)::text, ',' ORDER BY r.id) FROM recovery_code r WHERE r.tenant_id = '{tenant}' AND r.user_id = '{user}'),
              (SELECT string_agg(to_jsonb(e)::text, ',' ORDER BY e.id) FROM email_code e WHERE e.tenant_id = '{tenant}' AND e.user_id = '{user}'),
              (SELECT string_agg(to_jsonb(f)::text, ',' ORDER BY f.id) FROM totp_factor f WHERE f.tenant_id = '{tenant}' AND f.user_id = '{user}'),
              (SELECT string_agg(to_jsonb(m)::text, ',' ORDER BY m.id) FROM email_recovery m WHERE m.tenant_id = '{tenant}' AND m.user_id = '{user}'),
              (SELECT to_jsonb(u)::text FROM "user" u WHERE u.tenant_id = '{tenant}' AND u.id = '{user}'))
            """);

    /// <summary>Identity's contract, by reflection: this project reaches Identity only through other modules.</summary>
    private static Type IdentityContractType =>
        Type.GetType("Gatekeep.Modules.Identity.Contracts.IdentityContract, Gatekeep.Modules.Identity", throwOnError: true)!;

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

    private static Task<HttpResponseMessage> CreateAsync(AdminHost host, string cookie, string csrf, Guid tenant, string email) =>
        host.SendAsync(HttpMethod.Post, UsersPath(tenant), cookie, csrf, AdminHost.Origin, $$"""{"email":"{{email}}"}""", [(Header, Id(tenant))]);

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

    private static Task<string> StepsAsync(AdminHost host, bool withCodes = false) =>
        host.ScalarAsync<string>(
            "SELECT string_agg(s.status" + (withCodes ? " || CASE WHEN s.status = 'failed' THEN ':' || coalesce(s.result_code, '') ELSE '' END" : string.Empty) +
            $", '/' ORDER BY s.position) FROM operation_step s JOIN operation o ON o.id = s.operation_id WHERE o.type = '{Purge}'");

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

    private static async Task<Guid> InsertUserAsync(AdminHost host, Guid tenant, string email, bool verified = true)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at, created_at) "
            + $"VALUES ('{tenant}', '{id}', '{email}', {(verified ? "now()" : "NULL")}, now())");
        return id;
    }

    /// <summary>A live Session with one Token Family of <paramref name="application"/> holding a refresh token.</summary>
    private static async Task<InsertedSession> InsertSessionAsync(AdminHost host, Guid tenant, Guid user, Guid application)
    {
        var session = new InsertedSession(Guid.CreateVersion7(), Guid.CreateVersion7(), Guid.CreateVersion7());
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
            """);
        return session;
    }

    private static Task<HttpResponseMessage> DeleteAsync(AdminHost host, string cookie, string csrf, Guid tenant, string userId) =>
        ActionAsync(host, cookie, csrf, HttpMethod.Delete, UserPath(tenant, userId), tenant);

    private static Task<HttpResponseMessage> ActionAsync(AdminHost host, string cookie, string csrf, HttpMethod method, string path, Guid tenant) =>
        host.SendAsync(method, path, cookie, csrf, AdminHost.Origin, headers: [(Header, Id(tenant))]);

    /// <summary>The IDs the list, or a search of it, answers, in its order.</summary>
    private static async Task<string[]> SearchAsync(AdminHost host, string cookie, Guid tenant, string query)
    {
        using var response = await host.SendAsync(HttpMethod.Get, $"{UsersPath(tenant)}{query}", cookie);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return [.. json.RootElement.GetProperty("users").EnumerateArray().Select(u => u.GetProperty("id").GetString()!)];
    }

    private static string UsersPath(Guid tenant) => $"/api/v1/tenants/{Id(tenant)}/users";

    private static string UserPath(Guid tenant, string userId) => $"{UsersPath(tenant)}/{userId}";

    private static string Public(Guid id) => PublicId.Format(PublicIdType.User, id);
}

/// <summary>
/// Story 5.5's Hosted Login and refresh rows (FR-31, FR-48), through the real Hosted Login surface, PostgreSQL as
/// <c>gk_hosted</c> and OpenBao: a deleted but not yet purged User's correct password is the same Incorrect as an unknown
/// email's, with no Session or code; a refresh token issued before the deletion is <c>invalid_grant</c>; a sign-up deleted
/// while it waited at Email verification required gets no Session from Continue or its link, and never the blocked step;
/// a new sign-up with the address writes nothing naming the User and sends nothing; and the User's verification and reset
/// links are expired (its setup link is <c>AccountSetupTests</c>').
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class UserDeleteSignInTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.user-delete.test";
    private const string HostB = "beta.user-delete.test";
    private const string Known = "deleted.user@example.com";

    [Fact]
    public async Task A_deleted_Users_correct_password_is_the_same_Incorrect_as_an_unknown_email_and_starts_no_Session()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Known);
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE id = '{user}'");
        await using var host = await flow.StartHostAsync();

        var browser = await flow.BeginAsync(host, HostA);
        using (var password = await browser.IdentifyAsync(Known))
        using (var refused = await browser.LogInAsync(password, SignUpFlow.Password))
        {
            Assert.Equal(StepNames.Password, SignUpFlow.Name(refused));
            Assert.Equal(PasswordErrors.Incorrect, SignUpFlow.Data(refused).GetProperty("error").GetString());
        }

        // An email no User has answers the very same step and error.
        var unknown = await flow.BeginAsync(host, HostA);
        using (var password = await unknown.IdentifyAsync("nobody.here@example.com"))
        using (var refused = await unknown.LogInAsync(password, SignUpFlow.Password))
        {
            Assert.Equal(StepNames.Password, SignUpFlow.Name(refused));
            Assert.Equal(PasswordErrors.Incorrect, SignUpFlow.Data(refused).GetProperty("error").GetString());
        }

        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("authorization"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "completed_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("audit_event", $"type_code = 'authentication.signin.succeeded' AND target_id = '{user}'"));
    }

    /// <summary>T1: Continue after the User of a waiting sign-up is deleted, even verified meanwhile in another browser, starts no Session and isn't the blocked step.</summary>
    [Fact]
    public async Task Continue_after_a_deletion_starts_no_Session_and_isnt_the_blocked_step()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(signUpLimits: SignUpFlow.Generous);
        var (browser, verify) = await flow.SignUpAsync(host, HostA, Known);
        using (verify)
        {
            Assert.Equal(StepNames.VerifyEmail, SignUpFlow.Name(verify));
            var link = host.Jobs.LastLink();
            var user = await flow.UserAsync(Known);

            var other = new SignUpBrowser(new HostedBrowser(host, HostA), Pkce.New());
            using (var verified = await other.OpenLinkAsync(link))
            {
                Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
            }

            await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE id = '{user}'");

            using (var continued = await browser.ContinueAsync(verify))
            {
                Assert.NotEqual(StepNames.Blocked, SignUpFlow.Name(continued));
                Assert.NotEqual(StepNames.Redirect, SignUpFlow.Name(continued));
            }

            Assert.Equal(0L, await flow.RowsAsync("user_session"));
            Assert.Equal(0L, await flow.RowsAsync("authorization"));
            Assert.Equal(0L, await flow.RowsAsync("signin_transaction", $"'{SignInSteps.Authenticated}' = ANY(completed_steps)"));
        }
    }

    /// <summary>T1: the verification link of a sign-up whose User was deleted meanwhile, opened in the browser that signed up, is expired: no Session, never the blocked step.</summary>
    [Fact]
    public async Task The_verification_link_after_a_deletion_starts_no_Session_and_isnt_the_blocked_step()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(signUpLimits: SignUpFlow.Generous);
        var (browser, verify) = await flow.SignUpAsync(host, HostA, Known);
        using (verify)
        {
            Assert.Equal(StepNames.VerifyEmail, SignUpFlow.Name(verify));
            var link = host.Jobs.LastLink();
            var user = await flow.UserAsync(Known);
            await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE id = '{user}'");

            using (var opened = await browser.OpenLinkAsync(link))
            {
                Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(opened));
            }

            Assert.Equal(0L, await flow.RowsAsync("user_session"));
            Assert.Equal(0L, await flow.RowsAsync("authorization"));
            Assert.Equal(1L, await flow.RowsAsync("user", $"id = '{user}' AND email_verified_at IS NULL"));
        }
    }

    /// <summary>
    /// T3: a sign-up with the address of a deleted, not yet purged User is answered as any sign-up is, and writes no User or
    /// credential, no transaction naming that User, and no email job: nothing its purge could find in its way.
    /// </summary>
    [Fact]
    public async Task A_sign_up_with_a_deleted_Users_address_writes_nothing_naming_it_and_sends_nothing()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Known);
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE id = '{user}'");
        await using var host = await flow.StartHostAsync(signUpLimits: SignUpFlow.Generous);
        var jobs = host.Jobs.Jobs.Count;

        var (_, step) = await flow.SignUpAsync(host, HostA, Known.ToUpperInvariant());
        using (step)
        {
            Assert.Equal(StepNames.VerifyEmail, SignUpFlow.Name(step));
        }

        Assert.Equal(1L, await flow.RowsAsync("user"));
        Assert.Equal(1L, await flow.RowsAsync("password_credential"));
        Assert.Equal(0L, await flow.RowsAsync("one_time_token"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", $"signup_user_id = '{user}'"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "signup_credential_id IS NOT NULL"));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(0L, await flow.EmailJobsAsync());
    }

    /// <summary>T4: a deleted User's verification and reset links are expired at the page and on submit, change no credential and start no Session.</summary>
    [Theory]
    [InlineData("verification")]
    [InlineData("reset")]
    public async Task A_deleted_Users_link_is_expired_and_changes_nothing(string kind)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(signUpLimits: SignUpFlow.Generous, resetLimits: SignUpFlow.GenerousReset);
        Guid user;
        if (kind == "verification")
        {
            var (_, verify) = await flow.SignUpAsync(host, HostA, Known);
            verify.Dispose();
            user = await flow.UserAsync(Known);
        }
        else
        {
            (user, _) = await flow.AddPasswordUserAsync(Known);
            var (_, sent) = await flow.RequestResetAsync(host, HostA, Known);
            sent.Dispose();
        }

        var link = kind == "verification" ? host.Jobs.LastLink() : host.Jobs.ResetLinksFor(user)[^1];
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE id = '{user}'");
        var credentials = await flow.Database.ScalarAsync<string>(
            $"SELECT coalesce(string_agg(to_jsonb(c)::text, ',' ORDER BY c.id), '') FROM password_credential c WHERE user_id = '{user}'");

        var browser = new SignUpBrowser(new HostedBrowser(host, HostA), Pkce.New());
        if (kind == "verification")
        {
            using var opened = await browser.OpenLinkAsync(link);
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(opened));
        }
        else
        {
            using (var opened = await browser.OpenResetLinkAsync(link))
            {
                Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(opened));
            }

            using var completed = await browser.CompleteResetAsync(link, "Fresh-Lantern-4orbit");
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(completed));
        }

        Assert.Equal(credentials, await flow.Database.ScalarAsync<string>(
            $"SELECT coalesce(string_agg(to_jsonb(c)::text, ',' ORDER BY c.id), '') FROM password_credential c WHERE user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("user", $"id = '{user}' AND email_verified_at IS {(kind == "verification" ? "NULL" : "NOT NULL")}"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task A_refresh_token_issued_before_the_deletion_is_invalid_grant()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, CodeFlowSetup.Callback, pkce, flow.UserA, scope: "openid offline_access");
        using var issued = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, CodeFlowSetup.Callback, pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, issued.Status);

        // Deleted in the race before its family was revoked: the refresh itself refuses.
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE id = '{flow.UserA}'");

        using var refused = await CodeFlow.RefreshAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, issued.RefreshToken);

        Assert.Equal("invalid_grant", refused.Error);
        Assert.False(refused.Body.RootElement.TryGetProperty("access_token", out _));
    }
}
