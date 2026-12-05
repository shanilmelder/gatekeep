using System.Net;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Migrations;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Jobs;
using Npgsql;
using Xunit;
using static Gatekeep.Tests.Isolation.Tenancy.TenantRequests;

namespace Gatekeep.Tests.Isolation.Roles;

/// <summary>
/// Story 5.7 (FR-32) on the real Host.Admin and PostgreSQL: a User's Roles under
/// <c>/api/v1/tenants/{tenantId}/users/{userId}/roles</c>, and an API's read-only RBAC matrix under
/// <c>/api/v1/tenants/{tenantId}/apis/{apiId}/roles</c>. Any Tenant Role reads; Editors and Owners assign and remove Roles,
/// each write one command with one event naming the caller and the User. A Role deleted takes its assignments with it, by
/// command, with one <c>directory.user.role_removed</c> per User; a deleted User's purge removes its assignments; and
/// gk_hosted reads only the keys a token needs. One test or more per row of the story's API I/O matrix; the token rows are
/// <c>RbacTokenTests</c>', and the Tenant purge row is <c>TenantPurgeRegistryTests</c>', through the seeds.
/// </summary>
public sealed class UserRolesApiTests(PostgresFixture postgres)
{
    private const string Assigned = "directory.user.role_assigned";
    private const string Removed = "directory.user.role_removed";
    private const string Purge = "identity.user.purge";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static TheoryData<string> Managers => ["owner", "editor"];

    /// <summary>"Assign": 204, one event naming the Admin and the User, and the read lists the Role and its Permission.</summary>
    [Theory]
    [MemberData(nameof(Managers))]
    public async Task A_manager_assigns_a_Role_with_one_event_and_the_read_lists_it_and_its_Permissions(string manager)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, manager);
        var api = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com", ("orders:read", "Read orders"));
        var support = await CreateRoleAsync(host, cookie, csrf, tenant, "Support", "Front line", (api, "orders:read"));
        var user = await InsertUserAsync(host, tenant, "holder@x.test");

        using (var assigned = await AssignAsync(host, cookie, csrf, tenant, Public(user), support))
        {
            Assert.Equal(HttpStatusCode.NoContent, assigned.StatusCode);
            Assert.Equal("no-store", assigned.Headers.CacheControl?.ToString());
        }

        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM user_role WHERE tenant_id = '{tenant}' AND user_id = '{user}' AND role_id = '{IdOf(support)}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Assigned}' AND actor_kind = 'admin' "
            + $"AND actor_id = '{admin}' AND target_kind = 'user' AND target_id = '{user}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_detail d JOIN audit_event e ON e.id = d.event_id WHERE e.type_code = '{Assigned}'"));

        using var read = await host.SendAsync(HttpMethod.Get, RolesPath(tenant, Public(user)), cookie);
        var json = await OkAsync(read);
        var role = Assert.Single(json.GetProperty("roles").EnumerateArray());
        Assert.Equal(support, role.GetProperty("id").GetString());
        Assert.Equal("Support", role.GetProperty("name").GetString());
        Assert.Equal("Front line", role.GetProperty("description").GetString());
        var permission = Assert.Single(json.GetProperty("permissions").EnumerateArray());
        Assert.Equal("orders:read", permission.GetProperty("value").GetString());
        Assert.Equal("Read orders", permission.GetProperty("description").GetString());
        Assert.Equal(api, permission.GetProperty("api").GetProperty("id").GetString());
        Assert.Equal("Orders", permission.GetProperty("api").GetProperty("name").GetString());
        Assert.Equal("https://orders.example.com", permission.GetProperty("api").GetProperty("identifier").GetString());
        Assert.False(permission.GetProperty("api").GetProperty("rbac").GetBoolean());
    }

    /// <summary>
    /// The read orders Roles by name, compared case-insensitively, and lists each effective Permission once however many
    /// Roles hold it, by API name, compared case-insensitively, then value, each with its API's RBAC setting. The names
    /// ("alpha" before "Beta") order differently by code point, so only the case-insensitive order passes.
    /// </summary>
    [Fact]
    public async Task The_read_orders_Roles_by_name_and_lists_each_Permission_once_by_API_name_then_value()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var lower = await CreateApiAsync(host, cookie, csrf, tenant, "alpha", "https://alpha.example.com", ("z:read", ""));
        var upper = await CreateApiAsync(host, cookie, csrf, tenant, "Beta", "https://beta.example.com", ("b:write", ""), ("b:read", ""));
        await PostgresFixture.ExecuteAsync(host.Superuser, $"UPDATE api SET rbac = true WHERE id = '{IdOf(upper)}'");
        var support = await CreateRoleAsync(host, cookie, csrf, tenant, "Beta", null, (lower, "z:read"), (upper, "b:read"));
        var billing = await CreateRoleAsync(host, cookie, csrf, tenant, "alpha", null, (upper, "b:read"), (upper, "b:write"));
        var user = await InsertUserAsync(host, tenant, "two.roles@x.test");
        foreach (var role in new[] { support, billing })
        {
            using var assigned = await AssignAsync(host, cookie, csrf, tenant, Public(user), role);
            Assert.Equal(HttpStatusCode.NoContent, assigned.StatusCode);
        }

        using var read = await host.SendAsync(HttpMethod.Get, RolesPath(tenant, Public(user)), cookie);
        var json = await OkAsync(read);
        Assert.Equal(["alpha", "Beta"], json.GetProperty("roles").EnumerateArray().Select(r => r.GetProperty("name").GetString()));
        Assert.Equal(
            ["alpha z:read False", "Beta b:read True", "Beta b:write True"],
            json.GetProperty("permissions").EnumerateArray().Select(p =>
                $"{p.GetProperty("api").GetProperty("name").GetString()} {p.GetProperty("value").GetString()} {p.GetProperty("api").GetProperty("rbac").GetBoolean()}"));
    }

    /// <summary>A User holding nothing reads two empty lists.</summary>
    [Fact]
    public async Task A_User_with_no_Role_reads_empty_lists()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");
        var user = await InsertUserAsync(host, tenant, "nobody@x.test");

        using var read = await host.SendAsync(HttpMethod.Get, RolesPath(tenant, Public(user)), cookie);
        var json = await OkAsync(read);
        Assert.Empty(json.GetProperty("roles").EnumerateArray());
        Assert.Empty(json.GetProperty("permissions").EnumerateArray());
    }

    /// <summary>"Re-assign": a Role the User holds already is 409 user_role_taken, and nothing more is written.</summary>
    [Fact]
    public async Task Assigning_a_held_Role_again_is_409_user_role_taken_and_nothing_is_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var support = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        var user = await InsertUserAsync(host, tenant, "twice@x.test");
        using (var first = await AssignAsync(host, cookie, csrf, tenant, Public(user), support))
        {
            Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        }

        using (var again = await AssignAsync(host, cookie, csrf, tenant, Public(user), support))
        {
            Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
            Assert.Equal("user_role_taken", await CodeAsync(again));
        }

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE tenant_id = '{tenant}'"));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Assigned));
    }

    /// <summary>"Limit": a User holding 50 Roles is refused a 51st, 400 user_role_invalid naming roles too_many; one removed, it fits.</summary>
    [Fact]
    public async Task A_User_holding_50_Roles_is_refused_another_with_400_too_many()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var user = await InsertUserAsync(host, tenant, "busy@x.test");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO role (tenant_id, id, name, created_at) SELECT '{tenant}', uuidv7(), 'Seeded ' || lpad(g::text, 2, '0'), now() FROM generate_series(1, 50) AS g; "
            + $"INSERT INTO user_role (tenant_id, user_id, role_id) SELECT '{tenant}', '{user}', id FROM role WHERE tenant_id = '{tenant}'");
        var extra = await CreateRoleAsync(host, cookie, csrf, tenant, "One too many");

        using (var refused = await AssignAsync(host, cookie, csrf, tenant, Public(user), extra))
        {
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            Assert.Equal("roles too_many", await ErrorsAsync(refused, "user_role_invalid"));
        }

        Assert.Equal(50L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE user_id = '{user}'"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Assigned));

        var seeded = PublicId.Format(PublicIdType.Role, await host.ScalarAsync<Guid>($"SELECT id FROM role WHERE tenant_id = '{tenant}' AND name = 'Seeded 01'"));
        using (var removed = await RemoveAsync(host, cookie, csrf, tenant, Public(user), seeded))
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }

        using (var fits = await AssignAsync(host, cookie, csrf, tenant, Public(user), extra))
        {
            Assert.Equal(HttpStatusCode.NoContent, fits.StatusCode);
        }

        Assert.Equal(50L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE user_id = '{user}'"));
    }

    /// <summary>A body that isn't JSON, misses role or has it of the wrong type is 400 user_role_invalid with no errors; a malformed Role ID is 404.</summary>
    [Fact]
    public async Task A_malformed_body_is_400_user_role_invalid_and_a_malformed_Role_is_404()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var user = await InsertUserAsync(host, tenant, "malformed@x.test");

        foreach (var body in new[] { "not json", "{}", """{"role":7}""" })
        {
            using var response = await PostAsync(host, cookie, csrf, RolesPath(tenant, Public(user)), tenant, body);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
            Assert.Equal("user_role_invalid", json.RootElement.GetProperty("code").GetString());
            Assert.True(!json.RootElement.TryGetProperty("errors", out var errors) || errors.ValueKind == JsonValueKind.Null, $"{body} answered errors.");
        }

        foreach (var role in new[] { "rol_x", "nope", PublicId.Format(PublicIdType.Api, Guid.CreateVersion7()) })
        {
            using var response = await AssignAsync(host, cookie, csrf, tenant, Public(user), role);
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal("not_found", await CodeAsync(response));
        }

        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM user_role"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Assigned));
    }

    /// <summary>A removal: 204 with one event naming the Admin and the User; the same removal again is 404, writing nothing.</summary>
    [Fact]
    public async Task A_removal_is_204_with_one_event_and_again_is_404()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, editor) = await RoleSessionAsync(host, tenant, "editor");
        var support = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        var user = await InsertUserAsync(host, tenant, "removed@x.test");
        using (var assigned = await AssignAsync(host, cookie, csrf, tenant, Public(user), support))
        {
            Assert.Equal(HttpStatusCode.NoContent, assigned.StatusCode);
        }

        using (var removed = await RemoveAsync(host, cookie, csrf, tenant, Public(user), support))
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }

        using (var again = await RemoveAsync(host, cookie, csrf, tenant, Public(user), support))
        {
            Assert.Equal(HttpStatusCode.NotFound, again.StatusCode);
            Assert.Equal("not_found", await CodeAsync(again));
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE tenant_id = '{tenant}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM role WHERE id = '{IdOf(support)}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Removed}' AND actor_id = '{editor}' "
            + $"AND target_kind = 'user' AND target_id = '{user}'"));
        Assert.Equal(0L, await NoDetailAsync(host, Removed));
    }

    /// <summary>"Viewer": every read is 200; every write is 403 access_denied, audited, and nothing is written.</summary>
    [Fact]
    public async Task A_Viewer_reads_but_every_write_is_403_and_nothing_is_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (editor, editorCsrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, editor, editorCsrf, tenant, "Orders", "https://orders.example.com", ("orders:read", ""));
        var support = await CreateRoleAsync(host, editor, editorCsrf, tenant, "Support", null, (api, "orders:read"));
        var billing = await CreateRoleAsync(host, editor, editorCsrf, tenant, "Billing");
        var user = await InsertUserAsync(host, tenant, "viewed@x.test");
        using (var assigned = await AssignAsync(host, editor, editorCsrf, tenant, Public(user), support))
        {
            Assert.Equal(HttpStatusCode.NoContent, assigned.StatusCode);
        }

        var (cookie, csrf, viewer) = await RoleSessionAsync(host, tenant, "viewer");

        using (var read = await host.SendAsync(HttpMethod.Get, RolesPath(tenant, Public(user)), cookie))
        {
            Assert.Single((await OkAsync(read)).GetProperty("roles").EnumerateArray());
        }

        using (var matrix = await host.SendAsync(HttpMethod.Get, MatrixPath(tenant, api), cookie))
        {
            await OkAsync(matrix);
        }

        foreach (var response in new[]
        {
            await AssignAsync(host, cookie, csrf, tenant, Public(user), billing),
            await RemoveAsync(host, cookie, csrf, tenant, Public(user), support),
        })
        {
            using (response)
            {
                Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
                Assert.Equal("access_denied", await CodeAsync(response));
            }
        }

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE tenant_id = '{tenant}' AND role_id = '{IdOf(support)}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE tenant_id = '{tenant}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code LIKE 'directory.user.role_%'"));
        Assert.Equal(2L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM deployment_audit_event WHERE type_code = 'admin.access.denied' AND actor_id = '{viewer}' AND target_id = '{tenant}'"));
    }

    /// <summary>
    /// "Foreign": another Tenant's Role, an unknown one and a malformed one are the same 404 to an assignment and a removal;
    /// another Tenant's User, an unknown, a deleted and a malformed one are the same 404 to every User Roles route.
    /// </summary>
    [Fact]
    public async Task Another_Tenants_unknown_deleted_and_malformed_Users_and_Roles_are_the_same_404()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await TenantAsync(host);
        var b = await TenantAsync(host);
        var (ownerA, csrfA, _) = await RoleSessionAsync(host, a, "owner");
        var roleOfA = await CreateRoleAsync(host, ownerA, csrfA, a, "Support");
        var userOfA = await InsertUserAsync(host, a, "theirs@x.test");
        var (ownerB, csrfB, _) = await RoleSessionAsync(host, b, "owner");
        var roleOfB = await CreateRoleAsync(host, ownerB, csrfB, b, "Billing");
        var userOfB = await InsertUserAsync(host, b, "ours@x.test");
        var deleted = await InsertUserAsync(host, b, "gone@x.test");
        await PostgresFixture.ExecuteAsync(host.Superuser, $"UPDATE \"user\" SET deleted_at = now() WHERE id = '{deleted}'");

        // Tenant A's Role, by Tenant B's Owner, for Tenant B's own User.
        foreach (var role in new[] { roleOfA, PublicId.Format(PublicIdType.Role, Guid.CreateVersion7()), "rol_x" })
        {
            using var assign = await AssignAsync(host, ownerB, csrfB, b, Public(userOfB), role);
            Assert.Equal(HttpStatusCode.NotFound, assign.StatusCode);
            Assert.Equal("not_found", await CodeAsync(assign));

            using var remove = await RemoveAsync(host, ownerB, csrfB, b, Public(userOfB), role);
            Assert.Equal(HttpStatusCode.NotFound, remove.StatusCode);
            Assert.Equal("not_found", await CodeAsync(remove));
        }

        foreach (var user in new[] { Public(userOfA), Public(deleted), Public(Guid.CreateVersion7()), "usr_x", "abc" })
        {
            foreach (var response in new[]
            {
                await host.SendAsync(HttpMethod.Get, RolesPath(b, user), ownerB),
                await AssignAsync(host, ownerB, csrfB, b, user, roleOfB),
                await RemoveAsync(host, ownerB, csrfB, b, user, roleOfB),
            })
            {
                using (response)
                {
                    Assert.True(response.StatusCode == HttpStatusCode.NotFound, $"{user} answered {response.StatusCode}");
                    Assert.Equal("not_found", await CodeAsync(response));
                }
            }
        }

        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM user_role"));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM audit_event WHERE type_code LIKE 'directory.user.role_%'"));
    }

    /// <summary>
    /// "Role deleted": a Role assigned to 2 Users is deleted, 204; their assignments go in the same command, never by a
    /// cascade, with one <c>directory.user.role_removed</c> per User naming the same Admin, and another Role's stay.
    /// </summary>
    [Fact]
    public async Task Deleting_a_Role_held_by_2_Users_removes_their_assignments_with_one_event_each()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, editor) = await RoleSessionAsync(host, tenant, "editor");
        var support = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        var billing = await CreateRoleAsync(host, cookie, csrf, tenant, "Billing");
        var users = new[] { await InsertUserAsync(host, tenant, "one@x.test"), await InsertUserAsync(host, tenant, "two@x.test") };
        foreach (var user in users)
        {
            foreach (var role in new[] { support, billing })
            {
                using var assigned = await AssignAsync(host, cookie, csrf, tenant, Public(user), role);
                Assert.Equal(HttpStatusCode.NoContent, assigned.StatusCode);
            }
        }

        using (var deleted = await DeleteAsync(host, cookie, csrf, $"/api/v1/tenants/{Id(tenant)}/roles/{support}", tenant))
        {
            Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM role WHERE id = '{IdOf(support)}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE role_id = '{IdOf(support)}'"));
        Assert.Equal(2L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE role_id = '{IdOf(billing)}'"));
        Assert.Equal(2L, await TenantEventsAsync(host, tenant, Removed));
        foreach (var user in users)
        {
            Assert.Equal(1L, await host.ScalarAsync<long>(
                $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Removed}' AND actor_kind = 'admin' "
                + $"AND actor_id = '{editor}' AND target_kind = 'user' AND target_id = '{user}'"));
        }

        Assert.Equal(0L, await NoDetailAsync(host, Removed));
    }

    /// <summary>
    /// "User deleted": a deleted User's purge, run by the real job runner as gk_worker, removes its assignments before the
    /// User; another User's stay, and the Role stays.
    /// </summary>
    [Fact]
    public async Task The_User_purge_removes_the_deleted_Users_assignments()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var support = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        var billing = await CreateRoleAsync(host, cookie, csrf, tenant, "Billing");
        var user = await InsertUserAsync(host, tenant, "purged@x.test");
        var kept = await InsertUserAsync(host, tenant, "kept@x.test");
        foreach (var (holder, role) in new[] { (user, support), (user, billing), (kept, support) })
        {
            using var assigned = await AssignAsync(host, cookie, csrf, tenant, Public(holder), role);
            Assert.Equal(HttpStatusCode.NoContent, assigned.StatusCode);
        }

        using (var deleted = await DeleteAsync(host, cookie, csrf, $"/api/v1/tenants/{Id(tenant)}/users/{Public(user)}", tenant))
        {
            Assert.Equal(HttpStatusCode.Accepted, deleted.StatusCode);
        }

        // Marked deleted, its Roles still held until the purge runs; then gone with the User.
        Assert.Equal(2L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE user_id = '{user}'"));
        await DrainAsync(host);

        Assert.Equal("succeeded", await host.ScalarAsync<string>($"SELECT status FROM operation WHERE type = '{Purge}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{user}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE user_id = '{user}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM user_role WHERE user_id = '{kept}' AND role_id = '{IdOf(support)}'"));
        Assert.Equal(2L, await host.ScalarAsync<long>($"SELECT count(*) FROM role WHERE tenant_id = '{tenant}'"));
    }

    /// <summary>
    /// The RBAC matrix: the API with its RBAC setting, its Permissions by value, and only the Roles holding at least one of
    /// them, by name, each with the values it holds in ordinal order. Another API's holder isn't a column.
    /// </summary>
    [Fact]
    public async Task The_matrix_lists_the_APIs_Permissions_and_only_the_Roles_holding_one()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var orders = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com", ("orders:write", "Write"), ("orders:read", "Read"), ("orders:audit", ""));
        var billingApi = await CreateApiAsync(host, cookie, csrf, tenant, "Billing", "https://billing.example.com", ("invoices:read", ""));
        await PostgresFixture.ExecuteAsync(host.Superuser, $"UPDATE api SET rbac = true WHERE id = '{IdOf(orders)}'");
        // "alpha" before "Beta" only when compared case-insensitively: by code point "Beta" comes first.
        var support = await CreateRoleAsync(host, cookie, csrf, tenant, "Beta", null, (orders, "orders:write"), (orders, "orders:read"));
        var admins = await CreateRoleAsync(host, cookie, csrf, tenant, "alpha", null, (orders, "orders:read"), (billingApi, "invoices:read"));
        await CreateRoleAsync(host, cookie, csrf, tenant, "Accounts", null, (billingApi, "invoices:read"));
        await CreateRoleAsync(host, cookie, csrf, tenant, "Empty");

        using var response = await host.SendAsync(HttpMethod.Get, MatrixPath(tenant, orders), cookie);
        var json = await OkAsync(response);
        var api = json.GetProperty("api");
        Assert.Equal(orders, api.GetProperty("id").GetString());
        Assert.Equal("Orders", api.GetProperty("name").GetString());
        Assert.Equal("https://orders.example.com", api.GetProperty("identifier").GetString());
        Assert.True(api.GetProperty("rbac").GetBoolean());
        Assert.Equal(
            ["orders:audit ", "orders:read Read", "orders:write Write"],
            json.GetProperty("permissions").EnumerateArray().Select(p => $"{p.GetProperty("value").GetString()} {p.GetProperty("description").GetString()}"));
        Assert.Equal(
            [$"{admins} alpha orders:read", $"{support} Beta orders:read,orders:write"],
            json.GetProperty("roles").EnumerateArray().Select(r =>
                $"{r.GetProperty("id").GetString()} {r.GetProperty("name").GetString()} {string.Join(',', r.GetProperty("values").EnumerateArray().Select(v => v.GetString()))}"));

        // An API no Role holds anything of: its Permissions and no Role.
        using var none = await host.SendAsync(HttpMethod.Get, MatrixPath(tenant, await CreateApiAsync(host, cookie, csrf, tenant, "Bare", "https://bare.example.com", ("bare:read", ""))), cookie);
        var bare = await OkAsync(none);
        Assert.Single(bare.GetProperty("permissions").EnumerateArray());
        Assert.Empty(bare.GetProperty("roles").EnumerateArray());
    }

    /// <summary>The built-in Management API, another Tenant's API, an unknown one and a malformed one are the same 404 to the matrix.</summary>
    [Fact]
    public async Task The_matrix_of_the_built_in_another_Tenants_unknown_or_malformed_API_is_404()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await TenantAsync(host);
        var b = await TenantAsync(host);
        var (ownerA, csrfA, _) = await RoleSessionAsync(host, a, "owner");
        var apiOfA = await CreateApiAsync(host, ownerA, csrfA, a, "Orders", "https://orders.example.com", ("orders:read", ""));
        var (viewerB, _, _) = await RoleSessionAsync(host, b, "viewer");
        var builtIn = PublicId.Format(PublicIdType.Api, await host.ScalarAsync<Guid>($"SELECT id FROM api WHERE tenant_id = '{b}' AND built_in"));

        foreach (var api in new[] { builtIn, apiOfA, PublicId.Format(PublicIdType.Api, Guid.CreateVersion7()), "api_x", PublicId.Format(PublicIdType.Role, Guid.CreateVersion7()) })
        {
            using var response = await host.SendAsync(HttpMethod.Get, MatrixPath(b, api), viewerB);
            Assert.True(response.StatusCode == HttpStatusCode.NotFound, $"{api} answered {response.StatusCode}");
            Assert.Equal("not_found", await CodeAsync(response));
        }
    }

    /// <summary>
    /// What no role may do to <c>user_role</c> and <c>role</c>, by role: "gk_hosted" inserts no assignment and reads no Role's
    /// name (42501); it writes nothing it reads for a token. gk_admin never updates an assignment, and gk_worker reads no
    /// Role of one.
    /// </summary>
    public static TheoryData<string, string> Refusals => new()
    {
        { TableRegistry.Hosted, "INSERT INTO user_role (tenant_id, user_id, role_id) VALUES (current_setting('gatekeep.tenant_id')::uuid, gen_random_uuid(), gen_random_uuid())" },
        { TableRegistry.Hosted, "SELECT name FROM role" },
        { TableRegistry.Hosted, "SELECT description FROM role" },
        { TableRegistry.Hosted, "DELETE FROM user_role" },
        { TableRegistry.Hosted, "UPDATE user_role SET role_id = role_id" },
        { TableRegistry.Hosted, "UPDATE api SET rbac = true" },
        { TableRegistry.Admin, "UPDATE user_role SET role_id = role_id" },
        { TableRegistry.Worker, "SELECT role_id FROM user_role" },
        { TableRegistry.Worker, "INSERT INTO user_role (tenant_id, user_id, role_id) VALUES (current_setting('gatekeep.tenant_id')::uuid, gen_random_uuid(), gen_random_uuid())" },
    };

    [Theory]
    [MemberData(nameof(Refusals))]
    public async Task Each_role_is_held_to_its_grants(string role, string sql)
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var tenant = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(postgres.SuperuserConnection(database), TestTenants.InsertSql(tenant, Guid.CreateVersion7()));

        await using var connection = new NpgsqlConnection(postgres.RoleConnection(role, database));
        await connection.OpenAsync(Cancellation);
        await using var command = new NpgsqlCommand($"SELECT set_config('gatekeep.tenant_id', '{tenant}', false); {sql}", connection);
        var refused = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(Cancellation));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, refused.SqlState);
    }

    /// <summary>gk_hosted reads what a token's read needs, the assignment and the Role's Permission keys, and only its own Tenant's.</summary>
    [Fact]
    public async Task Hosted_reads_the_token_keys_of_its_own_Tenant_only()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var a = Guid.CreateVersion7();
        var b = Guid.CreateVersion7();
        var superuser = postgres.SuperuserConnection(database);
        await PostgresFixture.ExecuteAsync(superuser, TestTenants.InsertSql(a, b));
        foreach (var tenant in new[] { a, b })
        {
            var api = Guid.CreateVersion7();
            var role = Guid.CreateVersion7();
            var user = Guid.CreateVersion7();
            await PostgresFixture.ExecuteAsync(
                superuser,
                $"INSERT INTO api (tenant_id, id, name, identifier, rbac, created_at) VALUES ('{tenant}', '{api}', 'Orders', 'https://orders.example.com', true, now()); "
                + $"INSERT INTO permission (tenant_id, api_id, value, description, created_at) VALUES ('{tenant}', '{api}', 'orders:read', '', now()); "
                + $"INSERT INTO role (tenant_id, id, name, created_at) VALUES ('{tenant}', '{role}', 'Support', now()); "
                + $"INSERT INTO role_permission (tenant_id, role_id, api_id, value) VALUES ('{tenant}', '{role}', '{api}', 'orders:read'); "
                + $"INSERT INTO \"user\" (tenant_id, id, email, created_at) VALUES ('{tenant}', '{user}', 'u@x.test', now()); "
                + $"INSERT INTO user_role (tenant_id, user_id, role_id) VALUES ('{tenant}', '{user}', '{role}')");
        }

        await using var connection = new NpgsqlConnection(postgres.RoleConnection(TableRegistry.Hosted, database));
        await connection.OpenAsync(Cancellation);
        await using var command = new NpgsqlCommand(
            $"""
            SELECT set_config('gatekeep.tenant_id', '{a}', false);
            SELECT count(*) FROM user_role ur
            JOIN role_permission rp ON rp.tenant_id = ur.tenant_id AND rp.role_id = ur.role_id
            JOIN api ON api.tenant_id = rp.tenant_id AND api.id = rp.api_id AND api.rbac
            """,
            connection);
        await using var reader = await command.ExecuteReaderAsync(Cancellation);
        Assert.True(await reader.NextResultAsync(Cancellation));
        Assert.True(await reader.ReadAsync(Cancellation));
        Assert.Equal(1L, reader.GetInt64(0));
    }

    /// <summary>How many events of <paramref name="code"/> carry an audit detail: none should.</summary>
    private static Task<long> NoDetailAsync(AdminHost host, string code) =>
        host.ScalarAsync<long>($"SELECT count(*) FROM audit_detail d JOIN audit_event e ON e.tenant_id = d.tenant_id AND e.id = d.event_id WHERE e.type_code = '{code}'");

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

    /// <summary>An active Tenant with its built-in Management API, as the migration's backfill writes it.</summary>
    private static async Task<Guid> TenantAsync(AdminHost host)
    {
        var tenant = await InsertAsync(host, "dev");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"SELECT set_config('gatekeep.tenant_id', '{tenant}', false); {Migration20261119000000DefineApis.BackfillApi}; {Migration20261119000000DefineApis.BackfillPermissions}");
        return tenant;
    }

    private static async Task<Guid> InsertUserAsync(AdminHost host, Guid tenant, string email)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at, created_at) VALUES ('{tenant}', '{id}', '{email}', now(), now())");
        return id;
    }

    private static string Public(Guid user) => PublicId.Format(PublicIdType.User, user);

    private static string RolesPath(Guid tenant, string user) => $"/api/v1/tenants/{Id(tenant)}/users/{user}/roles";

    private static string MatrixPath(Guid tenant, string api) => $"/api/v1/tenants/{Id(tenant)}/apis/{api}/roles";

    private static Guid IdOf(string id) =>
        PublicId.TryParse(PublicIdType.Role, id, out var role) ? role
        : PublicId.TryParse(PublicIdType.Api, id, out var api) ? api
        : throw new ArgumentException("Not a rol_ or api_ ID.", nameof(id));

    private static Task<HttpResponseMessage> AssignAsync(AdminHost host, string cookie, string csrf, Guid tenant, string user, string role) =>
        PostAsync(host, cookie, csrf, RolesPath(tenant, user), tenant, JsonSerializer.Serialize(new { role }));

    private static Task<HttpResponseMessage> RemoveAsync(AdminHost host, string cookie, string csrf, Guid tenant, string user, string role) =>
        DeleteAsync(host, cookie, csrf, $"{RolesPath(tenant, user)}/{role}", tenant);

    private static Task<HttpResponseMessage> PostAsync(AdminHost host, string cookie, string csrf, string path, Guid tenant, string body) =>
        host.SendAsync(HttpMethod.Post, path, cookie, csrf, AdminHost.Origin, body, [(Header, Id(tenant))]);

    private static Task<HttpResponseMessage> DeleteAsync(AdminHost host, string cookie, string csrf, string path, Guid tenant) =>
        host.SendAsync(HttpMethod.Delete, path, cookie, csrf, AdminHost.Origin, headers: [(Header, Id(tenant))]);

    /// <summary>A Role made through the Roles routes (Story 5.6), holding each of <paramref name="permissions"/>.</summary>
    private static async Task<string> CreateRoleAsync(
        AdminHost host, string cookie, string csrf, Guid tenant, string name, string? description = null, params (string Api, string Value)[] permissions)
    {
        var roles = $"/api/v1/tenants/{Id(tenant)}/roles";
        string id;
        using (var response = await PostAsync(host, cookie, csrf, roles, tenant, JsonSerializer.Serialize(new { name, description })))
        {
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
            id = json.RootElement.GetProperty("role").GetProperty("id").GetString()!;
        }

        foreach (var (api, value) in permissions)
        {
            using var added = await PostAsync(host, cookie, csrf, $"{roles}/{id}/permissions", tenant, JsonSerializer.Serialize(new { api, value }));
            Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        }

        return id;
    }

    /// <summary>An API made through the APIs routes (Story 3.6), with each of <paramref name="permissions"/>.</summary>
    private static async Task<string> CreateApiAsync(
        AdminHost host, string cookie, string csrf, Guid tenant, string name, string identifier, params (string Value, string Description)[] permissions)
    {
        var apis = $"/api/v1/tenants/{Id(tenant)}/apis";
        string id;
        using (var response = await PostAsync(host, cookie, csrf, apis, tenant, JsonSerializer.Serialize(new { name, identifier })))
        {
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
            id = json.RootElement.GetProperty("api").GetProperty("id").GetString()!;
        }

        foreach (var (value, description) in permissions)
        {
            using var added = await PostAsync(host, cookie, csrf, $"{apis}/{id}/permissions", tenant, JsonSerializer.Serialize(new { value, description }));
            Assert.Equal(HttpStatusCode.Created, added.StatusCode);
        }

        return id;
    }

    private static async Task<JsonElement> OkAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return json.RootElement.Clone();
    }

    /// <summary>The problem's code, which must be <paramref name="code"/>, then each error as "field reason", joined by "; ".</summary>
    private static async Task<string> ErrorsAsync(HttpResponseMessage response, string code)
    {
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(code, json.RootElement.GetProperty("code").GetString());
        return string.Join("; ", json.RootElement.GetProperty("errors").EnumerateArray().Select(e => $"{e.GetProperty("field").GetString()} {e.GetProperty("reason").GetString()}"));
    }
}
