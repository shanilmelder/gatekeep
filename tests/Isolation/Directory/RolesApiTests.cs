using System.Net;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Migrations;
using Gatekeep.Kernel.Audit;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Npgsql;
using Xunit;
using static Gatekeep.Tests.Isolation.Tenancy.TenantRequests;

namespace Gatekeep.Tests.Isolation.Roles;

/// <summary>
/// Story 5.6 (FR-32) on the real Host.Admin and PostgreSQL: a Tenant's Roles under <c>/api/v1/tenants/{tenantId}/roles</c>.
/// Any Tenant Role reads; Editors, Owners and machine principals with <c>tenant.roles.manage</c> create, rename and delete
/// Roles and add and remove their Permissions, each write one command with one event naming the caller and the Role. A
/// Role holds only Permissions of the Tenant's own APIs, never the built-in Management API's. One test or more per row of
/// the story's I/O matrix; the Tenant purge row is <c>TenantPurgeRegistryTests</c>', through the seeds.
/// </summary>
public sealed class RolesApiTests(PostgresFixture postgres)
{
    private const string Created = "directory.role.created";
    private const string Updated = "directory.role.updated";
    private const string Deleted = "directory.role.deleted";
    private const string Added = "directory.role.permission_added";
    private const string Removed = "directory.role.permission_removed";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_Editor_creates_a_Role_trimmed_with_one_event_naming_the_Admin_and_a_Location()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, editor) = await RoleSessionAsync(host, tenant, "editor");

        using var response = await PostAsync(host, cookie, csrf, RolesPath(tenant), tenant, Body("  Support  ", "  Front line  "));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        var role = json.RootElement.GetProperty("role");
        var id = role.GetProperty("id").GetString()!;
        Assert.StartsWith("rol_", id, StringComparison.Ordinal);
        Assert.Equal($"{RolesPath(tenant)}/{id}", response.Headers.Location?.ToString());
        Assert.Equal("Support", role.GetProperty("name").GetString());
        Assert.Equal("Front line", role.GetProperty("description").GetString());
        Assert.Equal(0, role.GetProperty("permissionCount").GetInt32());
        Assert.Empty(json.RootElement.GetProperty("permissions").EnumerateArray());

        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Created}' AND actor_kind = 'admin' AND actor_id = '{editor}' AND target_kind = 'role' AND target_id = '{IdOf(id)}'"));
    }

    [Fact]
    public async Task A_name_another_Role_has_in_any_case_is_409_role_name_taken_and_nothing_is_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        await CreateRoleAsync(host, cookie, csrf, tenant, "support ");
        var other = await CreateRoleAsync(host, cookie, csrf, tenant, "Billing");

        using (var create = await PostAsync(host, cookie, csrf, RolesPath(tenant), tenant, Body("Support", null)))
        {
            Assert.Equal(HttpStatusCode.Conflict, create.StatusCode);
            Assert.Equal("role_name_taken", await CodeAsync(create));
        }

        using (var rename = await PatchAsync(host, cookie, csrf, RolePath(tenant, other), tenant, """{"name":"SUPPORT"}"""))
        {
            Assert.Equal(HttpStatusCode.Conflict, rename.StatusCode);
            Assert.Equal("role_name_taken", await CodeAsync(rename));
        }

        Assert.Equal(2L, await host.ScalarAsync<long>($"SELECT count(*) FROM role WHERE tenant_id = '{tenant}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM role WHERE id = '{IdOf(other)}' AND name = 'Billing'"));
        Assert.Equal(2L, await TenantEventsAsync(host, tenant, Created));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Updated));
    }

    /// <summary>The same name in two Tenants is two unrelated Roles.</summary>
    [Fact]
    public async Task A_name_is_unique_in_its_Tenant_only()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await TenantAsync(host);
        var b = await TenantAsync(host);
        var (cookieA, csrfA, _) = await RoleSessionAsync(host, a, "editor");
        var (cookieB, csrfB, _) = await RoleSessionAsync(host, b, "editor");

        await CreateRoleAsync(host, cookieA, csrfA, a, "Support");
        await CreateRoleAsync(host, cookieB, csrfB, b, "Support");
    }

    [Theory]
    [InlineData("""{"name":"   "}""", "name invalid")]
    [InlineData("""{"name":"Support\u0007"}""", "name invalid")]
    [InlineData("""{"name":"Support","description":"line\nbreak"}""", "description invalid")]
    [InlineData("""{"name":"Sup\u200Bport"}""", "name invalid")]
    [InlineData("""{"name":"Support","description":"\u202Eevil"}""", "description invalid")]
    // A lone surrogate never reaches the Role rules over HTTP: the JSON reader refuses the body first (400 invalid_request).
    public async Task A_bad_name_or_description_is_400_role_invalid_naming_each_and_nothing_is_written(string body, string expected)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");

        using var response = await PostAsync(host, cookie, csrf, RolesPath(tenant), tenant, body);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(expected, await ErrorsAsync(response, "role_invalid"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM role WHERE tenant_id = '{tenant}'"));
    }

    [Fact]
    public async Task A_name_over_100_or_a_description_over_200_characters_is_400_role_invalid()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");

        using (var name = await PostAsync(host, cookie, csrf, RolesPath(tenant), tenant, Body(new string('n', 101), null)))
        {
            Assert.Equal("name invalid", await ErrorsAsync(name, "role_invalid"));
        }

        using (var description = await PostAsync(host, cookie, csrf, RolesPath(tenant), tenant, Body("Support", new string('d', 201))))
        {
            Assert.Equal("description invalid", await ErrorsAsync(description, "role_invalid"));
        }

        using (var longest = await PostAsync(host, cookie, csrf, RolesPath(tenant), tenant, Body(new string('n', 100), new string('d', 200))))
        {
            Assert.Equal(HttpStatusCode.Created, longest.StatusCode);
        }

        // Counted in code points, as char_length counts: 100 emoji are 200 UTF-16 units and still fit; 101 don't.
        const string Emoji = "\U0001F600";
        using (var astral = await PostAsync(host, cookie, csrf, RolesPath(tenant), tenant, Body(string.Concat(Enumerable.Repeat(Emoji, 100)), null)))
        {
            Assert.Equal(HttpStatusCode.Created, astral.StatusCode);
        }

        using (var over = await PostAsync(host, cookie, csrf, RolesPath(tenant), tenant, Body(string.Concat(Enumerable.Repeat(Emoji, 101)), null)))
        {
            Assert.Equal("name invalid", await ErrorsAsync(over, "role_invalid"));
        }
    }

    [Fact]
    public async Task A_malformed_body_is_400_role_invalid_with_no_errors()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");

        foreach (var (path, body) in new[]
        {
            (RolesPath(tenant), "not json"),
            (RolesPath(tenant), """{"description":"no name"}"""),
            (RolesPath(tenant), """{"name":7}"""),
            (PermissionsPath(tenant, role), """{"value":"orders:read"}"""),
            (PermissionsPath(tenant, role), """{"api":"api_x"}"""),
        })
        {
            using var response = await PostAsync(host, cookie, csrf, path, tenant, body);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
            Assert.Equal("role_invalid", json.RootElement.GetProperty("code").GetString());
            Assert.True(!json.RootElement.TryGetProperty("errors", out var errors) || errors.ValueKind == JsonValueKind.Null, $"{body} answered errors.");
        }

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM role WHERE tenant_id = '{tenant}'"));
    }

    [Fact]
    public async Task A_rename_writes_one_event_an_unchanged_save_writes_nothing_and_a_field_left_out_is_kept()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, editor) = await RoleSessionAsync(host, tenant, "editor");
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support", "Front line");

        using (var unchanged = await PatchAsync(host, cookie, csrf, RolePath(tenant, role), tenant, """{"name":" Support "}"""))
        {
            var json = await OkAsync(unchanged);
            Assert.Equal("Support", json.GetProperty("role").GetProperty("name").GetString());
        }

        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Updated));

        using (var renamed = await PatchAsync(host, cookie, csrf, RolePath(tenant, role), tenant, """{"name":"Helpdesk"}"""))
        {
            var json = await OkAsync(renamed);
            Assert.Equal("Helpdesk", json.GetProperty("role").GetProperty("name").GetString());
            Assert.Equal("Front line", json.GetProperty("role").GetProperty("description").GetString());
        }

        using (var described = await PatchAsync(host, cookie, csrf, RolePath(tenant, role), tenant, """{"description":""}"""))
        {
            var json = await OkAsync(described);
            Assert.Equal("Helpdesk", json.GetProperty("role").GetProperty("name").GetString());
            Assert.Equal(string.Empty, json.GetProperty("role").GetProperty("description").GetString());
        }

        Assert.Equal(2L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Updated}' AND actor_id = '{editor}' AND target_kind = 'role' AND target_id = '{IdOf(role)}'"));
    }

    [Fact]
    public async Task A_Permission_is_added_and_listed_with_its_API_and_one_event()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, editor) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com", ("orders:read", "Read orders"), ("orders:write", ""));
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");

        using (var added = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(api, "orders:read")))
        {
            Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        }

        using var read = await host.SendAsync(HttpMethod.Get, RolePath(tenant, role), cookie);
        var json = await OkAsync(read);
        Assert.Equal(1, json.GetProperty("role").GetProperty("permissionCount").GetInt32());
        var permission = Assert.Single(json.GetProperty("permissions").EnumerateArray());
        Assert.Equal(api, permission.GetProperty("api").GetProperty("id").GetString());
        Assert.Equal("Orders", permission.GetProperty("api").GetProperty("name").GetString());
        Assert.Equal("https://orders.example.com", permission.GetProperty("api").GetProperty("identifier").GetString());
        Assert.Equal("orders:read", permission.GetProperty("value").GetString());
        Assert.Equal("Read orders", permission.GetProperty("description").GetString());

        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Added}' AND actor_id = '{editor}' AND target_kind = 'role' AND target_id = '{IdOf(role)}'"));
    }

    [Fact]
    public async Task The_detail_lists_Permissions_by_API_name_then_value()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var zeta = await CreateApiAsync(host, cookie, csrf, tenant, "Zeta", "https://zeta.example.com", ("a:read", ""));
        var alpha = await CreateApiAsync(host, cookie, csrf, tenant, "Alpha", "https://alpha.example.com", ("b:write", ""), ("b:read", ""));
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");

        foreach (var (api, value) in new[] { (zeta, "a:read"), (alpha, "b:write"), (alpha, "b:read") })
        {
            using var added = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(api, value));
            Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        }

        using var read = await host.SendAsync(HttpMethod.Get, RolePath(tenant, role), cookie);
        var json = await OkAsync(read);
        Assert.Equal(
            ["Alpha b:read", "Alpha b:write", "Zeta a:read"],
            json.GetProperty("permissions").EnumerateArray().Select(p => $"{p.GetProperty("api").GetProperty("name").GetString()} {p.GetProperty("value").GetString()}"));
    }

    /// <summary>The built-in Management API is refused before anything about the value: a real one and a made-up one alike.</summary>
    [Fact]
    public async Task A_Management_API_Permission_is_409_api_built_in_and_no_row_is_stored()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var builtIn = PublicId.Format(PublicIdType.Api, await host.ScalarAsync<Guid>($"SELECT id FROM api WHERE tenant_id = '{tenant}' AND built_in"));
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");

        foreach (var value in new[] { "users:read", "nothing:here", "Not A Value" })
        {
            using var response = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(builtIn, value));
            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
            Assert.Equal("api_built_in", await CodeAsync(response));
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Added));
    }

    [Fact]
    public async Task Another_Tenants_API_an_unknown_API_or_value_is_400_permission_unknown_and_a_malformed_API_is_invalid()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await TenantAsync(host);
        var b = await TenantAsync(host);
        var (cookieA, csrfA, _) = await RoleSessionAsync(host, a, "editor");
        var (cookieB, csrfB, _) = await RoleSessionAsync(host, b, "editor");
        var apiOfA = await CreateApiAsync(host, cookieA, csrfA, a, "Orders", "https://orders.example.com", ("orders:read", ""));
        var apiOfB = await CreateApiAsync(host, cookieB, csrfB, b, "Orders", "https://orders.example.com", ("orders:read", ""));
        var role = await CreateRoleAsync(host, cookieB, csrfB, b, "Support");

        foreach (var (body, expected) in new[]
        {
            (Permission(apiOfA, "orders:read"), "api permission_unknown"),
            (Permission(PublicId.Format(PublicIdType.Api, Guid.CreateVersion7()), "orders:read"), "api permission_unknown"),
            (Permission(apiOfB, "orders:write"), "value permission_unknown"),
            (Permission(apiOfB, "Orders:Read"), "value permission_unknown"),
            (Permission("api_x", "orders:read"), "api invalid"),
            (Permission(PublicId.Format(PublicIdType.Application, Guid.CreateVersion7()), "orders:read"), "api invalid"),
        })
        {
            using var response = await PostAsync(host, cookieB, csrfB, PermissionsPath(b, role), b, body);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal(expected, await ErrorsAsync(response, "role_invalid"));
        }

        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM role_permission"));
        Assert.Equal(0L, await TenantEventsAsync(host, b, Added));
    }

    [Fact]
    public async Task A_Permission_the_Role_holds_is_409_role_permission_taken()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com", ("orders:read", ""));
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");

        using (var first = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(api, "orders:read")))
        {
            Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        }

        using (var again = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(api, "orders:read")))
        {
            Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
            Assert.Equal("role_permission_taken", await CodeAsync(again));
        }

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE role_id = '{IdOf(role)}'"));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Added));
    }

    /// <summary>A Role holds at most 100 Permissions: the 100th is added, the 101st is 400 role_invalid too_many and writes nothing.</summary>
    [Fact]
    public async Task The_100th_Permission_is_added_and_the_101st_is_400_too_many()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com");
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO permission (tenant_id, api_id, value, description, created_at) SELECT '{tenant}', '{IdOf(api)}', 'seeded:p' || g, '', now() FROM generate_series(1, 101) AS g; "
            + $"INSERT INTO role_permission (tenant_id, role_id, api_id, value) SELECT '{tenant}', '{IdOf(role)}', '{IdOf(api)}', 'seeded:p' || g FROM generate_series(1, 99) AS g");

        using (var last = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(api, "seeded:p100")))
        {
            Assert.Equal(HttpStatusCode.NoContent, last.StatusCode);
        }

        using (var over = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(api, "seeded:p101")))
        {
            Assert.Equal(HttpStatusCode.BadRequest, over.StatusCode);
            Assert.Equal("permissions too_many", await ErrorsAsync(over, "role_invalid"));
        }

        Assert.Equal(100L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE role_id = '{IdOf(role)}'"));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Added));
    }

    [Fact]
    public async Task A_Permission_is_removed_from_a_Role_with_one_event_and_one_it_doesnt_hold_is_404()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, editor) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com", ("orders:read", ""));
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        using (var added = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(api, "orders:read")))
        {
            Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        }

        using (var removed = await DeleteAsync(host, cookie, csrf, $"{PermissionsPath(tenant, role)}/{api}/orders:read", tenant))
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }

        using (var again = await DeleteAsync(host, cookie, csrf, $"{PermissionsPath(tenant, role)}/{api}/orders:read", tenant))
        {
            Assert.Equal(HttpStatusCode.NotFound, again.StatusCode);
            Assert.Equal("not_found", await CodeAsync(again));
        }

        // The Role's hold went, never the API's Permission.
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE role_id = '{IdOf(role)}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM permission WHERE api_id = '{IdOf(api)}' AND value = 'orders:read'"));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Removed}' AND actor_id = '{editor}' AND target_kind = 'role' AND target_id = '{IdOf(role)}'"));
    }

    /// <summary>Removing a Permission from its API removes every Role's hold of it in the same command, never by a cascade.</summary>
    [Fact]
    public async Task Removing_a_Permission_from_its_API_removes_it_from_every_Role()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, editor) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com", ("orders:read", ""), ("orders:write", ""));
        var support = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        var billing = await CreateRoleAsync(host, cookie, csrf, tenant, "Billing");
        var other = await CreateRoleAsync(host, cookie, csrf, tenant, "Other");
        foreach (var (role, value) in new[] { (support, "orders:read"), (billing, "orders:read"), (billing, "orders:write") })
        {
            using var added = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(api, value));
            Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        }

        using (var removed = await DeleteAsync(host, cookie, csrf, $"/api/v1/tenants/{Id(tenant)}/apis/{api}/permissions/orders:read", tenant))
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM permission WHERE api_id = '{IdOf(api)}' AND value = 'orders:read'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE api_id = '{IdOf(api)}' AND value = 'orders:read'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE role_id = '{IdOf(billing)}' AND value = 'orders:write'"));

        using var read = await host.SendAsync(HttpMethod.Get, RolePath(tenant, support), cookie);
        Assert.Empty((await OkAsync(read)).GetProperty("permissions").EnumerateArray());

        // Each Role that held it gets its own permission_removed, by the same Admin; a Role that didn't hold it gets none.
        foreach (var held in new[] { support, billing })
        {
            Assert.Equal(1L, await host.ScalarAsync<long>(
                $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Removed}' AND actor_kind = 'admin' AND actor_id = '{editor}' AND target_kind = 'role' AND target_id = '{IdOf(held)}'"));
        }

        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE type_code = '{Removed}' AND target_id = '{IdOf(other)}'"));
        Assert.Equal(2L, await TenantEventsAsync(host, tenant, Removed));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, "directory.api.permission_removed"));
    }

    [Fact]
    public async Task A_Role_holding_Permissions_is_deleted_with_them_and_one_event()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, editor) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com", ("orders:read", ""));
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        var kept = await CreateRoleAsync(host, cookie, csrf, tenant, "Billing");
        foreach (var held in new[] { role, kept })
        {
            using var added = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, held), tenant, Permission(api, "orders:read"));
            Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        }

        using (var deleted = await DeleteAsync(host, cookie, csrf, RolePath(tenant, role), tenant))
        {
            Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        }

        using (var read = await host.SendAsync(HttpMethod.Get, RolePath(tenant, role), cookie))
        {
            Assert.Equal(HttpStatusCode.NotFound, read.StatusCode);
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM role WHERE id = '{IdOf(role)}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE role_id = '{IdOf(role)}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE role_id = '{IdOf(kept)}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM permission WHERE api_id = '{IdOf(api)}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Deleted}' AND actor_id = '{editor}' AND target_kind = 'role' AND target_id = '{IdOf(role)}'"));
    }

    [Fact]
    public async Task The_list_is_by_name_and_pages_by_cursor()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO role (tenant_id, id, name, created_at) SELECT '{tenant}', uuidv7(), 'Role ' || lpad(g::text, 2, '0'), now() FROM generate_series(1, 55) AS g; "
            + $"INSERT INTO role (tenant_id, id, name, created_at) VALUES ('{tenant}', uuidv7(), 'auditors', now())");

        var names = new List<string>();
        var sizes = new List<int>();
        string? cursor = null;
        do
        {
            using var response = await host.SendAsync(HttpMethod.Get, RolesPath(tenant) + (cursor is null ? string.Empty : $"?cursor={cursor}"), cookie);
            var json = await OkAsync(response);
            var roles = json.GetProperty("roles").EnumerateArray().ToList();
            sizes.Add(roles.Count);
            names.AddRange(roles.Select(r => r.GetProperty("name").GetString()!));
            Assert.All(roles, r => Assert.Equal(0, r.GetProperty("permissionCount").GetInt32()));
            cursor = json.GetProperty("nextCursor").GetString();
        }
        while (cursor is not null && sizes.Count < 5);

        Assert.Equal([50, 6], sizes);
        Assert.Equal(new[] { "auditors" }.Concat(Enumerable.Range(1, 55).Select(n => $"Role {n:00}")), names);
    }

    [Fact]
    public async Task A_malformed_or_repeated_cursor_is_400_invalid_request()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");
        var valid = new Gatekeep.Modules.Directory.Contracts.RoleCursor("support", Guid.CreateVersion7()).Format();

        // A Role ID is not a cursor; nor is a padded, re-spelled or control-bearing one.
        string[] queries =
        [
            "?cursor=nope",
            "?cursor=",
            $"?cursor={PublicId.Format(PublicIdType.Role, Guid.CreateVersion7())}",
            $"?cursor={valid}%3D%3D",
            $"?cursor={new Gatekeep.Modules.Directory.Contracts.RoleCursor("sup\u0000port", Guid.CreateVersion7()).Format()}",
            $"?cursor={valid}&cursor={valid}",
        ];
        foreach (var query in queries)
        {
            using var response = await host.SendAsync(HttpMethod.Get, RolesPath(tenant) + query, cookie);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal("invalid_request", await CodeAsync(response));
        }
    }

    [Fact]
    public async Task A_Viewer_reads_but_every_write_is_403_and_nothing_is_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (editor, editorCsrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, editor, editorCsrf, tenant, "Orders", "https://orders.example.com", ("orders:read", ""));
        var role = await CreateRoleAsync(host, editor, editorCsrf, tenant, "Support");
        using (var added = await PostAsync(host, editor, editorCsrf, PermissionsPath(tenant, role), tenant, Permission(api, "orders:read")))
        {
            Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        }

        var (cookie, csrf, viewer) = await RoleSessionAsync(host, tenant, "viewer");

        using (var list = await host.SendAsync(HttpMethod.Get, RolesPath(tenant), cookie))
        {
            await OkAsync(list);
        }

        using (var read = await host.SendAsync(HttpMethod.Get, RolePath(tenant, role), cookie))
        {
            await OkAsync(read);
        }

        var writes = new List<HttpResponseMessage>
        {
            await PostAsync(host, cookie, csrf, RolesPath(tenant), tenant, Body("Billing", null)),
            await PatchAsync(host, cookie, csrf, RolePath(tenant, role), tenant, """{"name":"Helpdesk"}"""),
            await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(api, "orders:read")),
            await DeleteAsync(host, cookie, csrf, $"{PermissionsPath(tenant, role)}/{api}/orders:read", tenant),
            await DeleteAsync(host, cookie, csrf, RolePath(tenant, role), tenant),
        };
        foreach (var response in writes)
        {
            using (response)
            {
                Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
                Assert.Equal("access_denied", await CodeAsync(response));
            }
        }

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM role WHERE tenant_id = '{tenant}' AND name = 'Support'"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE tenant_id = '{tenant}'"));
        Assert.Equal(2L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code LIKE 'directory.role.%'"));
        Assert.Equal(5L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM deployment_audit_event WHERE type_code = 'admin.access.denied' AND actor_id = '{viewer}' AND target_id = '{tenant}'"));
    }

    [Fact]
    public async Task Another_Tenants_unknown_and_malformed_Role_are_the_same_404()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await TenantAsync(host);
        var b = await TenantAsync(host);
        var (ownerA, csrfA, _) = await RoleSessionAsync(host, a, "owner");
        var roleOfA = await CreateRoleAsync(host, ownerA, csrfA, a, "Support");
        var (ownerB, csrfB, _) = await RoleSessionAsync(host, b, "owner");
        var apiOfB = await CreateApiAsync(host, ownerB, csrfB, b, "Orders", "https://orders.example.com", ("orders:read", ""));

        foreach (var id in new[] { roleOfA, PublicId.Format(PublicIdType.Role, Guid.CreateVersion7()), "rol_x", "nope", apiOfB })
        {
            foreach (var response in new[]
            {
                await host.SendAsync(HttpMethod.Get, RolePath(b, id), ownerB),
                await PatchAsync(host, ownerB, csrfB, RolePath(b, id), b, """{"name":"Taken"}"""),
                await DeleteAsync(host, ownerB, csrfB, RolePath(b, id), b),
                await PostAsync(host, ownerB, csrfB, PermissionsPath(b, id), b, Permission(apiOfB, "orders:read")),
                await DeleteAsync(host, ownerB, csrfB, $"{PermissionsPath(b, id)}/{apiOfB}/orders:read", b),
            })
            {
                using (response)
                {
                    Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
                    Assert.Equal("not_found", await CodeAsync(response));
                }
            }
        }

        // A malformed API in the removal's path names nothing either.
        var roleOfB = await CreateRoleAsync(host, ownerB, csrfB, b, "Billing");
        using (var malformed = await DeleteAsync(host, ownerB, csrfB, $"{PermissionsPath(b, roleOfB)}/api_x/orders:read", b))
        {
            Assert.Equal(HttpStatusCode.NotFound, malformed.StatusCode);
        }

        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM role WHERE id = '{IdOf(roleOfA)}' AND name = 'Support'"));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM role_permission"));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{b}' AND type_code LIKE 'directory.role.%'"));
    }

    /// <summary>
    /// What no role may do to <c>role</c> and <c>role_permission</c>, by role: gk_hosted reads nothing of <c>role</c>, and
    /// from Story 5.7 only reads <c>role_permission</c>'s keys, never writing it.
    /// </summary>
    public static TheoryData<string, string> Refusals => new()
    {
        { TableRegistry.Hosted, "SELECT count(*) FROM role" },
        { TableRegistry.Hosted, "SELECT name FROM role" },
        { TableRegistry.Hosted, "DELETE FROM role_permission" },
        { TableRegistry.Hosted, "INSERT INTO role_permission (tenant_id, role_id, api_id, value) VALUES (current_setting('gatekeep.tenant_id')::uuid, gen_random_uuid(), gen_random_uuid(), 'a:b')" },
        { TableRegistry.Hosted, "DELETE FROM role" },
        { TableRegistry.Admin, "UPDATE role SET created_at = now()" },
        { TableRegistry.Admin, "UPDATE role SET tenant_id = tenant_id" },
        { TableRegistry.Admin, "UPDATE role_permission SET value = value" },
        { TableRegistry.Worker, "SELECT name FROM role" },
        { TableRegistry.Worker, "SELECT value FROM role_permission" },
        { TableRegistry.Worker, "UPDATE role SET name = name" },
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

    /// <summary>
    /// Management decides again (AD-5): a machine principal of the path Tenant holds tenant.roles.manage and creates as
    /// itself; one of another Tenant, and an Admin with no grant there, are refused.
    /// </summary>
    [Fact]
    public async Task Management_lets_the_path_Tenants_machine_principal_create_and_refuses_the_others()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var a = Guid.CreateVersion7();
        var b = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(postgres.SuperuserConnection(database), TestTenants.InsertSql(a, b));
        var roles = ManagementContract.CreateRoles(AuditContract.CreateAppender());
        var own = TestOnlyMachinePrincipal.For(a);
        var seeded = Guid.CreateVersion7();
        var api = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            postgres.SuperuserConnection(database),
            $"INSERT INTO api (tenant_id, id, name, identifier, created_at) VALUES ('{a}', '{api}', 'Orders', 'https://orders.example.com', now()); "
            + $"INSERT INTO permission (tenant_id, api_id, value, description, created_at) VALUES ('{a}', '{api}', 'orders:read', '', now()), ('{a}', '{api}', 'orders:write', '', now()); "
            + $"INSERT INTO role (tenant_id, id, name, created_at) VALUES ('{a}', '{seeded}', 'Seeded', now()); "
            + $"INSERT INTO role_permission (tenant_id, role_id, api_id, value) VALUES ('{a}', '{seeded}', '{api}', 'orders:read')");

        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, database));
        await using var scope = await TenantScope.BeginAsync(source, a, Cancellation);
        var context = scope.CreateCommandContext();

        foreach (var principal in new Gatekeep.Modules.Admins.Contracts.Principal[]
        {
            TestOnlyMachinePrincipal.For(b),
            new Gatekeep.Modules.Admins.Contracts.AdminPrincipal(Guid.CreateVersion7(), DeploymentOwner: true),
        })
        {
            Assert.Equal(RoleStatus.Forbidden, (await roles.CreateAsync(context, principal, null, a, "Worker", null, Cancellation)).Status);
            Assert.Equal(RoleStatus.Forbidden, (await roles.UpdateAsync(context, principal, null, a, seeded, "Renamed", "Changed", Cancellation)).Status);
            Assert.Equal(RoleStatus.Forbidden, (await roles.DeleteAsync(context, principal, null, a, seeded, Cancellation)).Status);
            Assert.Equal(RoleStatus.Forbidden, (await roles.AddPermissionAsync(context, principal, null, a, seeded, api, "orders:write", Cancellation)).Status);
            Assert.Equal(RoleStatus.Forbidden, (await roles.RemovePermissionAsync(context, principal, null, a, seeded, api, "orders:read", Cancellation)).Status);
        }

        // Nothing any refusal tried is written: the seeded Role and its hold are as they were, and no event at all.
        var superuser = postgres.SuperuserConnection(database);
        Assert.Equal(1L, await PostgresFixture.ScalarAsync<long>(superuser,
            $"SELECT count(*) FROM role WHERE tenant_id = '{a}' AND id = '{seeded}' AND name = 'Seeded' AND description = ''"));
        Assert.Equal("orders:read", await PostgresFixture.ScalarAsync<string>(superuser,
            $"SELECT string_agg(value, ',') FROM role_permission WHERE role_id = '{seeded}'"));
        Assert.Equal(0L, await PostgresFixture.ScalarAsync<long>(superuser, $"SELECT count(*) FROM audit_event WHERE tenant_id = '{a}'"));

        Assert.Equal(0L, await PostgresFixture.ScalarAsync<long>(postgres.SuperuserConnection(database), $"SELECT count(*) FROM audit_event WHERE tenant_id = '{a}'"));
        var created = await roles.CreateAsync(context, own, null, a, "Worker", null, Cancellation);
        Assert.Equal(RoleStatus.Done, created.Status);
        await scope.CommitAsync(Cancellation);

        Assert.Equal(1L, await PostgresFixture.ScalarAsync<long>(postgres.SuperuserConnection(database),
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{a}' AND type_code = '{Created}' AND actor_kind = 'client' AND actor_id = '{own.ClientId}' AND target_kind = 'role' AND target_id = '{created.Role!.Id}'"));
    }

    /// <summary>
    /// The limit holds under concurrent adds: with the Role at 99, the add that waited on the other's lock counts again
    /// once it holds it, so exactly one is added and the other is too_many.
    /// </summary>
    [Fact]
    public async Task Two_adds_racing_for_the_100th_Permission_add_exactly_one()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com");
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO permission (tenant_id, api_id, value, description, created_at) SELECT '{tenant}', '{IdOf(api)}', 'seeded:p' || g, '', now() FROM generate_series(1, 101) AS g; "
            + $"INSERT INTO role_permission (tenant_id, role_id, api_id, value) SELECT '{tenant}', '{IdOf(role)}', '{IdOf(api)}', 'seeded:p' || g FROM generate_series(1, 99) AS g");
        var directory = DirectoryContract.CreateDirectory(AuditContract.CreateAppender(), TimeProvider.System);
        await using var source = NpgsqlDataSource.Create(host.AdminConnection);

        Task<RolePermissionWriteStatus> second;
        await using (var first = await TenantScope.BeginAsync(source, tenant, Cancellation))
        {
            var added = await directory.AddRolePermissionAsync(first.CreateCommandContext(), Actor.System, IdOf(role), IdOf(api), "seeded:p100", Cancellation);
            Assert.Equal(RolePermissionWriteStatus.Done, added.Status);

            second = Task.Run(async () =>
            {
                await using var scope = await TenantScope.BeginAsync(source, tenant, Cancellation);
                var write = await directory.AddRolePermissionAsync(scope.CreateCommandContext(), Actor.System, IdOf(role), IdOf(api), "seeded:p101", Cancellation);
                await scope.CommitAsync(Cancellation);
                return write.Status;
            }, Cancellation);

            await WaitForLockWaiterAsync(host);
            await first.CommitAsync(Cancellation);
        }

        Assert.Equal(RolePermissionWriteStatus.LimitReached, await second);
        Assert.Equal(100L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE role_id = '{IdOf(role)}'"));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Added));
    }

    /// <summary>
    /// Two Roles renamed to the same name at once: the second past the check meets role_name_unique, which answers
    /// NameTaken, not a failure, and leaves its transaction usable; only the first rename is written.
    /// </summary>
    [Fact]
    public async Task Two_renames_racing_for_one_name_rename_one_and_the_other_is_name_taken()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var support = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        var billing = await CreateRoleAsync(host, cookie, csrf, tenant, "Billing");
        var directory = DirectoryContract.CreateDirectory(AuditContract.CreateAppender(), TimeProvider.System);
        await using var source = NpgsqlDataSource.Create(host.AdminConnection);

        Task<(RoleWriteStatus Status, string? After)> second;
        await using (var first = await TenantScope.BeginAsync(source, tenant, Cancellation))
        {
            var renamed = await directory.UpdateRoleAsync(first.CreateCommandContext(), Actor.System, IdOf(support), "Helpdesk", null, Cancellation);
            Assert.Equal(RoleWriteStatus.Done, renamed.Status);

            second = Task.Run(async () =>
            {
                await using var scope = await TenantScope.BeginAsync(source, tenant, Cancellation);
                var context = scope.CreateCommandContext();
                var write = await directory.UpdateRoleAsync(context, Actor.System, IdOf(billing), "helpdesk", null, Cancellation);

                // Still usable after the refusal: a read in the same transaction, then its end.
                var after = await directory.FindRoleAsync(context, IdOf(billing), Cancellation);
                await scope.CommitAsync(Cancellation);
                return (write.Status, after?.Name);
            }, Cancellation);

            await WaitForLockWaiterAsync(host);
            await first.CommitAsync(Cancellation);
        }

        var (status, name) = await second;
        Assert.Equal(RoleWriteStatus.NameTaken, status);
        Assert.Equal("Billing", name);
        Assert.Equal("Helpdesk", await host.ScalarAsync<string>($"SELECT name FROM role WHERE id = '{IdOf(support)}'"));
        Assert.Equal("Billing", await host.ScalarAsync<string>($"SELECT name FROM role WHERE id = '{IdOf(billing)}'"));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Updated));
    }

    /// <summary>PATCH with a bad name or description is 400 role_invalid naming each field, and the Role and the Log stay as they were.</summary>
    [Fact]
    public async Task A_bad_PATCH_is_400_role_invalid_and_changes_nothing()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support", "Front line");

        using (var response = await PatchAsync(host, cookie, csrf, RolePath(tenant, role), tenant, Body("   ", new string('d', 201))))
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal("name invalid; description invalid", await ErrorsAsync(response, "role_invalid"));
        }

        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM role WHERE id = '{IdOf(role)}' AND name = 'Support' AND description = 'Front line'"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Updated));
    }

    /// <summary>A change of case alone is a rename: 200 and one directory.role.updated.</summary>
    [Fact]
    public async Task A_rename_in_case_only_is_200_with_one_event()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");

        using (var response = await PatchAsync(host, cookie, csrf, RolePath(tenant, role), tenant, """{"name":"SUPPORT"}"""))
        {
            Assert.Equal("SUPPORT", (await OkAsync(response)).GetProperty("role").GetProperty("name").GetString());
        }

        Assert.Equal("SUPPORT", await host.ScalarAsync<string>($"SELECT name FROM role WHERE id = '{IdOf(role)}'"));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Updated));
    }

    /// <summary>The list counts each Role's own Permissions.</summary>
    [Fact]
    public async Task The_list_counts_each_Roles_own_Permissions()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com", ("orders:read", ""), ("orders:write", ""));
        var billing = await CreateRoleAsync(host, cookie, csrf, tenant, "Billing");
        await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        foreach (var value in new[] { "orders:read", "orders:write" })
        {
            using var added = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, billing), tenant, Permission(api, value));
            Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        }

        using var response = await host.SendAsync(HttpMethod.Get, RolesPath(tenant), cookie);
        var counts = (await OkAsync(response)).GetProperty("roles").EnumerateArray()
            .Select(r => $"{r.GetProperty("name").GetString()} {r.GetProperty("permissionCount").GetInt32()}");
        Assert.Equal(["Billing 2", "Support 0"], counts);
    }

    /// <summary>A Permission value percent-encoded in the path, as a client encodes the colon, is removed the same: 204.</summary>
    [Fact]
    public async Task A_percent_encoded_value_in_the_path_is_removed()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");
        var api = await CreateApiAsync(host, cookie, csrf, tenant, "Orders", "https://orders.example.com", ("orders:read", ""));
        var role = await CreateRoleAsync(host, cookie, csrf, tenant, "Support");
        using (var added = await PostAsync(host, cookie, csrf, PermissionsPath(tenant, role), tenant, Permission(api, "orders:read")))
        {
            Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        }

        using (var removed = await DeleteAsync(host, cookie, csrf, $"{PermissionsPath(tenant, role)}/{api}/orders%3Aread", tenant))
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM role_permission WHERE role_id = '{IdOf(role)}'"));
    }

    /// <summary>
    /// The cursor carries its place, not a Role: the Role it was made after deleted since, the next page still holds every
    /// Role after it, none twice and none skipped.
    /// </summary>
    [Fact]
    public async Task The_next_page_follows_its_cursor_when_the_Role_it_was_made_after_is_deleted()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await TenantAsync(host);
        var (cookie, _, _) = await RoleSessionAsync(host, tenant, "viewer");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO role (tenant_id, id, name, created_at) SELECT '{tenant}', uuidv7(), 'Role ' || lpad(g::text, 2, '0'), now() FROM generate_series(1, 55) AS g");

        string cursor;
        using (var first = await host.SendAsync(HttpMethod.Get, RolesPath(tenant), cookie))
        {
            var json = await OkAsync(first);
            Assert.Equal("Role 50", json.GetProperty("roles").EnumerateArray().Last().GetProperty("name").GetString());
            cursor = json.GetProperty("nextCursor").GetString()!;
        }

        await PostgresFixture.ExecuteAsync(host.Superuser, $"DELETE FROM role WHERE tenant_id = '{tenant}' AND name = 'Role 50'");

        using var next = await host.SendAsync(HttpMethod.Get, $"{RolesPath(tenant)}?cursor={Uri.EscapeDataString(cursor)}", cookie);
        var page = await OkAsync(next);
        Assert.Equal(
            Enumerable.Range(51, 5).Select(n => $"Role {n}"),
            page.GetProperty("roles").EnumerateArray().Select(r => r.GetProperty("name").GetString()));
        Assert.Equal(JsonValueKind.Null, page.GetProperty("nextCursor").ValueKind);
    }

    /// <summary>Waits until a session on the host's database waits for a lock.</summary>
    private static async Task WaitForLockWaiterAsync(AdminHost host)
    {
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(30);
        while (await host.ScalarAsync<long>(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'") == 0)
        {
            Assert.True(DateTimeOffset.UtcNow < deadline, "The second write never waited for the first's lock.");
            await Task.Delay(TimeSpan.FromMilliseconds(50), Cancellation);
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

    private static string RolesPath(Guid tenant) => $"/api/v1/tenants/{Id(tenant)}/roles";

    private static string RolePath(Guid tenant, string role) => $"{RolesPath(tenant)}/{role}";

    private static string PermissionsPath(Guid tenant, string role) => $"{RolePath(tenant, role)}/permissions";

    private static string Body(string name, string? description) => JsonSerializer.Serialize(new { name, description });

    private static string Permission(string api, string value) => JsonSerializer.Serialize(new { api, value });

    private static Guid IdOf(string id) =>
        PublicId.TryParse(PublicIdType.Role, id, out var role) ? role
        : PublicId.TryParse(PublicIdType.Api, id, out var api) ? api
        : throw new ArgumentException("Not a rol_ or api_ ID.", nameof(id));

    private static Task<HttpResponseMessage> PostAsync(AdminHost host, string cookie, string csrf, string path, Guid tenant, string body) =>
        host.SendAsync(HttpMethod.Post, path, cookie, csrf, AdminHost.Origin, body, [(Header, Id(tenant))]);

    private static Task<HttpResponseMessage> PatchAsync(AdminHost host, string cookie, string csrf, string path, Guid tenant, string body) =>
        host.SendAsync(HttpMethod.Patch, path, cookie, csrf, AdminHost.Origin, body, [(Header, Id(tenant))]);

    private static Task<HttpResponseMessage> DeleteAsync(AdminHost host, string cookie, string csrf, string path, Guid tenant) =>
        host.SendAsync(HttpMethod.Delete, path, cookie, csrf, AdminHost.Origin, headers: [(Header, Id(tenant))]);

    private static async Task<string> CreateRoleAsync(AdminHost host, string cookie, string csrf, Guid tenant, string name, string? description = null)
    {
        using var response = await PostAsync(host, cookie, csrf, RolesPath(tenant), tenant, Body(name, description));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return json.RootElement.GetProperty("role").GetProperty("id").GetString()!;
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
