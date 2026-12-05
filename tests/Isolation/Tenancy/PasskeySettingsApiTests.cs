using System.Net;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Npgsql;
using Xunit;
using static Gatekeep.Tests.Isolation.Tenancy.TenantRequests;

namespace Gatekeep.Tests.Isolation.Tenancy;

/// <summary>
/// Story 6.1 (FR-11, AD-5) on the real Host.Admin and PostgreSQL: <c>GET</c> and <c>PUT /api/v1/tenants/{tenantId}/settings/passkeys</c>,
/// the switch that turns Hosted Login's Passkey offer after email verification off. Any Tenant Role reads; Editors and Owners
/// save, each change one command with one Tenant-targeted event, and an unchanged save nothing. The read port Hosted Login
/// uses gives the switch, and the Tenant settings card's own contract is unchanged.
/// </summary>
public sealed class PasskeySettingsApiTests(PostgresFixture postgres)
{
    private const string Updated = "tenancy.tenant.settings_updated";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Every_role_reads_the_offer_on_by_default()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");

        foreach (var role in new[] { "viewer", "editor", "owner" })
        {
            var (cookie, _, _) = await RoleSessionAsync(host, tenant, role);
            using var response = await host.SendAsync(HttpMethod.Get, PasskeysPath(tenant), cookie);
            Assert.Equal("""{"promptOff":false}""", (await OkAsync(response)).GetRawText());
        }

        Assert.False((await SignupSettingsAsync(host, tenant)).PasskeyPromptOff);
    }

    [Fact]
    public async Task An_Editor_turns_the_offer_off_with_one_event_and_an_unchanged_save_writes_nothing()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        var (cookie, csrf, editor) = await RoleSessionAsync(host, tenant, "editor");

        using (var response = await PutAsync(host, cookie, csrf, tenant, """{"promptOff":true}"""))
        {
            Assert.Equal("""{"promptOff":true}""", (await OkAsync(response)).GetRawText());
        }

        Assert.True(await host.ScalarAsync<bool>($"SELECT passkey_prompt_off FROM tenant_settings WHERE tenant_id = '{tenant}'"));
        Assert.True((await SignupSettingsAsync(host, tenant)).PasskeyPromptOff);
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Updated}' AND actor_kind = 'admin' " +
            $"AND actor_id = '{editor}' AND target_kind = 'tenant' AND target_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_detail d JOIN audit_event e ON e.id = d.event_id WHERE e.tenant_id = '{tenant}' AND e.type_code = '{Updated}'"));

        // The same value again: 200, and no event.
        using (var again = await PutAsync(host, cookie, csrf, tenant, """{"promptOff":true}"""))
        {
            Assert.Equal("""{"promptOff":true}""", (await OkAsync(again)).GetRawText());
        }

        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Updated));

        // On again: a second event.
        using (var on = await PutAsync(host, cookie, csrf, tenant, """{"promptOff":false}"""))
        {
            Assert.Equal("""{"promptOff":false}""", (await OkAsync(on)).GetRawText());
        }

        Assert.Equal(2L, await TenantEventsAsync(host, tenant, Updated));
        Assert.False((await SignupSettingsAsync(host, tenant)).PasskeyPromptOff);
    }

    [Fact]
    public async Task The_switch_leaves_the_other_settings_and_the_settings_contract_unchanged()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO tenant_settings (tenant_id, terms_url, email_verification_off) VALUES ('{tenant}', 'https://example.com/terms', true)");

        using (var response = await PutAsync(host, cookie, csrf, tenant, """{"promptOff":true}"""))
        {
            await OkAsync(response);
        }

        Assert.Equal(new TenantSignupSettings("https://example.com/terms", true, null, PasskeyPromptOff: true), await SignupSettingsAsync(host, tenant));
        using var settings = await host.SendAsync(HttpMethod.Get, $"/api/v1/tenants/{Id(tenant)}/settings", cookie);
        Assert.Equal(
            """{"termsUrl":"https://example.com/terms","emailVerificationOff":true,"emailVerificationOffAvailable":true,"defaultAudience":null}""",
            (await OkAsync(settings)).GetRawText());
    }

    [Theory]
    [InlineData("""{"promptOff":"yes"}""")]
    [InlineData("""{"promptOff":null}""")]
    [InlineData("{}")]
    [InlineData("not json")]
    public async Task A_malformed_body_is_400_and_nothing_is_written(string body)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "editor");

        using var response = await PutAsync(host, cookie, csrf, tenant, body);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("tenant_settings_invalid", await CodeAsync(response));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Updated));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM tenant_settings WHERE tenant_id = '{tenant}'"));
    }

    [Fact]
    public async Task A_Viewer_reads_but_a_save_is_403_and_nothing_is_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        var (cookie, csrf, viewer) = await RoleSessionAsync(host, tenant, "viewer");

        using var response = await PutAsync(host, cookie, csrf, tenant, """{"promptOff":true}""");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("access_denied", await CodeAsync(response));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Updated));
        Assert.False((await SignupSettingsAsync(host, tenant)).PasskeyPromptOff);
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM deployment_audit_event WHERE type_code = 'admin.access.denied' AND actor_id = '{viewer}' AND target_id = '{tenant}'"));
    }

    [Fact]
    public async Task An_Owner_of_another_Tenant_only_is_refused_and_this_Tenant_is_unchanged()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host, "dev");
        var b = await InsertAsync(host, "dev");
        var (cookie, csrf, _) = await RoleSessionAsync(host, b, "owner");

        using (var response = await PutAsync(host, cookie, csrf, a, """{"promptOff":true}"""))
        {
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        using (var read = await host.SendAsync(HttpMethod.Get, PasskeysPath(a), cookie))
        {
            Assert.Equal(HttpStatusCode.Forbidden, read.StatusCode);
        }

        Assert.False((await SignupSettingsAsync(host, a)).PasskeyPromptOff);
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code = '{Updated}'"));
    }

    [Fact]
    public async Task A_Tenant_that_isnt_active_is_409_and_nothing_is_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev", status: "creating");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");

        using var response = await PutAsync(host, cookie, csrf, tenant, """{"promptOff":true}""");

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("tenant_not_active", await CodeAsync(response));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM tenant_settings WHERE tenant_id = '{tenant}'"));
    }

    /// <summary>The read port, as Host.Hosted reads it.</summary>
    private async Task<TenantSignupSettings> SignupSettingsAsync(AdminHost host, Guid tenant)
    {
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Hosted, host.Database));
        await using var scope = await TenantScope.BeginAsync(source, tenant, Cancellation);
        var settings = await TenancyContract.CreateTenants(AuditContract.CreateAppender())
            .GetSignupSettingsAsync(scope.CreateCommandContext(), tenant, Cancellation);
        await scope.CommitAsync(Cancellation);
        return Assert.IsType<TenantSignupSettings>(settings);
    }

    private static string PasskeysPath(Guid tenant) => $"/api/v1/tenants/{Id(tenant)}/settings/passkeys";

    private static Task<HttpResponseMessage> PutAsync(AdminHost host, string cookie, string csrf, Guid tenant, string body) =>
        SetBodyAsync(host, cookie, csrf, PasskeysPath(tenant), body, Id(tenant));

    private static async Task<JsonElement> OkAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return json.RootElement.Clone();
    }
}
