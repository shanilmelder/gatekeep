using System.Net;
using System.Text.Json;
using Gatekeep.Tests.Isolation.Admins;
using Xunit;
using static Gatekeep.Tests.Isolation.Tenancy.TenantRequests;

namespace Gatekeep.Tests.Isolation.Tenancy;

/// <summary>
/// Story 4.14 (AD-25) on the real Host.Admin and PostgreSQL: while <c>GATEKEEP_CONFORMANCE_TENANT</c> is set, labelling a
/// Tenant Prod, on <c>PUT /api/v1/tenants/{tenantId}/label</c> or at creation, is 409 <c>conformance_tenant_set</c> with its
/// fixed detail, and nothing is written or audited. It is decided after every check that runs before it today: a role
/// that can't change the label is 403, a bad Subdomain is 400, and a Tenant already Prod is answered unchanged. Every
/// other label, and every request with the setting off, behaves as before.
/// </summary>
public sealed class TenantLabelConformanceTests(PostgresFixture postgres)
{
    private const string Setting = "--Gatekeep:ConformanceTenant=conformance";
    private const string TenantsPath = "/api/v1/deployment/tenants";
    private const string Detail = "A Tenant can't be labelled Prod while GATEKEEP_CONFORMANCE_TENANT is set.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("dev")]
    [InlineData("staging")]
    public async Task Labelling_a_Tenant_Prod_while_the_setting_is_set_is_409_and_changes_nothing(string from)
    {
        await using var host = await AdminHost.StartAsync(postgres, null, Setting);
        var tenant = await InsertAsync(host, from);
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);
        var xmin = await host.ScalarAsync<string>($"SELECT xmin::text FROM tenant WHERE id = '{tenant}'");

        using var response = await SetLabelAsync(host, cookie, csrf, tenant, "prod");

        await AssertConformanceRefusalAsync(response);
        Assert.Equal(from, await StoredLabelAsync(host, tenant));
        Assert.Equal(xmin, await host.ScalarAsync<string>($"SELECT xmin::text FROM tenant WHERE id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Theory]
    [InlineData("dev", "staging")]
    [InlineData("staging", "dev")]
    [InlineData("dev", "dev")]
    public async Task Other_labels_while_the_setting_is_set_behave_as_before(string from, string to)
    {
        await using var host = await AdminHost.StartAsync(postgres, null, Setting);
        var tenant = await InsertAsync(host, from);
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        using var response = await SetLabelAsync(host, cookie, csrf, tenant, to);

        Assert.Equal(to, await LabelOfAsync(response));
        Assert.Equal(to, await StoredLabelAsync(host, tenant));
        Assert.Equal(from == to ? 0L : 1L, await TenantEventsAsync(host, tenant, "tenancy.tenant.label_changed"));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task A_Tenant_already_Prod_sent_Prod_while_the_setting_is_set_is_unchanged()
    {
        await using var host = await AdminHost.StartAsync(postgres, null, Setting);
        var tenant = await InsertAsync(host, "prod");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        using var response = await SetLabelAsync(host, cookie, csrf, tenant, "prod");

        Assert.Equal("prod", await LabelOfAsync(response));
        Assert.Equal("prod", await StoredLabelAsync(host, tenant));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Theory]
    [InlineData("editor")]
    [InlineData("viewer")]
    public async Task Anyone_but_the_Owner_sending_Prod_while_the_setting_is_set_is_403_not_409(string role)
    {
        await using var host = await AdminHost.StartAsync(postgres, null, Setting);
        var tenant = await InsertAsync(host, "dev");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, role);

        using var response = await SetLabelAsync(host, cookie, csrf, tenant, "prod");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("access_denied", await CodeAsync(response));
        Assert.Equal("dev", await StoredLabelAsync(host, tenant));
    }

    [Fact]
    public async Task Labelling_a_Tenant_Prod_with_the_setting_off_is_allowed()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        using var response = await SetLabelAsync(host, cookie, csrf, tenant, "prod");

        Assert.Equal("prod", await LabelOfAsync(response));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task Creating_a_Prod_Tenant_while_the_setting_is_set_is_409_and_writes_nothing()
    {
        await using var host = await AdminHost.StartAsync(postgres, null, Setting);
        var (cookie, csrf, _) = await host.OwnerSessionAsync();
        var events = await host.ScalarAsync<long>("SELECT count(*) FROM deployment_audit_event");

        using var response = await CreateAsync(host, cookie, csrf, "prod");

        await AssertConformanceRefusalAsync(response);
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM tenant"));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM tenant_host"));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM operation"));
        Assert.Equal(events, await host.ScalarAsync<long>("SELECT count(*) FROM deployment_audit_event"));
    }

    [Fact]
    public async Task Creating_a_Prod_Tenant_with_a_bad_subdomain_while_the_setting_is_set_is_400_subdomain_refused()
    {
        await using var host = await AdminHost.StartAsync(postgres, null, Setting);
        var (cookie, csrf, _) = await host.OwnerSessionAsync();

        using var response = await CreateAsync(host, cookie, csrf, "prod", "Bad_Name");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("subdomain_refused", await CodeAsync(response));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM tenant"));
    }

    [Theory]
    [InlineData("dev")]
    [InlineData("staging")]
    public async Task Creating_a_Dev_or_Staging_Tenant_while_the_setting_is_set_is_202(string label)
    {
        await using var host = await AdminHost.StartAsync(postgres, null, Setting);
        var (cookie, csrf, _) = await host.OwnerSessionAsync();

        using var response = await CreateAsync(host, cookie, csrf, label);

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(label, await host.ScalarAsync<string>("SELECT label FROM tenant"));
    }

    private static async Task AssertConformanceRefusalAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal("conformance_tenant_set", json.RootElement.GetProperty("code").GetString());
        Assert.Equal(Detail, json.RootElement.GetProperty("detail").GetString());
        Assert.Matches("^[0-9a-f]{32}$", json.RootElement.GetProperty("traceId").GetString());
        Assert.Equal(["code", "detail", "traceId"], json.RootElement.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
    }

    private static Task<HttpResponseMessage> CreateAsync(AdminHost host, string cookie, string csrf, string label, string subdomain = "conformance") =>
        host.SendAsync(
            HttpMethod.Post,
            TenantsPath,
            cookie,
            csrf,
            AdminHost.Origin,
            JsonSerializer.Serialize(new { name = "Conformance", subdomain, label }));
}
