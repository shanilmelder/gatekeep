using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Custody;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using Xunit;

namespace Gatekeep.Tests.Isolation.Protocol;

/// <summary>
/// Story 5.7's token rows (FR-16, FR-32): when a User's access token targets an API with RBAC on, its <c>permissions</c>
/// claim is the User's effective Permissions for that API, the union of what its Roles hold, as a JSON array, distinct and
/// in ordinal order, read from current state at the code exchange and again at every refresh. The ID token never carries
/// it, <c>scope</c> stays <c>openid offline_access</c>, and with RBAC off there is no claim. Real access and ID tokens,
/// decoded, through the real Tenant resolution and Protocol registration as <c>gk_hosted</c>; Roles are assigned and
/// changed the one Directory way, as <c>gk_admin</c>.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class RbacTokenTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.rbac.test";
    private const string HostB = "beta.rbac.test";
    private const string Orders = "https://orders.rbac.test";
    private const string Offline = "openid offline_access";

    private static readonly IDirectory Directory = DirectoryContract.CreateDirectory(AuditContract.CreateAppender(), TimeProvider.System);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>
    /// "Token, RBAC on" and "Two Roles": Support holds <c>orders:write</c> and <c>orders:read</c>, Billing holds
    /// <c>orders:read</c> and <c>refunds:create</c>; the access token's array holds each once, sorted ordinally, and neither the
    /// ID token nor <c>scope</c> carries any. A refresh reads them again, the same.
    /// </summary>
    [Fact]
    public async Task With_RBAC_on_the_access_token_carries_the_effective_Permissions_once_each_sorted_and_the_ID_token_none()
    {
        var setup = await SetupAsync(rbac: true);
        var support = await RoleAsync(setup, "Support", "orders:write", "orders:read");
        var billing = await RoleAsync(setup, "Billing", "orders:read", "refunds:create");
        await AssignAsync(setup, support);
        await AssignAsync(setup, billing);
        await using var host = await setup.Flow.StartHostAsync();

        using var issued = await CodeFlowAsync(host, setup.Flow);
        Assert.True(issued.Status == HttpStatusCode.OK, issued.Body.RootElement.GetRawText());
        Assert.Equal(["orders:read", "orders:write", "refunds:create"], Permissions(new JsonWebToken(issued.AccessToken)));
        AssertNoPermissionsInIdToken(issued);
        AssertScopeUnchanged(issued);

        using var refreshed = await CodeFlow.RefreshAsync(host, HostA, setup.Flow.ClientA.ClientId, setup.Flow.ClientA.Secret, issued.RefreshToken);
        Assert.True(refreshed.Status == HttpStatusCode.OK, refreshed.Body.RootElement.GetRawText());
        Assert.Equal(["orders:read", "orders:write", "refunds:create"], Permissions(new JsonWebToken(refreshed.AccessToken)));
        AssertNoPermissionsInIdToken(refreshed);
        AssertScopeUnchanged(refreshed);
    }

    /// <summary>"Token, RBAC off": the same User and Role, the API's RBAC off: no <c>permissions</c> claim, at the exchange or the refresh.</summary>
    [Fact]
    public async Task With_RBAC_off_neither_the_exchange_nor_the_refresh_carries_a_permissions_claim()
    {
        var setup = await SetupAsync(rbac: false);
        await AssignAsync(setup, await RoleAsync(setup, "Support", "orders:read"));
        await using var host = await setup.Flow.StartHostAsync();

        using var issued = await CodeFlowAsync(host, setup.Flow);
        Assert.True(issued.Status == HttpStatusCode.OK, issued.Body.RootElement.GetRawText());
        Assert.False(new JsonWebToken(issued.AccessToken).TryGetPayloadValue<object>("permissions", out _));
        AssertNoPermissionsInIdToken(issued);
        AssertScopeUnchanged(issued);

        using var refreshed = await CodeFlow.RefreshAsync(host, HostA, setup.Flow.ClientA.ClientId, setup.Flow.ClientA.Secret, issued.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, refreshed.Status);
        Assert.False(new JsonWebToken(refreshed.AccessToken).TryGetPayloadValue<object>("permissions", out _));
        AssertScopeUnchanged(refreshed);
    }

    /// <summary>RBAC turned on after the code: the refresh reads the API again and carries the Permissions; turned off, it drops them.</summary>
    [Fact]
    public async Task The_RBAC_switch_is_read_again_at_each_refresh()
    {
        var setup = await SetupAsync(rbac: false);
        await AssignAsync(setup, await RoleAsync(setup, "Support", "orders:read"));
        await using var host = await setup.Flow.StartHostAsync();

        using var issued = await CodeFlowAsync(host, setup.Flow);
        Assert.False(new JsonWebToken(issued.AccessToken).TryGetPayloadValue<object>("permissions", out _));

        await SetRbacAsync(setup, true);
        using var on = await CodeFlow.RefreshAsync(host, HostA, setup.Flow.ClientA.ClientId, setup.Flow.ClientA.Secret, issued.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, on.Status);
        Assert.Equal(["orders:read"], Permissions(new JsonWebToken(on.AccessToken)));

        await SetRbacAsync(setup, false);
        using var off = await CodeFlow.RefreshAsync(host, HostA, setup.Flow.ClientA.ClientId, setup.Flow.ClientA.Secret, on.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, off.Status);
        Assert.False(new JsonWebToken(off.AccessToken).TryGetPayloadValue<object>("permissions", out _));
    }

    /// <summary>"Removed Role": the Role unassigned after the code, the next refresh's array is empty, still an array.</summary>
    [Fact]
    public async Task A_Role_unassigned_after_the_code_leaves_the_next_refresh_an_empty_array()
    {
        var setup = await SetupAsync(rbac: true);
        var support = await RoleAsync(setup, "Support", "orders:read");
        await AssignAsync(setup, support);
        await using var host = await setup.Flow.StartHostAsync();

        using var issued = await CodeFlowAsync(host, setup.Flow);
        Assert.Equal(["orders:read"], Permissions(new JsonWebToken(issued.AccessToken)));

        Assert.Equal(UserRoleWriteStatus.Done, await AsAdminAsync(setup.Flow, c => Directory.RemoveUserRoleAsync(c, Actor.System, setup.Flow.UserA, support, Cancellation)));

        using var refreshed = await CodeFlow.RefreshAsync(host, HostA, setup.Flow.ClientA.ClientId, setup.Flow.ClientA.Secret, issued.RefreshToken);
        Assert.True(refreshed.Status == HttpStatusCode.OK, refreshed.Body.RootElement.GetRawText());
        Assert.Empty(Permissions(new JsonWebToken(refreshed.AccessToken)));
        AssertScopeUnchanged(refreshed);
    }

    /// <summary>
    /// "Removed Permission": removed from the Role, then from the API itself, each next refresh lacks it, while what the
    /// User still holds stays.
    /// </summary>
    [Fact]
    public async Task A_Permission_removed_from_the_Role_or_the_API_is_gone_from_the_next_refresh()
    {
        var setup = await SetupAsync(rbac: true);
        var support = await RoleAsync(setup, "Support", "orders:read", "orders:write", "refunds:create");
        await AssignAsync(setup, support);
        await using var host = await setup.Flow.StartHostAsync();

        using var issued = await CodeFlowAsync(host, setup.Flow);
        Assert.Equal(["orders:read", "orders:write", "refunds:create"], Permissions(new JsonWebToken(issued.AccessToken)));

        var fromRole = await AsAdminAsync(setup.Flow, c => Directory.RemoveRolePermissionAsync(c, Actor.System, support, setup.Api, "orders:write", Cancellation));
        Assert.Equal(RolePermissionWriteStatus.Done, fromRole.Status);
        using var first = await CodeFlow.RefreshAsync(host, HostA, setup.Flow.ClientA.ClientId, setup.Flow.ClientA.Secret, issued.RefreshToken);
        Assert.True(first.Status == HttpStatusCode.OK, first.Body.RootElement.GetRawText());
        Assert.Equal(["orders:read", "refunds:create"], Permissions(new JsonWebToken(first.AccessToken)));

        // Removing a Permission from its API removes every Role's hold of it in the same command.
        var fromApi = await AsAdminAsync(setup.Flow, c => Directory.RemovePermissionAsync(c, Actor.System, setup.Api, "refunds:create", Cancellation));
        Assert.Equal(PermissionWriteStatus.Done, fromApi.Status);
        using var second = await CodeFlow.RefreshAsync(host, HostA, setup.Flow.ClientA.ClientId, setup.Flow.ClientA.Secret, first.RefreshToken);
        Assert.True(second.Status == HttpStatusCode.OK, second.Body.RootElement.GetRawText());
        Assert.Equal(["orders:read"], Permissions(new JsonWebToken(second.AccessToken)));
    }

    /// <summary>A User holding no Role, for an API with RBAC on: an empty array, never a missing claim.</summary>
    [Fact]
    public async Task A_User_with_no_Role_gets_an_empty_array_with_RBAC_on()
    {
        var setup = await SetupAsync(rbac: true);
        await RoleAsync(setup, "Support", "orders:read");
        await using var host = await setup.Flow.StartHostAsync();

        using var issued = await CodeFlowAsync(host, setup.Flow);

        Assert.True(issued.Status == HttpStatusCode.OK, issued.Body.RootElement.GetRawText());
        Assert.Empty(Permissions(new JsonWebToken(issued.AccessToken)));
        AssertNoPermissionsInIdToken(issued);
    }

    /// <summary>Another API's Permissions never reach this API's token: only the target API's are read.</summary>
    [Fact]
    public async Task Only_the_target_APIs_Permissions_are_carried()
    {
        var setup = await SetupAsync(rbac: true);
        var other = Guid.CreateVersion7();
        await setup.Flow.Database.ExecuteAsync(
            $"INSERT INTO api (tenant_id, id, name, identifier, rbac, created_at) VALUES ('{setup.Flow.A.TenantId}', '{other}', 'Billing', 'https://billing.rbac.test', true, now()); "
            + $"INSERT INTO permission (tenant_id, api_id, value, created_at) VALUES ('{setup.Flow.A.TenantId}', '{other}', 'invoices:read', now())");
        var support = await RoleAsync(setup, "Support", "orders:read");
        var added = await AsAdminAsync(setup.Flow, c => Directory.AddRolePermissionAsync(c, Actor.System, support, other, "invoices:read", Cancellation));
        Assert.Equal(RolePermissionWriteStatus.Done, added.Status);
        await AssignAsync(setup, support);
        await using var host = await setup.Flow.StartHostAsync();

        using var issued = await CodeFlowAsync(host, setup.Flow);

        Assert.Equal(["orders:read"], Permissions(new JsonWebToken(issued.AccessToken)));
    }

    /// <summary>
    /// The userinfo audience: a code flow naming no API, for a User holding a Role of an RBAC-on API, then its refresh:
    /// neither access token has a <c>permissions</c> claim, since neither is for an API.
    /// </summary>
    [Fact]
    public async Task A_code_flow_naming_no_API_carries_no_permissions_claim_at_the_exchange_or_the_refresh()
    {
        var setup = await SetupAsync(rbac: true);
        await AssignAsync(setup, await RoleAsync(setup, "Support", "orders:read"));
        await using var host = await setup.Flow.StartHostAsync();

        using var issued = await CodeFlowAsync(host, setup.Flow, resource: null);
        Assert.True(issued.Status == HttpStatusCode.OK, issued.Body.RootElement.GetRawText());
        Assert.DoesNotContain(Orders, new JsonWebToken(issued.AccessToken).Audiences);
        Assert.False(new JsonWebToken(issued.AccessToken).TryGetPayloadValue<object>("permissions", out _));
        AssertNoPermissionsInIdToken(issued);

        using var refreshed = await CodeFlow.RefreshAsync(host, HostA, setup.Flow.ClientA.ClientId, setup.Flow.ClientA.Secret, issued.RefreshToken);
        Assert.True(refreshed.Status == HttpStatusCode.OK, refreshed.Body.RootElement.GetRawText());
        Assert.False(new JsonWebToken(refreshed.AccessToken).TryGetPayloadValue<object>("permissions", out _));
    }

    /// <summary>
    /// The exchange reads current state, not the authorization's: a Role assigned and another removed between /authorize and
    /// the code exchange show in the exchanged token.
    /// </summary>
    [Fact]
    public async Task A_Role_assigned_or_removed_between_the_authorization_and_the_exchange_shows_in_the_exchanged_token()
    {
        var setup = await SetupAsync(rbac: true);
        var support = await RoleAsync(setup, "Support", "orders:read");
        var billing = await RoleAsync(setup, "Billing", "refunds:create");
        await AssignAsync(setup, support);
        await using var host = await setup.Flow.StartHostAsync();

        var code = await AuthorizeAsync(host, setup.Flow);
        await AssignAsync(setup, billing);
        Assert.Equal(UserRoleWriteStatus.Done, await AsAdminAsync(setup.Flow, c => Directory.RemoveUserRoleAsync(c, Actor.System, setup.Flow.UserA, support, Cancellation)));

        using var issued = await ExchangeAsync(host, setup.Flow, code);
        Assert.True(issued.Status == HttpStatusCode.OK, issued.Body.RootElement.GetRawText());
        Assert.Equal(["refunds:create"], Permissions(new JsonWebToken(issued.AccessToken)));
    }

    /// <summary>
    /// RBAC on and offline access off: the exchange carries the Permissions and issues no refresh token, its scope
    /// <c>openid</c> alone.
    /// </summary>
    [Fact]
    public async Task With_RBAC_on_and_offline_access_off_the_exchange_carries_the_Permissions_and_no_refresh_token()
    {
        var setup = await SetupAsync(rbac: true);
        await setup.Flow.Database.ExecuteAsync($"UPDATE api SET offline_access = false WHERE id = '{setup.Api}'");
        await AssignAsync(setup, await RoleAsync(setup, "Support", "orders:read"));
        await using var host = await setup.Flow.StartHostAsync();

        using var issued = await CodeFlowAsync(host, setup.Flow);

        Assert.True(issued.Status == HttpStatusCode.OK, issued.Body.RootElement.GetRawText());
        Assert.Equal(["orders:read"], Permissions(new JsonWebToken(issued.AccessToken)));
        Assert.False(issued.Body.RootElement.TryGetProperty("refresh_token", out _));
        AssertNoPermissionsInIdToken(issued);
        AssertScopeUnchanged(issued, "openid");
    }

    /// <summary>
    /// Machine tokens are unchanged: a Client Credentials token for an RBAC-on API whose Users hold Roles carries exactly
    /// the client's grant, never a User's Permissions.
    /// </summary>
    [Fact]
    public async Task A_client_credentials_token_for_an_RBAC_on_API_carries_only_the_clients_grant()
    {
        var setup = await SetupAsync(rbac: true);
        await AssignAsync(setup, await RoleAsync(setup, "Support", "orders:read", "refunds:create"));
        var machine = await setup.Flow.Database.CreateClientAsync(setup.Flow.A.TenantId);
        var granted = await AsAdminAsync(setup.Flow, c => Directory.SetApiGrantAsync(c, Actor.System, setup.Api, machine.ApplicationId, ["orders:write"], Cancellation));
        Assert.Equal(ApiGrantWriteStatus.Done, granted.Status);
        await using var host = await setup.Flow.StartHostAsync();

        using var response = await ClientCredentialsTests.TokenAsync(host, HostA, machine.ClientId, machine.Secret, extra: ("resource", Orders));

        Assert.True(response.Status == HttpStatusCode.OK, response.Body.RootElement.GetRawText());
        var token = new JsonWebToken(response.AccessToken);
        Assert.Equal(["orders:write"], Permissions(token));
        Assert.Equal("orders:write", token.GetPayloadValue<string>("scope"));
    }

    private sealed record Setup(CodeFlowSetup Flow, Guid Api);

    /// <summary>
    /// A code flow setup with the Orders API in Tenant A, offline access on, RBAC as given, holding <c>orders:read</c>,
    /// <c>orders:write</c> and <c>refunds:create</c>.
    /// </summary>
    private async Task<Setup> SetupAsync(bool rbac)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        var api = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            $"INSERT INTO api (tenant_id, id, name, identifier, offline_access, rbac, created_at) VALUES ('{flow.A.TenantId}', '{api}', 'Orders', '{Orders}', true, {(rbac ? "true" : "false")}, now()); "
            + "INSERT INTO permission (tenant_id, api_id, value, created_at) SELECT "
            + $"'{flow.A.TenantId}', '{api}', v, now() FROM unnest(ARRAY['orders:write', 'orders:read', 'refunds:create']) AS v");
        return new Setup(flow, api);
    }

    private static Task SetRbacAsync(Setup setup, bool on) =>
        setup.Flow.Database.ExecuteAsync($"UPDATE api SET rbac = {(on ? "true" : "false")} WHERE id = '{setup.Api}'");

    /// <summary>A Role holding each of <paramref name="values"/> of the setup's API, made through Directory.</summary>
    private async Task<Guid> RoleAsync(Setup setup, string name, params string[] values)
    {
        var created = await AsAdminAsync(setup.Flow, c => Directory.CreateRoleAsync(c, Actor.System, name, string.Empty, Cancellation));
        Assert.Equal(RoleWriteStatus.Done, created.Status);
        var role = created.Role!.Id;
        foreach (var value in values)
        {
            var added = await AsAdminAsync(setup.Flow, c => Directory.AddRolePermissionAsync(c, Actor.System, role, setup.Api, value, Cancellation));
            Assert.Equal(RolePermissionWriteStatus.Done, added.Status);
        }

        return role;
    }

    private async Task AssignAsync(Setup setup, Guid role) =>
        Assert.Equal(UserRoleWriteStatus.Done, await AsAdminAsync(setup.Flow, c => Directory.AssignUserRoleAsync(c, Actor.System, setup.Flow.UserA, role, Cancellation)));

    private async Task<T> AsAdminAsync<T>(CodeFlowSetup flow, Func<CommandContext, Task<T>> call)
    {
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, flow.Database.Name));
        await using var scope = await TenantScope.BeginAsync(source, flow.A.TenantId, Cancellation);
        var result = await call(scope.CreateCommandContext());
        await scope.CommitAsync(Cancellation);
        return result;
    }

    /// <summary>
    /// A code flow for the setup's User and web client, asking for a refresh token, the authorization naming
    /// <paramref name="resource"/> (the Orders API by default; none for the userinfo audience).
    /// </summary>
    private static async Task<TokenResponse> CodeFlowAsync(ProtocolHost host, CodeFlowSetup flow, string? resource = Orders) =>
        await ExchangeAsync(host, flow, await AuthorizeAsync(host, flow, resource));

    /// <summary>The authorization request alone: its code and the PKCE verifier its exchange needs.</summary>
    private static async Task<(string Code, string Verifier)> AuthorizeAsync(ProtocolHost host, CodeFlowSetup flow, string? resource = Orders)
    {
        var pkce = Pkce.New();
        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, CodeFlowSetup.Callback, pkce, flow.UserA, scope: Offline, extra: resource is null ? null : [("resource", resource)]);
        Assert.Equal(HttpStatusCode.Found, authorize.StatusCode);
        var query = QueryHelpers.ParseQuery(authorize.Headers.Location!.Query);
        Assert.False(query.TryGetValue("error", out var error), $"The authorization request failed: {error}, {query.GetValueOrDefault("error_description")}.");
        return (query["code"].ToString(), pkce.Verifier);
    }

    /// <summary>The code's exchange, by the setup's web client.</summary>
    private static async Task<TokenResponse> ExchangeAsync(ProtocolHost host, CodeFlowSetup flow, (string Code, string Verifier) code)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri($"http://{HostA}{ProtocolContract.TokenPath}"))
        {
            Content = new FormUrlEncodedContent(
            [
                new("grant_type", "authorization_code"),
                new("code", code.Code),
                new("redirect_uri", CodeFlowSetup.Callback),
                new("code_verifier", code.Verifier),
            ]),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(flow.ClientA.ClientId)}:{Uri.EscapeDataString(flow.ClientA.Secret)}")));

        var response = await host.Http.SendAsync(request, Cancellation);
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        return new TokenResponse(response, JsonDocument.Parse(body));
    }

    /// <summary>The token's <c>permissions</c> claim, which must be a JSON array, in order.</summary>
    private static List<string> Permissions(JsonWebToken token)
    {
        using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(token.EncodedPayload));
        Assert.True(payload.RootElement.TryGetProperty("permissions", out var permissions), "The access token has no permissions claim.");
        Assert.Equal(JsonValueKind.Array, permissions.ValueKind);
        return [.. permissions.EnumerateArray().Select(p => p.GetString()!)];
    }

    /// <summary>The response's ID token, which it must have, carries no <c>permissions</c> claim.</summary>
    private static void AssertNoPermissionsInIdToken(TokenResponse response)
    {
        var idToken = new JsonWebToken(response.Body.RootElement.GetProperty("id_token").GetString()!);
        Assert.False(idToken.TryGetPayloadValue<object>("permissions", out _));
    }

    /// <summary>
    /// A User's grant stays exactly <c>openid offline_access</c> (or <c>openid</c> alone when no refresh token may be issued),
    /// in the response and in the access token's <c>scope</c>: never a Permission.
    /// </summary>
    private static void AssertScopeUnchanged(TokenResponse response, string expected = Offline)
    {
        var scopes = expected.Split(' ').Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(scopes, Scopes(response.Body.RootElement.GetProperty("scope").GetString()!));
        Assert.Equal(scopes, Scopes(new JsonWebToken(response.AccessToken).GetPayloadValue<string>("scope")));
    }

    private static string[] Scopes(string value) => [.. value.Split(' ', StringSplitOptions.RemoveEmptyEntries).Order(StringComparer.Ordinal)];
}
