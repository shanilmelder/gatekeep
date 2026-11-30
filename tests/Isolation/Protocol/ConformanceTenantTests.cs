using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;
using Gatekeep.Tests.Isolation.Custody;
using Microsoft.AspNetCore.WebUtilities;
using Xunit;

namespace Gatekeep.Tests.Isolation.Protocol;

/// <summary>
/// Story 4.14 (FR-13, AD-25): <c>GATEKEEP_CONFORMANCE_TENANT</c> relaxes one rule, PKCE's presence on the authorization
/// endpoint, for the one Tenant it names while that Tenant is labelled Dev, read on each request; each such request writes
/// <c>protocol.conformance.pkce_relaxed</c> to its Log. Every other request gets exactly the answer it gets with the setting
/// off. One test or more per authorization row of the story's I/O matrix, through the real Tenant resolution and Protocol
/// registration, against the real PostgreSQL as <c>gk_hosted</c> and the real OpenBao.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class ConformanceTenantTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    // The conformance Tenant is acme: its Tenant Subdomain is its host's first label.
    private const string HostA = "acme.conformance.test";
    private const string HostB = "beta.conformance.test";
    private const string Named = "acme";
    private const string Callback = CodeFlowSetup.Callback;
    private const string Relaxed = "protocol.conformance.pkce_relaxed";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_request_without_PKCE_to_the_named_Dev_Tenant_goes_to_Login_and_writes_one_event_naming_the_client()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(conformanceTenant: Named);

        using var authorize = await CodeFlow.AuthorizeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce: null, user: null);

        Assert.True(HostedBrowser.IsLoginRedirect(authorize), $"The request answered {(int)authorize.StatusCode} {authorize.Headers.Location}, not the redirect to Login.");
        Assert.Equal(1L, await RelaxedEventsAsync(flow.Database, flow.A.TenantId));
        Assert.Equal(
            $"anonymous client {flow.ClientA.ApplicationId}",
            await flow.Database.ScalarAsync<string>(
                $"SELECT actor_kind || ' ' || target_kind || ' ' || target_id FROM audit_event WHERE tenant_id = '{flow.A.TenantId}' AND type_code = '{Relaxed}'"));
        Assert.Equal(0L, await RelaxedEventsAsync(flow.Database, flow.B.TenantId));
    }

    [Fact]
    public async Task A_relaxed_code_flow_signs_in_and_redeems_its_code_without_a_verifier()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(conformanceTenant: Named);

        using var authorize = await CodeFlow.AuthorizeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce: null, flow.UserA, state: "state-c");
        Assert.Equal(HttpStatusCode.Found, authorize.StatusCode);
        var query = QueryHelpers.ParseQuery(authorize.Headers.Location!.Query);
        Assert.False(query.TryGetValue("error", out var error), $"The authorization request failed: {error}.");
        Assert.Equal(flow.A.Issuer, query["iss"].ToString());

        // The first request and the resumed one were each served without PKCE.
        Assert.Equal(2L, await RelaxedEventsAsync(flow.Database, flow.A.TenantId));

        using var token = await ExchangeWithoutVerifierAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, query["code"].ToString());
        Assert.Equal(HttpStatusCode.OK, token.Status);
        Assert.True(token.Body.RootElement.TryGetProperty("id_token", out _), "No ID token was issued.");
    }

    [Fact]
    public async Task A_code_issued_with_a_challenge_to_the_named_Tenant_still_needs_its_verifier()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(conformanceTenant: Named);

        await using var off = await flow.StartHostAsync();

        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA);
        Assert.Equal(0L, await RelaxedEventsAsync(flow.Database, flow.A.TenantId));

        // The setting-off answer first: its early check refuses before the code is read, so the code is still unused.
        using var today = await ExchangeWithoutVerifierAsync(off, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code);
        using var refused = await ExchangeWithoutVerifierAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code);

        // The early check is skipped here; OpenIddict's own check of the code refuses it with the same answer.
        AssertMissingVerifier(refused);
        Assert.Equal(today.Body.RootElement.GetRawText(), refused.Body.RootElement.GetRawText());
        Assert.False(refused.Body.RootElement.TryGetProperty("access_token", out _));
    }

    [Fact]
    public async Task A_code_issued_without_a_challenge_while_Dev_is_refused_as_today_once_the_Tenant_is_relabelled_staging()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(conformanceTenant: Named);
        await using var off = await flow.StartHostAsync();

        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce: null, flow.UserA);

        await PostgresFixture.ExecuteAsync(
            flow.Database.Superuser,
            $"SET session_replication_role = replica; UPDATE tenant SET label = 'staging' WHERE id = '{flow.A.TenantId}'; SET session_replication_role = DEFAULT");

        // The label is read on the exchange too: no longer Dev, so the early check refuses, as it does with the setting off.
        using var refused = await ExchangeWithoutVerifierAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code);
        using var today = await ExchangeWithoutVerifierAsync(off, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code);

        AssertMissingVerifier(refused);
        Assert.Equal(today.Body.RootElement.GetRawText(), refused.Body.RootElement.GetRawText());
    }

    [Fact]
    public async Task The_label_is_read_on_each_request_so_a_Tenant_relabelled_staging_is_refused_as_today()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(conformanceTenant: Named);

        using (var first = await CodeFlow.AuthorizeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce: null, user: null))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(first), "The Dev Tenant's first request wasn't relaxed.");
        }

        await PostgresFixture.ExecuteAsync(
            flow.Database.Superuser,
            $"SET session_replication_role = replica; UPDATE tenant SET label = 'staging' WHERE id = '{flow.A.TenantId}'; SET session_replication_role = DEFAULT");

        using var refused = await CodeFlow.AuthorizeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce: null, user: null, state: "state-s");
        await using var off = await flow.StartHostAsync();
        using var today = await CodeFlow.AuthorizeAsync(off, HostA, flow.ClientA.ClientId, Callback, pkce: null, user: null, state: "state-s");

        AssertInvalidRequestRedirect(refused, flow.A, "state-s");
        Assert.Equal(today.StatusCode, refused.StatusCode);
        Assert.Equal(today.Headers.Location, refused.Headers.Location);
        Assert.Equal(1L, await RelaxedEventsAsync(flow.Database, flow.A.TenantId));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("S256")]
    public async Task Another_Dev_Tenant_without_PKCE_is_refused_exactly_as_with_the_setting_off(string? method)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB, labelB: "dev");
        var clientB = await flow.Database.CreateWebClientAsync(flow.B.TenantId, [Callback]);
        await using var on = await flow.StartHostAsync(conformanceTenant: Named);
        await using var off = await flow.StartHostAsync();

        // A method alone, with no challenge, is the same refusal: the missing challenge is checked first.
        (string Name, string Value)[]? parameters = method is null ? null : [("code_challenge_method", method)];
        using var refused = await CodeFlow.AuthorizeAsync(on, HostB, clientB.ClientId, Callback, pkce: null, user: null, state: "state-b", extra: parameters);
        using var today = await CodeFlow.AuthorizeAsync(off, HostB, clientB.ClientId, Callback, pkce: null, user: null, state: "state-b", extra: parameters);

        AssertInvalidRequestRedirect(refused, flow.B, "state-b");
        Assert.Equal(MissingChallengeLocation(flow.B, "state-b"), refused.Headers.Location!.OriginalString);
        Assert.Equal(today.Headers.Location!.OriginalString, refused.Headers.Location!.OriginalString);
        Assert.Equal(0L, await RelaxedEventsAsync(flow.Database, flow.B.TenantId));
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM signin_transaction"));
    }

    [Fact]
    public async Task With_the_setting_off_the_named_Tenant_without_PKCE_is_refused_and_writes_no_event()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var off = await flow.StartHostAsync();

        using var refused = await CodeFlow.AuthorizeAsync(off, HostA, flow.ClientA.ClientId, Callback, pkce: null, user: null, state: "state-o");

        AssertInvalidRequestRedirect(refused, flow.A, "state-o");
        Assert.Equal(0L, await RelaxedEventsAsync(flow.Database, flow.A.TenantId));
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM signin_transaction"));
    }

    [Fact]
    public async Task A_relaxed_request_refused_later_keeps_no_event()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var on = await flow.StartHostAsync(conformanceTenant: Named);
        await using var off = await flow.StartHostAsync();
        (string Name, string Value)[] parameters = [("prompt", "none")];

        // With the setting off the missing challenge is the answer: the PKCE check runs before prompt=none's refusal.
        using var today = await CodeFlow.AuthorizeAsync(off, HostA, flow.ClientA.ClientId, Callback, pkce: null, user: null, state: "state-n", extra: parameters);
        AssertInvalidRequestRedirect(today, flow.A, "state-n");

        // Relaxed, the request goes on to prompt=none, which refuses it: the event written for it is rolled back with it.
        using var refused = await CodeFlow.AuthorizeAsync(on, HostA, flow.ClientA.ClientId, Callback, pkce: null, user: null, state: "state-n", extra: parameters);
        Assert.Equal(HttpStatusCode.Found, refused.StatusCode);
        var query = QueryHelpers.ParseQuery(refused.Headers.Location!.Query);
        Assert.Equal("login_required", query["error"].ToString());
        Assert.Equal(flow.A.Issuer, query["iss"].ToString());
        Assert.Equal(0L, await RelaxedEventsAsync(flow.Database, flow.A.TenantId));
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM signin_transaction"));
    }

    [Theory]
    [InlineData("plain", true)]
    [InlineData("S256", false)]
    public async Task Plain_or_a_method_without_a_challenge_is_refused_even_for_the_named_Tenant(string method, bool withChallenge)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var on = await flow.StartHostAsync(conformanceTenant: Named);
        await using var off = await flow.StartHostAsync();

        // plain: a challenge with method plain. S256: the method alone, with no challenge.
        var pkce = Pkce.New();
        var sent = withChallenge ? pkce with { Challenge = pkce.Verifier, Method = method } : null;
        (string Name, string Value)[]? parameters = withChallenge ? null : [("code_challenge_method", method)];

        using var refused = await CodeFlow.AuthorizeAsync(on, HostA, flow.ClientA.ClientId, Callback, sent, user: null, state: "state-p", extra: parameters);
        using var today = await CodeFlow.AuthorizeAsync(off, HostA, flow.ClientA.ClientId, Callback, sent, user: null, state: "state-p", extra: parameters);

        AssertInvalidRequestRedirect(refused, flow.A, "state-p");
        Assert.Equal(today.Headers.Location, refused.Headers.Location);
        Assert.Equal(0L, await RelaxedEventsAsync(flow.Database, flow.A.TenantId));
    }

    [Fact]
    public async Task Discovery_still_advertises_S256_only_for_the_named_Tenant()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(conformanceTenant: Named);

        using var document = await CodeFlow.GetJsonAsync(host, HostA, ProtocolContract.ConfigurationPath);

        Assert.Equal(["S256"], document.RootElement.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(e => e.GetString()));
    }

    [Fact]
    public async Task A_code_exchange_without_a_verifier_at_another_Tenant_is_refused_as_with_the_setting_off()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB, labelB: "dev");
        await using var on = await flow.StartHostAsync(conformanceTenant: "beta");
        await using var off = await flow.StartHostAsync();

        var code = await CodeFlow.CodeAsync(on, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA);
        using var refused = await ExchangeWithoutVerifierAsync(on, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code);
        using var today = await ExchangeWithoutVerifierAsync(off, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code);

        Assert.Equal(HttpStatusCode.BadRequest, refused.Status);
        Assert.Equal("invalid_request", refused.Error);
        Assert.Equal(today.Body.RootElement.GetRawText(), refused.Body.RootElement.GetRawText());
    }

    private static void AssertInvalidRequestRedirect(HttpResponseMessage response, ResolvedTenant tenant, string state)
    {
        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        var location = response.Headers.Location!;
        Assert.Equal(Callback, location.GetLeftPart(UriPartial.Path));
        var query = QueryHelpers.ParseQuery(location.Query);
        Assert.Equal("invalid_request", query["error"].ToString());
        Assert.Equal(tenant.Issuer, query["iss"].ToString());
        Assert.Equal(state, query["state"].ToString());
        Assert.False(query.ContainsKey("code"));
    }

    /// <summary>
    /// Today's answer to a code request without <c>code_challenge</c>, literally: OpenIddict's ID2029 error for the
    /// parameter, then <c>state</c> and <c>iss</c>, each value escaped as the redirect escapes it.
    /// </summary>
    private static string MissingChallengeLocation(ResolvedTenant tenant, string state) =>
        $"{Callback}?error=invalid_request"
        + $"&error_description={Uri.EscapeDataString("The mandatory 'code_challenge' parameter is missing.")}"
        + $"&error_uri={Uri.EscapeDataString("https://documentation.openiddict.com/errors/ID2029")}"
        + $"&state={Uri.EscapeDataString(state)}"
        + $"&iss={Uri.EscapeDataString(tenant.Issuer)}";

    /// <summary>Today's answer to a code exchange without <c>code_verifier</c>: OpenIddict's ID2029 error for the parameter.</summary>
    private static void AssertMissingVerifier(TokenResponse response)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Equal("invalid_request", response.Error);
        Assert.Equal("The mandatory 'code_verifier' parameter is missing.", response.Body.RootElement.GetProperty("error_description").GetString());
        Assert.Equal("https://documentation.openiddict.com/errors/ID2029", response.Body.RootElement.GetProperty("error_uri").GetString());
    }

    private static Task<long> RelaxedEventsAsync(ProtocolDatabase database, Guid tenantId) =>
        database.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenantId}' AND type_code = '{Relaxed}'");

    /// <summary>Redeems <paramref name="code"/> with no <c>code_verifier</c>, as the conformance suite does.</summary>
    private static async Task<TokenResponse> ExchangeWithoutVerifierAsync(ProtocolHost host, string tenantHost, string clientId, string secret, string code)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri($"http://{tenantHost}{ProtocolContract.TokenPath}"))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["redirect_uri"] = Callback,
            }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(clientId)}:{Uri.EscapeDataString(secret)}")));

        var response = await host.Http.SendAsync(request, Cancellation);
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        return new TokenResponse(response, System.Text.Json.JsonDocument.Parse(body));
    }
}
