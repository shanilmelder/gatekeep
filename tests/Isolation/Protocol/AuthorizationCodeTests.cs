using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Gatekeep.Adapters.Hosting;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Modules.Sessions.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;
using Gatekeep.Tests.Isolation.Custody;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using OpenIddict.Abstractions;
using Xunit;

namespace Gatekeep.Tests.Isolation.Protocol;

/// <summary>
/// Story 2.9 (FR-13, FR-23, FR-47, AD-8, AD-9, AD-13): the authorization code flow with S256 PKCE on each
/// Tenant's authorization and token endpoints, through the real Tenant resolution and Protocol
/// registration, against the real PostgreSQL as <c>gk_hosted</c> and the real OpenBao through the
/// <c>host-hosted</c> login. The test host signs Users in with the test-only authenticator; the release
/// build's sign-in completes nothing. One test or more per row of the story's I/O matrix. No assertion
/// prints a code, verifier, secret or token: values are compared with <c>Assert.True(a == b, …)</c>.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class AuthorizationCodeTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.code.test";
    private const string HostB = "beta.code.test";
    private const string HostC = "bare.code.test";
    private const string Callback = "https://client.code.test/callback";
    private const string OtherCallback = "https://client.code.test/other-callback";
    private const string Revoked = "sessions.access.revoked";
    private const string CrossTenantRejected = "protocol.client.cross_tenant_rejected";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Web_client_gets_a_code_with_iss_and_exchanges_it_for_tokens_that_verify_only_with_its_Tenants_JWKS()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        var pkce = Pkce.New();
        using var authorize = await CodeFlow.AuthorizeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA, state: "state-1", nonce: "nonce-1");

        Assert.Equal(HttpStatusCode.Found, authorize.StatusCode);
        var location = authorize.Headers.Location!;
        Assert.Equal(Callback, location.GetLeftPart(UriPartial.Path));
        var query = QueryHelpers.ParseQuery(location.Query);
        Assert.Equal("state-1", query["state"].ToString());
        Assert.Equal(flow.A.Issuer, query["iss"].ToString());
        Assert.False(query.ContainsKey("error"));

        var code = query["code"].ToString();
        Assert.True(code.StartsWith(PublicId.Format(PublicIdType.Tenant, flow.A.TenantId) + ".", StringComparison.Ordinal), "The code isn't Tenant A's reference ID.");
        Assert.True(Base64UrlEncoder.DecodeBytes(code[(code.IndexOf('.', StringComparison.Ordinal) + 1)..]).Length == 32, "The code's random part isn't 256 bits.");

        // One Token Family, anchored to the Session the sign-in started, and the code held only as its hash.
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>(
            $"SELECT count(*) FROM \"authorization\" a JOIN user_session s ON s.tenant_id = a.tenant_id AND s.id = a.user_session_id WHERE a.tenant_id = '{flow.A.TenantId}' AND s.user_id = '{flow.UserA}' AND a.type = 'ad-hoc' AND a.status = 'valid'"));
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>(
            $"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}' AND type = 'urn:openiddict:params:oauth:token-type:authorization_code' AND reference_id IS NOT NULL AND strpos(reference_id, '.') = 0"));
        Assert.Equal(0L, await CodeFlow.RowsHoldingAsync(flow.Database, "token", code));

        using var token = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, token.Status);
        Assert.Equal((int)SecurityLimits.DefaultAccessTokenLifetime.TotalSeconds, token.Body.RootElement.GetProperty("expires_in").GetInt32());
        Assert.False(token.Body.RootElement.TryGetProperty("refresh_token", out _));

        var subject = PublicId.Format(PublicIdType.User, flow.UserA);
        var access = new JsonWebToken(token.AccessToken);
        Assert.Equal("at+jwt", access.Typ);
        Assert.Equal(SecurityAlgorithms.RsaSha256, access.Alg);
        Assert.Equal(await CodeFlow.CurrentKidAsync(flow.Database, flow.A.TenantId), access.Kid);
        Assert.Equal(subject, access.Subject);
        // Story 4.9: no API named and no default audience, so only the Tenant's userinfo endpoint, never the placeholder.
        Assert.Equal([$"{flow.A.Issuer}connect/userinfo"], access.Audiences);

        var idToken = token.Body.RootElement.GetProperty("id_token").GetString()!;
        var id = new JsonWebToken(idToken);
        Assert.Equal(SecurityAlgorithms.RsaSha256, id.Alg);
        Assert.Equal(subject, id.Subject);
        Assert.Equal("nonce-1", id.GetClaim("nonce").Value);
        Assert.Equal(SecurityLimits.DefaultIdentityTokenLifetime, id.ValidTo - id.IssuedAt);
        Assert.Equal([flow.ClientA.ClientId], id.Audiences);
        var sessionId = await flow.Database.ScalarAsync<Guid>($"SELECT id FROM user_session WHERE tenant_id = '{flow.A.TenantId}' AND user_id = '{flow.UserA}'");
        Assert.Equal(PublicId.Format(PublicIdType.Session, sessionId), id.GetClaim("sid").Value);
        var authTime = await flow.Database.ScalarAsync<DateTime>($"SELECT auth_time FROM user_session WHERE id = '{sessionId}'");
        Assert.Equal(new DateTimeOffset(authTime, TimeSpan.Zero).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture), id.GetClaim("auth_time").Value);
        Assert.Contains("\"amr\":[\"test\"]", Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(idToken.Split('.')[1])), StringComparison.Ordinal);
        Assert.False(access.TryGetClaim("sid", out _));

        var jwksA = await CodeFlow.JwksAsync(host, HostA);
        var jwksB = await CodeFlow.JwksAsync(host, HostB);
        Assert.True(await CodeFlow.VerifiesAsync(token.AccessToken, jwksA, flow.A.Issuer, $"{flow.A.Issuer}connect/userinfo", "at+jwt"), "A's access token doesn't verify with A's JWKS.");
        Assert.False(await CodeFlow.VerifiesAsync(token.AccessToken, jwksB, flow.A.Issuer, $"{flow.A.Issuer}connect/userinfo", "at+jwt"), "A's access token verifies with B's JWKS.");
        Assert.True(await CodeFlow.VerifiesAsync(idToken, jwksA, flow.A.Issuer, flow.ClientA.ClientId, null), "A's ID token doesn't verify with A's JWKS.");
        Assert.False(await CodeFlow.VerifiesAsync(idToken, jwksB, flow.A.Issuer, flow.ClientA.ClientId, null), "A's ID token verifies with B's JWKS.");

        // The code is redeemed, and every token of the flow belongs to the one family.
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>(
            $"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}' AND type = 'urn:openiddict:params:oauth:token-type:authorization_code' AND status = 'redeemed'"));
        Assert.Equal(3L, await flow.Database.ScalarAsync<long>(
            $"SELECT count(*) FROM token t JOIN \"authorization\" a ON a.tenant_id = t.tenant_id AND a.id = t.authorization_id WHERE t.tenant_id = '{flow.A.TenantId}'"));
        Assert.True(host.Custody.Calls(Gatekeep.Kernel.Secrets.KeyOperation.Sign) > 0, "Nothing was signed through Transit.");
    }

    [Fact]
    public async Task Form_post_answers_an_auto_post_form_carrying_the_code_state_and_iss()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA, state: "state-2", extra: [("response_mode", "form_post")]);

        Assert.Equal(HttpStatusCode.OK, authorize.StatusCode);
        Assert.Equal("text/html", authorize.Content.Headers.ContentType?.MediaType);
        var body = await authorize.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains($"action=\"{Callback}\"", body, StringComparison.Ordinal);
        Assert.Contains("name=\"code\"", body, StringComparison.Ordinal);
        Assert.Contains("name=\"state\" value=\"state-2\"", body, StringComparison.Ordinal);
        Assert.Contains($"name=\"iss\" value=\"{flow.A.Issuer}\"", body, StringComparison.Ordinal);
        Assert.Null(authorize.Headers.Location);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("plain", "same")]
    public async Task Missing_or_plain_PKCE_is_an_invalid_request_redirect_with_iss_and_begins_no_sign_in(string? method, string? challenge)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        var pkce = Pkce.New();
        var withChallenge = challenge is null ? null : pkce with { Challenge = pkce.Verifier, Method = method! };
        using var authorize = await CodeFlow.AuthorizeAsync(host, HostA, flow.ClientA.ClientId, Callback, withChallenge, flow.UserA, state: "state-3");

        AssertErrorRedirect(authorize, flow.A, "invalid_request", "state-3");
        await AssertNothingBegunAsync(flow);
    }

    [Fact]
    public async Task A_wrong_code_verifier_is_invalid_grant_and_issues_nothing()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA);

        using var refused = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, Pkce.New().Verifier);
        Assert.Equal(HttpStatusCode.BadRequest, refused.Status);
        Assert.Equal("invalid_grant", refused.Error);
        Assert.False(refused.Body.RootElement.TryGetProperty("access_token", out _));
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}'"));
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}' AND status = 'valid'"));
    }

    [Theory]
    [InlineData(OtherCallback + "-unregistered")]
    [InlineData("https://client.code.test:8443/callback")]
    [InlineData("https://client.code.test/callback/")]
    [InlineData("https://client.code.test/callback#fragment")]
    [InlineData("not a uri")]
    [InlineData("")]
    public async Task An_unregistered_or_malformed_redirect_uri_gets_the_static_page_and_never_a_redirect(string redirectUri)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var response = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, redirectUri.Length == 0 ? null : redirectUri, Pkce.New(), flow.UserA, state: "echo-me-not");

        await AssertStaticPageAsync(response, "echo-me-not", redirectUri);
        await AssertNothingBegunAsync(flow);
    }

    [Fact]
    public async Task An_unknown_client_or_the_system_Application_gets_the_static_page()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        var system = await flow.Database.EnsureSystemApplicationAsync(flow.A.TenantId);
        await using var host = await flow.StartHostAsync();

        foreach (var clientId in new[] { PublicId.Format(PublicIdType.Application, Guid.CreateVersion7()), PublicId.Format(PublicIdType.Application, system), "not-a-client" })
        {
            using var response = await CodeFlow.AuthorizeAsync(host, HostA, clientId, Callback, Pkce.New(), flow.UserA, state: "echo-me-not");
            await AssertStaticPageAsync(response, "echo-me-not", clientId);
        }

        await AssertNothingBegunAsync(flow);
    }

    [Theory]
    [InlineData("openid email")]
    [InlineData("email")]
    [InlineData(null)]
    public async Task A_scope_other_than_openid_alone_is_an_invalid_scope_redirect(string? scope)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var authorize = await CodeFlow.AuthorizeAsync(host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA, state: "state-4", scope: scope);

        AssertErrorRedirect(authorize, flow.A, "invalid_scope", "state-4");
        await AssertNothingBegunAsync(flow);
    }

    [Fact]
    public async Task Prompt_none_is_a_login_required_redirect()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA, state: "state-5", extra: [("prompt", "none")]);

        AssertErrorRedirect(authorize, flow.A, "login_required", "state-5");
        await AssertNothingBegunAsync(flow);
    }

    /// <summary>
    /// Story 4.14 (OIDC Core §3.1.2.6, §6.1, §6.2): request objects aren't supported, and a known client with its registered
    /// redirect URI hears so there, with state and iss, never the static page. No sign-in begins.
    /// </summary>
    [Theory]
    [InlineData("request", "eyJhbGciOiJub25lIn0.eyJzdGF0ZSI6Im90aGVyIn0.", "request_not_supported")]
    [InlineData("request_uri", "https://client.code.test/request.jwt", "request_uri_not_supported")]
    [InlineData("request_uri", "urn:ietf:params:oauth:request_uri:not-one-of-ours", "request_uri_not_supported")]
    public async Task A_request_object_from_a_known_client_is_refused_by_a_redirect_with_iss(string parameter, string value, string error)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), user: null, state: "state-ro", extra: [(parameter, value)]);

        AssertErrorRedirect(authorize, flow.A, error, "state-ro");
        await AssertNothingBegunAsync(flow);
    }

    /// <summary>
    /// Story 4.14: a request object changes nothing for a request with no trusted redirect target: an unknown client or a
    /// redirect URI not registered still gets the static page, as without one, and never a redirect.
    /// </summary>
    [Fact]
    public async Task A_request_object_with_an_unknown_client_or_an_unregistered_redirect_uri_gets_the_static_page()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        (string Name, string Value)[] request = [("request", "eyJhbGciOiJub25lIn0.eyJzdGF0ZSI6Im90aGVyIn0.")];

        var unknown = PublicId.Format(PublicIdType.Application, Guid.CreateVersion7());
        string? today;
        using (var withoutRequest = await CodeFlow.AuthorizeAsync(host, HostA, unknown, Callback, Pkce.New(), user: null, state: "echo-me-not"))
        {
            today = (await StepPage.AssertGenericErrorAsync(withoutRequest, ProtocolDatabase.TestTenantName)).GetProperty("code").GetString();
        }
        using (var response = await CodeFlow.AuthorizeAsync(host, HostA, unknown, Callback, Pkce.New(), user: null, state: "echo-me-not", extra: request))
        {
            await AssertStaticPageAsync(response, "echo-me-not", unknown);
            // The same code an unknown client gets without a request object.
            Assert.Equal(today, (await StepPage.AssertGenericErrorAsync(response, ProtocolDatabase.TestTenantName)).GetProperty("code").GetString());
        }

        var unregistered = OtherCallback + "-unregistered";
        using (var response = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, unregistered, Pkce.New(), user: null, state: "echo-me-not", extra: request))
        {
            await AssertStaticPageAsync(response, "echo-me-not", unregistered);
            Assert.Equal("invalid_request", (await StepPage.AssertGenericErrorAsync(response, ProtocolDatabase.TestTenantName)).GetProperty("code").GetString());
        }

        await AssertNothingBegunAsync(flow);
    }

    [Fact]
    public async Task Prompt_login_with_a_fresh_sign_in_issues_a_code_whose_ID_token_carries_its_auth_time_and_amr()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        // Story 4.2: the request goes to Login, the User authenticates there, and the resumed request counts that
        // authentication as fresh, though it was before the resume, so prompt=login doesn't loop.
        var pkce = Pkce.New();
        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA, state: "state-f1", extra: [("prompt", "login")]);
        Assert.Equal(HttpStatusCode.Found, authorize.StatusCode);
        var query = QueryHelpers.ParseQuery(authorize.Headers.Location!.Query);
        Assert.False(query.ContainsKey("error"));

        using var token = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, query["code"].ToString(), Callback, pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, token.Status);
        await AssertIdTokenAuthAsync(flow, token.Body.RootElement.GetProperty("id_token").GetString()!);
    }

    [Fact]
    public async Task Prompt_login_with_a_Session_older_than_the_request_goes_to_Login_and_reuses_nothing()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA, state: "state-f2", extra: [("prompt", "login")],
            authTime: DateTimeOffset.UtcNow - TimeSpan.FromMinutes(5));

        await AssertLoginWithoutReuseAsync(flow, authorize);
    }

    [Fact]
    public async Task Prompt_login_with_a_Session_half_a_second_before_the_request_goes_to_Login()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        // Earlier than the request's start, possibly in the same second: prompt=login is compared exactly.
        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA, state: "state-f6", extra: [("prompt", "login")],
            authTime: DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(500));

        await AssertLoginWithoutReuseAsync(flow, authorize);
    }

    [Fact]
    public async Task A_max_age_too_large_for_a_long_demands_nothing_and_issues_a_code()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA, state: "state-f7", extra: [("max_age", "99999999999999999999")],
            authTime: DateTimeOffset.UtcNow - TimeSpan.FromDays(30));

        Assert.Equal(HttpStatusCode.Found, authorize.StatusCode);
        var query = QueryHelpers.ParseQuery(authorize.Headers.Location!.Query);
        Assert.False(query.ContainsKey("error"));
        Assert.True(query.ContainsKey("code"), "No code was issued.");
    }

    [Fact]
    public async Task Max_age_longer_than_the_sign_ins_age_issues_a_code_whose_ID_token_carries_that_auth_time()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var authTime = DateTimeOffset.UtcNow - TimeSpan.FromMinutes(5);

        var pkce = Pkce.New();
        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA, state: "state-f3", extra: [("max_age", "600")], authTime: authTime);
        Assert.Equal(HttpStatusCode.Found, authorize.StatusCode);
        var query = QueryHelpers.ParseQuery(authorize.Headers.Location!.Query);
        Assert.False(query.ContainsKey("error"));

        using var token = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, query["code"].ToString(), Callback, pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, token.Status);
        var idToken = token.Body.RootElement.GetProperty("id_token").GetString()!;
        await AssertIdTokenAuthAsync(flow, idToken);
        Assert.Equal(
            authTime.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture),
            new JsonWebToken(idToken).GetClaim("auth_time").Value);
    }

    [Theory]
    [InlineData("60", 300)]
    [InlineData("0", 1)]
    public async Task Max_age_shorter_than_the_Sessions_age_goes_to_Login(string maxAge, int ageSeconds)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA, state: "state-f4", extra: [("max_age", maxAge)],
            authTime: DateTimeOffset.UtcNow - TimeSpan.FromSeconds(ageSeconds));

        await AssertLoginWithoutReuseAsync(flow, authorize);
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("abc")]
    [InlineData("1.5")]
    public async Task A_malformed_max_age_is_an_invalid_request_redirect(string maxAge)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA, state: "state-f5", extra: [("max_age", maxAge)]);

        AssertErrorRedirect(authorize, flow.A, "invalid_request", "state-f5");
        await AssertNothingBegunAsync(flow);
    }

    [Fact]
    public void Prompt_login_and_max_age_demand_the_later_of_their_two_times()
    {
        var started = new DateTimeOffset(2026, 11, 9, 12, 0, 0, TimeSpan.Zero);
        static OpenIddictRequest Request(params (string Name, string Value)[] parameters)
        {
            var request = new OpenIddictRequest();
            foreach (var (name, value) in parameters)
            {
                request.SetParameter(name, value);
            }

            return request;
        }

        var since = typeof(ProtocolContract).Assembly
            .GetType("Gatekeep.Modules.Protocol.Core.AuthorizeEndpoint", throwOnError: true)!
            .GetMethod("AuthenticatedSince")!;
        DateTimeOffset? At(OpenIddictRequest request) => (DateTimeOffset?)since.Invoke(null, [request, started]);

        Assert.Null(At(Request()));
        Assert.Equal(started, At(Request(("prompt", "login"))));
        Assert.Equal(started.AddSeconds(-600), At(Request(("max_age", "600"))));
        Assert.Equal(started, At(Request(("max_age", "0"))));
        Assert.Equal(started, At(Request(("prompt", "login"), ("max_age", "600"))));
        Assert.Equal(started.AddSeconds(-60), At(Request(("prompt", "consent"), ("max_age", "60"))));
        Assert.Equal(DateTimeOffset.UnixEpoch, At(Request(("max_age", long.MaxValue.ToString(System.Globalization.CultureInfo.InvariantCulture)))));
        Assert.Equal(DateTimeOffset.UnixEpoch, At(Request(("max_age", "99999999999999999999"))));
    }

    [Theory]
    [InlineData("token")]
    [InlineData("code id_token")]
    [InlineData("id_token")]
    public async Task Implicit_and_hybrid_response_types_are_unsupported_response_type_redirects(string responseType)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var authorize = await CodeFlow.AuthorizeAsync(
            host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA, state: "state-6", responseType: responseType, nonce: "n");

        AssertErrorRedirect(authorize, flow.A, "unsupported_response_type", "state-6");
        Assert.Empty(authorize.Headers.Location!.Fragment);
        await AssertNothingBegunAsync(flow);
    }

    [Fact]
    public async Task The_password_grant_is_unsupported_grant_type()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var refused = await ClientCredentialsTests.TokenAsync(
            host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, grant: "password", extra: ("username", "someone"));

        Assert.Equal(HttpStatusCode.BadRequest, refused.Status);
        Assert.Equal("unsupported_grant_type", refused.Error);
    }

    [Fact]
    public async Task The_release_credential_step_authenticates_no_one_so_Continue_is_the_Password_step_and_no_code_is_issued()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await flow.Database.ExecuteAsync(TestTenants.DatabaseConnectionSql(flow.A.TenantId));
        await using var host = await ProtocolHost.StartAsync(flow.Database.Hosted, bao, releaseSignIn: true);
        var browser = new HostedBrowser(host, HostA);

        using (var authorize = await browser.GetAsync(CodeFlow.AuthorizeUrl(flow.ClientA.ClientId, Callback, Pkce.New(), state: "state-7")))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(authorize), "A valid request didn't go to Login.");
        }

        var login = await browser.LoginStepAsync();
        using var continued = await browser.PostAsync(
            ProtocolContract.LoginIdentifierPath, new { stepVersion = login.StepVersion, email = TestOnlyCredentialStep.Email(flow.UserA) }, login.Csrf);
        Assert.Equal(HttpStatusCode.OK, continued.StatusCode);
        using var step = await HostedBrowser.StepAsync(continued);
        // Story 4.9: only the Password step can sign anyone in now.
        Assert.Equal("password", step.RootElement.GetProperty("step").GetString());

        Assert.Equal(0L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM user_session"));
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM \"authorization\""));
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM token"));
    }

    [Fact]
    public async Task A_replayed_code_is_invalid_grant_and_revokes_its_family_in_a_committed_revocation()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA);
        using (var first = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier))
        {
            Assert.Equal(HttpStatusCode.OK, first.Status);
        }

        var eventsBefore = await RevocationEventsAsync(flow.Database, flow.A.TenantId);
        Assert.Equal(0L, eventsBefore);

        using var replay = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier);
        Assert.Equal(HttpStatusCode.BadRequest, replay.Status);
        Assert.Equal("invalid_grant", replay.Error);
        Assert.False(replay.Body.RootElement.TryGetProperty("access_token", out _));

        // The access and ID token rows the first exchange issued, and the code's, are revoked with their family.
        Assert.Equal(3L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}' AND status = 'revoked'"));
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}' AND status <> 'revoked'"));
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM \"authorization\" WHERE tenant_id = '{flow.A.TenantId}' AND status = 'revoked'"));
        Assert.Equal(1L, await RevocationEventsAsync(flow.Database, flow.A.TenantId));
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.A.TenantId}' AND type_code = '{Revoked}' AND actor_kind = 'anonymous'"));

        // The Session itself isn't ended: a replay revokes the family only.
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.A.TenantId}' AND ended_at IS NULL"));
    }

    [Fact]
    public async Task Two_exchanges_of_one_code_racing_get_one_token_and_the_family_is_revoked()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA);

        var results = await Task.WhenAll(
            CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier),
            CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier));
        try
        {
            Assert.Single(results, r => r.Status == HttpStatusCode.OK);
            Assert.Single(results, r => r.Status == HttpStatusCode.BadRequest && r.Error == "invalid_grant");
        }
        finally
        {
            foreach (var result in results)
            {
                result.Dispose();
            }
        }

        // Whichever way the loser lost, the code was replayed: the winner's tokens are revoked with their family.
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}' AND status <> 'revoked'"));
        Assert.Equal(3L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}' AND status = 'revoked'"));
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM \"authorization\" WHERE tenant_id = '{flow.A.TenantId}' AND status = 'revoked'"));
    }

    [Fact]
    public async Task A_code_exchange_may_name_openid_and_no_other_scope()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        var refusedPkce = Pkce.New();
        var refusedCode = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, refusedPkce, flow.UserA);
        using (var refused = await CodeFlow.ExchangeAsync(
            host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, refusedCode, Callback, refusedPkce.Verifier, scope: "openid email"))
        {
            Assert.Equal(HttpStatusCode.BadRequest, refused.Status);
            Assert.Equal("invalid_scope", refused.Error);
            Assert.False(refused.Body.RootElement.TryGetProperty("access_token", out _));
        }

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA);
        using var issued = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier, scope: "openid");
        Assert.Equal(HttpStatusCode.OK, issued.Status);
    }

    [Fact]
    public async Task A_Tenant_with_no_Signing_Key_refuses_with_a_server_error_redirect_and_begins_nothing()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        var bare = await flow.Database.AddTenantAsync(HostC);
        var client = await flow.Database.CreateWebClientAsync(bare.TenantId, [Callback]);
        var user = await flow.Database.AddUserAsync(bare.TenantId);
        await using var host = await flow.StartHostAsync();

        using var authorize = await CodeFlow.AuthorizeAsync(host, HostC, client.ClientId, Callback, Pkce.New(), user, state: "state-8");

        AssertErrorRedirect(authorize, bare, "server_error", "state-8");
        await AssertNothingBegunAsync(flow);
    }

    [Fact]
    public async Task A_state_too_large_to_keep_is_an_invalid_request_redirect_and_writes_nothing()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var state = new string('s', 17_000);

        using var authorize = await CodeFlow.AuthorizeAsync(host, HostA, flow.ClientA.ClientId, Callback, Pkce.New(), flow.UserA, state: state);

        AssertErrorRedirect(authorize, flow.A, "invalid_request", state);
        await AssertNothingBegunAsync(flow);
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM token"));
    }

    [Fact]
    public async Task A_store_statement_that_fails_and_is_swallowed_ends_as_server_error_and_commits_nothing()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        var failing = new FailingTokenStore.Switch();
        await using var host = await flow.StartHostAsync(configure: services => FailingTokenStore.Wrap(services, failing));

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA);
        var tokensBefore = await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}'");

        failing.On = true;
        using var refused = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier);

        Assert.Equal(1, failing.Failures);
        Assert.Equal(HttpStatusCode.InternalServerError, refused.Status);
        Assert.Equal("server_error", refused.Error);
        Assert.False(refused.Body.RootElement.TryGetProperty("access_token", out _));
        Assert.False(refused.Body.RootElement.TryGetProperty("id_token", out _));

        // Nothing the exchange wrote was kept: no new token row, and the code is still unredeemed.
        Assert.Equal(tokensBefore, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}'"));
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>(
            $"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}' AND status = 'valid' AND redemption_date IS NULL"));
    }

    [Fact]
    public async Task A_code_redeemed_by_another_client_or_to_another_redirect_uri_is_invalid_grant()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        var other = await flow.Database.CreateWebClientAsync(flow.A.TenantId, [Callback, OtherCallback], "Other web client");
        await using var host = await flow.StartHostAsync();

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA);

        using (var byOther = await CodeFlow.ExchangeAsync(host, HostA, other.ClientId, other.Secret, code, Callback, pkce.Verifier))
        {
            Assert.Equal(HttpStatusCode.BadRequest, byOther.Status);
            Assert.Equal("invalid_grant", byOther.Error);
        }

        using (var toOther = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, OtherCallback, pkce.Verifier))
        {
            Assert.Equal(HttpStatusCode.BadRequest, toOther.Status);
            Assert.Equal("invalid_grant", toOther.Error);
        }

        Assert.Equal(1L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}'"));
    }

    /// <summary>The Story 1.31 cross-Tenant case for the "authorization code" artifact type (FR-8, AD-9).</summary>
    [Fact]
    public async Task Tenant_As_code_presented_at_Tenant_B_is_invalid_grant_and_refused_before_any_lookup()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        var clientB = await flow.Database.CreateWebClientAsync(flow.B.TenantId, [Callback]);
        await using var host = await flow.StartHostAsync();

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA);

        // With B's own client: the code's prefix names A, so B looks nothing up and redeems nothing.
        using (var byB = await CodeFlow.ExchangeAsync(host, HostB, clientB.ClientId, clientB.Secret, code, Callback, pkce.Verifier))
        {
            Assert.Equal(HttpStatusCode.BadRequest, byB.Status);
            Assert.Equal("invalid_grant", byB.Error);
            Assert.False(byB.Body.RootElement.TryGetProperty("access_token", out _));
        }

        // An unauthenticated cross-Tenant mismatch: counted and logged once in B's Log, anonymous, and none in A's.
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.B.TenantId}' AND type_code = '{CrossTenantRejected}' AND actor_kind = 'anonymous' AND target_id IS NULL"));
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.A.TenantId}' AND type_code = '{CrossTenantRejected}'"));
        foreach (var name in new[] { flow.A.TenantId.ToString(), PublicId.Format(PublicIdType.Tenant, flow.A.TenantId), flow.ClientA.ClientId })
        {
            Assert.Equal(0L, await flow.Database.ScalarAsync<long>(
                $"SELECT count(*) FROM audit_event r WHERE tenant_id = '{flow.B.TenantId}' AND strpos(to_jsonb(r)::text, '{name}') > 0"));
        }

        // With A's client too: its credential isn't B's, so B refuses the client before the code.
        using (var byA = await CodeFlow.ExchangeAsync(host, HostB, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier))
        {
            Assert.Equal("invalid_client", byA.Error);
            Assert.False(byA.Body.RootElement.TryGetProperty("access_token", out _));
        }

        Assert.Equal(0L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.B.TenantId}'"));

        // A's code is untouched, and still redeems at A.
        using var atA = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, atA.Status);
    }

    [Theory]
    [InlineData("garbage")]
    [InlineData("ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData(".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task A_code_with_no_or_another_Tenant_prefix_is_invalid_grant(string code)
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var refused = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, Pkce.New().Verifier);

        Assert.Equal(HttpStatusCode.BadRequest, refused.Status);
        Assert.Equal("invalid_grant", refused.Error);
    }

    [Fact]
    public async Task A_code_redeemed_after_its_60_seconds_is_invalid_grant()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        var time = new ShiftedTimeProvider();
        await using var host = await flow.StartHostAsync(time);

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA);
        time.Advance(SecurityLimits.AuthorizationCodeLifetime + TimeSpan.FromSeconds(1));

        using var refused = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier);
        Assert.Equal(HttpStatusCode.BadRequest, refused.Status);
        Assert.Equal("invalid_grant", refused.Error);
        Assert.Equal(TimeSpan.FromSeconds(60), SecurityLimits.AuthorizationCodeLifetime);
    }

    [Fact]
    public async Task A_recorded_revocation_is_committed_when_the_request_never_reaches_its_end()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        var pkce = Pkce.New();
        var code = await CodeFlow.CodeAsync(host, HostA, flow.ClientA.ClientId, Callback, pkce, flow.UserA);
        using (var first = await CodeFlow.ExchangeAsync(host, HostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Callback, pkce.Verifier))
        {
            Assert.Equal(HttpStatusCode.OK, first.Status);
        }

        var authorizationId = await flow.Database.ScalarAsync<Guid>($"SELECT id FROM \"authorization\" WHERE tenant_id = '{flow.A.TenantId}'");

        // The request's own transaction, as Protocol opens it, with the real token store on it: the store
        // records the family's revocation and runs it, then the request fails before its end.
        await using var source = NpgsqlDataSource.Create(flow.Database.Hosted);
        await using (var scope = host.Services.CreateAsyncScope())
        {
            var transactionType = typeof(ProtocolContract).Assembly.GetType("Gatekeep.Modules.Protocol.Core.TokenRequestTransaction", throwOnError: true)!;
            var transaction = scope.ServiceProvider.GetRequiredService(transactionType);
            await (Task)transactionType.GetMethod("BeginAsync")!.Invoke(transaction, [source, flow.A.TenantId, Cancellation])!;

            var store = (StoreRequest)transactionType.GetProperty("Store")!.GetValue(transaction)!;
            var tokens = SessionsContract.CreateTokenStore(store, SessionsContract.CreateSessions(AuditContract.CreateAppender(), TimeProvider.System));
            Assert.Equal(3L, await tokens.RevokeByAuthorizationIdAsync(authorizationId.ToString(), Cancellation));

            // Nothing committed it yet, and the request then throws.
            Assert.Equal(0L, await RevocationEventsAsync(flow.Database, flow.A.TenantId));
            await Assert.ThrowsAsync<NotSupportedException>(async () => await tokens.PruneAsync(DateTimeOffset.UtcNow, Cancellation));
        }

        Assert.Equal(1L, await RevocationEventsAsync(flow.Database, flow.A.TenantId));
        Assert.Equal(3L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM token WHERE tenant_id = '{flow.A.TenantId}' AND status = 'revoked'"));
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>($"SELECT count(*) FROM \"authorization\" WHERE tenant_id = '{flow.A.TenantId}' AND status = 'revoked'"));
    }

    [Fact]
    public async Task Discovery_advertises_the_code_flow_with_S256_and_iss_and_the_three_grants_only()
    {
        var flow = await CodeFlowSetup.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();

        using var document = await CodeFlow.GetJsonAsync(host, HostA, ProtocolContract.ConfigurationPath);
        var root = document.RootElement;

        Assert.Equal($"{flow.A.Issuer}connect/authorize", root.GetProperty("authorization_endpoint").GetString());
        Assert.Equal(["authorization_code", "client_credentials", "refresh_token"], Strings(root.GetProperty("grant_types_supported")).Order(StringComparer.Ordinal));
        Assert.Equal(["code"], Strings(root.GetProperty("response_types_supported")));
        Assert.Equal(["S256"], Strings(root.GetProperty("code_challenge_methods_supported")));
        Assert.Equal(["form_post", "query"], Strings(root.GetProperty("response_modes_supported")).Order(StringComparer.Ordinal));
        Assert.True(root.GetProperty("authorization_response_iss_parameter_supported").GetBoolean());
    }

    [Fact]
    public async Task The_test_credential_step_lives_only_in_the_tests_and_the_release_default_offers_none()
    {
        Assert.Equal(typeof(AuthorizationCodeTests).Assembly, typeof(TestOnlyCredentialStep).Assembly);
        var release = Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.NoCredentialStep;
        Assert.Equal(typeof(Gatekeep.Modules.Authentication.Contracts.ICredentialStep).Assembly, release.GetType().Assembly);
        Assert.Null(await release.AfterIdentifierAsync(null!, null!, Cancellation));
    }

    private static void AssertErrorRedirect(HttpResponseMessage response, ResolvedTenant tenant, string error, string state)
    {
        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        var location = response.Headers.Location!;
        Assert.Equal(Callback, location.GetLeftPart(UriPartial.Path));
        var query = QueryHelpers.ParseQuery(location.Query);
        Assert.Equal(error, query["error"].ToString());
        Assert.Equal(tenant.Issuer, query["iss"].ToString());
        Assert.Equal(state, query["state"].ToString());
        Assert.False(query.ContainsKey("code"));
    }

    /// <summary>
    /// Hosted Login's Generic error step (Story 4.1): its JSON names the Tenant, an OpenIddict error code and
    /// the trace ID, and the page echoes nothing of the request.
    /// </summary>
    private static async Task AssertStaticPageAsync(HttpResponseMessage response, params string[] notEchoed)
    {
        var data = await StepPage.AssertGenericErrorAsync(response, ProtocolDatabase.TestTenantName);
        Assert.Contains(data.GetProperty("code").GetString(), new[] { "invalid_request", "invalid_client" });

        var body = await response.Content.ReadAsStringAsync(Cancellation);
        foreach (var value in notEchoed.Where(v => v.Length > 0))
        {
            Assert.DoesNotContain(value, body, StringComparison.Ordinal);
        }

        Assert.DoesNotContain("client.code.test", body, StringComparison.Ordinal);
    }

    /// <summary>The ID token's <c>auth_time</c> is the Session's, to the second, and its <c>amr</c> the result's (Story 2.11).</summary>
    private static async Task AssertIdTokenAuthAsync(CodeFlowSetup flow, string idToken)
    {
        var id = new JsonWebToken(idToken);
        var authTime = await flow.Database.ScalarAsync<DateTime>($"SELECT auth_time FROM user_session WHERE tenant_id = '{flow.A.TenantId}' AND user_id = '{flow.UserA}'");
        Assert.Equal(
            new DateTimeOffset(authTime, TimeSpan.Zero).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture),
            id.GetClaim("auth_time").Value);
        Assert.Equal(
            Gatekeep.Tests.Isolation.Sessions.TestOnlyAuthenticator.Method,
            await flow.Database.ScalarAsync<string>($"SELECT array_to_string(amr, ' ') FROM user_session WHERE tenant_id = '{flow.A.TenantId}' AND user_id = '{flow.UserA}'"));
        Assert.Contains($"\"amr\":[\"{Gatekeep.Tests.Isolation.Sessions.TestOnlyAuthenticator.Method}\"]", Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(idToken.Split('.')[1])), StringComparison.Ordinal);
    }

    /// <summary>
    /// Story 4.2: a request whose Session isn't fresh enough goes to Login with a new transaction, and the Session is
    /// neither reused nor touched: the only Token Family is the earlier sign-in's.
    /// </summary>
    private static async Task AssertLoginWithoutReuseAsync(CodeFlowSetup flow, HttpResponseMessage authorize)
    {
        Assert.True(HostedBrowser.IsLoginRedirect(authorize), $"The request answered {(int)authorize.StatusCode} {authorize.Headers.Location}, not the redirect to Login.");
        Assert.Contains(SetCookie.Of(authorize), c => SetCookie.Name(c) == ProtocolContract.TransactionCookie);
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM user_session"));
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM \"authorization\""));
        Assert.Equal(1L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM signin_transaction WHERE completed_at IS NULL AND cardinality(completed_steps) = 0"));
    }

    private static async Task AssertNothingBegunAsync(CodeFlowSetup flow)
    {
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM signin_transaction"));
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM user_session"));
        Assert.Equal(0L, await flow.Database.ScalarAsync<long>("SELECT count(*) FROM \"authorization\""));
    }

    private static Task<long> RevocationEventsAsync(ProtocolDatabase database, Guid tenantId) =>
        database.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenantId}' AND type_code = '{Revoked}'");

    private static List<string?> Strings(System.Text.Json.JsonElement array) => [.. array.EnumerateArray().Select(e => e.GetString())];
}

/// <summary>Two provisioned Tenants, a web client and a User in Tenant A, for a code flow test.</summary>
internal sealed record CodeFlowSetup(
    ProtocolDatabase Database,
    ResolvedTenant A,
    ResolvedTenant B,
    (Guid ApplicationId, string ClientId, string Secret) ClientA,
    Guid UserA,
    OpenBaoFixture Bao)
{
    public const string Callback = "https://client.code.test/callback";

    public const string OtherCallback = "https://client.code.test/other-callback";

    /// <summary>Tenants A and B, labelled <paramref name="labelA"/> and <paramref name="labelB"/>.</summary>
    public static async Task<CodeFlowSetup> CreateAsync(
        PostgresFixture postgres, OpenBaoFixture bao, string hostA, string hostB, string labelA = "dev", string labelB = "dev")
    {
        var database = await ProtocolDatabase.CreateAsync(postgres);
        var a = await database.AddTenantAsync(hostA, label: labelA);
        var b = await database.AddTenantAsync(hostB, label: labelB);
        Assert.True(await database.ProvisionAsync(bao, a.TenantId));
        Assert.True(await database.ProvisionAsync(bao, b.TenantId));
        var client = await database.CreateWebClientAsync(a.TenantId, [Callback, OtherCallback]);
        var user = await database.AddUserAsync(a.TenantId);
        return new CodeFlowSetup(database, a, b, client, user, bao);
    }

    /// <summary>The Hosted pipeline with the test-only credential step plugged into Authentication's port (Story 4.2).</summary>
    public Task<ProtocolHost> StartHostAsync(
        TimeProvider? time = null,
        Action<Microsoft.Extensions.Logging.ILoggingBuilder>? logging = null,
        Action<IServiceCollection>? configure = null,
        string? conformanceTenant = null) =>
        ProtocolHost.StartAsync(
            Database.Hosted,
            Bao,
            time: time,
            logging: logging,
            configure: configure,
            conformanceTenant: conformanceTenant);
}

/// <summary>A PKCE pair: a 256-bit verifier, and its S256 challenge.</summary>
internal sealed record Pkce(string Verifier, string Challenge, string Method)
{
    public static Pkce New()
    {
        var verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        return new Pkce(verifier, Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))), "S256");
    }
}

/// <summary>The code flow's requests, as a relying party sends them, and what the tests read back.</summary>
internal static class CodeFlow
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>
    /// The authorization request on <paramref name="tenantHost"/>, as a browser makes it (Story 4.2). A null
    /// <paramref name="pkce"/> sends no challenge. A null <paramref name="user"/> signs no one in: the endpoint's first
    /// response is returned, the redirect to Login for a valid request. With a User, a fresh browser signs them in through
    /// Hosted Login and the test-only credential step, and the response of the resumed request is returned. With
    /// <paramref name="authTime"/> too, the browser first signs the User in for the same request without <c>prompt</c> or
    /// <c>max_age</c>, authenticated at that time, then makes the request itself presenting that Session: a Session fresh
    /// enough is reused and its code returned; otherwise the request goes to Login, and that redirect is returned.
    /// </summary>
    public static async Task<HttpResponseMessage> AuthorizeAsync(
        ProtocolHost host,
        string tenantHost,
        string clientId,
        string? redirectUri,
        Pkce? pkce,
        Guid? user,
        string state = "state",
        string? nonce = null,
        string? scope = "openid",
        string responseType = "code",
        (string Name, string Value)[]? extra = null,
        DateTimeOffset? authTime = null)
    {
        var url = AuthorizeUrl(clientId, redirectUri, pkce, state, nonce, scope, responseType, extra);
        var browser = new HostedBrowser(host, tenantHost);
        if (user is not { } id)
        {
            return await browser.GetAsync(url);
        }

        if (authTime is not { } at)
        {
            return await browser.SignInAsync(url, id);
        }

        var plain = AuthorizeUrl(
            clientId, redirectUri, pkce, state, nonce, scope, responseType, [.. (extra ?? []).Where(p => p.Name is not ("prompt" or "max_age"))]);
        using (var earlier = await browser.SignInAsync(plain, id, at))
        {
            Assert.Equal(HttpStatusCode.Found, earlier.StatusCode);
            Assert.True(earlier.Headers.Location?.Query.Contains("code=", StringComparison.Ordinal), "The earlier sign-in issued no code.");
        }

        return await browser.GetAsync(url);
    }

    /// <summary>The authorization endpoint's path and query for a request with these parameters.</summary>
    public static string AuthorizeUrl(
        string clientId,
        string? redirectUri,
        Pkce? pkce,
        string state = "state",
        string? nonce = null,
        string? scope = "openid",
        string responseType = "code",
        (string Name, string Value)[]? extra = null)
    {
        var query = new List<KeyValuePair<string, string?>>
        {
            new("client_id", clientId),
            new("response_type", responseType),
            new("state", state),
        };

        if (redirectUri is not null)
        {
            query.Add(new("redirect_uri", redirectUri));
        }

        if (scope is not null)
        {
            query.Add(new("scope", scope));
        }

        if (nonce is not null)
        {
            query.Add(new("nonce", nonce));
        }

        if (pkce is not null)
        {
            query.Add(new("code_challenge", pkce.Challenge));
            query.Add(new("code_challenge_method", pkce.Method));
        }

        foreach (var (name, value) in extra ?? [])
        {
            query.Add(new(name, value));
        }

        return $"{ProtocolContract.AuthorizePath}{QueryString.Create(query)}";
    }

    /// <summary>A code, from a successful authorization request.</summary>
    public static async Task<string> CodeAsync(
        ProtocolHost host, string tenantHost, string clientId, string redirectUri, Pkce? pkce, Guid user, string scope = "openid")
    {
        using var response = await AuthorizeAsync(host, tenantHost, clientId, redirectUri, pkce, user, scope: scope);
        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        var query = QueryHelpers.ParseQuery(response.Headers.Location!.Query);
        Assert.False(query.TryGetValue("error", out var error), $"The authorization request failed: {error}.");
        return query["code"].ToString();
    }

    /// <summary>Redeems <paramref name="code"/> at the token endpoint, authenticating the client by Basic.</summary>
    public static async Task<TokenResponse> ExchangeAsync(
        ProtocolHost host, string tenantHost, string clientId, string secret, string code, string redirectUri, string verifier, string? scope = null)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = verifier,
        };
        if (scope is not null)
        {
            form["scope"] = scope;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri($"http://{tenantHost}{ProtocolContract.TokenPath}"))
        {
            Content = new FormUrlEncodedContent(form),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(clientId)}:{Uri.EscapeDataString(secret)}")));

        var response = await host.Http.SendAsync(request, Cancellation);
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        return new TokenResponse(response, System.Text.Json.JsonDocument.Parse(body));
    }

    /// <summary>
    /// Refreshes with <paramref name="refreshToken"/> at the token endpoint (Story 2.10), authenticating the
    /// client by Basic, from <paramref name="source"/> when one is named.
    /// </summary>
    public static async Task<TokenResponse> RefreshAsync(
        ProtocolHost host, string tenantHost, string clientId, string secret, string refreshToken, string? scope = null, string? source = null)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
        };
        if (scope is not null)
        {
            form["scope"] = scope;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri($"http://{tenantHost}{ProtocolContract.TokenPath}"))
        {
            Content = new FormUrlEncodedContent(form),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(clientId)}:{Uri.EscapeDataString(secret)}")));
        if (source is not null)
        {
            request.Headers.TryAddWithoutValidation(ProtocolHost.SourceHeader, source);
        }

        var response = await host.Http.SendAsync(request, Cancellation);
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        return new TokenResponse(response, System.Text.Json.JsonDocument.Parse(body));
    }

    /// <summary>
    /// Whether the token verifies; with no <paramref name="audience"/> it must carry no <c>aud</c> (a User token always
    /// carries one from Story 4.9: its API, the default audience or the Tenant's userinfo endpoint).
    /// </summary>
    public static async Task<bool> VerifiesAsync(string token, JsonWebKeySet jwks, string issuer, string? audience, string? type)
    {
        if (audience is null && new JsonWebToken(token).Audiences.Any())
        {
            return false;
        }

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            IssuerSigningKeys = jwks.GetSigningKeys(),
            ValidIssuer = issuer,
            ValidateAudience = audience is not null,
            ValidAudience = audience,
            ValidateLifetime = true,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidTypes = type is null ? null : [type],
        });
        return result.IsValid;
    }

    public static async Task<JsonWebKeySet> JwksAsync(ProtocolHost host, string tenantHost)
    {
        using var document = await GetJsonAsync(host, tenantHost, ProtocolContract.JsonWebKeySetPath);
        return new JsonWebKeySet(document.RootElement.GetRawText());
    }

    public static async Task<System.Text.Json.JsonDocument> GetJsonAsync(ProtocolHost host, string tenantHost, string path)
    {
        using var response = await host.Http.GetAsync(new Uri($"http://{tenantHost}{path}"), Cancellation);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
    }

    public static async Task<string> CurrentKidAsync(ProtocolDatabase database, Guid tenantId) =>
        await database.ScalarAsync<string>(
            $"SELECT transit_name || '.v' || transit_version FROM signing_key WHERE tenant_id = '{tenantId}' AND purpose = 'signing' AND state = 'current'");

    /// <summary>How many of <paramref name="table"/>'s rows hold <paramref name="value"/> anywhere, searched by parameter.</summary>
    public static async Task<long> RowsHoldingAsync(ProtocolDatabase database, string table, string value)
    {
        await using var connection = new NpgsqlConnection(database.Superuser);
        await connection.OpenAsync(Cancellation);
        await using var command = new NpgsqlCommand($"SELECT count(*) FROM \"{table}\" r WHERE strpos(to_jsonb(r)::text, @value) > 0", connection);
        command.Parameters.AddWithValue("value", value);
        return (long)(await command.ExecuteScalarAsync(Cancellation))!;
    }
}

/// <summary>
/// Protocol's token store, wrapped (Story 2.9): while its switch is on, once the ID token's row is
/// written, the last store write of a code exchange, it runs one statement that fails in the request's
/// own transaction and swallows the failure, as OpenIddict swallows some store failures, after marking
/// the request failed through its <see cref="StoreRequest"/>, as the real store does.
/// </summary>
public class FailingTokenStore : DispatchProxy
{
    private IOpenIddictTokenStore<SessionsToken> _inner = null!;
    private StoreRequest _request = null!;
    private Switch _switch = null!;

    /// <summary>Replaces Protocol's token store registration with this wrapper around it.</summary>
    internal static void Wrap(IServiceCollection services, Switch failing)
    {
        var registered = services.Last(d => d.ServiceType == typeof(IOpenIddictTokenStore<SessionsToken>));
        var transactionType = typeof(ProtocolContract).Assembly.GetType("Gatekeep.Modules.Protocol.Core.TokenRequestTransaction", throwOnError: true)!;
        services.Remove(registered);
        services.AddScoped(provider =>
        {
            var proxy = Create<IOpenIddictTokenStore<SessionsToken>, FailingTokenStore>();
            var wrapper = (FailingTokenStore)(object)proxy;
            wrapper._inner = (IOpenIddictTokenStore<SessionsToken>)registered.ImplementationFactory!(provider);
            wrapper._request = (StoreRequest)transactionType.GetProperty("Store")!.GetValue(provider.GetRequiredService(transactionType))!;
            wrapper._switch = failing;
            return proxy;
        });
    }

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        var result = targetMethod!.Invoke(_inner, args);
        if (targetMethod.Name == nameof(IOpenIddictTokenStore<SessionsToken>.CreateAsync) && _switch.On && result is ValueTask created)
        {
            return new ValueTask(FailAfterAsync(created, (SessionsToken)args![0]!));
        }

        return result;
    }

    private async Task FailAfterAsync(ValueTask created, SessionsToken token)
    {
        await created;
        if (await _inner.GetTypeAsync(token, CancellationToken.None) != OpenIddict.Abstractions.OpenIddictConstants.TokenTypeIdentifiers.IdentityToken)
        {
            return;
        }

        try
        {
            await using var command = _request.Context().CreateCommand();
            command.CommandText = "SELECT 1 / 0";
            await command.ExecuteScalarAsync(CancellationToken.None);
        }
        catch (PostgresException)
        {
            _request.MarkFailed();
            Interlocked.Increment(ref _switch.FailureCount);
        }
    }

    /// <summary>Turns the failure on, and counts the failures made.</summary>
    internal sealed class Switch
    {
        public int FailureCount;

        public volatile bool On;

        public int Failures => Volatile.Read(ref FailureCount);
    }
}
