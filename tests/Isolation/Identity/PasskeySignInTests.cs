using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.3 (FR-21, NFR-20, AD-24): Passkey sign-in at Hosted Login's Login step, at the HTTP level, through the real Hosted
/// Login surface, PostgreSQL as <c>gk_hosted</c>, OpenBao and the Fido2 adapter, with a software authenticator. Options are
/// alike for every caller and list no credential; a verified assertion starts a Session with amr <c>pop user mfa</c> and
/// answers the redirect with no further step; every refusal answers Login with <c>passkey_failed</c>, identical for an
/// unknown credential and a known one, audited only after the credential's own signature, and counted afterwards, a failure
/// past a limit answering 429 while a valid assertion is never counted or refused. The challenge is consumed whatever the
/// result. No assertion prints a credential, challenge or token.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class PasskeySignInTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.passkey-signin.test";
    private const string HostB = "beta.passkey-signin.test";
    private const string Email = "passkey.signin@example.com";
    private const string SucceededEvent = "authentication.passkey_signin.succeeded";
    private const string FailedEvent = "authentication.passkey_signin.failed";

    [Fact]
    public async Task A_valid_assertion_signs_in_with_amr_pop_user_mfa_and_answers_the_redirect_with_no_further_step()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await OptionsAsync(flow, host);

        using var signedIn = await SignInAsync(browser, options, authenticator.Assert(Options(options), browser.Http.Origin));
        options.Dispose();

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(signedIn));
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));

        // The Session: amr pop user mfa, under the database Connection.
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM user_session s JOIN connection c ON c.tenant_id = s.tenant_id AND c.id = s.connection_id "
            + $"WHERE s.tenant_id = '{flow.TenantA}' AND s.user_id = '{user}' AND s.ended_at IS NULL AND c.kind = 'database' "
            + "AND s.amr = ARRAY['pop','user','mfa']::text[]"));

        // Straight from Login to authenticated, its challenge gone.
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND completed_steps = ARRAY['authenticated']::text[] "
            + "AND authenticated_session_id IS NOT NULL AND passkey_challenge_sha256 IS NULL AND passkey_challenge_expires_at IS NULL"));

        // The counter advanced and the last use set, with nothing else changed.
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND sign_count = 1 "
            + "AND last_used_at IS NOT NULL AND NOT backed_up"));

        // The event names the User as Actor and target, with no detail; no failure was written.
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{SucceededEvent}' AND actor_kind = 'user' AND actor_id = '{user}' "
            + $"AND target_kind = 'user' AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));
        Assert.Equal(0L, await EventsAsync(flow, FailedEvent));

        // The redirect resumes the authorization request with a code, whose ID token carries the Session's amr and auth_time.
        using var resumed = await browser.FollowAsync(SignUpFlow.Data(signedIn).GetProperty("location").GetString()!);
        Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
        Assert.StartsWith(CodeFlowSetup.Callback, resumed.Headers.Location!.OriginalString, StringComparison.Ordinal);
        var code = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(resumed.Headers.Location!.Query)["code"].ToString();
        using var token = await CodeFlow.ExchangeAsync(
            host, HostA, flow.Flow.ClientA.ClientId, flow.Flow.ClientA.Secret, code, CodeFlowSetup.Callback, browser.Pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, token.Status);
        var idToken = token.Body.RootElement.GetProperty("id_token").GetString()!;
        var payload = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(idToken.Split('.')[1]));
        Assert.Contains("\"amr\":[\"pop\",\"user\",\"mfa\"]", payload, StringComparison.Ordinal);
        var authTime = await flow.Database.ScalarAsync<DateTime>(
            $"SELECT auth_time FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");
        Assert.Equal(
            new DateTimeOffset(authTime, TimeSpan.Zero).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(idToken).GetClaim("auth_time").Value);
    }

    [Fact]
    public async Task The_options_name_the_Tenants_RP_list_no_credential_require_user_verification_and_store_only_the_challenges_hash()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (_, first) = await OptionsAsync(flow, host);
        var (_, second) = await OptionsAsync(flow, host, source: "198.51.100.30");
        using var __ = first;
        using var ___ = second;

        Assert.Equal(StepNames.Login, SignUpFlow.Name(first));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(first).GetProperty("error").ValueKind);
        var data = Options(first);
        Assert.Equal(HostA, data.GetProperty("rpId").GetString());
        Assert.Equal("required", data.GetProperty("userVerification").GetString());
        Assert.Equal(300_000, data.GetProperty("timeout").GetInt64());
        Assert.Empty(data.GetProperty("allowCredentials").EnumerateArray());

        // Alike for every caller, but for the challenge.
        Assert.Equal(
            data.EnumerateObject().Select(p => p.Name),
            Options(second).EnumerateObject().Select(p => p.Name));
        Assert.Equal(
            data.GetProperty("rpId").GetString() + data.GetProperty("userVerification").GetString(),
            Options(second).GetProperty("rpId").GetString() + Options(second).GetProperty("userVerification").GetString());

        // Only the challenge's SHA-256 is stored, for 5 minutes.
        var challenge = Base64Url.DecodeFromChars(data.GetProperty("challenge").GetString()!);
        Assert.Equal(32, challenge.Length);
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND passkey_challenge_sha256 = sha256('\\x{Convert.ToHexStringLower(challenge)}'::bytea) "
            + "AND passkey_challenge_expires_at BETWEEN now() + interval '4 minutes' AND now() + interval '5 minutes 5 seconds'"));
        Assert.Equal(0L, await flow.CountAsync(
            $"SELECT count(*) FROM signin_transaction WHERE passkey_challenge_sha256 = '\\x{Convert.ToHexStringLower(challenge)}'"));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM tenant_attempt WHERE policy LIKE 'signin.passkey.%'"));
    }

    /// <summary>
    /// NFR-20: an unknown credential, a known one with a bad signature and a known one whose counter regressed get the same
    /// answer, byte for byte but for the transaction's own CSRF token and life; only the last, after the credential's own
    /// signature, is audited.
    /// </summary>
    [Fact]
    public async Task An_unknown_credential_and_a_known_one_that_failed_get_the_identical_answer()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        using var stranger = new SoftwareAuthenticator { UserHandle = authenticator.UserHandle };
        await flow.Database.ExecuteAsync($"UPDATE webauthn_credential SET sign_count = 5 WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");
        await using var host = await flow.StartHostAsync();

        var answers = new List<(HttpStatusCode Status, string Step)>();
        foreach (var (signer, tweaks, source) in new (SoftwareAuthenticator, AssertionTweaks, string)[]
        {
            (stranger, new AssertionTweaks(), "198.51.100.41"),
            (authenticator, new AssertionTweaks { OtherKey = true, SignCount = 9 }, "198.51.100.42"),
            (authenticator, new AssertionTweaks { SignCount = 3 }, "198.51.100.43"),
        })
        {
            var (browser, options) = await OptionsAsync(flow, host, source);
            using (options)
            using (var response = await PostSignInAsync(browser, options, signer.Assert(Options(options), browser.Http.Origin, tweaks)))
            {
                using var step = await HostedBrowser.StepAsync(response);
                AssertFailed(step);
                var root = step.RootElement;
                answers.Add((response.StatusCode, root.GetProperty("step").GetString() + root.GetProperty("stepVersion").GetInt32() + root.GetProperty("data").GetRawText()));
            }
        }

        Assert.All(answers, a => Assert.Equal(answers[0], a));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = '{FailedEvent}' AND actor_kind = 'anonymous' "
            + $"AND target_kind = 'user' AND target_id = '{user}'"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND sign_count = 5 AND last_used_at IS NULL"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await EventsAsync(flow, SucceededEvent));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM signin_transaction WHERE passkey_challenge_sha256 IS NOT NULL"));
    }

    /// <summary>Each refusal before the credential's own signature answers Login with <c>passkey_failed</c> and writes nothing but the challenge's consumption.</summary>
    [Theory]
    [InlineData("signature")]
    [InlineData("origin")]
    [InlineData("rp")]
    [InlineData("challenge")]
    [InlineData("type")]
    [InlineData("unverified")]
    [InlineData("handle")]
    [InlineData("no-handle")]
    [InlineData("malformed")]
    [InlineData("long-id")]
    public async Task A_refused_assertion_answers_passkey_failed_and_writes_nothing_but_the_challenges_consumption(string refusal)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        using var longId = new SoftwareAuthenticator(new byte[1024]) { UserHandle = authenticator.UserHandle };
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await OptionsAsync(flow, host);
        using var __ = options;
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");
        var origin = browser.Http.Origin;

        var body = refusal switch
        {
            "signature" => authenticator.Assert(Options(options), origin, new AssertionTweaks { OtherKey = true }),
            "origin" => authenticator.Assert(Options(options), origin, new AssertionTweaks { Origin = "https://evil.example" }),
            "rp" => authenticator.Assert(Options(options), origin, new AssertionTweaks { RpId = "evil.example" }),
            "challenge" => authenticator.Assert(Options(options), origin, new AssertionTweaks { Challenge = Base64Url.EncodeToString(new byte[32]) }),
            "type" => authenticator.Assert(Options(options), origin, new AssertionTweaks { Type = "webauthn.create" }),
            "unverified" => authenticator.Assert(Options(options), origin, new AssertionTweaks { UserVerified = false }),
            "handle" => authenticator.Assert(Options(options), origin, new AssertionTweaks { UserHandle = new byte[16] }),
            "no-handle" => authenticator.Assert(Options(options), origin, new AssertionTweaks { OmitUserHandle = true }),
            "long-id" => longId.Assert(Options(options), origin),
            _ => """{"id":"AA","rawId":"AA","type":"public-key","response":{"clientDataJSON":"","authenticatorData":"","signature":""}}""",
        };
        using var refused = await SignInAsync(browser, options, body);

        AssertFailed(refused);
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND sign_count = 0 AND last_used_at IS NULL"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM signin_transaction WHERE passkey_challenge_sha256 IS NOT NULL OR cardinality(completed_steps) <> 0"));

        // Still at Login, with the challenge consumed: a good assertion over it now is refused too.
        using var replay = await SignInAsync(browser, refused, authenticator.Assert(Options(options), origin));
        AssertFailed(replay);
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}'"));
    }

    [Fact]
    public async Task A_regressed_counter_is_refused_with_the_failed_event_and_leaves_the_counter_as_it_was()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        await flow.Database.ExecuteAsync($"UPDATE webauthn_credential SET sign_count = 7 WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await OptionsAsync(flow, host);
        using var __ = options;

        using var refused = await SignInAsync(browser, options, authenticator.Assert(Options(options), browser.Http.Origin, new AssertionTweaks { SignCount = 7 }));

        AssertFailed(refused);
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{FailedEvent}' AND actor_kind = 'anonymous' "
            + $"AND target_kind = 'user' AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND sign_count = 7 AND last_used_at IS NULL"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}'"));
    }

    [Fact]
    public async Task An_expired_or_missing_challenge_is_refused_and_left_cleared()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (_, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        await using var host = await flow.StartHostAsync();

        // Expired.
        var (browser, options) = await OptionsAsync(flow, host);
        using (options)
        {
            await flow.Database.ExecuteAsync(
                $"UPDATE signin_transaction SET passkey_challenge_expires_at = now() - interval '1 second' WHERE tenant_id = '{flow.TenantA}' AND passkey_challenge_sha256 IS NOT NULL");
            using var expired = await SignInAsync(browser, options, authenticator.Assert(Options(options), browser.Http.Origin));
            AssertFailed(expired);
        }

        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM signin_transaction WHERE passkey_challenge_sha256 IS NOT NULL OR passkey_challenge_expires_at IS NOT NULL"));

        // Missing: no options asked for, so nothing to answer.
        var other = await flow.BeginAsync(host, HostA, source: "198.51.100.50");
        var login = await other.Http.LoginStepAsync();
        var body = authenticator.Assert(HostA, Base64Url.EncodeToString(new byte[32]), other.Http.Origin);
        using var parsed = JsonDocument.Parse(body);
        using var missing = await other.PostAsync(
            ProtocolContract.PasskeySignInPath, new { stepVersion = login.StepVersion, credential = parsed.RootElement.Clone() }, login.Csrf);
        AssertFailed(missing);

        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await EventsAsync(flow, FailedEvent));
    }

    [Fact]
    public async Task A_blocked_User_gets_Blocked_account_and_no_Session()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await OptionsAsync(flow, host);
        using var __ = options;

        using var blocked = await SignInAsync(browser, options, authenticator.Assert(Options(options), browser.Http.Origin));

        Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await EventsAsync(flow, SucceededEvent));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM signin_transaction WHERE passkey_challenge_sha256 IS NOT NULL OR cardinality(completed_steps) <> 0"));
    }

    [Fact]
    public async Task A_deleted_Users_Passkey_is_refused_like_an_unknown_one()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await OptionsAsync(flow, host);
        using var __ = options;
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        using var refused = await SignInAsync(browser, options, authenticator.Assert(Options(options), browser.Http.Origin));

        AssertFailed(refused);
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND sign_count = 0 AND last_used_at IS NULL"));
    }

    /// <summary>
    /// Failures are counted per source: past its limit a failure answers 429, while the options stay unlimited and a valid
    /// assertion from that source still signs in, uncounted.
    /// </summary>
    [Fact]
    public async Task Past_the_source_limit_a_failure_answers_429_and_a_valid_assertion_still_signs_in()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        using var stranger = new SoftwareAuthenticator { UserHandle = authenticator.UserHandle };
        await using var host = await StartHostAsync(flow, new PasskeySignInLimits(
            new(PasskeySignInLimits.TenantPolicy.Code, 10_000, TimeSpan.FromMinutes(15)),
            new(PasskeySignInLimits.SourcePolicy.Code, 2, TimeSpan.FromMinutes(15))));
        const string Source = "198.51.100.60";

        for (var attempt = 1; attempt <= 3; attempt++)
        {
            var (browser, options) = await OptionsAsync(flow, host, Source);
            using (options)
            using (var response = await PostSignInAsync(browser, options, stranger.Assert(Options(options), browser.Http.Origin)))
            {
                if (attempt < 3)
                {
                    Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                    using var step = await HostedBrowser.StepAsync(response);
                    AssertFailed(step);
                }
                else
                {
                    await AssertLimitedAsync(response);
                }
            }
        }

        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM signin_transaction WHERE passkey_challenge_sha256 IS NOT NULL"));

        // The same source, past its limit: the options still answer, and a valid assertion signs in, uncounted.
        var counted = await CountersAsync(flow);
        var (signer, valid) = await OptionsAsync(flow, host, Source);
        using var ___ = valid;
        using var signedIn = await SignInAsync(signer, valid, authenticator.Assert(Options(valid), signer.Http.Origin));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(signedIn));
        Assert.Equal(1L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'"));
        Assert.Equal(counted, await CountersAsync(flow));

        Assert.Equal(30, PasskeySignInLimits.Default.Source.Limit);
        Assert.Equal(1200, PasskeySignInLimits.Default.Tenant.Limit);
        Assert.Equal(TimeSpan.FromMinutes(15), PasskeySignInLimits.Default.Source.Window);
        Assert.Equal(TimeSpan.FromMinutes(15), PasskeySignInLimits.Default.Tenant.Window);
    }

    [Fact]
    public async Task Past_the_Tenant_limit_a_failure_from_any_source_answers_429_and_a_valid_assertion_still_signs_in()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        using var stranger = new SoftwareAuthenticator { UserHandle = new byte[16] };
        await using var host = await StartHostAsync(flow, new PasskeySignInLimits(
            new(PasskeySignInLimits.TenantPolicy.Code, 2, TimeSpan.FromMinutes(15)),
            new(PasskeySignInLimits.SourcePolicy.Code, 10_000, TimeSpan.FromMinutes(15))));

        for (var attempt = 1; attempt <= 3; attempt++)
        {
            var (browser, options) = await OptionsAsync(flow, host, $"198.51.100.{70 + attempt}");
            using (options)
            using (var response = await PostSignInAsync(browser, options, stranger.Assert(Options(options), browser.Http.Origin)))
            {
                if (attempt < 3)
                {
                    Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                }
                else
                {
                    await AssertLimitedAsync(response);
                }
            }
        }

        // Past the Tenant's limit, from yet another source: a valid assertion signs in, uncounted.
        var counted = await CountersAsync(flow);
        var (signer, valid) = await OptionsAsync(flow, host, "198.51.100.79");
        using var __ = valid;
        using var signedIn = await SignInAsync(signer, valid, authenticator.Assert(Options(valid), signer.Http.Origin));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(signedIn));
        Assert.Equal(1L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'"));
        Assert.Equal(counted, await CountersAsync(flow));
    }

    /// <summary>Story 4.12: with the database Connection turned off for the Application, a valid assertion starts nothing.</summary>
    [Fact]
    public async Task With_the_database_Connection_off_a_valid_assertion_is_Generic_error_and_starts_no_Session()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await OptionsAsync(flow, host);
        using var __ = options;
        await flow.Database.ExecuteAsync(
            $"UPDATE application_connection SET enabled = false WHERE tenant_id = '{flow.TenantA}' AND application_id = '{flow.Flow.ClientA.ApplicationId}'");

        using var refused = await SignInAsync(browser, options, authenticator.Assert(Options(options), browser.Http.Origin));

        Assert.Equal(StepNames.GenericError, SignUpFlow.Name(refused));
        Assert.Equal("temporarily_unavailable", SignUpFlow.Data(refused).GetProperty("code").GetString());
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'"));
        Assert.Equal(0L, await EventsAsync(flow, SucceededEvent));
    }

    /// <summary>A second Passkey sign-in in a browser holding the same User's live Session rotates it: one live Session remains.</summary>
    [Fact]
    public async Task Signing_in_again_with_the_live_Session_of_the_same_User_rotates_it()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await OptionsAsync(flow, host);
        using (options)
        using (var signedIn = await SignInAsync(browser, options, authenticator.Assert(Options(options), browser.Http.Origin)))
        {
            Assert.Equal(StepNames.Redirect, SignUpFlow.Name(signedIn));
        }

        var cookie = browser.Http.Cookies[ProtocolContract.SessionCookie];

        // prompt=login: the live Session isn't fresh enough, so the request goes to Login in the same browser.
        using (var again = await browser.Http.GetAsync(
            CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New(), extra: [("prompt", "login")])))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(again), $"The prompt=login request answered {(int)again.StatusCode}.");
        }

        var login = await browser.Http.LoginStepAsync();
        using var second = await browser.PostAsync(ProtocolContract.PasskeySignInOptionsPath, new { stepVersion = login.StepVersion }, login.Csrf);
        using var redirect = await SignInAsync(browser, second, authenticator.Assert(Options(second), browser.Http.Origin));

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        Assert.False(browser.Http.Cookies[ProtocolContract.SessionCookie] == cookie, "The Session cookie wasn't replaced.");
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND ended_at IS NULL"));
        Assert.Equal(1L, await flow.EventsAsync("sessions.session.rotated"));
    }

    /// <summary>Story 6.6's security keys share the table, but only a Passkey signs in on its own.</summary>
    [Fact]
    public async Task A_security_key_is_refused_like_an_unknown_credential()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        await flow.Database.ExecuteAsync($"UPDATE webauthn_credential SET kind = 'security_key' WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await OptionsAsync(flow, host);
        using var __ = options;

        using var refused = await SignInAsync(browser, options, authenticator.Assert(Options(options), browser.Http.Origin));

        AssertFailed(refused);
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await EventsAsync(flow, FailedEvent));
    }

    /// <summary>With the transaction past Login, or a stale step version, each endpoint answers the current step and writes nothing.</summary>
    [Fact]
    public async Task Away_from_Login_each_endpoint_answers_the_current_step_and_writes_nothing()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await flow.AddPasswordUserAsync(Email);
        var (_, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, "other.passkey@example.com");
        using var _ = authenticator;
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);
        using var password = await browser.IdentifyAsync(Email);
        Assert.Equal(StepNames.Password, SignUpFlow.Name(password));
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");
        var credential = JsonDocument.Parse(authenticator.Assert(HostA, Base64Url.EncodeToString(new byte[32]), browser.Http.Origin)).RootElement.Clone();

        foreach (var path in new[] { ProtocolContract.PasskeySignInOptionsPath, ProtocolContract.PasskeySignInPath })
        {
            using var answered = await browser.PostAsync(path, new { stepVersion = SignUpBrowser.Version(password), credential }, SignUpBrowser.Csrf(password));
            Assert.Equal(StepNames.Password, SignUpFlow.Name(answered));
        }

        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM signin_transaction WHERE passkey_challenge_sha256 IS NOT NULL"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}'"));

        // At Login, a stale step version gets Login with no options and stores no challenge.
        var fresh = await flow.BeginAsync(host, HostA, source: "198.51.100.80");
        var login = await fresh.Http.LoginStepAsync();
        using var stale = await fresh.PostAsync(ProtocolContract.PasskeySignInOptionsPath, new { stepVersion = login.StepVersion - 1 }, login.Csrf);
        Assert.Equal(StepNames.Login, SignUpFlow.Name(stale));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(stale).GetProperty("passkeyOptions").ValueKind);
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM signin_transaction WHERE passkey_challenge_sha256 IS NOT NULL"));
    }

    [Fact]
    public async Task A_wrong_Origin_or_CSRF_token_is_refused_before_anything_is_read()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);
        var login = await browser.Http.LoginStepAsync();

        foreach (var path in new[] { ProtocolContract.PasskeySignInOptionsPath, ProtocolContract.PasskeySignInPath })
        {
            using (var origin = await browser.Http.PostAsync(path, new { stepVersion = login.StepVersion }, login.Csrf, "https://evil.example"))
            {
                Assert.Equal(HttpStatusCode.Forbidden, origin.StatusCode);
            }

            using (var csrf = await browser.Http.PostAsync(path, new { stepVersion = login.StepVersion }, "wrong"))
            {
                Assert.Equal(HttpStatusCode.Forbidden, csrf.StatusCode);
            }
        }

        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM signin_transaction WHERE passkey_challenge_sha256 IS NOT NULL"));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM tenant_attempt WHERE policy LIKE 'signin.passkey.%'"));
    }

    /// <summary>
    /// The "Passkey" artifact (Story 1.31): a Passkey of Tenant A presented at Tenant B, whether signed for B's RP or A's, is
    /// refused as an unknown credential is, B's lookup under its row-level security finding nothing; nothing changes at either
    /// Tenant but B's challenge's consumption, and the same Passkey still signs in at A.
    /// </summary>
    [Fact]
    public async Task Tenant_As_passkey_presented_at_Tenant_B_is_refused()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var tenantB = flow.Flow.B.TenantId;
        var (user, authenticator) = await AddPasskeyUserAsync(flow, flow.TenantA, Email);
        using var _ = authenticator;
        // B's own web client, with B's database Connection enabled for it.
        var clientB = await flow.Database.CreateWebClientAsync(tenantB, [CodeFlowSetup.Callback]);
        await flow.Database.ExecuteAsync(TestTenants.EnableConnectionsSql(tenantB));
        await using var host = await flow.StartHostAsync();
        var credentialA = await CredentialRowAsync(flow, user);
        var eventsA = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        foreach (var rpId in new[] { HostB, HostA })
        {
            var (atB, options) = await OptionsAsync(flow, host, tenantHost: HostB, clientId: clientB.ClientId);
            using (options)
            {
                Assert.Equal(HostB, Options(options).GetProperty("rpId").GetString());
                using var refused = await SignInAsync(atB, options, authenticator.Assert(Options(options), atB.Http.Origin, new AssertionTweaks { RpId = rpId }));
                AssertFailed(refused);
                Assert.DoesNotContain(atB.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
            }
        }

        Assert.Equal(credentialA, await CredentialRowAsync(flow, user));
        Assert.Equal(eventsA, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        // B's own flows write their transaction events; only a Passkey sign-in event at B would be a change.
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenantB}' AND type_code LIKE 'authentication.passkey_signin.%'"));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM user_session"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{tenantB}'"));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM signin_transaction WHERE passkey_challenge_sha256 IS NOT NULL OR cardinality(completed_steps) <> 0"));

        // The same Passkey at A signs in.
        var (atA, optionsA) = await OptionsAsync(flow, host);
        using var ___ = optionsA;
        using var signedIn = await SignInAsync(atA, optionsA, authenticator.Assert(Options(optionsA), atA.Http.Origin));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(signedIn));
    }

    /// <summary>
    /// A verified User of <paramref name="tenantId"/> with <paramref name="email"/> and one Passkey, stored as a registration
    /// stores it: the authenticator's public key, counter 0, not backup eligible, with the User's own WebAuthn handle.
    /// </summary>
    private static async Task<(Guid User, SoftwareAuthenticator Authenticator)> AddPasskeyUserAsync(SignUpFlow flow, Guid tenantId, string email)
    {
        var user = Guid.CreateVersion7();
        var authenticator = new SoftwareAuthenticator();
        await flow.Database.ExecuteAsync(
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at) VALUES ('{tenantId}', '{user}', '{email}', now()); "
            + "INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up) "
            + $"VALUES ('{tenantId}', gen_random_uuid(), '{user}', 'passkey', decode('{Convert.ToHexStringLower(authenticator.CredentialId)}', 'hex'), "
            + $"decode('{Convert.ToHexStringLower(authenticator.CosePublicKey)}', 'hex'), 0, '{authenticator.Aaguid}', false, false)");
        authenticator.UserHandle = await flow.Database.ScalarAsync<byte[]>(
            $"SELECT webauthn_handle FROM \"user\" WHERE tenant_id = '{tenantId}' AND id = '{user}'");
        return (user, authenticator);
    }

    private static Task<ProtocolHost> StartHostAsync(SignUpFlow flow, PasskeySignInLimits limits) =>
        ProtocolHost.StartAsync(flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(limits));

    /// <summary>A browser at <paramref name="tenantHost"/>'s Login, and the Login step its options request answered.</summary>
    private static async Task<(SignUpBrowser Browser, JsonDocument Options)> OptionsAsync(
        SignUpFlow flow, ProtocolHost host, string? source = null, string tenantHost = HostA, string? clientId = null)
    {
        var browser = await flow.BeginAsync(host, tenantHost, source, clientId);
        var login = await browser.Http.LoginStepAsync();
        var options = await browser.PostAsync(ProtocolContract.PasskeySignInOptionsPath, new { stepVersion = login.StepVersion }, login.Csrf);
        Assert.Equal(StepNames.Login, SignUpFlow.Name(options));
        return (browser, options);
    }

    private static async Task<JsonDocument> SignInAsync(SignUpBrowser browser, JsonDocument step, string credential)
    {
        using var response = await PostSignInAsync(browser, step, credential);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await HostedBrowser.StepAsync(response);
    }

    private static Task<HttpResponseMessage> PostSignInAsync(SignUpBrowser browser, JsonDocument step, string credential)
    {
        using var parsed = JsonDocument.Parse(credential);
        return browser.Http.PostAsync(
            ProtocolContract.PasskeySignInPath, new { stepVersion = SignUpBrowser.Version(step), credential = parsed.RootElement.Clone() }, SignUpBrowser.Csrf(step));
    }

    private static JsonElement Options(JsonDocument step) => SignUpFlow.Data(step).GetProperty("passkeyOptions");

    private static Task<long> EventsAsync(SignUpFlow flow, string code) =>
        flow.CountAsync($"SELECT count(*) FROM audit_event WHERE type_code = '{code}'");

    private static Task<string> CountersAsync(SignUpFlow flow) =>
        flow.Database.ScalarAsync<string>(
            "SELECT coalesce(string_agg(to_jsonb(c)::text, ';' ORDER BY to_jsonb(c)::text), '') FROM tenant_attempt c WHERE policy LIKE 'signin.passkey.%'");

    private static Task<string> CredentialRowAsync(SignUpFlow flow, Guid user) =>
        flow.Database.ScalarAsync<string>(
            $"SELECT to_jsonb(c)::text FROM webauthn_credential c WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");

    private static void AssertFailed(JsonDocument step)
    {
        Assert.Equal(StepNames.Login, SignUpFlow.Name(step));
        Assert.Equal(PasskeyErrors.Failed, SignUpFlow.Data(step).GetProperty("error").GetString());
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("passkeyOptions").ValueKind);
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("email").ValueKind);
    }

    private static async Task AssertLimitedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        var retryAfter = Assert.Single(response.Headers.GetValues("Retry-After"));
        Assert.True(int.TryParse(retryAfter, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds is >= 1 and <= 900, $"Retry-After is {retryAfter}.");
        using var step = await HostedBrowser.StepAsync(response);
        Assert.Equal(StepNames.GenericError, SignUpFlow.Name(step));
        Assert.Equal("temporarily_unavailable", SignUpFlow.Data(step).GetProperty("code").GetString());
    }
}
