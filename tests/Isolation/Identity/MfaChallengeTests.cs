using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.7a (FR-25, AD-29): under an MFA policy of Always, a User who holds an authenticator app the Tenant allows gets no
/// Session after the first factor. The transaction holds the User at "Enter your code"; a right, unused code starts the Session
/// (amr <c>pwd mfa</c>), rotating one the browser presented, and resumes the authorization request; a wrong or reused code is
/// answered alike and counted. Under Always, a Session without <c>mfa</c> is never reused. Through the real Hosted Login surface,
/// PostgreSQL as <c>gk_hosted</c> and OpenBao, on a clock held mid-step so each code's step is certain. No assertion prints a
/// seed or code.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class MfaChallengeTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.mfa.test";
    private const string HostB = "beta.mfa.test";
    private const string Email = "mfa.user@example.com";
    private const string OtherEmail = "mfa.other@example.com";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Under_Always_a_User_with_an_authenticator_app_is_challenged_with_no_Session_or_cookie()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);

        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = step;

        // "Enter your code", no error, and nothing of the seed.
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(step));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("error").ValueKind);
        Assert.DoesNotContain(Totp.Base32(seed), step.RootElement.GetRawText(), StringComparison.Ordinal);

        // Read before any code: the transaction holds the User, and no Session or cookie exists.
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"mfa_user_id = '{user}' AND enrolling_user_id IS NULL AND completed_steps = ARRAY['identifier','mfa_totp']::text[] AND authenticated_session_id IS NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("email_code"));
        Assert.Equal(0L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));

        // The page shows the same step.
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(page));
    }

    [Fact]
    public async Task Under_Never_a_User_with_an_authenticator_app_signs_in_as_before()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        await MfaFlow.AddFactorAsync(flow, host, user);

        var (_, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(step));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pwd']::text[]"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "mfa_user_id IS NOT NULL"));
    }

    [Fact]
    public async Task With_TOTP_disallowed_a_User_holding_only_an_authenticator_app_enrols_instead()
    {
        var (flow, user) = await SetUpAsync();
        await flow.Database.ExecuteAsync($"UPDATE tenant_settings SET mfa_totp_allowed = false WHERE tenant_id = '{flow.TenantA}'");
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        await MfaFlow.AddFactorAsync(flow, host, user);

        var (_, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(step));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "mfa_user_id IS NOT NULL"));
        Assert.Equal(1L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
    }

    [Theory]
    [InlineData("passkey")]
    [InlineData("security_key")]
    public async Task Under_Always_a_User_holding_only_a_WebAuthn_method_signs_in_as_before_until_6_7b(string kind)
    {
        var (flow, user) = await SetUpAsync();
        await flow.Database.ExecuteAsync(
            "INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{user}', '{kind}', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), decode('01', 'hex'), 0, gen_random_uuid(), false, false)");
        await using var host = await flow.StartHostAsync(time: new MidStepTime());

        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(step));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pwd']::text[]"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "mfa_user_id IS NOT NULL"));

        // The challenge wouldn't hold this User, so a new authorization request reuses the pwd Session, as before Story 6.7a.
        using var reused = await browser.Http.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New()));
        Assert.Equal(HttpStatusCode.Found, reused.StatusCode);
        Assert.Contains("code=", reused.Headers.Location!.Query, StringComparison.Ordinal);
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}'"));
    }

    [Fact]
    public async Task The_right_code_starts_a_pwd_mfa_Session_and_resumes_with_no_revocation_notice_or_codes()
    {
        var (flow, user) = await SetUpAsync();
        var earlier = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            "INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at) "
            + $"VALUES ('{flow.TenantA}', '{earlier}', '{user}', sha256(convert_to('{earlier}', 'UTF8')), ARRAY['pwd','mfa'], now(), now() + interval '1 hour', now() + interval '8 hours', now())");
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = step;
        var jobs = host.Jobs.Jobs.Count;

        using var redirect = await MfaFlow.VerifyAsync(browser, step, Totp.Compute(seed, time.Step));

        // The redirect to the resume location, the Session's cookie set with it.
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        var location = SignUpFlow.Data(redirect).GetProperty("location").GetString()!;
        Assert.Equal(await MfaFlow.ResumeLocationAsync(flow), location);
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        var session = await flow.Database.ScalarAsync<Guid>(
            $"SELECT id FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND id <> '{earlier}' AND ended_at IS NULL "
            + "AND amr = ARRAY['pwd','mfa']::text[]");

        // The factor's last used step is the matched one; the transaction is authenticated, its User no longer held.
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step = {time.Step} AND last_used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"mfa_user_id IS NULL AND authenticated_session_id = '{session}' AND completed_steps = ARRAY['identifier','mfa_totp','authenticated']::text[]"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = 'authentication.signin.succeeded' AND actor_kind = 'user' AND actor_id = '{user}'"));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));

        // Nothing about the User's credentials changed: no other Session ends, no notice, no Recovery Codes.
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"id = '{earlier}' AND ended_at IS NULL"));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(0L, await flow.RowsAsync("recovery_code"));
        Assert.Equal(0L, await flow.EventsAsync("sessions.access.revoked"));

        // The resume completes the authorization request with a code.
        using var resumed = await browser.FollowAsync(location);
        Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
        Assert.Contains("code=", resumed.Headers.Location!.Query, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_browser_holding_an_earlier_Session_gets_it_rotated_and_the_earlier_one_is_refused()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);

        // Under Never, a password Session, reused as it stands.
        var (browser, first) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using (first)
        {
            Assert.Equal(StepNames.Redirect, SignUpFlow.Name(first));
        }

        var earlier = browser.Http.Cookies[ProtocolContract.SessionCookie];
        var sessionId = await flow.Database.ScalarAsync<Guid>($"SELECT id FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");
        using (var reused = await browser.Http.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New())))
        {
            Assert.Equal(HttpStatusCode.Found, reused.StatusCode);
            Assert.Contains("code=", reused.Headers.Location!.Query, StringComparison.Ordinal);
        }

        // Always, and an authenticator app: the pwd Session isn't reused, and the request goes to Login.
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        using (var refused = await browser.Http.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New())))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(refused), $"The authorization request answered {(int)refused.StatusCode}.");
        }

        using var password = await browser.IdentifyAsync(Email);
        using var challenge = await browser.LogInAsync(password, SignUpFlow.Password);
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(challenge));
        Assert.Equal(earlier, browser.Http.Cookies[ProtocolContract.SessionCookie]);

        using var redirect = await MfaFlow.VerifyAsync(browser, challenge, Totp.Compute(seed, time.Step));

        // The same row, a new identifier, its methods now pwd mfa, and the earlier cookie replaced.
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        var rotated = browser.Http.Cookies[ProtocolContract.SessionCookie];
        Assert.False(rotated == earlier, "The Session cookie wasn't replaced.");
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"id = '{sessionId}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]"));
        Assert.Equal(1L, await flow.EventsAsync("sessions.session.rotated"));

        // The new identifier is reused under Always; the earlier one is refused, so it goes to Login.
        using (var again = await browser.Http.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New())))
        {
            Assert.Equal(HttpStatusCode.Found, again.StatusCode);
            Assert.Contains("code=", again.Headers.Location!.Query, StringComparison.Ordinal);
        }

        var old = new HostedBrowser(host, HostA);
        old.Cookies[ProtocolContract.SessionCookie] = earlier;
        using (var stale = await old.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New())))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(stale), $"The earlier Session's request answered {(int)stale.StatusCode}.");
        }
    }

    [Fact]
    public async Task A_code_used_once_is_answered_as_a_wrong_code_in_a_new_transaction()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var code = Totp.Compute(seed, time.Step);
        var (first, step) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using (step)
        using (var redirect = await MfaFlow.VerifyAsync(first, step, code))
        {
            Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        }

        // A new transaction, in another browser: the same code, and one from the step before, are answered as a wrong code is.
        var (second, again) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = again;
        using var reused = await MfaFlow.VerifyAsync(second, again, code);
        using var earlier = await MfaFlow.VerifyAsync(second, again, Totp.Compute(seed, time.Step - 1));
        using var wrong = await MfaFlow.VerifyAsync(second, again, TotpFlow.Wrong(seed, time.Step));

        foreach (var refused in new[] { reused, earlier })
        {
            Assert.Equal(SignUpFlow.Name(wrong), SignUpFlow.Name(refused));
            Assert.Equal(SignUpFlow.Data(wrong).GetRawText(), SignUpFlow.Data(refused).GetRawText());
            Assert.Equal(SignUpBrowser.Version(wrong), SignUpBrowser.Version(refused));
        }

        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(wrong));
        Assert.Equal(MfaTotpErrors.Incorrect, SignUpFlow.Data(wrong).GetProperty("error").GetString());
        Assert.Equal(3L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step = {time.Step}"));

        // The next step's code, above the last used one, still completes.
        using var next = await MfaFlow.VerifyAsync(second, again, Totp.Compute(seed, time.Step + 1));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(next));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step = {time.Step + 1}"));
    }

    [Fact]
    public async Task A_wrong_code_answers_code_incorrect_logs_mfa_failed_and_is_counted()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, time: time, configure: services => services.AddSingleton(MfaFlow.OneWrongCode));
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email, source: "198.51.100.81");
        using var _ = step;
        var before = await MfaFlow.TransactionExceptFailuresAsync(flow);

        using var wrong = await MfaFlow.VerifyAsync(browser, step, TotpFlow.Wrong(seed, time.Step));

        // The step again; the transaction only counts the wrong code.
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(wrong));
        Assert.Equal(MfaTotpErrors.Incorrect, SignUpFlow.Data(wrong).GetProperty("error").GetString());
        Assert.Equal(before, await MfaFlow.TransactionExceptFailuresAsync(flow));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = 1"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step IS NULL"));

        // authentication.mfa.failed, the User as Actor and target, with no detail.
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{MfaFlow.FailedEvent}' AND actor_kind = 'user' "
            + $"AND actor_id = '{user}' AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));

        // Counted: past a limit of one, the right code is refused before it is checked.
        using var limited = await browser.Http.PostAsync(
            ProtocolContract.MfaTotpPath, new { stepVersion = SignUpBrowser.Version(wrong), code = Totp.Compute(seed, time.Step) }, SignUpBrowser.Csrf(wrong));
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
    }

    [Fact]
    public async Task Input_that_isnt_six_digits_is_incorrect_and_writes_and_counts_nothing()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, time: time, configure: services => services.AddSingleton(MfaFlow.OneWrongCode));
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email, source: "198.51.100.82");
        using var _ = step;
        var decrypts = host.Custody.Calls(KeyOperation.Decrypt);

        foreach (var malformed in new[] { "12345", "abcdef", "1234567", "12 34 5" })
        {
            using var refused = await MfaFlow.VerifyAsync(browser, step, malformed);
            Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(refused));
            Assert.Equal(MfaTotpErrors.Incorrect, SignUpFlow.Data(refused).GetProperty("error").GetString());
        }

        // Never decrypted, logged or counted: past a limit of one, the right code still completes, its grouping space stripped.
        Assert.Equal(decrypts, host.Custody.Calls(KeyOperation.Decrypt));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));
        var code = Totp.Compute(seed, time.Step);
        using var redirect = await MfaFlow.VerifyAsync(browser, step, $"{code[..3]} {code[3..]}");
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
    }

    [Fact]
    public async Task Past_the_source_limit_any_code_answers_429_before_it_is_checked_and_nothing_is_written()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, time: time, configure: services => services.AddSingleton(MfaFlow.OneWrongCode));
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email, source: "198.51.100.83");
        using var _ = step;
        using var first = await MfaFlow.VerifyAsync(browser, step, TotpFlow.Wrong(seed, time.Step));
        Assert.Equal(MfaTotpErrors.Incorrect, SignUpFlow.Data(first).GetProperty("error").GetString());
        var decrypts = host.Custody.Calls(KeyOperation.Decrypt);
        var before = await EnrolmentFlow.TransactionAsync(flow);

        foreach (var presented in new[] { TotpFlow.Wrong(seed, time.Step), Totp.Compute(seed, time.Step) })
        {
            using var limited = await browser.Http.PostAsync(
                ProtocolContract.MfaTotpPath, new { stepVersion = SignUpBrowser.Version(first), code = presented }, SignUpBrowser.Csrf(first));
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            Assert.True(limited.Headers.RetryAfter is not null);
        }

        Assert.Equal(decrypts, host.Custody.Calls(KeyOperation.Decrypt));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step IS NULL"));
    }

    [Fact]
    public async Task Past_the_Tenant_limit_a_fresh_source_answers_429_before_the_code_is_checked()
    {
        var (flow, user) = await SetUpAsync();
        var (other, _) = await flow.AddPasswordUserAsync(OtherEmail);
        var time = new MidStepTime();
        var limits = new TotpLimits(
            new("signin.totp.tenant", 1, TimeSpan.FromMinutes(15)),
            new("signin.totp.source", 10_000, TimeSpan.FromMinutes(15)));
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, time: time, configure: services => services.AddSingleton(limits));
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var otherSeed = await MfaFlow.AddFactorAsync(flow, host, other);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email, source: "198.51.100.84");
        using var _ = step;
        using var first = await MfaFlow.VerifyAsync(browser, step, TotpFlow.Wrong(seed, time.Step));
        Assert.Equal(MfaTotpErrors.Incorrect, SignUpFlow.Data(first).GetProperty("error").GetString());

        // Another User, from a source that never sent a code, is refused: the Tenant is past its limit.
        var (otherBrowser, otherStep) = await MfaFlow.ToChallengeAsync(flow, host, OtherEmail, source: "198.51.100.85");
        using var __ = otherStep;
        var decrypts = host.Custody.Calls(KeyOperation.Decrypt);
        using var limited = await otherBrowser.Http.PostAsync(
            ProtocolContract.MfaTotpPath,
            new { stepVersion = SignUpBrowser.Version(otherStep), code = Totp.Compute(otherSeed, time.Step) },
            SignUpBrowser.Csrf(otherStep));
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);

        // Refused before the code was checked: the seed was never decrypted.
        Assert.Equal(decrypts, host.Custody.Calls(KeyOperation.Decrypt));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task The_resume_location_or_a_new_request_at_the_challenge_completes_nothing_and_issues_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = step;

        // The resume goes back to Login itself (a relative location, no code), which shows the challenge again.
        using (var resumed = await browser.FollowAsync(await MfaFlow.ResumeLocationAsync(flow)))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(resumed), $"The resume answered {(int)resumed.StatusCode}.");
            Assert.Equal(ProtocolContract.LoginPath, resumed.Headers.Location!.OriginalString);
        }

        using (var page = await browser.PageAsync())
        {
            Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(page));
        }

        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "completed_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("authorization"));

        // A new authorization request starts over from Login, with no Session to reuse.
        using (var again = await browser.Http.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New())))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(again), $"The authorization request answered {(int)again.StatusCode}.");
        }

        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("authorization"));
    }

    [Fact]
    public async Task Recovery_codes_and_Passkey_endpoints_at_the_challenge_answer_it_and_write_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = step;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var version = SignUpBrowser.Version(step);
        var csrf = SignUpBrowser.Csrf(step);

        foreach (var (path, body) in new (string, object)[]
        {
            (ProtocolContract.RecoveryCodesPath, new { stepVersion = version }),
            (ProtocolContract.RecoveryCodesConfirmPath, new { stepVersion = version, saved = true }),
            (ProtocolContract.PasskeyOptionsPath, new { stepVersion = version }),
            (ProtocolContract.PasskeySkipPath, new { stepVersion = version }),
            (ProtocolContract.PasskeyPath, new { stepVersion = version, credential = new { type = "public-key", id = "AQ", rawId = "AQ" } }),
            (ProtocolContract.EnrolmentChoosePath, new { stepVersion = version, method = "totp" }),
            (ProtocolContract.EnrolmentTotpConfirmPath, new { stepVersion = version, code = "123456" }),
        })
        {
            using var answered = await browser.PostAsync(path, body, csrf);
            Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(answered));
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}'"));
    }

    [Fact]
    public async Task A_code_posted_at_another_step_or_a_stale_version_answers_the_current_step_and_writes_nothing()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var browser = await flow.BeginAsync(host, HostA);
        using var password = await browser.IdentifyAsync(Email);
        Assert.Equal(StepNames.Password, SignUpFlow.Name(password));
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var decrypts = host.Custody.Calls(KeyOperation.Decrypt);

        // At the Password step: the Password step, nothing checked or written.
        using (var answered = await MfaFlow.VerifyAsync(browser, password, Totp.Compute(seed, time.Step)))
        {
            Assert.Equal(StepNames.Password, SignUpFlow.Name(answered));
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(decrypts, host.Custody.Calls(KeyOperation.Decrypt));

        // At the challenge, a stale version gets the challenge with nothing checked or written.
        using var challenge = await browser.LogInAsync(password, SignUpFlow.Password);
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(challenge));
        var held = await EnrolmentFlow.TransactionAsync(flow);
        using (var stale = await browser.PostAsync(
            ProtocolContract.MfaTotpPath,
            new { stepVersion = SignUpBrowser.Version(challenge) - 1, code = Totp.Compute(seed, time.Step) },
            SignUpBrowser.Csrf(challenge)))
        {
            Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(stale));
            Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(stale).GetProperty("error").ValueKind);
        }

        Assert.Equal(held, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(decrypts, host.Custody.Calls(KeyOperation.Decrypt));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step IS NULL"));
    }

    [Fact]
    public async Task A_User_blocked_before_the_code_gets_Blocked_account_and_nothing_is_kept()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = step;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");

        using var blocked = await MfaFlow.VerifyAsync(browser, step, Totp.Compute(seed, time.Step));

        Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step IS NULL"));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    public async Task A_Connection_disabled_before_the_code_answers_temporarily_unavailable_and_nothing_is_kept()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = step;
        await flow.Database.ExecuteAsync($"UPDATE application_connection SET enabled = false WHERE tenant_id = '{flow.TenantA}'");

        using var refused = await MfaFlow.VerifyAsync(browser, step, Totp.Compute(seed, time.Step));

        Assert.Equal(StepNames.GenericError, SignUpFlow.Name(refused));
        Assert.Equal("temporarily_unavailable", SignUpFlow.Data(refused).GetProperty("code").GetString());
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step IS NULL"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}'"));
    }

    [Fact]
    public async Task Custody_down_at_the_code_answers_503_keeps_nothing_and_the_same_code_then_completes()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = step;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        host.Custody.Failing.Add(KeyOperation.Decrypt);

        using var response = await browser.Http.PostAsync(
            ProtocolContract.MfaTotpPath, new { stepVersion = SignUpBrowser.Version(step), code = Totp.Compute(seed, time.Step) }, SignUpBrowser.Csrf(step));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step IS NULL"));

        host.Custody.Failing.Clear();
        using var redirect = await MfaFlow.VerifyAsync(browser, step, Totp.Compute(seed, time.Step));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
    }

    [Fact]
    public async Task Tenant_As_transaction_at_Tenant_B_is_refused_and_nothing_changes()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = step;
        var before = await EnrolmentFlow.TransactionAsync(flow);

        var carried = new HostedBrowser(host, HostB);
        carried.Cookies[ProtocolContract.TransactionCookie] = browser.Http.Cookies[ProtocolContract.TransactionCookie];
        using var foreign = await carried.PostAsync(
            ProtocolContract.MfaTotpPath, new { stepVersion = SignUpBrowser.Version(step), code = Totp.Compute(seed, time.Step) }, SignUpBrowser.Csrf(step));

        Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step IS NULL"));
    }

    [Fact]
    public async Task A_verified_sign_ups_continue_for_a_User_with_an_authenticator_app_is_challenged_with_no_Session()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        using var verify = verifyStep;
        var user = await flow.UserAsync(Email);
        var link = Assert.Single(host.Jobs.LinksFor(user));

        // Verified in another browser; meanwhile the Tenant moved to Always and the User holds an authenticator app.
        var other = new SignUpBrowser(new HostedBrowser(host, HostA), Pkce.New());
        using (var verified = await other.OpenLinkAsync(link))
        {
            Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
        }

        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);

        using var continued = await browser.ContinueAsync(verify);

        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(continued));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"mfa_user_id = '{user}' AND 'mfa_totp' = ANY (completed_steps) AND NOT ('authenticated' = ANY (completed_steps))"));
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(page));

        // The right code completes the challenge: a pwd mfa Session, and the resume completes the request with a code.
        using var redirect = await MfaFlow.VerifyAsync(browser, continued, Totp.Compute(seed, time.Step));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id IS NULL AND 'authenticated' = ANY (completed_steps)"));
        using var resumed = await browser.FollowAsync(SignUpFlow.Data(redirect).GetProperty("location").GetString()!);
        Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
        Assert.Contains("code=", resumed.Headers.Location!.Query, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_link_verified_in_the_same_browser_under_Always_holds_a_User_with_an_authenticator_app_at_the_challenge()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        var (browser, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        verifyStep.Dispose();
        var user = await flow.UserAsync(Email);
        await MfaFlow.AddFactorAsync(flow, host, user);

        using var verified = await browser.OpenLinkAsync(Assert.Single(host.Jobs.LinksFor(user)));

        // Email verified continues to Login, which shows the challenge; no Session, the transaction holding the User.
        Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
        Assert.Equal(ProtocolContract.LoginPath, SignUpFlow.Data(verified).GetProperty("location").GetString());
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"mfa_user_id = '{user}' AND enrolling_user_id IS NULL AND 'mfa_totp' = ANY (completed_steps) AND NOT ('authenticated' = ANY (completed_steps))"));
        Assert.Equal(0L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));

        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(page));
    }

    [Fact]
    public async Task The_fifth_wrong_code_retires_the_challenge_and_then_even_the_right_code_completes_nothing()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = step;

        for (var failure = 1; failure < MfaChallenge.MaxFailures; failure++)
        {
            using var wrong = await MfaFlow.VerifyAsync(browser, step, TotpFlow.Wrong(seed, time.Step));
            Assert.Equal(MfaTotpErrors.Incorrect, SignUpFlow.Data(wrong).GetProperty("error").GetString());
        }

        // The last wrong code the challenge takes is logged and counted as the others, and retires it.
        using (var last = await MfaFlow.VerifyAsync(browser, step, TotpFlow.Wrong(seed, time.Step)))
        {
            Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(last));
            Assert.Equal(MfaTotpErrors.AttemptsExhausted, SignUpFlow.Data(last).GetProperty("error").GetString());
        }

        Assert.Equal((long)MfaChallenge.MaxFailures, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = {MfaChallenge.MaxFailures}"));

        // The right code now is refused unchecked: no decrypt, event, step used, Session or cookie.
        var decrypts = host.Custody.Calls(KeyOperation.Decrypt);
        var retired = await EnrolmentFlow.TransactionAsync(flow);
        using (var right = await MfaFlow.VerifyAsync(browser, step, Totp.Compute(seed, time.Step)))
        {
            Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(right));
            Assert.Equal(MfaTotpErrors.AttemptsExhausted, SignUpFlow.Data(right).GetProperty("error").GetString());
        }

        Assert.Equal(decrypts, host.Custody.Calls(KeyOperation.Decrypt));
        Assert.Equal(retired, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal((long)MfaChallenge.MaxFailures, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step IS NULL"));
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));

        // Only a new sign-in, with the password again, reaches a challenge that takes the code.
        var (fresh, again) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var __ = again;
        using var redirect = await MfaFlow.VerifyAsync(fresh, again, Totp.Compute(seed, time.Step));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
    }

    [Fact]
    public async Task Two_challenges_racing_with_the_same_right_code_start_exactly_one_Session()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (first, firstStep) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var _ = firstStep;
        var (second, secondStep) = await MfaFlow.ToChallengeAsync(flow, host, Email);
        using var __ = secondStep;
        var code = Totp.Compute(seed, time.Step);

        var answers = await Task.WhenAll(MfaFlow.VerifyAsync(first, firstStep, code), MfaFlow.VerifyAsync(second, secondStep, code));
        try
        {
            // The factor's compare-and-set lets one through; the other is answered as a reused code is.
            Assert.Single(answers, a => SignUpFlow.Name(a) == StepNames.Redirect);
            Assert.Single(
                answers,
                a => SignUpFlow.Name(a) == StepNames.MfaTotp
                    && SignUpFlow.Data(a).GetProperty("error").GetString() == MfaTotpErrors.Incorrect);
        }
        finally
        {
            foreach (var answer in answers)
            {
                answer.Dispose();
            }
        }

        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.EventsAsync("authentication.signin.succeeded"));
        Assert.Equal(1L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = 1"));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step = {time.Step}"));
    }

    private async Task<(SignUpFlow Flow, Guid User)> SetUpAsync()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        return (flow, user);
    }
}

/// <summary>Story 6.7a's shared steps: a stored authenticator app, the password path to "Enter your code", and its code.</summary>
internal static class MfaFlow
{
    public const string FailedEvent = "authentication.mfa.failed";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>Limits under which one counted wrong code puts the source over.</summary>
    public static TotpLimits OneWrongCode { get; } = new(
        new("signin.totp.tenant", 10_000, TimeSpan.FromMinutes(15)),
        new("signin.totp.source", 1, TimeSpan.FromMinutes(15)));

    /// <summary>
    /// A new 20-byte seed stored as <paramref name="user"/>'s authenticator app in Tenant A, as Transit ciphertext under its
    /// <c>totp</c> key, as a confirmed enrolment leaves it with no step used yet. Returns the seed.
    /// </summary>
    public static async Task<byte[]> AddFactorAsync(SignUpFlow flow, ProtocolHost host, Guid user)
    {
        var seed = RandomNumberGenerator.GetBytes(20);
        var ciphertext = await host.Custody.EncryptAsync(
            KeyName.ForTenant(TenantKeyClass.Totp, flow.TenantA), flow.TenantA, new Secret<byte[]>(seed.ToArray()), Cancellation);
        var version = int.Parse(ciphertext.Value.Split(':')[1][1..], CultureInfo.InvariantCulture);
        await flow.Database.ExecuteAsync(
            "INSERT INTO totp_factor (tenant_id, id, user_id, seed_ciphertext, key_version) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{user}', '{ciphertext.Value}', {version})");
        return seed;
    }

    /// <summary>A browser through Login's Continue and Log in, at "Enter your code".</summary>
    public static async Task<(SignUpBrowser Browser, JsonDocument Step)> ToChallengeAsync(
        SignUpFlow flow, ProtocolHost host, string email, string? source = null)
    {
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, email, "acme.mfa.test", source);
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(step));
        return (browser, step);
    }

    /// <summary>Tenant A's one sign-in transaction, as JSON, but for the wrong codes its challenge counted.</summary>
    public static Task<string> TransactionExceptFailuresAsync(SignUpFlow flow) =>
        flow.Database.ScalarAsync<string>($"SELECT (to_jsonb(t) - 'mfa_failures')::text FROM signin_transaction t WHERE tenant_id = '{flow.TenantA}'");

    public static Task<JsonDocument> VerifyAsync(SignUpBrowser browser, JsonDocument step, string code) =>
        browser.PostAsync(ProtocolContract.MfaTotpPath, new { stepVersion = SignUpBrowser.Version(step), code }, SignUpBrowser.Csrf(step));

    /// <summary>The authorization request's resume location for Tenant A's newest challenged transaction, as the redirect gives it.</summary>
    public static async Task<string> ResumeLocationAsync(SignUpFlow flow)
    {
        var parameters = await flow.Database.ScalarAsync<string>(
            $"SELECT parameters::text FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND 'mfa_totp' = ANY (completed_steps) "
            + "ORDER BY created_at DESC LIMIT 1");
        var kept = JsonSerializer.Deserialize<Dictionary<string, string>>(parameters)!;
        return ProtocolContract.AuthorizePath + Microsoft.AspNetCore.Http.QueryString.Create(
            kept.Select(p => new KeyValuePair<string, string?>(p.Key, p.Value)).Append(new(ProtocolContract.ResumeParameter, "1")));
    }
}
