using System.Net;
using System.Text;
using System.Text.Json;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.8b (FR-27, FR-48, NFR-20): Login's "Use a recovery code". A Passkey-only User who lost the device enters their email
/// and one of their saved Recovery Codes: the code is used once, every Session and Token Family of the User ends, the security
/// notice is enqueued and the transaction holds the User at the required Passkey creation, with no Session, all in one command;
/// the Passkey then starts the Session (amr <c>pop user mfa</c>). A wrong or used code, an account with a password, an unknown
/// address, a blocked User and input that isn't an address and a code are answered byte for byte alike with
/// <c>recovery_code_invalid</c>, use no code, write only <c>authentication.recovery_login.failed</c> (anonymous, no target) and
/// are counted under <c>signin.recovery_login.*</c>. Through the real Hosted Login surface, PostgreSQL as <c>gk_hosted</c>,
/// OpenBao and the Fido2 adapter. No assertion prints a code.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class RecoveryLoginTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.recovery-login.test";
    private const string HostB = "beta.recovery-login.test";
    private const string Email = "passkey.only@example.com";
    private const string PasswordEmail = "has.password@example.com";
    private const string UnknownEmail = "nobody.here@example.com";

    [Fact]
    public async Task Link_Use_a_recovery_code_at_Login_moves_to_its_step_and_Back_returns_to_Login()
    {
        var (flow, _) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        using var step = await RecoveryLoginFlow.StartAsync(browser);

        // The email-and-code screen: no email, no code, nothing about any account.
        Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(step));
        Assert.Equal(
            ["email", "error", "tenant"],
            SignUpFlow.Data(step).EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("email").ValueKind);
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("error").ValueKind);
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "completed_steps = ARRAY['recovery_login']::text[] AND enrolling_user_id IS NULL"));
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));

        // The page shows the same step, and Passkey sign-in at Login isn't open from it.
        using (var page = await browser.PageAsync())
        {
            Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(page));
        }

        using var back = await RecoveryLoginFlow.BackAsync(browser, step);
        Assert.Equal(StepNames.Login, SignUpFlow.Name(back));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "completed_steps = ARRAY[]::text[]"));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
    }

    [Fact]
    public async Task Not_at_Login_the_start_after_the_identifier_answers_the_current_step_and_writes_nothing()
    {
        var (flow, _) = await SetUpAsync();
        await flow.AddPasswordUserAsync(PasswordEmail);
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);
        using var password = await browser.IdentifyAsync(PasswordEmail);
        Assert.Equal(StepNames.Password, SignUpFlow.Name(password));
        var before = await EnrolmentFlow.TransactionAsync(flow);

        using var answered = await browser.PostAsync(
            ProtocolContract.RecoveryLoginStartPath, new { stepVersion = SignUpBrowser.Version(password) }, SignUpBrowser.Csrf(password));

        Assert.Equal(StepNames.Password, SignUpFlow.Name(answered));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));

        // Nor does the code's endpoint take a code there.
        using var refused = await browser.PostAsync(
            ProtocolContract.RecoveryLoginPath,
            new { stepVersion = SignUpBrowser.Version(password), email = Email, code = "ABCD-EFGH" },
            SignUpBrowser.Csrf(password));
        Assert.Equal(StepNames.Password, SignUpFlow.Name(refused));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
    }

    [Fact]
    [Trait("FR-48", "Recovery Code used from Login")]
    public async Task Valid_a_Passkey_only_Users_code_ends_every_Session_notifies_and_asks_for_a_new_Passkey_with_no_Session()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        await RecoveryLoginFlow.AddSessionsAsync(flow, user, 2);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        var jobs = host.Jobs.Jobs.Count;
        var emailJobs = await flow.EmailJobsAsync();

        // Typed in lower case without its hyphen, the address in another case: both are normalized.
        var typed = codes[0].Replace("-", string.Empty, StringComparison.Ordinal).ToLowerInvariant();
        using var offer = await RecoveryLoginFlow.UseAsync(browser, step, Email.ToUpperInvariant(), typed);

        // The required Passkey creation, with no "Not now", and no Session or cookie.
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
        Assert.True(SignUpFlow.Data(offer).GetProperty("required").GetBoolean());
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"enrolling_user_id = '{user}' AND lower(identifier) = '{Email}' AND completed_steps = ARRAY['recovery_login','passkey_offered']::text[] "
            + "AND authenticated_session_id IS NULL"));

        // The code is used, the other not; the event names the User as Actor and target, with no detail.
        Assert.Equal(1L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NULL"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{RecoveryLoginFlow.UsedEvent}' AND actor_kind = 'user' "
            + $"AND actor_id = '{user}' AND target_kind = 'user' AND target_id = '{user}' "
            + "AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));

        // Both earlier Sessions ended for a credential change, at once; no Session is live.
        Assert.Equal(0L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL"));
        Assert.Equal(2L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND end_reason = 'credential_change'"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = 'sessions.access.revoked' AND actor_kind = 'user' AND actor_id = '{user}'"));
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));

        // The security notice, kept, carrying no credential.
        var notice = Assert.Single(host.Jobs.Jobs.Skip(jobs));
        Assert.Equal(NotificationsContract.SecurityNotificationTemplate, notice.TemplateId);
        Assert.Equal(user, notice.UserId);
        Assert.Null(notice.Credential);
        Assert.Equal(emailJobs + 1, await flow.EmailJobsAsync());

        // Neither the code nor the address reaches a log line; no audit detail holds the address.
        Assert.DoesNotContain(host.Logs.Lines, l => l.Contains(Email, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(host.Logs.Lines, l => l.Contains(codes[0], StringComparison.OrdinalIgnoreCase) || l.Contains(typed, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM audit_detail d WHERE d::text ILIKE '%{Email}%'"));

        // The page shows the required offer; every other path stays refused while the User is held.
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(page));
        using var skipped = await browser.PostAsync(ProtocolContract.PasskeySkipPath, new { stepVersion = SignUpBrowser.Version(offer) }, SignUpBrowser.Csrf(offer));
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(skipped));
        Assert.True(SignUpFlow.Data(skipped).GetProperty("required").GetBoolean());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Then_enrol_the_new_Passkey_starts_the_Session_amr_pop_user_mfa_under_Never_and_Always(bool always)
    {
        var (flow, user) = await SetUpAsync();
        if (always)
        {
            await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        }

        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        using var offer = await RecoveryLoginFlow.UseAsync(browser, step, Email, codes[0]);
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));

        using var options = await EnrolmentFlow.OptionsAsync(browser, offer);
        Assert.True(SignUpFlow.Data(options).GetProperty("required").GetBoolean());
        using var authenticator = new SoftwareAuthenticator();
        using var created = await EnrolmentFlow.CreateAsync(
            browser, options, authenticator.Attest(SignUpFlow.Data(options).GetProperty("options"), browser.Http.Origin));

        // An unused code is left, so no new set: the redirect, the Session's cookie set with it.
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(created));
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(1L, await flow.RowsAsync(
            "user_session", $"user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pop','user','mfa']::text[]"));
        Assert.Equal(2L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}' AND kind = 'passkey'"));
        Assert.Equal(2L, await flow.RowsAsync("recovery_code", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.EventsAsync("authentication.signin.succeeded"));

        // The resume completes the authorization request with a code.
        using var resumed = await browser.FollowAsync(SignUpFlow.Data(created).GetProperty("location").GetString()!);
        Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
        Assert.StartsWith(CodeFlowSetup.Callback, resumed.Headers.Location!.OriginalString, StringComparison.Ordinal);
        Assert.Contains("code=", resumed.Headers.Location!.Query, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Reissued_a_User_who_used_their_last_code_gets_a_new_set_after_the_new_Passkey()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user, count: 1);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        using var offer = await RecoveryLoginFlow.UseAsync(browser, step, Email, codes[0]);
        using var options = await EnrolmentFlow.OptionsAsync(browser, offer);
        using var authenticator = new SoftwareAuthenticator();

        using var created = await EnrolmentFlow.CreateAsync(
            browser, options, authenticator.Attest(SignUpFlow.Data(options).GetProperty("options"), browser.Http.Origin));

        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(created));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND confirmed_at IS NULL AND used_at IS NULL"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pop','user','mfa']::text[]"));
    }

    [Fact]
    public async Task Wrong_code_answers_recovery_code_invalid_logs_the_anonymous_failure_and_is_counted()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(RecoveryLoginFlow.OneRefusal));
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        await RecoveryLoginFlow.AddSessionsAsync(flow, user, 1);
        var browser = await flow.BeginAsync(host, HostA, source: "198.51.100.101");
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var emailJobs = await flow.EmailJobsAsync();

        using var wrong = await RecoveryLoginFlow.UseAsync(browser, step, Email, MfaRecoveryCodeFlow.Wrong(codes));

        Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(wrong));
        Assert.Equal(RecoveryLoginErrors.Invalid, SignUpFlow.Data(wrong).GetProperty("error").GetString());
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(wrong).GetProperty("email").ValueKind);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL"));
        Assert.Equal(emailJobs, await flow.EmailJobsAsync());
        Assert.Equal(0L, await flow.EventsAsync("sessions.access.revoked"));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.UsedEvent));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{RecoveryLoginFlow.FailedEvent}' "
            + "AND actor_kind = 'anonymous' AND target_id IS NULL "
            + "AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));

        // Counted: past a limit of one, the right code is refused before anything is looked up, and stays unused.
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);
        using var limited = await RecoveryLoginFlow.PostAsync(browser, wrong, Email, codes[0]);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.True(limited.Headers.RetryAfter is not null);
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
    }

    [Fact]
    public async Task Used_code_once_used_is_invalid_from_another_browser_alike_a_wrong_one()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var first = await flow.BeginAsync(host, HostA);
        using (var step = await RecoveryLoginFlow.StartAsync(first))
        using (var offer = await RecoveryLoginFlow.UseAsync(first, step, Email, codes[0]))
        {
            Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
        }

        var second = await flow.BeginAsync(host, HostA);
        using var again = await RecoveryLoginFlow.StartAsync(second);
        var emailJobs = await flow.EmailJobsAsync();
        var revoked = await flow.EventsAsync("sessions.access.revoked");

        using var reused = await RecoveryLoginFlow.UseAsync(second, again, Email, codes[0]);

        Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(reused));
        Assert.Equal(RecoveryLoginErrors.Invalid, SignUpFlow.Data(reused).GetProperty("error").GetString());
        Assert.Equal(emailJobs, await flow.EmailJobsAsync());
        Assert.Equal(revoked, await flow.EventsAsync("sessions.access.revoked"));
        Assert.Equal(1L, await flow.EventsAsync(RecoveryLoginFlow.UsedEvent));
        Assert.Equal(1L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NULL"));
    }

    [Fact]
    public async Task Password_account_a_valid_code_of_a_User_with_a_password_is_invalid_and_stays_unused()
    {
        var (flow, _) = await SetUpAsync();
        var (withPassword, _) = await flow.AddPasswordUserAsync(PasswordEmail);
        await EnrolmentFlow.AddPasskeyRowAsync(flow, withPassword);
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, withPassword);
        await RecoveryLoginFlow.AddSessionsAsync(flow, withPassword, 1);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        using var refused = await RecoveryLoginFlow.UseAsync(browser, step, PasswordEmail, codes[0]);

        // The same work as for a Passkey-only User: one HMAC, and an update that matches nothing.
        Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(refused));
        Assert.Equal(RecoveryLoginErrors.Invalid, SignUpFlow.Data(refused).GetProperty("error").GetString());
        Assert.Equal(hmacs + 1, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{withPassword}' AND ended_at IS NULL"));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.UsedEvent));
        Assert.Equal(1L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "enrolling_user_id IS NOT NULL"));
    }

    [Fact]
    public async Task Unknown_email_is_invalid_with_the_same_work_and_nothing_written_for_any_account()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        // Even a real code of another account: the address decides, and it is no account.
        using var refused = await RecoveryLoginFlow.UseAsync(browser, step, UnknownEmail, codes[0]);

        Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(refused));
        Assert.Equal(RecoveryLoginErrors.Invalid, SignUpFlow.Data(refused).GetProperty("error").GetString());
        Assert.Equal(hmacs + 1, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.UsedEvent));
    }

    [Fact]
    public async Task Identical_answers_a_wrong_code_a_used_code_a_password_accounts_code_and_an_unknown_email_byte_for_byte()
    {
        var (flow, user) = await SetUpAsync();
        var (withPassword, _) = await flow.AddPasswordUserAsync(PasswordEmail);
        await EnrolmentFlow.AddPasskeyRowAsync(flow, withPassword);

        // A held clock, so the step's life is the same in every answer.
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, time: new MidStepTime(), configure: services => services.AddSingleton(RecoveryLoginFlow.Generous));
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user, count: 3);
        var passwordCodes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, withPassword);

        // One of the Passkey-only User's codes, used in another browser.
        var other = await flow.BeginAsync(host, HostA);
        using (var step = await RecoveryLoginFlow.StartAsync(other))
        using (var offer = await RecoveryLoginFlow.UseAsync(other, step, Email, codes[0]))
        {
            Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
        }

        var browser = await flow.BeginAsync(host, HostA);
        using var at = await RecoveryLoginFlow.StartAsync(browser);
        var answers = new List<string>();
        foreach (var (email, code) in new[]
        {
            (Email, MfaRecoveryCodeFlow.Wrong(codes)),
            (Email, codes[0]),
            (PasswordEmail, passwordCodes[0]),
            (UnknownEmail, codes[1]),
        })
        {
            var hmacs = host.Custody.Calls(KeyOperation.Hmac);
            using var response = await RecoveryLoginFlow.PostAsync(browser, at, email, code);
            answers.Add(await RecoveryLoginFlow.DescribeAsync(response));

            // The same work for each: one HMAC.
            Assert.Equal(hmacs + 1, host.Custody.Calls(KeyOperation.Hmac));
        }

        // Status, headers and body, byte for byte.
        Assert.Single(answers.Distinct(StringComparer.Ordinal));
        Assert.Contains(RecoveryLoginErrors.Invalid, answers[0], StringComparison.Ordinal);
        Assert.Equal(4L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", $"user_id = '{withPassword}' AND used_at IS NOT NULL"));
    }

    [Fact]
    public async Task Malformed_input_is_invalid_alike_counted_and_looks_nothing_up()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(RecoveryLoginFlow.Generous));
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        using var wrong = await RecoveryLoginFlow.PostAsync(browser, step, Email, MfaRecoveryCodeFlow.Wrong(codes));
        var expected = await RecoveryLoginFlow.DescribeAsync(wrong);
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        var malformed = new[]
        {
            ("not an address", codes[0]),
            (string.Empty, codes[0]),
            (new string('a', 300) + "@example.com", codes[0]),
            (Email, string.Empty),
            (Email, "ABCD"),
            (Email, "ABCD-EFGU"),
            (Email, new string('A', 33)),
        };
        foreach (var (email, code) in malformed)
        {
            using var response = await RecoveryLoginFlow.PostAsync(browser, step, email, code);
            Assert.Equal(expected, await RecoveryLoginFlow.DescribeAsync(response));
        }

        // Nothing looked up or used, each refusal logged and counted as any other is.
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(1L + malformed.Length, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
        Assert.Equal(1L + malformed.Length, await flow.CountAsync(
            $"SELECT coalesce(sum(attempts), 0)::bigint FROM tenant_attempt WHERE tenant_id = '{flow.TenantA}' AND policy = 'signin.recovery_login.source'"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
    }

    [Fact]
    public async Task Over_limit_past_the_source_limit_any_input_answers_429_before_any_lookup_and_nothing_is_written()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(RecoveryLoginFlow.OneRefusal));
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var browser = await flow.BeginAsync(host, HostA, source: "198.51.100.102");
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        using var first = await RecoveryLoginFlow.UseAsync(browser, step, UnknownEmail, MfaRecoveryCodeFlow.Wrong(codes));
        Assert.Equal(RecoveryLoginErrors.Invalid, SignUpFlow.Data(first).GetProperty("error").GetString());
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);
        var before = await EnrolmentFlow.TransactionAsync(flow);

        foreach (var (email, code) in new[] { (Email, MfaRecoveryCodeFlow.Wrong(codes)), (Email, codes[0]), (UnknownEmail, codes[0]), ("nope", "nope") })
        {
            using var limited = await RecoveryLoginFlow.PostAsync(browser, first, email, code);
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            Assert.True(limited.Headers.RetryAfter is not null);
        }

        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(1L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
    }

    [Fact]
    public async Task Over_limit_past_the_Tenant_limit_a_fresh_source_answers_429_before_any_lookup()
    {
        var (flow, user) = await SetUpAsync();
        var limits = new RecoveryLoginLimits(
            new("signin.recovery_login.tenant", 1, TimeSpan.FromMinutes(15)),
            new("signin.recovery_login.source", 10_000, TimeSpan.FromMinutes(15)));
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(limits));
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var first = await flow.BeginAsync(host, HostA, source: "198.51.100.103");
        using var step = await RecoveryLoginFlow.StartAsync(first);
        using var wrong = await RecoveryLoginFlow.UseAsync(first, step, UnknownEmail, MfaRecoveryCodeFlow.Wrong(codes));
        Assert.Equal(RecoveryLoginErrors.Invalid, SignUpFlow.Data(wrong).GetProperty("error").GetString());

        var second = await flow.BeginAsync(host, HostA, source: "198.51.100.104");
        using var fresh = await RecoveryLoginFlow.StartAsync(second);
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);
        using var limited = await RecoveryLoginFlow.PostAsync(second, fresh, Email, codes[0]);

        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
    }

    [Fact]
    public async Task Blocked_a_Passkey_only_User_blocked_is_invalid_alike_and_nothing_is_used()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        await RecoveryLoginFlow.AddSessionsAsync(flow, user, 1);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        using var wrong = await RecoveryLoginFlow.PostAsync(browser, step, Email, MfaRecoveryCodeFlow.Wrong(codes));
        var expected = await RecoveryLoginFlow.DescribeAsync(wrong);
        var jobs = await flow.EmailJobsAsync();
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");

        using var blocked = await RecoveryLoginFlow.PostAsync(browser, step, Email, codes[0]);

        // Not Blocked account: that would tell the address is an account's.
        Assert.Equal(expected, await RecoveryLoginFlow.DescribeAsync(blocked));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL"));
        Assert.Equal(jobs, await flow.EmailJobsAsync());
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.UsedEvent));
        Assert.Equal(2L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
    }

    [Fact]
    public async Task Abandon_leaving_the_required_Passkey_keeps_no_Session_and_another_code_starts_again()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var first = await flow.BeginAsync(host, HostA);
        using (var step = await RecoveryLoginFlow.StartAsync(first))
        using (var offer = await RecoveryLoginFlow.UseAsync(first, step, Email, codes[0]))
        {
            Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
        }

        // A new authorization request is at Login, with no Session.
        var second = await flow.BeginAsync(host, HostA);
        using var login = await second.PageAsync();
        Assert.Equal(StepNames.Login, SignUpFlow.Name(login));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));

        // Another code holds the User at the required Passkey again.
        using var again = await RecoveryLoginFlow.StartAsync(second);
        using var offered = await RecoveryLoginFlow.UseAsync(second, again, Email, codes[1]);
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offered));
        Assert.True(SignUpFlow.Data(offered).GetProperty("required").GetBoolean());
        Assert.Equal(2L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Custody_down_at_the_code_answers_503_keeps_nothing_and_the_same_code_then_works()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        await RecoveryLoginFlow.AddSessionsAsync(flow, user, 1);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        var before = await EnrolmentFlow.TransactionAsync(flow);
        host.Custody.Failing.Add(KeyOperation.Hmac);

        using var response = await RecoveryLoginFlow.PostAsync(browser, step, Email, codes[0]);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL"));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));

        host.Custody.Failing.Clear();
        using var offer = await RecoveryLoginFlow.UseAsync(browser, step, Email, codes[0]);
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
    }

    [Fact]
    public async Task Cross_Tenant_As_code_at_Tenant_B_is_invalid_and_As_transaction_at_B_is_refused_with_nothing_used()
    {
        var (flow, user) = await SetUpAsync();
        var tenantB = flow.Flow.B.TenantId;
        var clientB = await flow.Database.CreateWebClientAsync(tenantB, [CodeFlowSetup.Callback]);
        await flow.Database.ExecuteAsync(TestTenants.EnableConnectionsSql(tenantB));
        await using var host = await flow.StartHostAsync();
        var codesA = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var eventsA = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        // A's address and A's code at B: no such account in B, refused as any other.
        var atB = await flow.BeginAsync(host, HostB, clientId: clientB.ClientId);
        using var step = await RecoveryLoginFlow.StartAsync(atB);
        using var refused = await RecoveryLoginFlow.UseAsync(atB, step, Email, codesA[0]);
        Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(refused));
        Assert.Equal(RecoveryLoginErrors.Invalid, SignUpFlow.Data(refused).GetProperty("error").GetString());
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenantB}' AND type_code = '{RecoveryLoginFlow.FailedEvent}'"));

        // A's transaction, carried to B's host: refused at the lookup.
        var atA = await flow.BeginAsync(host, HostA);
        using var stepA = await RecoveryLoginFlow.StartAsync(atA);
        var eventsAfterStart = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var carried = new HostedBrowser(host, HostB);
        carried.Cookies[ProtocolContract.TransactionCookie] = atA.Http.Cookies[ProtocolContract.TransactionCookie];
        using var foreign = await carried.PostAsync(
            ProtocolContract.RecoveryLoginPath,
            new { stepVersion = SignUpBrowser.Version(stepA), email = Email, code = codesA[0] },
            SignUpBrowser.Csrf(stepA));

        Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM recovery_code WHERE used_at IS NOT NULL"));
        Assert.True(eventsAfterStart > eventsA);
        Assert.Equal(eventsAfterStart, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM user_session"));
    }

    /// <summary>Tenant A, its database Connection on, and a Passkey-only User: no password, one Passkey.</summary>
    private async Task<(SignUpFlow Flow, Guid User)> SetUpAsync()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var user = await RecoveryLoginFlow.AddPasskeyOnlyUserAsync(flow, Email);
        return (flow, user);
    }
}

/// <summary>Story 6.8b's shared steps: a Passkey-only User, Login's "Use a recovery code", its Continue and its Back.</summary>
internal static class RecoveryLoginFlow
{
    public const string FailedEvent = "authentication.recovery_login.failed";
    public const string UsedEvent = "identity.recovery_code.used";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>Limits under which one counted refusal puts the source over.</summary>
    public static RecoveryLoginLimits OneRefusal { get; } = new(
        new("signin.recovery_login.tenant", 10_000, TimeSpan.FromMinutes(15)),
        new("signin.recovery_login.source", 1, TimeSpan.FromMinutes(15)));

    /// <summary>Limits no test reaches by accident.</summary>
    public static RecoveryLoginLimits Generous { get; } = new(
        new("signin.recovery_login.tenant", 10_000, TimeSpan.FromMinutes(15)),
        new("signin.recovery_login.source", 10_000, TimeSpan.FromMinutes(15)));

    /// <summary>A verified User of Tenant A with <paramref name="email"/>, no password and one Passkey.</summary>
    public static async Task<Guid> AddPasskeyOnlyUserAsync(SignUpFlow flow, string email)
    {
        var user = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at) VALUES ('{flow.TenantA}', '{user}', '{email}', now())");
        await EnrolmentFlow.AddPasskeyRowAsync(flow, user);
        return user;
    }

    /// <summary><paramref name="count"/> live Sessions of <paramref name="user"/>, as earlier Passkey sign-ins leave them.</summary>
    public static async Task AddSessionsAsync(SignUpFlow flow, Guid user, int count)
    {
        for (var i = 0; i < count; i++)
        {
            var session = Guid.CreateVersion7();
            await flow.Database.ExecuteAsync(
                "INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at) "
                + $"VALUES ('{flow.TenantA}', '{session}', '{user}', sha256(convert_to('{session}', 'UTF8')), ARRAY['pop','user','mfa'], now(), "
                + "now() + interval '3 days', now() + interval '7 days', now())");
        }
    }

    /// <summary>"Use a recovery code" from the page's Login step.</summary>
    public static async Task<JsonDocument> StartAsync(SignUpBrowser browser)
    {
        var login = await browser.Http.LoginStepAsync();
        var step = await browser.PostAsync(ProtocolContract.RecoveryLoginStartPath, new { stepVersion = login.StepVersion }, login.Csrf);
        Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(step));
        return step;
    }

    /// <summary>"Back to login" at "Use a recovery code".</summary>
    public static Task<JsonDocument> BackAsync(SignUpBrowser browser, JsonDocument step) =>
        browser.PostAsync(ProtocolContract.RecoveryLoginBackPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

    /// <summary>"Continue" at "Use a recovery code", answered 200.</summary>
    public static Task<JsonDocument> UseAsync(SignUpBrowser browser, JsonDocument step, string email, string code) =>
        browser.PostAsync(ProtocolContract.RecoveryLoginPath, new { stepVersion = SignUpBrowser.Version(step), email, code }, SignUpBrowser.Csrf(step));

    /// <summary>"Continue" at "Use a recovery code", whatever it answers.</summary>
    public static Task<HttpResponseMessage> PostAsync(SignUpBrowser browser, JsonDocument step, string email, string code) =>
        browser.Http.PostAsync(ProtocolContract.RecoveryLoginPath, new { stepVersion = SignUpBrowser.Version(step), email, code }, SignUpBrowser.Csrf(step));

    /// <summary>A response as the client receives it: status, every header but Date, and the body.</summary>
    public static async Task<string> DescribeAsync(HttpResponseMessage response)
    {
        var text = new StringBuilder();
        text.Append((int)response.StatusCode).Append('\n');
        foreach (var header in response.Headers.Concat(response.Content.Headers)
            .Where(h => !h.Key.Equals("Date", StringComparison.OrdinalIgnoreCase))
            .OrderBy(h => h.Key, StringComparer.OrdinalIgnoreCase))
        {
            text.Append(header.Key).Append(": ").AppendJoin(", ", header.Value).Append('\n');
        }

        text.Append('\n').Append(await response.Content.ReadAsStringAsync(Cancellation));
        return text.ToString();
    }
}
