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
/// the Passkey then starts the Session (amr <c>pop user mfa</c>, <c>authentication.recovery_login.succeeded</c>), removes every
/// other WebAuthn credential of the User, retires the codes left and issues a new set, with no second notice. A wrong or used
/// code, an account with a password, one with only a security key, an unknown address, a blocked or deleted User and input that
/// isn't an address and a code are answered byte for byte alike with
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
    private const string KeyOnlyEmail = "key.only@example.com";
    private const string DeletedEmail = "deleted.user@example.com";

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
            ["email", "emailRecovery", "error", "tenant"],
            SignUpFlow.Data(step).EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("email").ValueKind);
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("error").ValueKind);

        // Story 6.9b: email recovery isn't allowed in this Tenant, so "No codes? Recover by email" doesn't show.
        Assert.False(SignUpFlow.Data(step).GetProperty("emailRecovery").GetBoolean());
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
    [Trait("FR-48", "Recovery Code used")]
    public async Task Valid_a_Passkey_only_Users_code_ends_every_Session_notifies_and_asks_for_a_new_Passkey_with_no_Session()
    {
        var (flow, user) = await SetUpAsync();
        var (other, _) = await flow.AddPasswordUserAsync(PasswordEmail);
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        await RecoveryLoginFlow.AddSessionsAsync(flow, user, 2);
        var family = await RecoveryLoginFlow.AddSessionWithFamilyAsync(flow, user);
        await RecoveryLoginFlow.AddSessionsAsync(flow, other, 1);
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

        // Every earlier Session ended for a credential change, at once, its Token Family and refresh token revoked; no Session of
        // the User is live, and another User's Session is untouched.
        Assert.Equal(0L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL"));
        Assert.Equal(3L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND end_reason = 'credential_change'"));
        Assert.Equal(1L, await flow.RowsAsync("authorization", $"id = '{family.Family}' AND status = 'revoked'"));
        Assert.Equal(1L, await flow.RowsAsync("token", $"id = '{family.Token}' AND status = 'revoked'"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{other}' AND ended_at IS NULL"));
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

        // The code left of the old set is retired and a new set issued, whose reveal follows; the Session's cookie is set now.
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(created));
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(1L, await flow.RowsAsync(
            "user_session", $"user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pop','user','mfa']::text[]"));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}'"));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND confirmed_at IS NULL AND used_at IS NULL"));

        // The new Passkey replaced the lost one, which was removed with its event.
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.EventsAsync(RecoveryLoginFlow.PasskeyRemovedEvent));

        // Not a password sign-in: the recovery's own event, the User as Actor and target.
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = '{RecoveryLoginFlow.SucceededEvent}' "
            + $"AND actor_kind = 'user' AND actor_id = '{user}' AND target_kind = 'user' AND target_id = '{user}'"));

        // The new set confirmed, the redirect resumes the authorization request with a code.
        using var confirmed = await browser.PostAsync(
            ProtocolContract.RecoveryCodesConfirmPath, new { stepVersion = SignUpBrowser.Version(created), saved = true }, SignUpBrowser.Csrf(created));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(confirmed));
        using var resumed = await browser.FollowAsync(SignUpFlow.Data(confirmed).GetProperty("location").GetString()!);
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

        // A password-less User holding only a security key, and a deleted Passkey-only User: neither may use a code here.
        var keyOnly = await RecoveryLoginFlow.AddPasskeyOnlyUserAsync(flow, KeyOnlyEmail, kind: "security_key");
        var deleted = await RecoveryLoginFlow.AddPasskeyOnlyUserAsync(flow, DeletedEmail);

        // A held clock, so the step's life is the same in every answer.
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, time: new MidStepTime(), configure: services => services.AddSingleton(RecoveryLoginFlow.Generous));
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user, count: 3);
        var passwordCodes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, withPassword);
        var keyOnlyCodes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, keyOnly);
        var deletedCodes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, deleted);
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{deleted}'");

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
            (KeyOnlyEmail, keyOnlyCodes[0]),
            (DeletedEmail, deletedCodes[0]),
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
        Assert.Equal(6L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", $"user_id IN ('{withPassword}', '{keyOnly}', '{deleted}') AND used_at IS NOT NULL"));

        // Every refusal counted alike, under the source's limit and the Tenant's.
        Assert.Equal(6L, await RecoveryLoginFlow.AttemptsAsync(flow, RecoveryLoginFlow.SourcePolicy));
        Assert.Equal(6L, await RecoveryLoginFlow.AttemptsAsync(flow, RecoveryLoginFlow.TenantPolicy));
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

        // A body with no email, or no code, is malformed alike.
        var version = SignUpBrowser.Version(step);
        foreach (var body in new object[] { new { stepVersion = version, code = codes[0] }, new { stepVersion = version, email = Email } })
        {
            using var response = await browser.Http.PostAsync(ProtocolContract.RecoveryLoginPath, body, SignUpBrowser.Csrf(step));
            Assert.Equal(expected, await RecoveryLoginFlow.DescribeAsync(response));
        }

        // Nothing looked up or used, each refusal logged and counted as any other is.
        var refusals = 1L + malformed.Length + 2;
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(refusals, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
        Assert.Equal(refusals, await RecoveryLoginFlow.AttemptsAsync(flow, RecoveryLoginFlow.SourcePolicy));
        Assert.Equal(refusals, await RecoveryLoginFlow.AttemptsAsync(flow, RecoveryLoginFlow.TenantPolicy));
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

        // Counted as the wrong code was.
        Assert.Equal(2L, await RecoveryLoginFlow.AttemptsAsync(flow, RecoveryLoginFlow.SourcePolicy));
        Assert.Equal(2L, await RecoveryLoginFlow.AttemptsAsync(flow, RecoveryLoginFlow.TenantPolicy));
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

        // Tenant B has its own Passkey-only User with the same address, their own codes and a live Session.
        var userB = await RecoveryLoginFlow.AddPasskeyOnlyUserAsync(flow, Email, tenantId: tenantB);
        var sessionB = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            "INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at) "
            + $"VALUES ('{tenantB}', '{sessionB}', '{userB}', sha256(convert_to('{sessionB}', 'UTF8')), ARRAY['pop','user','mfa'], now(), "
            + "now() + interval '3 days', now() + interval '7 days', now())");
        await using var host = await flow.StartHostAsync();
        var codesA = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, tenantB, userB);
        var eventsA = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        // A's address and A's code at B: B's User of that address holds no such code, refused as any other.
        var atB = await flow.BeginAsync(host, HostB, clientId: clientB.ClientId);
        using var step = await RecoveryLoginFlow.StartAsync(atB);
        using var refused = await RecoveryLoginFlow.UseAsync(atB, step, Email, codesA[0]);
        Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(refused));
        Assert.Equal(RecoveryLoginErrors.Invalid, SignUpFlow.Data(refused).GetProperty("error").GetString());
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenantB}' AND type_code = '{RecoveryLoginFlow.FailedEvent}'"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM recovery_code WHERE tenant_id = '{tenantB}' AND used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{tenantB}' AND id = '{sessionB}' AND ended_at IS NULL"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM signin_transaction WHERE tenant_id = '{tenantB}' AND enrolling_user_id IS NOT NULL"));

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
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(1L, await flow.CountAsync($"SELECT count(*) FROM user_session WHERE tenant_id = '{tenantB}' AND ended_at IS NULL"));
    }

    [Fact]
    public async Task Then_enrol_removes_the_lost_credentials_reissues_the_codes_notifies_once_and_leaves_one_Session()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var user = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at) VALUES ('{flow.TenantA}', '{user}', '{Email}', now())");

        // The lost device's Passkey, and a security key, both the User's.
        using var lost = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        using var offer = await RecoveryLoginFlow.UseAsync(browser, step, Email, codes[0]);
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));

        // A Session started for the User after the code's use, before the new Passkey: it ends too.
        await RecoveryLoginFlow.AddSessionsAsync(flow, user, 1);

        using var options = await EnrolmentFlow.OptionsAsync(browser, offer);
        using var authenticator = new SoftwareAuthenticator();
        using var created = await EnrolmentFlow.CreateAsync(
            browser, options, authenticator.Attest(SignUpFlow.Data(options).GetProperty("options"), browser.Http.Origin));
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(created));

        // Exactly one live Session, the new one, amr pop user mfa; the one started meanwhile ended for a credential change.
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pop','user','mfa']::text[]"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND end_reason = 'credential_change'"));

        // The new Passkey alone is left: the lost Passkey and the security key are gone, each with its event, no detail.
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync(
            "webauthn_credential", $"user_id = '{user}' AND kind = 'passkey' AND credential_id = decode('{Convert.ToHexStringLower(authenticator.CredentialId)}', 'hex')"));
        foreach (var removed in new[] { RecoveryLoginFlow.PasskeyRemovedEvent, RecoveryLoginFlow.SecurityKeyRemovedEvent })
        {
            Assert.Equal(1L, await flow.CountAsync(
                $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{removed}' AND actor_kind = 'user' "
                + $"AND actor_id = '{user}' AND target_kind = 'user' AND target_id = '{user}' "
                + "AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));
        }

        // The old codes are retired and a new set issued, pending its reveal.
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}'"));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND confirmed_at IS NULL AND used_at IS NULL"));

        // One security notice in all: the code's; the new Passkey sends no second one.
        Assert.Single(host.Jobs.Jobs, j => j.UserId == user && j.TemplateId == NotificationsContract.SecurityNotificationTemplate);
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));
        Assert.Equal(1L, await flow.EventsAsync(RecoveryLoginFlow.SucceededEvent));

        // The lost Passkey no longer signs in at Login; the new one does.
        var other = await flow.BeginAsync(host, HostA, source: "198.51.100.110");
        using (var stale = await RecoveryLoginFlow.PasskeyOptionsAsync(other))
        using (var refused = await RecoveryLoginFlow.PasskeySignInAsync(other, stale, lost.Assert(SignUpFlow.Data(stale).GetProperty("passkeyOptions"), other.Http.Origin)))
        {
            Assert.Equal(StepNames.Login, SignUpFlow.Name(refused));
            Assert.Equal("passkey_failed", SignUpFlow.Data(refused).GetProperty("error").GetString());
        }

        var fresh = await flow.BeginAsync(host, HostA, source: "198.51.100.111");
        using var signInOptions = await RecoveryLoginFlow.PasskeyOptionsAsync(fresh);
        using var signedIn = await RecoveryLoginFlow.PasskeySignInAsync(
            fresh, signInOptions, authenticator.Assert(SignUpFlow.Data(signInOptions).GetProperty("passkeyOptions"), fresh.Http.Origin));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(signedIn));
    }

    [Fact]
    public async Task Abandon_in_the_same_browser_a_new_authorization_request_starts_no_Session_without_the_Passkey()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var browser = await flow.BeginAsync(host, HostA);
        using (var step = await RecoveryLoginFlow.StartAsync(browser))
        using (var offer = await RecoveryLoginFlow.UseAsync(browser, step, Email, codes[0]))
        {
            Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
        }

        // The same browser, a new authorization request: to Login, with no Session, no cookie and no code.
        using (var again = await browser.Http.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New())))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(again), $"The authorization request answered {(int)again.StatusCode}.");
        }

        using var page = await browser.PageAsync();
        Assert.Contains(SignUpFlow.Name(page), new[] { StepNames.Login, StepNames.Passkey });
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Origin_and_CSRF_a_request_without_either_is_refused_on_every_route_with_nothing_read_written_or_counted()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var browser = await flow.BeginAsync(host, HostA);
        var cookie = browser.Http.Cookies[ProtocolContract.TransactionCookie];
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        async Task AssertRefusedAsync(string path, object body, string csrf)
        {
            var before = await EnrolmentFlow.TransactionAsync(flow);
            foreach (var (sentCsrf, origin) in new (string?, string?)[]
            {
                (null, null),
                ("not-the-token", null),
                (csrf, HostedBrowser.NoOrigin),
                (csrf, "https://evil.example"),
            })
            {
                using var refused = await browser.Http.PostAsync(path, body, sentCsrf, origin);
                Assert.NotEqual(HttpStatusCode.OK, refused.StatusCode);
                Assert.True(refused.StatusCode < HttpStatusCode.InternalServerError, $"{path} answered {(int)refused.StatusCode}.");
                browser.Http.Cookies[ProtocolContract.TransactionCookie] = cookie;
            }

            Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        }

        var login = await browser.Http.LoginStepAsync();
        await AssertRefusedAsync(ProtocolContract.RecoveryLoginStartPath, new { stepVersion = login.StepVersion }, login.Csrf);

        using var step = await RecoveryLoginFlow.StartAsync(browser);
        var version = SignUpBrowser.Version(step);
        await AssertRefusedAsync(ProtocolContract.RecoveryLoginPath, new { stepVersion = version, email = Email, code = codes[0] }, SignUpBrowser.Csrf(step));
        await AssertRefusedAsync(ProtocolContract.RecoveryLoginBackPath, new { stepVersion = version }, SignUpBrowser.Csrf(step));

        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
        Assert.Equal(0L, await RecoveryLoginFlow.AttemptsAsync(flow, RecoveryLoginFlow.SourcePolicy));
        Assert.Equal(0L, await RecoveryLoginFlow.AttemptsAsync(flow, RecoveryLoginFlow.TenantPolicy));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));

        // The refusals left the transaction as it was: the code still works.
        using var offer = await RecoveryLoginFlow.UseAsync(browser, step, Email, codes[0]);
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
    }

    [Fact]
    public async Task Step_version_stale_or_ahead_on_every_route_answers_the_current_step_unchanged_and_computes_no_HMAC()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var browser = await flow.BeginAsync(host, HostA);
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        var login = await browser.Http.LoginStepAsync();
        var atLogin = await EnrolmentFlow.TransactionAsync(flow);
        foreach (var version in new[] { login.StepVersion - 1, login.StepVersion + 1 })
        {
            using var answered = await browser.PostAsync(ProtocolContract.RecoveryLoginStartPath, new { stepVersion = version }, login.Csrf);
            Assert.Equal(StepNames.Login, SignUpFlow.Name(answered));
            Assert.Equal(atLogin, await EnrolmentFlow.TransactionAsync(flow));
        }

        using var step = await RecoveryLoginFlow.StartAsync(browser);
        var current = SignUpBrowser.Version(step);
        var atStep = await EnrolmentFlow.TransactionAsync(flow);
        foreach (var version in new[] { current - 1, current + 1 })
        {
            using var continued = await browser.PostAsync(
                ProtocolContract.RecoveryLoginPath, new { stepVersion = version, email = Email, code = codes[0] }, SignUpBrowser.Csrf(step));
            Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(continued));
            Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(continued).GetProperty("error").ValueKind);

            using var back = await browser.PostAsync(ProtocolContract.RecoveryLoginBackPath, new { stepVersion = version }, SignUpBrowser.Csrf(step));
            Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(back));
            Assert.Equal(atStep, await EnrolmentFlow.TransactionAsync(flow));
        }

        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
    }

    [Fact]
    public async Task Connection_disabled_at_the_step_answers_Generic_error_computes_no_HMAC_and_uses_no_code()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        await flow.Database.ExecuteAsync($"UPDATE application_connection SET enabled = false WHERE tenant_id = '{flow.TenantA}'");
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        using var response = await RecoveryLoginFlow.PostAsync(browser, step, Email, codes[0]);
        using var answered = await HostedBrowser.StepAsync(response);

        Assert.Equal(StepNames.GenericError, SignUpFlow.Name(answered));
        Assert.Equal("temporarily_unavailable", SignUpFlow.Data(answered).GetProperty("code").GetString());
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "enrolling_user_id IS NOT NULL"));
    }

    [Fact]
    public async Task Recover_by_email_goes_straight_to_Forgot_password_with_the_email_typed_and_looks_nothing_up()
    {
        var (flow, user) = await SetUpAsync();
        await EmailRecoveryFlow.AllowAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync(resetLimits: SignUpFlow.GenerousReset);
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        Assert.True(SignUpFlow.Data(step).GetProperty("emailRecovery").GetBoolean());
        var jobs = host.Jobs.Jobs.Count;
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        using var forgot = await RecoveryLoginFlow.ResetAsync(browser, step, "  Passkey.Only@Example.com ");

        // Forgot password, the address typed carried (normalized) and stored as the transaction's identifier.
        Assert.Equal(StepNames.ForgotPassword, SignUpFlow.Name(forgot));
        Assert.Equal(Email, SignUpFlow.Data(forgot).GetProperty("email").GetString());
        Assert.Equal(SignUpBrowser.Version(step) + 1, SignUpBrowser.Version(forgot));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"completed_steps = ARRAY['identifier', 'reset']::text[] AND identifier = '{Email}' AND enrolling_user_id IS NULL"));

        // Nothing about the address was looked up or sent: no email, no HMAC, no code used, no failure.
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(0L, await flow.EventsAsync(RecoveryLoginFlow.FailedEvent));

        // The page shows the same Forgot password, and "Send reset link" from it sends the Passkey-only User the offer.
        using (var page = await browser.PageAsync())
        {
            Assert.Equal(StepNames.ForgotPassword, SignUpFlow.Name(page));
            Assert.Equal(Email, SignUpFlow.Data(page).GetProperty("email").GetString());
        }

        using var sent = await browser.RequestResetAsync(forgot, Email);
        Assert.Equal(StepNames.LinkSent, SignUpFlow.Name(sent));
        var offer = Assert.Single(host.Jobs.Jobs.Skip(jobs));
        Assert.Equal(NotificationsContract.EmailRecoveryOfferTemplate, offer.TemplateId);
        Assert.Equal(user, offer.UserId);
    }

    [Fact]
    public async Task Recover_by_email_with_no_valid_address_typed_is_Forgot_password_with_none()
    {
        var (flow, _) = await SetUpAsync();
        await EmailRecoveryFlow.AllowAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);

        using var forgot = await RecoveryLoginFlow.ResetAsync(browser, step, "not an address");

        Assert.Equal(StepNames.ForgotPassword, SignUpFlow.Name(forgot));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(forgot).GetProperty("email").ValueKind);
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "completed_steps = ARRAY['identifier', 'reset']::text[] AND identifier IS NULL"));
    }

    [Theory]
    [InlineData("not_allowed")]
    [InlineData("always")]
    [InlineData("connection_disabled")]
    public async Task Recover_by_email_where_the_step_doesnt_offer_it_answers_the_current_step_and_writes_nothing(string why)
    {
        var (flow, _) = await SetUpAsync();
        await EmailRecoveryFlow.AllowAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        switch (why)
        {
            case "not_allowed":
                await flow.Database.ExecuteAsync($"UPDATE tenant_settings SET email_recovery_allowed = false WHERE tenant_id = '{flow.TenantA}'");
                break;
            case "always":
                await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
                break;
            default:
                await flow.Database.ExecuteAsync($"UPDATE application_connection SET enabled = false WHERE tenant_id = '{flow.TenantA}'");
                break;
        }

        var before = await EnrolmentFlow.TransactionAsync(flow);
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        using var response = await browser.Http.PostAsync(
            ProtocolContract.RecoveryLoginResetPath, new { stepVersion = SignUpBrowser.Version(step), email = Email }, SignUpBrowser.Csrf(step));
        using var answered = await HostedBrowser.StepAsync(response);

        if (why == "connection_disabled")
        {
            Assert.Equal(StepNames.GenericError, SignUpFlow.Name(answered));
        }
        else
        {
            Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(answered));
            Assert.False(SignUpFlow.Data(answered).GetProperty("emailRecovery").GetBoolean());
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
    }

    [Fact]
    public async Task Recover_by_email_off_the_step_or_with_a_stale_version_answers_the_current_step_and_writes_nothing()
    {
        var (flow, _) = await SetUpAsync();
        await EmailRecoveryFlow.AllowAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);

        // At Login: not the step.
        var login = await browser.Http.LoginStepAsync();
        var atLogin = await EnrolmentFlow.TransactionAsync(flow);
        using (var answered = await browser.PostAsync(ProtocolContract.RecoveryLoginResetPath, new { stepVersion = login.StepVersion, email = Email }, login.Csrf))
        {
            Assert.Equal(StepNames.Login, SignUpFlow.Name(answered));
            Assert.Equal(atLogin, await EnrolmentFlow.TransactionAsync(flow));
        }

        // At the step, a version behind or ahead.
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        var current = SignUpBrowser.Version(step);
        var atStep = await EnrolmentFlow.TransactionAsync(flow);
        foreach (var version in new[] { current - 1, current + 1 })
        {
            using var answered = await browser.PostAsync(ProtocolContract.RecoveryLoginResetPath, new { stepVersion = version, email = Email }, SignUpBrowser.Csrf(step));
            Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(answered));
            Assert.Equal(atStep, await EnrolmentFlow.TransactionAsync(flow));
        }

        // Without a step version at all: refused as malformed.
        using (var malformed = await browser.Http.PostAsync(ProtocolContract.RecoveryLoginResetPath, new { email = Email }, SignUpBrowser.Csrf(step)))
        {
            Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
        }

        Assert.Equal(atStep, await EnrolmentFlow.TransactionAsync(flow));

        // Past it, at Forgot password, a second request answers Forgot password unchanged.
        using var forgot = await RecoveryLoginFlow.ResetAsync(browser, step, Email);
        var atForgot = await EnrolmentFlow.TransactionAsync(flow);
        using var again = await browser.PostAsync(
            ProtocolContract.RecoveryLoginResetPath, new { stepVersion = SignUpBrowser.Version(forgot), email = "other@example.com" }, SignUpBrowser.Csrf(forgot));
        Assert.Equal(StepNames.ForgotPassword, SignUpFlow.Name(again));
        Assert.Equal(Email, SignUpFlow.Data(again).GetProperty("email").GetString());
        Assert.Equal(atForgot, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    public async Task Recover_by_email_without_the_Origin_or_the_CSRF_token_is_refused_with_nothing_written()
    {
        var (flow, _) = await SetUpAsync();
        await EmailRecoveryFlow.AllowAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);
        var cookie = browser.Http.Cookies[ProtocolContract.TransactionCookie];
        using var step = await RecoveryLoginFlow.StartAsync(browser);
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var body = new { stepVersion = SignUpBrowser.Version(step), email = Email };

        foreach (var (sentCsrf, origin) in new (string?, string?)[]
        {
            (null, null),
            ("not-the-token", null),
            (SignUpBrowser.Csrf(step), HostedBrowser.NoOrigin),
            (SignUpBrowser.Csrf(step), "https://evil.example"),
        })
        {
            using var refused = await browser.Http.PostAsync(ProtocolContract.RecoveryLoginResetPath, body, sentCsrf, origin);
            Assert.NotEqual(HttpStatusCode.OK, refused.StatusCode);
            Assert.True(refused.StatusCode < HttpStatusCode.InternalServerError, $"answered {(int)refused.StatusCode}.");
            browser.Http.Cookies[ProtocolContract.TransactionCookie] = cookie;
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));

        // The step still moves with both.
        using var forgot = await RecoveryLoginFlow.ResetAsync(browser, step, Email);
        Assert.Equal(StepNames.ForgotPassword, SignUpFlow.Name(forgot));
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
    public const string SucceededEvent = "authentication.recovery_login.succeeded";
    public const string UsedEvent = "identity.recovery_code.used";
    public const string PasskeyRemovedEvent = "identity.passkey.removed";
    public const string SecurityKeyRemovedEvent = "identity.security_key.removed";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>Limits under which one counted refusal puts the source over.</summary>
    public static RecoveryLoginLimits OneRefusal { get; } = new(
        new("signin.recovery_login.tenant", 10_000, TimeSpan.FromMinutes(15)),
        new("signin.recovery_login.source", 1, TimeSpan.FromMinutes(15)));

    /// <summary>Limits no test reaches by accident.</summary>
    public static RecoveryLoginLimits Generous { get; } = new(
        new("signin.recovery_login.tenant", 10_000, TimeSpan.FromMinutes(15)),
        new("signin.recovery_login.source", 10_000, TimeSpan.FromMinutes(15)));

    public const string SourcePolicy = "signin.recovery_login.source";
    public const string TenantPolicy = "signin.recovery_login.tenant";

    /// <summary>
    /// A verified User of Tenant A (or <paramref name="tenantId"/>) with <paramref name="email"/>, no password and one WebAuthn
    /// credential of <paramref name="kind"/>: a Passkey by default.
    /// </summary>
    public static async Task<Guid> AddPasskeyOnlyUserAsync(SignUpFlow flow, string email, string kind = "passkey", Guid? tenantId = null)
    {
        var user = Guid.CreateVersion7();
        var tenant = tenantId ?? flow.TenantA;
        await flow.Database.ExecuteAsync(
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at) VALUES ('{tenant}', '{user}', '{email}', now()); "
            + "INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up) "
            + $"VALUES ('{tenant}', gen_random_uuid(), '{user}', '{kind}', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), decode('01', 'hex'), 0, "
            + "gen_random_uuid(), false, false)");
        return user;
    }

    /// <summary>How many refusals Tenant A counted under <paramref name="policy"/>, across every source and window.</summary>
    public static Task<long> AttemptsAsync(SignUpFlow flow, string policy) =>
        flow.CountAsync($"SELECT coalesce(sum(attempts), 0)::bigint FROM tenant_attempt WHERE tenant_id = '{flow.TenantA}' AND policy = '{policy}'");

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

    /// <summary>
    /// A live Session of <paramref name="user"/> with one Token Family of Tenant A's Application holding a valid refresh token:
    /// the Session's, the family's (<c>authorization</c>) and the token's IDs.
    /// </summary>
    public static async Task<(Guid Session, Guid Family, Guid Token)> AddSessionWithFamilyAsync(SignUpFlow flow, Guid user)
    {
        var (session, family, token) = (Guid.CreateVersion7(), Guid.CreateVersion7(), Guid.CreateVersion7());
        await flow.Database.ExecuteAsync(
            $"""
            INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at)
            VALUES ('{flow.TenantA}', '{session}', '{user}', sha256(convert_to('{session}', 'UTF8')), ARRAY['pop','user','mfa'], now(),
                    now() + interval '3 days', now() + interval '7 days', now());
            INSERT INTO "authorization" (tenant_id, id, application_id, user_session_id, status, type, concurrency_token)
            SELECT '{flow.TenantA}', '{family}', a.id, '{session}', 'valid', 'ad-hoc', gen_random_uuid()
            FROM application a WHERE a.tenant_id = '{flow.TenantA}' ORDER BY a.id LIMIT 1;
            INSERT INTO token (tenant_id, id, application_id, authorization_id, type, status, concurrency_token)
            SELECT '{flow.TenantA}', '{token}', z.application_id, '{family}', 'refresh_token', 'valid', gen_random_uuid()
            FROM "authorization" z WHERE z.tenant_id = '{flow.TenantA}' AND z.id = '{family}';
            """);
        return (session, family, token);
    }

    /// <summary>"Use a recovery code" from the page's Login step.</summary>
    public static async Task<JsonDocument> StartAsync(SignUpBrowser browser)
    {
        var login = await browser.Http.LoginStepAsync();
        var step = await browser.PostAsync(ProtocolContract.RecoveryLoginStartPath, new { stepVersion = login.StepVersion }, login.Csrf);
        Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(step));
        return step;
    }

    /// <summary>A browser's Login with Passkey sign-in's request options, as "Sign in with a passkey" asks for them.</summary>
    public static async Task<JsonDocument> PasskeyOptionsAsync(SignUpBrowser browser)
    {
        var login = await browser.Http.LoginStepAsync();
        var options = await browser.PostAsync(ProtocolContract.PasskeySignInOptionsPath, new { stepVersion = login.StepVersion }, login.Csrf);
        Assert.Equal(StepNames.Login, SignUpFlow.Name(options));
        return options;
    }

    /// <summary>Passkey sign-in at Login with <paramref name="credential"/>, answered 200.</summary>
    public static Task<JsonDocument> PasskeySignInAsync(SignUpBrowser browser, JsonDocument step, string credential)
    {
        using var parsed = JsonDocument.Parse(credential);
        return browser.PostAsync(
            ProtocolContract.PasskeySignInPath, new { stepVersion = SignUpBrowser.Version(step), credential = parsed.RootElement.Clone() }, SignUpBrowser.Csrf(step));
    }

    /// <summary>"Back to login" at "Use a recovery code".</summary>
    public static Task<JsonDocument> BackAsync(SignUpBrowser browser, JsonDocument step) =>
        browser.PostAsync(ProtocolContract.RecoveryLoginBackPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

    /// <summary>Story 6.9b: "No codes? Recover by email" at "Use a recovery code" with <paramref name="email"/>, answered 200.</summary>
    public static Task<JsonDocument> ResetAsync(SignUpBrowser browser, JsonDocument step, string email) =>
        browser.PostAsync(ProtocolContract.RecoveryLoginResetPath, new { stepVersion = SignUpBrowser.Version(step), email }, SignUpBrowser.Csrf(step));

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
