using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.8a (FR-27, FR-48): under an MFA policy of Always, a User held at the MFA challenge who holds a confirmed, unused
/// Recovery Code sees "Recovery code" last at "Choose another method", and one of their codes, however typed, stands in for the
/// second factor once: the Session starts (amr <c>pwd mfa</c>), the code is used, <c>identity.recovery_code.used</c> is written,
/// every other Session of the User ends and the security notice is enqueued, all in one command. A wrong, used, another User's
/// or another Tenant's code is answered alike with <c>recovery_code_invalid</c> and counted, in the transaction's shared failures
/// and under <c>signin.recovery_code.*</c>; input that isn't a code counts nothing. Through the real Hosted Login surface,
/// PostgreSQL as <c>gk_hosted</c> and OpenBao. No assertion prints a code.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class MfaRecoveryCodeTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.mfa-recovery.test";
    private const string HostB = "beta.mfa-recovery.test";
    private const string Email = "mfa.recovery@example.com";
    private const string OtherEmail = "mfa.recovery.other@example.com";
    private const string UsedEvent = "identity.recovery_code.used";

    [Fact]
    public async Task Listed_a_User_with_an_authenticator_app_and_confirmed_codes_sees_Recovery_code_last_at_the_picker()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);

        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;

        // Never the first challenge: the authenticator app is, with "Try another method".
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(step));
        Assert.True(SignUpFlow.Data(step).GetProperty("otherMethods").GetBoolean());

        using var choice = await MfaWebAuthnFlow.ChooseAsync(browser, step, null);
        Assert.Equal(StepNames.MfaChoice, SignUpFlow.Name(choice));
        Assert.Equal(["totp", "recovery_code"], MfaWebAuthnFlow.Methods(choice));

        // The row moves to "Use a recovery code": no code, nor how many remain, only its error and the link.
        using var recovery = await MfaWebAuthnFlow.ChooseAsync(browser, choice, "recovery_code");
        Assert.Equal(StepNames.MfaRecoveryCode, SignUpFlow.Name(recovery));
        Assert.Equal(
            ["error", "otherMethods", "tenant"],
            SignUpFlow.Data(recovery).EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(recovery).GetProperty("error").ValueKind);
        Assert.True(SignUpFlow.Data(recovery).GetProperty("otherMethods").GetBoolean());
        Assert.Equal(0L, await flow.RowsAsync("user_session"));

        // The page shows the same step, and "Try another method" there opens the picker again.
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.MfaRecoveryCode, SignUpFlow.Name(page));
        using var again = await MfaWebAuthnFlow.ChooseAsync(browser, recovery, null);
        Assert.Equal(StepNames.MfaChoice, SignUpFlow.Name(again));
    }

    [Fact]
    public async Task Not_listed_unconfirmed_or_used_codes_leave_the_authenticator_app_alone_and_choosing_them_is_method_unavailable()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user, count: 1, confirmed: false);
        var used = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user, count: 1);
        await flow.Database.ExecuteAsync(
            $"UPDATE recovery_code SET used_at = now() WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND confirmed_at IS NOT NULL");

        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(step));
        Assert.False(SignUpFlow.Data(step).GetProperty("otherMethods").GetBoolean());
        var before = await EnrolmentFlow.TransactionAsync(flow);
        using var refused = await MfaWebAuthnFlow.PostChooseAsync(browser, step, "recovery_code");
        await MfaWebAuthnFlow.AssertUnavailableAsync(refused);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));

        // Nor is the used code accepted at the endpoint: the transaction isn't at its step.
        using var answered = await MfaRecoveryCodeFlow.VerifyAsync(browser, step, used[0]);
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(answered));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    [Trait("FR-48", "Recovery Code used")]
    public async Task A_used_Recovery_Code_ends_every_other_Session_of_the_User_keeps_the_new_one_and_notifies()
    {
        var (flow, user) = await SetUpAsync(always: false);
        await using var host = await flow.StartHostAsync();

        // Two other live Sessions of the User, from password sign-ins under Never.
        for (var i = 0; i < 2; i++)
        {
            var (_, signedIn) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
            using (signedIn)
            {
                Assert.Equal(StepNames.Redirect, SignUpFlow.Name(signedIn));
            }
        }

        Assert.Equal(2L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL"));
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var __ = recovery;
        var jobs = host.Jobs.Jobs.Count;
        // The capturing enqueuer records uncommitted jobs too: the job table says what was kept.
        var emailJobs = await flow.EmailJobsAsync();

        using var redirect = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, codes[0]);

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        var session = await flow.Database.ScalarAsync<Guid>(
            $"SELECT id FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]");
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"mfa_user_id IS NULL AND authenticated_session_id = '{session}' AND 'authenticated' = ANY (completed_steps)"));

        // The other two ended for a credential change; only the new one is live, with one revocation by the User.
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL"));
        Assert.Equal(2L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND end_reason = 'credential_change' AND id <> '{session}'"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = 'sessions.access.revoked' AND actor_kind = 'user' AND actor_id = '{user}' AND target_id = '{user}'"));

        // The code is used, the other one not; the event names the User as Actor and target, with no detail.
        Assert.Equal(1L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NULL"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{UsedEvent}' AND actor_kind = 'user' AND actor_id = '{user}' "
            + $"AND target_kind = 'user' AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));
        // The two password sign-ins under Never, then this one.
        Assert.Equal(3L, await flow.EventsAsync("authentication.signin.succeeded"));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));

        // The security notice, queued in the same command, carrying no credential. No new codes are issued.
        var notice = Assert.Single(host.Jobs.Jobs.Skip(jobs));
        Assert.Equal(NotificationsContract.SecurityNotificationTemplate, notice.TemplateId);
        Assert.Equal(user, notice.UserId);
        Assert.Null(notice.Credential);
        Assert.Equal(emailJobs + 1, await flow.EmailJobsAsync());
        Assert.Equal(2L, await flow.RowsAsync("recovery_code", $"user_id = '{user}'"));

        // The resume completes the authorization request with a code.
        using var resumed = await browser.FollowAsync(SignUpFlow.Data(redirect).GetProperty("location").GetString()!);
        Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
        Assert.StartsWith(CodeFlowSetup.Callback, resumed.Headers.Location!.OriginalString, StringComparison.Ordinal);
        Assert.Contains("code=", resumed.Headers.Location!.Query, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Formatting_a_code_typed_in_lower_case_with_spaces_or_without_its_hyphen_is_accepted()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user, count: 3);

        foreach (var typed in new[]
        {
            codes[0].ToLowerInvariant(),
            codes[1].Replace("-", " ", StringComparison.Ordinal),
            " " + codes[2].Replace("-", string.Empty, StringComparison.Ordinal).ToLowerInvariant() + " ",
        })
        {
            var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
            using (recovery)
            using (var redirect = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, typed))
            {
                Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
            }
        }

        Assert.Equal(3L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NOT NULL"));
        Assert.Equal(3L, await flow.EventsAsync(UsedEvent));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));
    }

    [Fact]
    public async Task Used_again_a_code_used_once_is_invalid_in_a_new_sign_in_alike_a_wrong_one_and_counted()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (first, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using (recovery)
        using (var redirect = await MfaRecoveryCodeFlow.VerifyAsync(first, recovery, codes[0]))
        {
            Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        }

        // A new sign-in, in another browser: the same code, and a wrong one, are answered alike.
        var (second, again) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var _ = again;
        var emailJobs = await flow.EmailJobsAsync();
        var revoked = await flow.EventsAsync("sessions.access.revoked");
        using var reused = await MfaRecoveryCodeFlow.VerifyAsync(second, again, codes[0]);
        using var wrong = await MfaRecoveryCodeFlow.VerifyAsync(second, again, MfaRecoveryCodeFlow.Wrong(codes));

        // Neither ends a Session or sends a notice.
        Assert.Equal(emailJobs, await flow.EmailJobsAsync());
        Assert.Equal(revoked, await flow.EventsAsync("sessions.access.revoked"));

        Assert.Equal(StepNames.MfaRecoveryCode, SignUpFlow.Name(wrong));
        Assert.Equal(MfaRecoveryCodeErrors.Invalid, SignUpFlow.Data(wrong).GetProperty("error").GetString());
        Assert.Equal(SignUpFlow.Name(wrong), SignUpFlow.Name(reused));
        Assert.Equal(SignUpFlow.Data(wrong).GetRawText(), SignUpFlow.Data(reused).GetRawText());
        Assert.Equal(SignUpBrowser.Version(wrong), SignUpBrowser.Version(reused));

        // Both counted and logged as a failed second factor; one Session, from the first sign-in, and one use.
        Assert.Equal(2L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = 2"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.EventsAsync(UsedEvent));
        Assert.Equal(1L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NULL"));

        // The other code still completes.
        using var next = await MfaRecoveryCodeFlow.VerifyAsync(second, again, codes[1]);
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(next));
    }

    [Fact]
    public async Task Wrong_code_answers_recovery_code_invalid_logs_mfa_failed_and_is_counted_under_the_limit()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(MfaRecoveryCodeFlow.OneWrongCode));
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA, source: "198.51.100.91");
        using var _ = recovery;
        var before = await MfaFlow.TransactionExceptFailuresAsync(flow);
        var emailJobs = await flow.EmailJobsAsync();

        using var wrong = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, MfaRecoveryCodeFlow.Wrong(codes));

        // No Session ended and no notice: only a used code does either.
        Assert.Equal(emailJobs, await flow.EmailJobsAsync());
        Assert.Equal(0L, await flow.EventsAsync("sessions.access.revoked"));

        // The step again; the transaction only counts it.
        Assert.Equal(StepNames.MfaRecoveryCode, SignUpFlow.Name(wrong));
        Assert.Equal(MfaRecoveryCodeErrors.Invalid, SignUpFlow.Data(wrong).GetProperty("error").GetString());
        Assert.True(SignUpFlow.Data(wrong).GetProperty("otherMethods").GetBoolean());
        Assert.Equal(before, await MfaFlow.TransactionExceptFailuresAsync(flow));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = 1"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(2L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NULL"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{MfaFlow.FailedEvent}' AND actor_kind = 'user' "
            + $"AND actor_id = '{user}' AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));
        Assert.Equal(0L, await flow.EventsAsync(UsedEvent));

        // Counted: past a limit of one, the right code is refused before it is checked, and stays unused.
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);
        using var limited = await MfaRecoveryCodeFlow.PostAsync(browser, wrong, codes[0]);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.True(limited.Headers.RetryAfter is not null);
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(2L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Another_Users_code_in_the_same_Tenant_is_invalid_and_stays_unused()
    {
        var (flow, user) = await SetUpAsync();
        var (other, _) = await flow.AddPasswordUserAsync(OtherEmail);
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var othersCodes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, other);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var __ = recovery;

        using var refused = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, othersCodes[0]);

        Assert.Equal(StepNames.MfaRecoveryCode, SignUpFlow.Name(refused));
        Assert.Equal(MfaRecoveryCodeErrors.Invalid, SignUpFlow.Data(refused).GetProperty("error").GetString());
        Assert.Equal(1L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(0L, await flow.EventsAsync(UsedEvent));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Tenant_As_Recovery_Code_presented_at_Tenant_B_is_refused_and_stays_unused()
    {
        var (flow, user) = await SetUpAsync();
        var tenantB = flow.Flow.B.TenantId;
        // B's own web client, with B's database Connection enabled for it, and a User of B held at the same challenge.
        var clientB = await flow.Database.CreateWebClientAsync(tenantB, [CodeFlowSetup.Callback]);
        await flow.Database.ExecuteAsync(TestTenants.EnableConnectionsSql(tenantB));
        await EnrolmentFlow.SetAlwaysAsync(flow, tenantB);
        var userB = await MfaRecoveryCodeFlow.AddPasswordUserAsync(flow, tenantB, Email);
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codesA = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        await MfaRecoveryCodeFlow.AddFactorAsync(flow, host, tenantB, userB);
        await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, tenantB, userB);
        var eventsA = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        var (atB, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostB, clientId: clientB.ClientId);
        using var _ = recovery;

        foreach (var code in codesA)
        {
            using var refused = await MfaRecoveryCodeFlow.VerifyAsync(atB, recovery, code);
            Assert.Equal(StepNames.MfaRecoveryCode, SignUpFlow.Name(refused));
            Assert.Equal(MfaRecoveryCodeErrors.Invalid, SignUpFlow.Data(refused).GetProperty("error").GetString());
            Assert.DoesNotContain(atB.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        }

        // Refused at B as any wrong code, B's Users' codes untouched; A's codes, Log and Sessions unchanged.
        Assert.Equal(2L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenantB}' AND type_code = '{MfaFlow.FailedEvent}'"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM recovery_code WHERE used_at IS NOT NULL"));
        Assert.Equal(eventsA, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM user_session"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE type_code = '{UsedEvent}'"));

        // A's own challenge still takes A's code.
        var (atA, recoveryA) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var __ = recoveryA;
        using var redirect = await MfaRecoveryCodeFlow.VerifyAsync(atA, recoveryA, codesA[0]);
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
    }

    [Fact]
    public async Task Malformed_input_is_invalid_and_checks_writes_and_counts_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(MfaRecoveryCodeFlow.OneWrongCode));
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA, source: "198.51.100.92");
        using var _ = recovery;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        foreach (var malformed in new[] { string.Empty, "   ", "ABCD", "ABCD-EFGHJ", "ABCD-EFGU", new string('A', 33), codes[0] + new string(' ', 30) })
        {
            using var refused = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, malformed);
            Assert.Equal(StepNames.MfaRecoveryCode, SignUpFlow.Name(refused));
            Assert.Equal(MfaRecoveryCodeErrors.Invalid, SignUpFlow.Data(refused).GetProperty("error").GetString());
        }

        // Never looked up, logged or counted: past a limit of one, the right code still completes.
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));
        using var redirect = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, codes[0]);
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
    }

    [Fact]
    public async Task Exhausted_the_fifth_failure_across_methods_retires_the_challenge_and_then_even_a_right_code_is_refused_unused()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, challenge) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = challenge;
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(challenge));
        var emailJobs = await flow.EmailJobsAsync();

        // Three wrong authenticator app codes, then two wrong Recovery Codes: five failures, shared across methods.
        for (var i = 0; i < 3; i++)
        {
            using var wrong = await MfaFlow.VerifyAsync(browser, challenge, TotpFlow.Wrong(seed, time.Step));
            Assert.Equal(MfaTotpErrors.Incorrect, SignUpFlow.Data(wrong).GetProperty("error").GetString());
        }

        using var choice = await MfaWebAuthnFlow.ChooseAsync(browser, challenge, null);
        using var recovery = await MfaWebAuthnFlow.ChooseAsync(browser, choice, "recovery_code");
        Assert.Equal(StepNames.MfaRecoveryCode, SignUpFlow.Name(recovery));
        using (var fourth = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, MfaRecoveryCodeFlow.Wrong(codes)))
        {
            Assert.Equal(MfaRecoveryCodeErrors.Invalid, SignUpFlow.Data(fourth).GetProperty("error").GetString());
        }

        using var fifth = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, MfaRecoveryCodeFlow.Wrong(codes));
        Assert.Equal(StepNames.MfaRecoveryCode, SignUpFlow.Name(fifth));
        Assert.Equal(MfaRecoveryCodeErrors.AttemptsExhausted, SignUpFlow.Data(fifth).GetProperty("error").GetString());

        // Retired: the right code is refused unchecked, unlogged and uncounted, and stays unused.
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);
        using var right = await MfaRecoveryCodeFlow.VerifyAsync(browser, fifth, codes[0]);
        Assert.Equal(MfaRecoveryCodeErrors.AttemptsExhausted, SignUpFlow.Data(right).GetProperty("error").GetString());
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(5L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = 5"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(emailJobs, await flow.EmailJobsAsync());
        Assert.Equal(0L, await flow.EventsAsync("sessions.access.revoked"));
    }

    [Fact]
    public async Task Over_limit_past_the_source_limit_any_code_answers_429_before_it_is_checked_and_nothing_is_written()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(MfaRecoveryCodeFlow.OneWrongCode));
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA, source: "198.51.100.93");
        using var _ = recovery;
        using var first = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, MfaRecoveryCodeFlow.Wrong(codes));
        Assert.Equal(MfaRecoveryCodeErrors.Invalid, SignUpFlow.Data(first).GetProperty("error").GetString());
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);
        var before = await EnrolmentFlow.TransactionAsync(flow);

        foreach (var presented in new[] { MfaRecoveryCodeFlow.Wrong(codes), codes[0], "not a code" })
        {
            using var limited = await MfaRecoveryCodeFlow.PostAsync(browser, first, presented);
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            Assert.True(limited.Headers.RetryAfter is not null);
        }

        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(1L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Over_limit_past_the_Tenant_limit_a_fresh_source_answers_429_before_the_code_is_checked()
    {
        var (flow, user) = await SetUpAsync();
        var (other, _) = await flow.AddPasswordUserAsync(OtherEmail);
        var limits = new RecoveryCodeLimits(
            new("signin.recovery_code.tenant", 1, TimeSpan.FromMinutes(15)),
            new("signin.recovery_code.source", 10_000, TimeSpan.FromMinutes(15)));
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(limits));
        await MfaFlow.AddFactorAsync(flow, host, user);
        await MfaFlow.AddFactorAsync(flow, host, other);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var otherCodes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, other);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA, source: "198.51.100.94");
        using var _ = recovery;
        using var first = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, MfaRecoveryCodeFlow.Wrong(codes));
        Assert.Equal(MfaRecoveryCodeErrors.Invalid, SignUpFlow.Data(first).GetProperty("error").GetString());

        // Another User, from a source that never sent a code, is refused: the Tenant is past its limit.
        var (otherBrowser, otherRecovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, OtherEmail, HostA, source: "198.51.100.95");
        using var __ = otherRecovery;
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);
        using var limited = await MfaRecoveryCodeFlow.PostAsync(otherBrowser, otherRecovery, otherCodes[0]);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);

        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Blocked_a_User_blocked_before_the_code_gets_Blocked_account_and_nothing_is_kept_the_code_unused()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var _ = recovery;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var jobs = await flow.EmailJobsAsync();
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");

        using var blocked = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, codes[0]);

        Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));
        Assert.Equal(0L, await flow.EventsAsync(UsedEvent));
        Assert.Equal(0L, await flow.EventsAsync("sessions.access.revoked"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(jobs, await flow.EmailJobsAsync());
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    public async Task Unavailable_a_Connection_disabled_before_the_code_answers_temporarily_unavailable_and_nothing_is_kept_the_code_unused()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var _ = recovery;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var jobs = await flow.EmailJobsAsync();
        await flow.Database.ExecuteAsync($"UPDATE application_connection SET enabled = false WHERE tenant_id = '{flow.TenantA}'");

        using var refused = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, codes[0]);

        Assert.Equal(StepNames.GenericError, SignUpFlow.Name(refused));
        Assert.Equal("temporarily_unavailable", SignUpFlow.Data(refused).GetProperty("code").GetString());
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));
        Assert.Equal(0L, await flow.EventsAsync(UsedEvent));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(0L, await flow.EventsAsync("sessions.access.revoked"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(jobs, await flow.EmailJobsAsync());
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    public async Task Codes_alone_a_User_holding_only_confirmed_codes_and_no_Factor_enrols_and_is_never_offered_a_code()
    {
        // A Recovery Code isn't a Factor: under Always, a User holding codes alone enrols, as one holding nothing does (Story 6.5a).
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);

        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(step));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "mfa_user_id IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "'mfa_recovery_code' = ANY (completed_steps)"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"enrolling_user_id = '{user}'"));
        Assert.Equal(1L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));

        // Nor does the code's endpoint take one: the transaction isn't at its step, and the code stays unused.
        using var answered = await MfaRecoveryCodeFlow.VerifyAsync(browser, step, codes[0]);
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(answered));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Codes_alone_a_User_whose_only_Factor_the_Tenant_disallows_mid_challenge_is_refused_not_offered_codes()
    {
        // Codes stand in for a Factor the User holds, never for having none: once the authenticator app is disallowed, the codes
        // left are no method, and the challenge is refused as one with nothing left is (Story 6.7b), not a picker of codes alone.
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(step));
        Assert.True(SignUpFlow.Data(step).GetProperty("otherMethods").GetBoolean());
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        await flow.Database.ExecuteAsync($"UPDATE tenant_settings SET mfa_totp_allowed = false WHERE tenant_id = '{flow.TenantA}'");
        using var refused = await browser.Http.PostAsync(
            ProtocolContract.MfaTotpPath, new { stepVersion = SignUpBrowser.Version(step), code = Totp.Compute(seed, time.Step) }, SignUpBrowser.Csrf(step));

        // The transaction is refused and its cookie cleared: the User signs in again, and enrols. Nothing checked or counted.
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        using (var answered = JsonDocument.Parse(await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)))
        {
            Assert.Equal(StepNames.GenericError, SignUpFlow.Name(answered));
            Assert.Equal("invalid_transaction", SignUpFlow.Data(answered).GetProperty("code").GetString());
        }

        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.TransactionCookie + "=;", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = 0"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "'mfa_choice' = ANY (completed_steps)"));
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));

        // A new sign-in now enrols: the codes alone don't hold the User at a challenge.
        var (_, again) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using var __ = again;
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(again));
    }

    [Fact]
    public async Task Withdrawn_every_code_used_elsewhere_mid_step_moves_to_the_picker_and_checks_counts_and_logs_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var _ = recovery;
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        // Every code is used meanwhile.
        await flow.Database.ExecuteAsync(
            $"UPDATE recovery_code SET used_at = now() WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");

        using var moved = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, codes[0]);

        // The picker, listing what is left; the code never looked up, and nothing counted or logged.
        Assert.Equal(StepNames.MfaChoice, SignUpFlow.Name(moved));
        Assert.Equal(["totp"], MfaWebAuthnFlow.Methods(moved));
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = 0"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"mfa_user_id = '{user}' AND completed_steps[cardinality(completed_steps)] = 'mfa_choice'"));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(0L, await flow.EventsAsync(UsedEvent));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Concurrent_two_sign_ins_of_the_User_posting_the_same_code_at_once_complete_once_and_refuse_the_other()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (first, atFirst) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var _ = atFirst;
        var (second, atSecond) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var __ = atSecond;

        var answers = await Task.WhenAll(
            MfaRecoveryCodeFlow.VerifyAsync(first, atFirst, codes[0]),
            MfaRecoveryCodeFlow.VerifyAsync(second, atSecond, codes[0]));
        try
        {
            // One completes; the other finds the code already used and is refused as a used code is, and counted.
            Assert.Equal(1, answers.Count(a => SignUpFlow.Name(a) == StepNames.Redirect));
            Assert.Equal(1, answers.Count(a => SignUpFlow.Name(a) == StepNames.MfaRecoveryCode));
            var refused = answers.Single(a => SignUpFlow.Name(a) == StepNames.MfaRecoveryCode);
            Assert.Equal(MfaRecoveryCodeErrors.Invalid, SignUpFlow.Data(refused).GetProperty("error").GetString());
        }
        finally
        {
            foreach (var answer in answers)
            {
                answer.Dispose();
            }
        }

        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.EventsAsync(UsedEvent));
        Assert.Equal(1L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = 1"));
    }

    [Fact]
    public async Task Reissued_a_User_who_used_every_code_gets_a_new_set_at_their_next_enrolment_which_replaces_the_used_ones()
    {
        // The User's codes are all used and no Factor is left: under Always they enrol again, and the new authenticator app
        // brings a new set, as a first enrolment does. Confirming it removes the used codes of the earlier set.
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        await flow.Database.ExecuteAsync(
            $"UPDATE recovery_code SET used_at = now() WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");

        var (browser, codeStep) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using var _ = codeStep;
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(codeStep));
        using var choice = await EnrolmentFlow.SubmitCodeAsync(browser, codeStep, EnrolmentFlow.CodeFor(host, user));
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
        using var totp = await EnrolmentFlow.ChooseAsync(browser, choice, "totp");
        Assert.Equal(StepNames.EnrolmentTotp, SignUpFlow.Name(totp));
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));

        using var issued = await TotpFlow.ConfirmAsync(browser, totp, Totp.Compute(seed, time.Step));

        // A new set beside the used one, unconfirmed until saved.
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(issued));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND confirmed_at IS NULL AND used_at IS NULL"));
        Assert.Equal(2L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND used_at IS NOT NULL"));

        using var confirmed = await browser.PostAsync(
            ProtocolContract.RecoveryCodesConfirmPath, new { stepVersion = SignUpBrowser.Version(issued), saved = true }, SignUpBrowser.Csrf(issued));

        // Saved: the new set counts, and the used codes of the earlier set are gone.
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(confirmed));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND confirmed_at IS NOT NULL AND used_at IS NULL"));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.EventsAsync("identity.recovery_codes.issued"));
    }

    [Fact]
    public async Task Custody_down_at_the_code_answers_503_keeps_nothing_and_the_same_code_then_completes()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var _ = recovery;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        host.Custody.Failing.Add(KeyOperation.Hmac);

        using var response = await MfaRecoveryCodeFlow.PostAsync(browser, recovery, codes[0]);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));

        host.Custody.Failing.Clear();
        using var redirect = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, codes[0]);
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
    }

    [Fact]
    public async Task Rotation_a_browser_holding_an_earlier_Session_gets_it_rotated_and_the_earlier_one_is_refused()
    {
        var (flow, user) = await SetUpAsync(always: false);
        await using var host = await flow.StartHostAsync();

        // Under Never, a password Session in this browser.
        var (browser, first) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using (first)
        {
            Assert.Equal(StepNames.Redirect, SignUpFlow.Name(first));
        }

        var earlier = browser.Http.Cookies[ProtocolContract.SessionCookie];
        var sessionId = await flow.Database.ScalarAsync<Guid>($"SELECT id FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");

        // Always, a factor and codes: the request goes to Login, and the code completes the challenge in the same browser.
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        using (var refused = await browser.Http.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New())))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(refused), $"The authorization request answered {(int)refused.StatusCode}.");
        }

        using var password = await browser.IdentifyAsync(Email);
        using var challenge = await browser.LogInAsync(password, SignUpFlow.Password);
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(challenge));
        using var choice = await MfaWebAuthnFlow.ChooseAsync(browser, challenge, null);
        using var recovery = await MfaWebAuthnFlow.ChooseAsync(browser, choice, "recovery_code");

        using var redirect = await MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, codes[0]);

        // The same row, a new identifier, its methods now pwd mfa, the earlier cookie replaced; no other Session to end.
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        var rotated = browser.Http.Cookies[ProtocolContract.SessionCookie];
        Assert.False(rotated == earlier, "The Session cookie wasn't replaced.");
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"id = '{sessionId}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]"));
        Assert.Equal(1L, await flow.EventsAsync("sessions.session.rotated"));

        var old = new HostedBrowser(host, HostA);
        old.Cookies[ProtocolContract.SessionCookie] = earlier;
        using var stale = await old.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New()));
        Assert.True(HostedBrowser.IsLoginRedirect(stale), $"The earlier Session's request answered {(int)stale.StatusCode}.");
    }

    [Fact]
    public async Task Tenant_As_transaction_at_Tenant_B_is_refused_and_nothing_changes()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await MfaFlow.AddFactorAsync(flow, host, user);
        var codes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
        var (browser, recovery) = await MfaRecoveryCodeFlow.ToRecoveryCodeAsync(flow, host, Email, HostA);
        using var _ = recovery;
        var before = await EnrolmentFlow.TransactionAsync(flow);

        var carried = new HostedBrowser(host, HostB);
        carried.Cookies[ProtocolContract.TransactionCookie] = browser.Http.Cookies[ProtocolContract.TransactionCookie];
        using var foreign = await carried.PostAsync(
            ProtocolContract.MfaRecoveryCodePath, new { stepVersion = SignUpBrowser.Version(recovery), code = codes[0] }, SignUpBrowser.Csrf(recovery));

        Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "used_at IS NOT NULL"));
    }

    private async Task<(SignUpFlow Flow, Guid User)> SetUpAsync(bool always = true)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        if (always)
        {
            await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        }

        return (flow, user);
    }
}

/// <summary>Story 6.8a's shared steps: a User's confirmed Recovery Codes, the path to "Use a recovery code", and its Verify.</summary>
internal static class MfaRecoveryCodeFlow
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>A Recovery Code's alphabet, Crockford's base32, as Identity's <c>UserRecoveryCode</c> draws from it.</summary>
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /// <summary>The HMAC's label, as Identity's <c>RecoveryCodes</c> prefixes each normalized code.</summary>
    private static ReadOnlySpan<byte> Label => "gatekeep-recovery-code\0"u8;

    /// <summary>Limits under which one counted refused code puts the source over.</summary>
    public static RecoveryCodeLimits OneWrongCode { get; } = new(
        new("signin.recovery_code.tenant", 10_000, TimeSpan.FromMinutes(15)),
        new("signin.recovery_code.source", 1, TimeSpan.FromMinutes(15)));

    /// <summary>
    /// <paramref name="count"/> new codes stored for <paramref name="user"/> of <paramref name="tenantId"/> as an issue stores them,
    /// only their HMAC under the Tenant's <c>hmac</c> key, confirmed unless <paramref name="confirmed"/> is false. Returns them
    /// as the User saw them, <c>XXXX-XXXX</c>.
    /// </summary>
    public static async Task<IReadOnlyList<string>> AddCodesAsync(
        SignUpFlow flow, ProtocolHost host, Guid tenantId, Guid user, int count = 2, bool confirmed = true)
    {
        var codes = new List<string>(count);
        while (codes.Count < count)
        {
            var normalized = Generate();
            if (codes.Contains(Display(normalized), StringComparer.Ordinal))
            {
                continue;
            }

            var input = new byte[Label.Length + normalized.Length];
            Label.CopyTo(input);
            Encoding.ASCII.GetBytes(normalized, input.AsSpan(Label.Length));
            var hmac = await host.Custody.HmacAsync(KeyName.ForTenant(TenantKeyClass.Hmac, tenantId), new Secret<byte[]>(input), Cancellation);
            await flow.Database.ExecuteAsync(
                "INSERT INTO recovery_code (tenant_id, id, user_id, code_hmac, hmac_key_version, confirmed_at) "
                + $"VALUES ('{tenantId}', gen_random_uuid(), '{user}', '\\x{Convert.ToHexStringLower(hmac.Value)}', {hmac.KeyVersion}, "
                + $"{(confirmed ? "now()" : "NULL")})");
            codes.Add(Display(normalized));
        }

        return codes;
    }

    /// <summary>A code of the right shape that none of <paramref name="codes"/> is.</summary>
    public static string Wrong(IReadOnlyList<string> codes)
    {
        string wrong;
        do
        {
            wrong = Display(Generate());
        }
        while (codes.Contains(wrong, StringComparer.Ordinal));

        return wrong;
    }

    /// <summary>A new normalized code: 8 characters of the alphabet from the CSPRNG, with at least one letter.</summary>
    private static string Generate()
    {
        string code;
        do
        {
            code = RandomNumberGenerator.GetString(Alphabet, 8);
        }
        while (code.All(char.IsAsciiDigit));

        return code;
    }

    /// <summary>A normalized code as the User saw it: <c>XXXX-XXXX</c>.</summary>
    private static string Display(string normalized) => $"{normalized[..4]}-{normalized[4..]}";

    /// <summary>A User of <paramref name="tenantId"/> with the test password under its database Connection, verified.</summary>
    public static async Task<Guid> AddPasswordUserAsync(SignUpFlow flow, Guid tenantId, string email)
    {
        var hash = await AuthenticationContract.HashPasswordAsync(new Secret<string>(SignUpFlow.Password));
        var user = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at) VALUES ('{tenantId}', '{user}', '{email}', now()); "
            + "INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status) "
            + $"SELECT '{tenantId}', gen_random_uuid(), '{user}', id, '{hash}', 'active' FROM connection WHERE tenant_id = '{tenantId}' AND kind = 'database'");
        return user;
    }

    /// <summary>An authenticator app stored for <paramref name="user"/> of <paramref name="tenantId"/>, as <see cref="MfaFlow.AddFactorAsync"/> stores A's.</summary>
    public static async Task AddFactorAsync(SignUpFlow flow, ProtocolHost host, Guid tenantId, Guid user)
    {
        var seed = RandomNumberGenerator.GetBytes(20);
        var ciphertext = await host.Custody.EncryptAsync(
            KeyName.ForTenant(TenantKeyClass.Totp, tenantId), tenantId, new Secret<byte[]>(seed), Cancellation);
        var version = int.Parse(ciphertext.Value.Split(':')[1][1..], CultureInfo.InvariantCulture);
        await flow.Database.ExecuteAsync(
            "INSERT INTO totp_factor (tenant_id, id, user_id, seed_ciphertext, key_version) "
            + $"VALUES ('{tenantId}', gen_random_uuid(), '{user}', '{ciphertext.Value}', {version})");
    }

    /// <summary>
    /// A browser through Login's Continue and Log in, "Try another method" and the "Recovery code" row, at "Use a recovery code".
    /// </summary>
    public static async Task<(SignUpBrowser Browser, JsonDocument Step)> ToRecoveryCodeAsync(
        SignUpFlow flow, ProtocolHost host, string email, string tenantHost, string? source = null, string? clientId = null)
    {
        var (browser, challenge) = await EnrolmentFlow.PasswordAsync(flow, host, email, tenantHost, source, clientId);
        using (challenge)
        {
            Assert.True(SignInSteps.IsMfa(SignUpFlow.Name(challenge)), $"The password answered {SignUpFlow.Name(challenge)}.");
            using var choice = await MfaWebAuthnFlow.ChooseAsync(browser, challenge, null);
            Assert.Equal(StepNames.MfaChoice, SignUpFlow.Name(choice));
            var recovery = await MfaWebAuthnFlow.ChooseAsync(browser, choice, "recovery_code");
            Assert.Equal(StepNames.MfaRecoveryCode, SignUpFlow.Name(recovery));
            return (browser, recovery);
        }
    }

    /// <summary>"Verify" at "Use a recovery code", answered 200.</summary>
    public static Task<JsonDocument> VerifyAsync(SignUpBrowser browser, JsonDocument step, string code) =>
        browser.PostAsync(ProtocolContract.MfaRecoveryCodePath, new { stepVersion = SignUpBrowser.Version(step), code }, SignUpBrowser.Csrf(step));

    /// <summary>"Verify" at "Use a recovery code", whatever it answers.</summary>
    public static Task<HttpResponseMessage> PostAsync(SignUpBrowser browser, JsonDocument step, string code) =>
        browser.Http.PostAsync(ProtocolContract.MfaRecoveryCodePath, new { stepVersion = SignUpBrowser.Version(step), code }, SignUpBrowser.Csrf(step));
}
