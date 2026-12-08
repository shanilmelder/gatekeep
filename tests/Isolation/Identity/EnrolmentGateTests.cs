using System.Net;
using System.Text;
using System.Text.Json;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.5a (FR-25, AD-29): under an MFA policy of Always, a User with no Passkey or Factor gets no Session after their
/// password or their verified sign-up. The transaction holds the User instead: after a password, an emailed code, then "Secure
/// your account"; after a sign-up, the choice at once. The required Passkey's creation starts the Session, amr
/// <c>pwd mfa</c>, with Story 6.1's notice and revocation and Story 6.2's Recovery Codes. Through the real Hosted Login
/// surface, PostgreSQL as <c>gk_hosted</c>, OpenBao and the Fido2 adapter, with a software authenticator. No assertion prints
/// a code, credential or token.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class EnrolmentGateTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.enrolment.test";
    private const string HostB = "beta.enrolment.test";
    private const string Email = "enrolment.user@example.com";

    [Fact]
    public async Task Under_Never_a_User_with_nothing_signs_in_as_before()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await flow.AddPasswordUserAsync(Email);
        await using var host = await flow.StartHostAsync();

        var (_, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(step));
        Assert.Equal(1L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("email_code"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "enrolling_user_id IS NOT NULL"));
        Assert.Equal(0L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
    }

    [Fact]
    public async Task Under_Always_a_User_who_holds_a_Passkey_needs_no_enrolment_and_is_challenged_for_it()
    {
        // Story 6.7b: the Passkey holder is held at "Use your passkey", with no Session, rather than signed in after the password.
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.AddPasskeyRowAsync(flow, user);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();

        var (_, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;

        Assert.Equal(StepNames.MfaPasskey, SignUpFlow.Name(step));
        Assert.Equal(0L, await flow.RowsAsync("user_session", $"user_id = '{user}'"));
        Assert.Equal(0L, await flow.RowsAsync("email_code"));
        Assert.Equal(0L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
    }

    [Fact]
    public async Task Under_Always_a_Passkey_counts_with_every_Factor_disallowed()
    {
        // Story 6.6: a Passkey satisfies Always on its own, whatever the Tenant allows of the other Factors.
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.AddPasskeyRowAsync(flow, user);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await flow.Database.ExecuteAsync(
            $"UPDATE tenant_settings SET mfa_security_key_allowed = false, mfa_totp_allowed = false WHERE tenant_id = '{flow.TenantA}'");
        await using var host = await flow.StartHostAsync();

        var (_, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;

        // Story 6.7b: no enrolment, but the Passkey's challenge, alone: no other method is allowed to pick instead.
        Assert.Equal(StepNames.MfaPasskey, SignUpFlow.Name(step));
        Assert.False(SignUpFlow.Data(step).GetProperty("otherMethods").GetBoolean());
        Assert.Equal(0L, await flow.RowsAsync("email_code"));
        Assert.Equal(0L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Under_Always_a_User_whose_only_authenticator_app_the_Tenant_disallows_enrols_a_replacement(bool totpAllowed)
    {
        // Story 6.6: the gate counts a Factor only while the Tenant allows it.
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await flow.Database.ExecuteAsync(
            "INSERT INTO totp_factor (tenant_id, id, user_id, seed_ciphertext, key_version) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{user}', 'vault:v1:c2VlZGVk', 1)");
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await flow.Database.ExecuteAsync(
            $"UPDATE tenant_settings SET mfa_totp_allowed = {(totpAllowed ? "true" : "false")} WHERE tenant_id = '{flow.TenantA}'");
        await using var host = await flow.StartHostAsync();

        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;

        if (totpAllowed)
        {
            // Story 6.7a: an allowed authenticator app is challenged, not enrolled again.
            Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(step));
            Assert.Equal(0L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
            return;
        }

        // The email check, then a choice without the disallowed method.
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(step));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
        using var choice = await EnrolmentFlow.SubmitCodeAsync(browser, step, EnrolmentFlow.CodeFor(host, user));
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
        Assert.Equal(["passkey", "security_key"], SignUpFlow.Data(choice).GetProperty("methods").EnumerateArray().Select(m => m.GetString()));
    }

    [Fact]
    public async Task Under_Always_a_correct_password_holds_the_User_with_no_Session_and_emails_a_code()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var jobs = host.Jobs.Jobs.Count;

        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;

        // "Confirm it's your email", with the address the code went to and never the code.
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(step));
        Assert.Equal(Email, SignUpFlow.Data(step).GetProperty("email").GetString());
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("error").ValueKind);
        var code = EnrolmentFlow.CodeFor(host, user);
        Assert.DoesNotContain(code, step.RootElement.GetRawText(), StringComparison.Ordinal);

        // No Session, no cookie, no authentication: the transaction holds the User at the code check.
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"enrolling_user_id = '{user}' AND completed_steps = ARRAY['identifier','enrolment_code_sent']::text[] AND authenticated_session_id IS NULL"));

        // One OneTimeCode email to the User, its credential six digits; a code row holding only the HMAC.
        var job = Assert.Single(host.Jobs.Jobs.Skip(jobs));
        Assert.Equal(NotificationsContract.SendEmailJob.Value, job.Type);
        Assert.Equal(NotificationsContract.OneTimeCodeTemplate, job.TemplateId);
        Assert.Equal(user, job.UserId);
        Assert.Matches("^[0-9]{6}$", job.Credential!);
        Assert.Equal(1L, await flow.RowsAsync(
            "email_code",
            $"user_id = '{user}' AND purpose = 'enrolment' AND octet_length(code_hmac) = 32 AND attempts = 0 AND consumed_at IS NULL "
            + "AND expires_at BETWEEN created_at + interval '9 minutes 55 seconds' AND created_at + interval '10 minutes 5 seconds'"));
        Assert.Equal(0L, await flow.RowsAsync("email_code", $"position(convert_to('{code}', 'UTF8') in code_hmac) > 0"));

        // enrolment.required by the User, email_code.sent anonymous, neither with detail; no sign-in success.
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{EnrolmentFlow.RequiredEvent}' AND actor_kind = 'user' "
            + $"AND actor_id = '{user}' AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{EnrolmentFlow.SentEvent}' AND actor_kind = 'anonymous' "
            + $"AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));

        // The page shows the same step: nothing skips it.
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(page));
    }

    [Fact]
    public async Task The_whole_enrolment_ends_in_a_Session_with_amr_pwd_mfa_the_notice_the_revocation_and_Recovery_Codes()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        // A Session the User had before the policy: a new credential ends it.
        var earlier = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            "INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at) "
            + $"VALUES ('{flow.TenantA}', '{earlier}', '{user}', sha256(convert_to('{earlier}', 'UTF8')), ARRAY['pwd'], now(), now() + interval '1 hour', now() + interval '8 hours', now())");
        await using var host = await flow.StartHostAsync();

        var (browser, codeStep) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = codeStep;
        using var choice = await EnrolmentFlow.SubmitCodeAsync(browser, codeStep, EnrolmentFlow.CodeFor(host, user));

        // "Secure your account", listing a Passkey, (Story 6.6) a security key and (Story 6.5b) an authenticator app, each allowed by
        // default; the code is spent.
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
        Assert.Equal(["passkey", "security_key", "totp"], SignUpFlow.Data(choice).GetProperty("methods").EnumerateArray().Select(m => m.GetString()));
        Assert.Equal(1L, await flow.RowsAsync("email_code", $"user_id = '{user}' AND consumed_at IS NOT NULL AND attempts = 0"));

        using var offer = await EnrolmentFlow.ChooseAsync(browser, choice, "passkey");
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
        Assert.True(SignUpFlow.Data(offer).GetProperty("required").GetBoolean());

        // "Not now" is refused: the required offer again, nothing written.
        using (var skipped = await browser.PostAsync(ProtocolContract.PasskeySkipPath, new { stepVersion = SignUpBrowser.Version(offer) }, SignUpBrowser.Csrf(offer)))
        {
            Assert.Equal(StepNames.Passkey, SignUpFlow.Name(skipped));
            Assert.True(SignUpFlow.Data(skipped).GetProperty("required").GetBoolean());
            Assert.Equal(SignUpBrowser.Version(offer), SignUpBrowser.Version(skipped));
        }

        Assert.Equal(0L, await flow.RowsAsync("user_session", "ended_at IS NULL AND id <> '" + earlier + "'"));
        var jobs = host.Jobs.Jobs.Count;

        using var options = await EnrolmentFlow.OptionsAsync(browser, offer);
        Assert.True(SignUpFlow.Data(options).GetProperty("required").GetBoolean());
        using var authenticator = new SoftwareAuthenticator();
        using var created = await EnrolmentFlow.CreateAsync(
            browser, options, authenticator.Attest(SignUpFlow.Data(options).GetProperty("options"), browser.Http.Origin));

        // The Recovery Codes first, the Session's cookie set with this answer.
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(created));
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        var session = await flow.Database.ScalarAsync<Guid>(
            $"SELECT id FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]");
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"enrolling_user_id IS NULL AND authenticated_session_id = '{session}' AND 'authenticated' = ANY (completed_steps) "
            + "AND 'passkey' = ANY (completed_steps) AND 'recovery_codes_offered' = ANY (completed_steps)"));
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}' AND kind = 'passkey'"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"id = '{earlier}' AND end_reason = 'credential_change'"));
        Assert.Equal(1L, await flow.EventsAsync("identity.passkey.created"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = 'authentication.signin.succeeded' AND actor_kind = 'user' AND actor_id = '{user}'"));
        var notice = Assert.Single(host.Jobs.Jobs.Skip(jobs));
        Assert.Equal(NotificationsContract.SecurityNotificationTemplate, notice.TemplateId);
        Assert.Null(notice.Credential);

        // Saved, the redirect resumes the authorization request, whose ID token says pwd and mfa.
        using var saved = await browser.PostAsync(
            ProtocolContract.RecoveryCodesConfirmPath, new { stepVersion = SignUpBrowser.Version(created), saved = true }, SignUpBrowser.Csrf(created));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(saved));
        using var resumed = await browser.FollowAsync(SignUpFlow.Data(saved).GetProperty("location").GetString()!);
        Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
        var code = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(resumed.Headers.Location!.Query)["code"].ToString();
        using var token = await CodeFlow.ExchangeAsync(
            host, HostA, flow.Flow.ClientA.ClientId, flow.Flow.ClientA.Secret, code, CodeFlowSetup.Callback, browser.Pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, token.Status);
        var payload = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(token.Body.RootElement.GetProperty("id_token").GetString()!.Split('.')[1]));
        Assert.Contains("\"amr\":[\"pwd\",\"mfa\"]", payload, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_sign_up_verified_under_Always_skips_the_email_check_and_shows_the_choice_with_no_Session()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var (browser, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        verifyStep.Dispose();
        var user = await flow.UserAsync(Email);
        var jobs = host.Jobs.Jobs.Count;

        using var verified = await browser.OpenLinkAsync(Assert.Single(host.Jobs.LinksFor(user)));

        // Email verified continues to Login, which shows the choice; no Session, no email code.
        Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
        Assert.Equal(ProtocolContract.LoginPath, SignUpFlow.Data(verified).GetProperty("location").GetString());
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Empty(host.Jobs.Jobs.Skip(jobs));
        Assert.Equal(0L, await flow.RowsAsync("email_code"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"enrolling_user_id = '{user}' AND 'enrolment_choice' = ANY (completed_steps) AND NOT ('authenticated' = ANY (completed_steps))"));
        Assert.Equal(1L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));

        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(page));
        Assert.Equal(["passkey", "security_key", "totp"], SignUpFlow.Data(page).GetProperty("methods").EnumerateArray().Select(m => m.GetString()));
    }

    [Fact]
    public async Task A_User_blocked_after_the_code_gets_Blocked_account_at_the_Passkey_and_nothing_is_kept()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await EnrolmentFlow.ToOptionsAsync(flow, host, user, Email);
        using var _ = options;
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");

        using var authenticator = new SoftwareAuthenticator();
        using var blocked = await EnrolmentFlow.CreateAsync(
            browser, options, authenticator.Attest(SignUpFlow.Data(options).GetProperty("options"), browser.Http.Origin));

        Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"enrolling_user_id = '{user}' AND NOT ('passkey' = ANY (completed_steps))"));
        Assert.Equal(0L, await flow.EventsAsync("identity.passkey.created"));
    }

    [Fact]
    public async Task A_Connection_disabled_before_the_Passkey_answers_temporarily_unavailable_and_nothing_is_kept()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await EnrolmentFlow.ToOptionsAsync(flow, host, user, Email);
        using var _ = options;
        await flow.Database.ExecuteAsync($"UPDATE application_connection SET enabled = false WHERE tenant_id = '{flow.TenantA}'");

        using var authenticator = new SoftwareAuthenticator();
        using var refused = await EnrolmentFlow.CreateAsync(
            browser, options, authenticator.Attest(SignUpFlow.Data(options).GetProperty("options"), browser.Http.Origin));

        Assert.Equal(StepNames.GenericError, SignUpFlow.Name(refused));
        Assert.Equal("temporarily_unavailable", SignUpFlow.Data(refused).GetProperty("code").GetString());
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"enrolling_user_id = '{user}'"));
    }

    [Fact]
    public async Task A_sign_up_verified_under_Always_enrols_a_Passkey_and_signs_in_with_amr_pwd_mfa()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var (browser, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        verifyStep.Dispose();
        var user = await flow.UserAsync(Email);
        using (var verified = await browser.OpenLinkAsync(Assert.Single(host.Jobs.LinksFor(user))))
        {
            Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
        }

        using var choice = await browser.PageAsync();
        using var offer = await EnrolmentFlow.ChooseAsync(browser, choice, "passkey");
        using var options = await EnrolmentFlow.OptionsAsync(browser, offer);
        using var authenticator = new SoftwareAuthenticator();
        using var created = await EnrolmentFlow.CreateAsync(
            browser, options, authenticator.Attest(SignUpFlow.Data(options).GetProperty("options"), browser.Http.Origin));

        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(created));
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"enrolling_user_id IS NULL AND 'authenticated' = ANY (completed_steps)"));
        Assert.Equal(0L, await flow.RowsAsync("email_code"));
    }

    [Fact]
    public async Task A_Dev_sign_up_with_verification_off_under_Always_gets_the_email_code_first()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, verificationOff: true);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();

        var (browser, step) = await flow.SignUpAsync(host, HostA, Email);
        using var _ = step;
        var user = await flow.UserAsync(Email);

        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(step));
        Assert.Equal(Email, SignUpFlow.Data(step).GetProperty("email").GetString());
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"enrolling_user_id = '{user}' AND 'enrolment_code_sent' = ANY (completed_steps) AND NOT ('enrolment_choice' = ANY (completed_steps))"));
        Assert.Equal(1L, await flow.RowsAsync("email_code", $"user_id = '{user}' AND consumed_at IS NULL"));
        Assert.Matches("^[0-9]{6}$", EnrolmentFlow.CodeFor(host, user));

        using var choice = await EnrolmentFlow.SubmitCodeAsync(browser, step, EnrolmentFlow.CodeFor(host, user));
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
    }

    [Fact]
    public async Task A_later_step_asked_for_first_answers_the_current_step_and_writes_nothing()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;
        var before = await EnrolmentFlow.TransactionAsync(flow);

        var version = SignUpBrowser.Version(step);
        var csrf = SignUpBrowser.Csrf(step);
        foreach (var (path, body) in new (string, object)[]
        {
            (ProtocolContract.EnrolmentChoosePath, new { stepVersion = version, method = "passkey" }),
            (ProtocolContract.PasskeyOptionsPath, new { stepVersion = version }),
            (ProtocolContract.PasskeySkipPath, new { stepVersion = version }),
            (ProtocolContract.RecoveryCodesConfirmPath, new { stepVersion = version, saved = true }),
            (ProtocolContract.PasskeyPath, new { stepVersion = version, credential = new { type = "public-key", id = "AQ", rawId = "AQ" } }),
        })
        {
            using var answered = await browser.PostAsync(path, body, csrf);
            Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(answered));
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}'"));
    }

    [Fact]
    public async Task A_resume_or_a_new_authorization_request_mid_enrolment_completes_nothing_and_starts_no_Session()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;

        // A resume goes back to Login, which shows the code check again.
        using (var resumed = await browser.FollowAsync(await EnrolmentFlow.ResumeLocationAsync(flow)))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(resumed), $"The resume answered {(int)resumed.StatusCode}.");
        }

        using (var page = await browser.PageAsync())
        {
            Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(page));
        }

        // A new authorization request starts over from Login.
        using (var again = await browser.Http.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New())))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(again), $"The authorization request answered {(int)again.StatusCode}.");
        }

        using (var page = await browser.PageAsync())
        {
            Assert.Equal(StepNames.Login, SignUpFlow.Name(page));
        }

        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "completed_at IS NOT NULL"));
    }
}

/// <summary>Story 6.5a's shared steps: the MFA policy, the password path to the code check, and each enrolment request.</summary>
internal static class EnrolmentFlow
{
    public const string RequiredEvent = "authentication.enrolment.required";
    public const string SentEvent = "authentication.email_code.sent";
    public const string FailedEvent = "authentication.email_code.failed";

    /// <summary>Stores <paramref name="tenantId"/>'s MFA policy as Always.</summary>
    public static Task SetAlwaysAsync(SignUpFlow flow, Guid tenantId) =>
        flow.Database.ExecuteAsync(
            $"INSERT INTO tenant_settings (tenant_id, mfa_policy) VALUES ('{tenantId}', 'always') "
            + "ON CONFLICT (tenant_id) DO UPDATE SET mfa_policy = 'always'");

    /// <summary>A Passkey row for <paramref name="user"/>, public material only, as a created one leaves it.</summary>
    public static Task AddPasskeyRowAsync(SignUpFlow flow, Guid user) =>
        flow.Database.ExecuteAsync(
            "INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{user}', 'passkey', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), decode('01', 'hex'), 0, gen_random_uuid(), false, false)");

    /// <summary>A browser at <paramref name="tenantHost"/> through Login's Continue and Log in with the test password.</summary>
    public static async Task<(SignUpBrowser Browser, JsonDocument Step)> PasswordAsync(
        SignUpFlow flow, ProtocolHost host, string email, string tenantHost = "acme.enrolment.test", string? source = null, string? clientId = null)
    {
        var browser = await flow.BeginAsync(host, tenantHost, source, clientId);
        using var password = await browser.IdentifyAsync(email);
        Assert.Equal(StepNames.Password, SignUpFlow.Name(password));
        return (browser, await browser.LogInAsync(password, SignUpFlow.Password));
    }

    /// <summary>The password path through the code, the choice and "Create passkey": the browser and the required offer's options.</summary>
    public static async Task<(SignUpBrowser Browser, JsonDocument Options)> ToOptionsAsync(SignUpFlow flow, ProtocolHost host, Guid user, string email)
    {
        var (browser, codeStep) = await PasswordAsync(flow, host, email);
        using var _ = codeStep;
        using var choice = await SubmitCodeAsync(browser, codeStep, CodeFor(host, user));
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
        using var offer = await ChooseAsync(browser, choice, "passkey");
        var options = await OptionsAsync(browser, offer);
        Assert.True(SignUpFlow.Data(options).GetProperty("required").GetBoolean());
        return (browser, options);
    }

    /// <summary>The newest enrolment code emailed to <paramref name="user"/>, from the job's credential, the one place it is.</summary>
    public static string CodeFor(ProtocolHost host, Guid user) =>
        host.Jobs.Jobs.Last(j => j.UserId == user && j.TemplateId == NotificationsContract.OneTimeCodeTemplate).Credential!;

    public static Task<JsonDocument> SubmitCodeAsync(SignUpBrowser browser, JsonDocument step, string code) =>
        browser.PostAsync(ProtocolContract.EnrolmentCodePath, new { stepVersion = SignUpBrowser.Version(step), code }, SignUpBrowser.Csrf(step));

    public static Task<JsonDocument> ResendAsync(SignUpBrowser browser, JsonDocument step) =>
        browser.PostAsync(ProtocolContract.EnrolmentCodeResendPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

    public static Task<JsonDocument> ChooseAsync(SignUpBrowser browser, JsonDocument step, string method) =>
        browser.PostAsync(ProtocolContract.EnrolmentChoosePath, new { stepVersion = SignUpBrowser.Version(step), method }, SignUpBrowser.Csrf(step));

    public static Task<JsonDocument> OptionsAsync(SignUpBrowser browser, JsonDocument step) =>
        browser.PostAsync(ProtocolContract.PasskeyOptionsPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

    public static Task<JsonDocument> CreateAsync(SignUpBrowser browser, JsonDocument step, string credential)
    {
        using var parsed = JsonDocument.Parse(credential);
        return browser.PostAsync(
            ProtocolContract.PasskeyPath, new { stepVersion = SignUpBrowser.Version(step), credential = parsed.RootElement.Clone() }, SignUpBrowser.Csrf(step));
    }

    /// <summary>Tenant A's one sign-in transaction, as text, to compare before and after.</summary>
    public static Task<string> TransactionAsync(SignUpFlow flow) =>
        flow.Database.ScalarAsync<string>($"SELECT to_jsonb(t)::text FROM signin_transaction t WHERE tenant_id = '{flow.TenantA}'");

    /// <summary>The authorization request's resume location, as the redirect step would give it.</summary>
    public static async Task<string> ResumeLocationAsync(SignUpFlow flow)
    {
        var parameters = await flow.Database.ScalarAsync<string>(
            $"SELECT parameters::text FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND enrolling_user_id IS NOT NULL");
        var kept = JsonSerializer.Deserialize<Dictionary<string, string>>(parameters)!;
        return ProtocolContract.AuthorizePath + Microsoft.AspNetCore.Http.QueryString.Create(
            kept.Select(p => new KeyValuePair<string, string?>(p.Key, p.Value)).Append(new(ProtocolContract.ResumeParameter, "1")));
    }
}
