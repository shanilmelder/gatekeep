using System.Buffers.Text;
using System.Net;
using System.Text.Json;
using Gatekeep.Adapters.Fido2;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.7b (FR-25, AD-29): under an MFA policy of Always, every User holding a method the Tenant allows is held after the
/// first factor, at the strongest method they hold: a Passkey, then a security key, then an authenticator app. "Try another
/// method" opens "Choose another method", listing only the User's held, allowed methods. A security key asserts with no user
/// verification and maybe no user handle; a Passkey must verify the user. Each challenge lists only the User's credentials of its
/// kind and accepts no other; a refusal answers the step's failed error, is logged as authentication.mfa.failed and counted in
/// the transaction's shared failures, five of which retire every MFA step. Through the real Hosted Login surface, PostgreSQL as
/// <c>gk_hosted</c>, OpenBao and the Fido2 adapter, with software authenticators.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class MfaWebAuthnChallengeTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.mfa-webauthn.test";
    private const string HostB = "beta.mfa-webauthn.test";
    private const string Email = "mfa.webauthn@example.com";
    private const string OtherEmail = "mfa.webauthn.other@example.com";

    [Fact]
    public async Task Key_only_a_User_holding_only_a_security_key_is_held_at_it_with_no_other_method_offered()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync();

        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(step));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("error").ValueKind);
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("options").ValueKind);
        Assert.False(SignUpFlow.Data(step).GetProperty("otherMethods").GetBoolean());
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"mfa_user_id = '{user}' AND completed_steps = ARRAY['identifier','mfa_security_key']::text[] AND authenticated_session_id IS NULL"));
        Assert.Equal(0L, await flow.RowsAsync("email_code"));

        // The page shows the same step.
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(page));
    }

    [Fact]
    public async Task Passkey_only_a_User_holding_only_a_Passkey_is_held_at_it_after_the_password()
    {
        var (flow, user) = await SetUpAsync();
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        await using var host = await flow.StartHostAsync();

        var (_, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.MfaPasskey, SignUpFlow.Name(step));
        Assert.False(SignUpFlow.Data(step).GetProperty("otherMethods").GetBoolean());
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Strongest_first_a_User_holding_all_three_is_asked_for_the_Passkey_with_another_method_offered()
    {
        var (flow, user) = await SetUpAsync();
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        await MfaFlow.AddFactorAsync(flow, host, user);

        var (_, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.MfaPasskey, SignUpFlow.Name(step));
        Assert.True(SignUpFlow.Data(step).GetProperty("otherMethods").GetBoolean());
    }

    [Fact]
    public async Task Disallowed_method_hidden_a_disallowed_key_leaves_the_authenticator_app_alone_with_no_link()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await SecurityKeyFlow.AllowAsync(flow, flow.TenantA, allowed: false);
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        await MfaFlow.AddFactorAsync(flow, host, user);

        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(step));
        Assert.False(SignUpFlow.Data(step).GetProperty("otherMethods").GetBoolean());

        // Nor can the key be chosen: it isn't one of the User's methods here.
        var before = await EnrolmentFlow.TransactionAsync(flow);
        using var refused = await MfaWebAuthnFlow.PostChooseAsync(browser, step, "security_key");
        await MfaWebAuthnFlow.AssertUnavailableAsync(refused);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    public async Task Picker_lists_the_held_allowed_methods_in_order_and_a_row_moves_to_its_challenge()
    {
        var (flow, user) = await SetUpAsync();
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        Assert.Equal(StepNames.MfaPasskey, SignUpFlow.Name(step));

        // "Try another method": the picker, listing every method the User holds, strongest first. Nothing is issued.
        using var choice = await MfaWebAuthnFlow.ChooseAsync(browser, step, null);
        Assert.Equal(StepNames.MfaChoice, SignUpFlow.Name(choice));
        Assert.Equal(["passkey", "security_key", "totp"], MfaWebAuthnFlow.Methods(choice));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));

        // A row moves to that method's challenge, with "Try another method" again.
        using var totp = await MfaWebAuthnFlow.ChooseAsync(browser, choice, "totp");
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(totp));
        Assert.True(SignUpFlow.Data(totp).GetProperty("otherMethods").GetBoolean());

        // From a challenge straight to another method; each step is recorded once, the latest last.
        using var security = await MfaWebAuthnFlow.ChooseAsync(browser, totp, "security_key");
        Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(security));
        Assert.True(SignUpFlow.Data(security).GetProperty("otherMethods").GetBoolean());
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"mfa_user_id = '{user}' AND completed_steps = ARRAY['identifier','mfa_passkey','mfa_choice','mfa_totp','mfa_security_key']::text[]"));

        // The page shows the latest step.
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(page));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Choose_unheld_a_method_the_User_doesnt_hold_answers_400_method_unavailable_and_writes_nothing()
    {
        var (flow, user) = await SetUpAsync();
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        await using var host = await flow.StartHostAsync();
        // Story 6.8a: a Recovery Code is a method only while confirmed and unused; an unconfirmed one, as an abandoned issue
        // leaves it, is not.
        await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user, count: 1, confirmed: false);
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        Assert.False(SignUpFlow.Data(step).GetProperty("otherMethods").GetBoolean());
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        foreach (var method in new[] { "security_key", "totp", "recovery_code" })
        {
            using var refused = await MfaWebAuthnFlow.PostChooseAsync(browser, step, method);
            await MfaWebAuthnFlow.AssertUnavailableAsync(refused);
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
    }

    [Fact]
    public async Task Key_success_an_assertion_with_no_user_verification_or_handle_starts_a_pwd_mfa_Session_and_resumes()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        // Another User's key, and the User's own Passkey, are never listed.
        var (other, _) = await flow.AddPasswordUserAsync(OtherEmail);
        using var othersKey = await MfaWebAuthnFlow.AddAsync(flow, other, "security_key");
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var __ = step;
        using var security = await MfaWebAuthnFlow.ChooseAsync(browser, step, "security_key");
        Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(security));
        var jobs = host.Jobs.Jobs.Count;

        using var options = await MfaWebAuthnFlow.OptionsAsync(browser, security, ProtocolContract.MfaSecurityKeyOptionsPath);

        // A second factor's options: the Tenant's RP, user verification discouraged, only the User's key listed.
        Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(options));
        var data = MfaWebAuthnFlow.Options(options);
        Assert.Equal(HostA, data.GetProperty("rpId").GetString());
        Assert.Equal("discouraged", data.GetProperty("userVerification").GetString());
        var listed = Assert.Single(data.GetProperty("allowCredentials").EnumerateArray());
        Assert.Equal(Base64Url.EncodeToString(key.CredentialId), listed.GetProperty("id").GetString());
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL AND passkey_challenge_expires_at > now()"));

        using var redirect = await MfaWebAuthnFlow.AssertAsync(
            browser, options, ProtocolContract.MfaSecurityKeyPath,
            key.Assert(data, browser.Http.Origin, new AssertionTweaks { UserVerified = false, OmitUserHandle = true }));

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        var location = SignUpFlow.Data(redirect).GetProperty("location").GetString()!;
        Assert.StartsWith(ProtocolContract.AuthorizePath + "?", location, StringComparison.Ordinal);
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        var session = await flow.Database.ScalarAsync<Guid>(
            $"SELECT id FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]");
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"mfa_user_id IS NULL AND authenticated_session_id = '{session}' AND passkey_challenge_sha256 IS NULL AND 'authenticated' = ANY (completed_steps)"));
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}' AND kind = 'security_key' AND sign_count = 1"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = 'authentication.signin.succeeded' AND actor_id = '{user}'"));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));

        // No revocation, notice or Recovery Codes.
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(0L, await flow.RowsAsync("recovery_code"));
        Assert.Equal(0L, await flow.EventsAsync("sessions.access.revoked"));

        // The resume completes the authorization request with a code.
        using var resumed = await browser.FollowAsync(location);
        Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
        Assert.Contains("code=", resumed.Headers.Location!.Query, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Passkey_success_a_user_verified_assertion_starts_a_pwd_mfa_Session()
    {
        var (flow, user) = await SetUpAsync();
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;

        using var options = await MfaWebAuthnFlow.OptionsAsync(browser, step, ProtocolContract.MfaPasskeyOptionsPath);
        var data = MfaWebAuthnFlow.Options(options);
        Assert.Equal("required", data.GetProperty("userVerification").GetString());
        var listed = Assert.Single(data.GetProperty("allowCredentials").EnumerateArray());
        Assert.Equal(Base64Url.EncodeToString(passkey.CredentialId), listed.GetProperty("id").GetString());

        using var redirect = await MfaWebAuthnFlow.AssertAsync(
            browser, options, ProtocolContract.MfaPasskeyPath, passkey.Assert(data, browser.Http.Origin));

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]"));
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}' AND sign_count = 1"));
    }

    [Fact]
    public async Task Passkey_without_user_verification_answers_passkey_failed_is_logged_and_counted()
    {
        var (flow, user) = await SetUpAsync();
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        using var options = await MfaWebAuthnFlow.OptionsAsync(browser, step, ProtocolContract.MfaPasskeyOptionsPath);

        using var refused = await MfaWebAuthnFlow.AssertAsync(
            browser, options, ProtocolContract.MfaPasskeyPath,
            passkey.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { UserVerified = false }));

        MfaWebAuthnFlow.AssertError(refused, StepNames.MfaPasskey, MfaPasskeyErrors.Failed);
        await AssertCountedAsync(flow, user, 1);
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}' AND sign_count = 0"));
    }

    [Fact]
    public async Task Another_Users_key_answers_security_key_failed_is_counted_and_issues_nothing()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        var (other, _) = await flow.AddPasswordUserAsync(OtherEmail);
        using var othersKey = await MfaWebAuthnFlow.AddAsync(flow, other, "security_key");
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        using var options = await MfaWebAuthnFlow.OptionsAsync(browser, step, ProtocolContract.MfaSecurityKeyOptionsPath);

        // A valid assertion for this very challenge, from a key the other User holds.
        using var refused = await MfaWebAuthnFlow.AssertAsync(
            browser, options, ProtocolContract.MfaSecurityKeyPath,
            othersKey.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { OmitUserHandle = true }));

        MfaWebAuthnFlow.AssertError(refused, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.Failed);
        await AssertCountedAsync(flow, user, 1);
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", "sign_count <> 0"));
    }

    [Fact]
    public async Task Wrong_kind_the_Users_own_Passkey_at_the_key_step_answers_security_key_failed_and_is_counted()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        using var security = await MfaWebAuthnFlow.ChooseAsync(browser, step, "security_key");
        using var options = await MfaWebAuthnFlow.OptionsAsync(browser, security, ProtocolContract.MfaSecurityKeyOptionsPath);

        using var refused = await MfaWebAuthnFlow.AssertAsync(
            browser, options, ProtocolContract.MfaSecurityKeyPath, passkey.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin));

        MfaWebAuthnFlow.AssertError(refused, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.Failed);
        await AssertCountedAsync(flow, user, 1);
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", "sign_count <> 0"));
    }

    [Fact]
    public async Task Expired_challenge_or_none_answers_the_failed_error_and_counts_nothing()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;

        // No options asked for: there is no challenge to answer.
        using (var none = await MfaWebAuthnFlow.AssertAsync(
            browser, step, ProtocolContract.MfaSecurityKeyPath,
            key.Assert(HostA, Base64Url.EncodeToString(new byte[32]), browser.Http.Origin, new AssertionTweaks { OmitUserHandle = true })))
        {
            MfaWebAuthnFlow.AssertError(none, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.Failed);
        }

        // A challenge past its 5 minutes.
        using var options = await MfaWebAuthnFlow.OptionsAsync(browser, step, ProtocolContract.MfaSecurityKeyOptionsPath);
        await flow.Database.ExecuteAsync(
            $"UPDATE signin_transaction SET passkey_challenge_expires_at = now() - interval '1 second' WHERE tenant_id = '{flow.TenantA}' AND passkey_challenge_sha256 IS NOT NULL");
        using (var expired = await MfaWebAuthnFlow.AssertAsync(
            browser, options, ProtocolContract.MfaSecurityKeyPath,
            key.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { OmitUserHandle = true })))
        {
            MfaWebAuthnFlow.AssertError(expired, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.Failed);
        }

        // Malformed credential JSON alike.
        using var options2 = await MfaWebAuthnFlow.OptionsAsync(browser, step, ProtocolContract.MfaSecurityKeyOptionsPath);
        using (var malformed = await browser.PostAsync(
            ProtocolContract.MfaSecurityKeyPath,
            new { stepVersion = SignUpBrowser.Version(options2), credential = new { type = "public-key", id = "AQ" } },
            SignUpBrowser.Csrf(options2)))
        {
            MfaWebAuthnFlow.AssertError(malformed, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.Failed);
        }

        await AssertCountedAsync(flow, user, 0);
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Exhausted_five_failures_across_methods_retire_every_MFA_step_and_the_right_assertion_is_refused()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var seed = await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;

        // Two refused Passkeys, then two wrong codes and one refused key: switching methods never resets the count.
        for (var i = 0; i < 2; i++)
        {
            using var options = await MfaWebAuthnFlow.OptionsAsync(browser, step, ProtocolContract.MfaPasskeyOptionsPath);
            using var refused = await MfaWebAuthnFlow.AssertAsync(
                browser, options, ProtocolContract.MfaPasskeyPath,
                passkey.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { OtherKey = true }));
            MfaWebAuthnFlow.AssertError(refused, StepNames.MfaPasskey, MfaPasskeyErrors.Failed);
        }

        using var totp = await MfaWebAuthnFlow.ChooseAsync(browser, step, "totp");
        for (var i = 0; i < 2; i++)
        {
            using var wrong = await MfaFlow.VerifyAsync(browser, totp, TotpFlow.Wrong(seed, time.Step));
            Assert.Equal(MfaTotpErrors.Incorrect, SignUpFlow.Data(wrong).GetProperty("error").GetString());
        }

        using var security = await MfaWebAuthnFlow.ChooseAsync(browser, totp, "security_key");
        using (var options = await MfaWebAuthnFlow.OptionsAsync(browser, security, ProtocolContract.MfaSecurityKeyOptionsPath))
        using (var last = await MfaWebAuthnFlow.AssertAsync(
            browser, options, ProtocolContract.MfaSecurityKeyPath,
            key.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { OtherKey = true, OmitUserHandle = true })))
        {
            MfaWebAuthnFlow.AssertError(last, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.AttemptsExhausted);
        }

        Assert.Equal((long)MfaChallenge.MaxFailures, await flow.EventsAsync(MfaFlow.FailedEvent));
        var retired = await EnrolmentFlow.TransactionAsync(flow);

        // Options now ask for nothing: the step again with its exhausted error, no options, nothing written.
        using (var options = await MfaWebAuthnFlow.OptionsAsync(browser, security, ProtocolContract.MfaSecurityKeyOptionsPath))
        {
            MfaWebAuthnFlow.AssertError(options, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.AttemptsExhausted);
        }

        // The right key is refused unchecked: no event, counter or Session.
        using (var right = await MfaWebAuthnFlow.AssertAsync(
            browser, security, ProtocolContract.MfaSecurityKeyPath,
            key.Assert(HostA, Base64Url.EncodeToString(new byte[32]), browser.Http.Origin, new AssertionTweaks { OmitUserHandle = true })))
        {
            MfaWebAuthnFlow.AssertError(right, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.AttemptsExhausted);
        }

        // Nor does any other method open: "Try another method" and every row answer the step with its exhausted error.
        foreach (var method in new[] { null, "totp", "passkey" })
        {
            using var stays = await MfaWebAuthnFlow.ChooseAsync(browser, security, method);
            MfaWebAuthnFlow.AssertError(stays, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.AttemptsExhausted);
        }

        Assert.Equal(retired, await EnrolmentFlow.TransactionAsync(flow));

        // The page shows the exhausted error too.
        using (var page = await browser.PageAsync())
        {
            Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(page));
            Assert.Equal(MfaSecurityKeyErrors.AttemptsExhausted, SignUpFlow.Data(page).GetProperty("error").GetString());
        }

        Assert.Equal((long)MfaChallenge.MaxFailures, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", "sign_count <> 0"));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step IS NULL"));
    }

    [Theory]
    [InlineData("security_key", false)]
    [InlineData("passkey", false)]
    [InlineData("security_key", true)]
    public async Task Over_limit_past_a_limit_any_assertion_answers_429_before_it_is_verified(string kind, bool tenantLimit)
    {
        // Past the source limit (signin.mfa_security_key.source, signin.mfa_passkey.source), or the Tenant's from a fresh source.
        var (flow, user) = await SetUpAsync();
        using var credential = await MfaWebAuthnFlow.AddAsync(flow, user, kind);
        var passkey = kind == "passkey";
        var policy = passkey ? "signin.mfa_passkey" : "signin.mfa_security_key";
        Gatekeep.Kernel.RateLimiting.RateLimitPolicy perTenant = new($"{policy}.tenant", tenantLimit ? 1 : 10_000, TimeSpan.FromMinutes(15));
        Gatekeep.Kernel.RateLimiting.RateLimitPolicy perSource = new($"{policy}.source", tenantLimit ? 10_000 : 1, TimeSpan.FromMinutes(15));
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted,
            flow.Flow.Bao,
            configure: services =>
            {
                if (passkey)
                {
                    services.AddSingleton(new MfaPasskeyLimits(perTenant, perSource));
                }
                else
                {
                    services.AddSingleton(new MfaSecurityKeyLimits(perTenant, perSource));
                }
            });
        var stepName = passkey ? StepNames.MfaPasskey : StepNames.MfaSecurityKey;
        var optionsPath = passkey ? ProtocolContract.MfaPasskeyOptionsPath : ProtocolContract.MfaSecurityKeyOptionsPath;
        var path = passkey ? ProtocolContract.MfaPasskeyPath : ProtocolContract.MfaSecurityKeyPath;
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA, source: "198.51.100.91");
        using var _ = step;
        Assert.Equal(stepName, SignUpFlow.Name(step));

        // The one refusal the limit allows: answered and counted, and it puts the source (or the Tenant) at its limit.
        using (var options = await MfaWebAuthnFlow.OptionsAsync(browser, step, optionsPath))
        using (var refused = await MfaWebAuthnFlow.AssertAsync(
            browser, options, path, credential.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { OtherKey = true })))
        {
            MfaWebAuthnFlow.AssertError(refused, stepName, passkey ? MfaPasskeyErrors.Failed : MfaSecurityKeyErrors.Failed);
        }

        Assert.Equal(1L, await flow.EventsAsync(MfaFlow.FailedEvent));

        // Past the Tenant's limit, a new sign-in from a source that never sent an assertion is refused too.
        var (current, currentStep) = tenantLimit
            ? await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA, source: "198.51.100.92")
            : (browser, step);
        using var __ = tenantLimit ? currentStep : null;

        // Now even the right one is refused before anything is verified: nothing written.
        using var again = await MfaWebAuthnFlow.OptionsAsync(current, currentStep, optionsPath);
        var before = await PendingAsync(flow);
        using var right = JsonDocument.Parse(
            credential.Assert(MfaWebAuthnFlow.Options(again), current.Http.Origin, new AssertionTweaks { OmitUserHandle = !passkey }));
        using (var limited = await current.Http.PostAsync(
            path, new { stepVersion = SignUpBrowser.Version(again), credential = right.RootElement }, SignUpBrowser.Csrf(again)))
        {
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            Assert.True(limited.Headers.RetryAfter is not null);
        }

        Assert.Equal(before, await PendingAsync(flow));
        Assert.Equal(1L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", "sign_count <> 0"));

        // The transaction whose challenge is pending, as text.
        static Task<string> PendingAsync(SignUpFlow flow) =>
            flow.Database.ScalarAsync<string>(
                $"SELECT to_jsonb(t)::text FROM signin_transaction t WHERE tenant_id = '{flow.TenantA}' AND passkey_challenge_sha256 IS NOT NULL");
    }

    [Theory]
    [InlineData("security_key")]
    [InlineData("passkey")]
    public async Task Rotation_a_browser_holding_an_earlier_Session_gets_it_rotated_and_the_earlier_one_is_refused(string kind)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, kind);
        var passkey = kind == "passkey";
        await using var host = await flow.StartHostAsync();

        // Never: the holder signs in with the password alone, as before.
        var (browser, first) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using (first)
        {
            Assert.Equal(StepNames.Redirect, SignUpFlow.Name(first));
        }

        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pwd']::text[]"));
        var earlier = browser.Http.Cookies[ProtocolContract.SessionCookie];
        var sessionId = await flow.Database.ScalarAsync<Guid>($"SELECT id FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");

        // Always: the live pwd Session of a key or Passkey holder isn't reused, and the request goes to Login.
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        using (var refused = await browser.Http.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New())))
        {
            Assert.True(HostedBrowser.IsLoginRedirect(refused), $"The authorization request answered {(int)refused.StatusCode}.");
        }

        using var password = await browser.IdentifyAsync(Email);
        using var challenge = await browser.LogInAsync(password, SignUpFlow.Password);
        Assert.Equal(passkey ? StepNames.MfaPasskey : StepNames.MfaSecurityKey, SignUpFlow.Name(challenge));
        using var options = await MfaWebAuthnFlow.OptionsAsync(
            browser, challenge, passkey ? ProtocolContract.MfaPasskeyOptionsPath : ProtocolContract.MfaSecurityKeyOptionsPath);
        using var redirect = await MfaWebAuthnFlow.AssertAsync(
            browser,
            options,
            passkey ? ProtocolContract.MfaPasskeyPath : ProtocolContract.MfaSecurityKeyPath,
            key.Assert(
                MfaWebAuthnFlow.Options(options),
                browser.Http.Origin,
                passkey ? new AssertionTweaks() : new AssertionTweaks { UserVerified = false, OmitUserHandle = true }));

        // The same row, a new identifier, pwd mfa; the earlier cookie replaced and refused.
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        var rotated = browser.Http.Cookies[ProtocolContract.SessionCookie];
        Assert.False(rotated == earlier, "The Session cookie wasn't replaced.");
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"id = '{sessionId}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]"));
        Assert.Equal(1L, await flow.EventsAsync("sessions.session.rotated"));

        using (var reused = await browser.Http.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New())))
        {
            Assert.Equal(HttpStatusCode.Found, reused.StatusCode);
            Assert.Contains("code=", reused.Headers.Location!.Query, StringComparison.Ordinal);
        }

        var old = new HostedBrowser(host, HostA);
        old.Cookies[ProtocolContract.SessionCookie] = earlier;
        using var stale = await old.GetAsync(CodeFlow.AuthorizeUrl(flow.Flow.ClientA.ClientId, CodeFlowSetup.Callback, Pkce.New()));
        Assert.True(HostedBrowser.IsLoginRedirect(stale), $"The earlier Session's request answered {(int)stale.StatusCode}.");
    }

    [Fact]
    public async Task Never_a_Passkey_holder_signs_in_with_the_password_alone_and_no_challenge()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync();

        var (_, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(step));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pwd']::text[]"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "mfa_user_id IS NOT NULL"));
    }

    [Fact]
    public async Task Passkey_at_Login_under_Always_a_Passkey_holders_discoverable_sign_in_needs_no_challenge()
    {
        var (flow, user) = await SetUpAsync();
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);
        var login = await browser.Http.LoginStepAsync();
        using var options = await browser.PostAsync(ProtocolContract.PasskeySignInOptionsPath, new { stepVersion = login.StepVersion }, login.Csrf);
        Assert.Equal(StepNames.Login, SignUpFlow.Name(options));

        using var parsed = JsonDocument.Parse(passkey.Assert(SignUpFlow.Data(options).GetProperty("passkeyOptions"), browser.Http.Origin));
        using var redirect = await browser.PostAsync(
            ProtocolContract.PasskeySignInPath, new { stepVersion = SignUpBrowser.Version(options), credential = parsed.RootElement.Clone() }, SignUpBrowser.Csrf(options));

        // The Passkey alone is MFA: the Session starts at once, and no transaction holds the User for a challenge.
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pop','user','mfa']::text[]"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "mfa_user_id IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", $"'{SignInSteps.MfaPasskey}' = ANY (completed_steps)"));
    }

    [Fact]
    public async Task Login_challenge_a_challenge_Login_stored_is_gone_at_the_MFA_step_and_an_assertion_over_it_counts_nothing()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync();

        // Login's Passkey sign-in options store a challenge on the transaction.
        var browser = await flow.BeginAsync(host, HostA);
        var login = await browser.Http.LoginStepAsync();
        using var loginOptions = await browser.PostAsync(ProtocolContract.PasskeySignInOptionsPath, new { stepVersion = login.StepVersion }, login.Csrf);
        Assert.Equal(StepNames.Login, SignUpFlow.Name(loginOptions));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));
        var stored = SignUpFlow.Data(loginOptions).GetProperty("passkeyOptions").Clone();

        // The password leads to the key's challenge, with no challenge pending.
        using var password = await browser.IdentifyAsync(Email);
        using var step = await browser.LogInAsync(password, SignUpFlow.Password);
        Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(step));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));

        // The User's own key over Login's challenge, with no MFA options asked for: refused, and nothing counted.
        using var refused = await MfaWebAuthnFlow.AssertAsync(
            browser, step, ProtocolContract.MfaSecurityKeyPath,
            key.Assert(stored, browser.Http.Origin, new AssertionTweaks { UserVerified = false, OmitUserHandle = true }));

        MfaWebAuthnFlow.AssertError(refused, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.Failed);
        await AssertCountedAsync(flow, user, 0);
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", "sign_count <> 0"));
    }

    [Fact]
    public async Task Picker_hides_a_held_but_disallowed_security_key()
    {
        var (flow, user) = await SetUpAsync();
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await SecurityKeyFlow.AllowAsync(flow, flow.TenantA, allowed: false);
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        Assert.Equal(StepNames.MfaPasskey, SignUpFlow.Name(step));

        using var choice = await MfaWebAuthnFlow.ChooseAsync(browser, step, null);

        Assert.Equal(StepNames.MfaChoice, SignUpFlow.Name(choice));
        Assert.Equal(["passkey", "totp"], MfaWebAuthnFlow.Methods(choice));
    }

    [Fact]
    public async Task Disallowed_mid_challenge_a_key_the_Tenant_stops_allowing_moves_to_the_picker_and_counts_nothing()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        await MfaFlow.AddFactorAsync(flow, host, user);
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(step));
        using var options = await MfaWebAuthnFlow.OptionsAsync(browser, step, ProtocolContract.MfaSecurityKeyOptionsPath);
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        // The Tenant disallows security keys between the options and the assertion.
        await SecurityKeyFlow.AllowAsync(flow, flow.TenantA, allowed: false);
        using var moved = await MfaWebAuthnFlow.AssertAsync(
            browser, options, ProtocolContract.MfaSecurityKeyPath,
            key.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { UserVerified = false, OmitUserHandle = true }));

        // The picker, listing what is left; nothing verified, counted or logged, and the pending challenge gone.
        Assert.Equal(StepNames.MfaChoice, SignUpFlow.Name(moved));
        Assert.Equal(["totp"], MfaWebAuthnFlow.Methods(moved));
        await AssertCountedAsync(flow, user, 0);
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", "sign_count <> 0"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND completed_steps[cardinality(completed_steps)] = 'mfa_choice'"));
    }

    [Fact]
    public async Task Removed_mid_challenge_a_User_whose_only_key_is_deleted_is_refused_back_to_Login()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        using var options = await MfaWebAuthnFlow.OptionsAsync(browser, step, ProtocolContract.MfaSecurityKeyOptionsPath);
        using var assertion = JsonDocument.Parse(
            key.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { UserVerified = false, OmitUserHandle = true }));
        await flow.Database.ExecuteAsync($"DELETE FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");

        using var refused = await browser.Http.PostAsync(
            ProtocolContract.MfaSecurityKeyPath,
            new { stepVersion = SignUpBrowser.Version(options), credential = assertion.RootElement },
            SignUpBrowser.Csrf(options));

        // The transaction is refused and its cookie cleared: the User signs in again. Nothing counted, no Session.
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        using (var answered = JsonDocument.Parse(await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)))
        {
            Assert.Equal(StepNames.GenericError, SignUpFlow.Name(answered));
            Assert.Equal("invalid_transaction", SignUpFlow.Data(answered).GetProperty("code").GetString());
        }

        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.TransactionCookie + "=;", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = 0"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Owner_and_kind_filters_refuse_and_count_another_Users_key_and_a_Passkey_even_when_the_ceremony_would_pass()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        using var passkey = await MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        var (other, _) = await flow.AddPasswordUserAsync(OtherEmail);
        using var othersKey = await MfaWebAuthnFlow.AddAsync(flow, other, "security_key");

        // A verifier that passes every assertion: only the challenge's own owner and kind filters stand.
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton<IWebAuthnVerifier>(new AlwaysVerifies(Fido2WebAuthn.Create())));
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        using var security = await MfaWebAuthnFlow.ChooseAsync(browser, step, "security_key");
        Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(security));

        var failures = 0;
        foreach (var wrong in new[] { othersKey, passkey })
        {
            using var options = await MfaWebAuthnFlow.OptionsAsync(browser, security, ProtocolContract.MfaSecurityKeyOptionsPath);
            using var refused = await MfaWebAuthnFlow.AssertAsync(
                browser, options, ProtocolContract.MfaSecurityKeyPath,
                wrong.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { OmitUserHandle = true }));
            MfaWebAuthnFlow.AssertError(refused, StepNames.MfaSecurityKey, MfaSecurityKeyErrors.Failed);
            await AssertCountedAsync(flow, user, ++failures);
        }

        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", "sign_count <> 0"));

        // The same verifier lets the User's own key through.
        using var ownOptions = await MfaWebAuthnFlow.OptionsAsync(browser, security, ProtocolContract.MfaSecurityKeyOptionsPath);
        using var redirect = await MfaWebAuthnFlow.AssertAsync(
            browser, ownOptions, ProtocolContract.MfaSecurityKeyPath,
            key.Assert(MfaWebAuthnFlow.Options(ownOptions), browser.Http.Origin, new AssertionTweaks { OmitUserHandle = true }));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
    }

    [Fact]
    public async Task Blocked_between_the_options_and_the_assertion_gets_Blocked_account_and_nothing_is_kept()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        using var options = await MfaWebAuthnFlow.OptionsAsync(browser, step, ProtocolContract.MfaSecurityKeyOptionsPath);
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");

        using var blocked = await MfaWebAuthnFlow.AssertAsync(
            browser, options, ProtocolContract.MfaSecurityKeyPath,
            key.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { UserVerified = false, OmitUserHandle = true }));

        Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}' AND sign_count = 0"));
    }

    [Theory]
    [InlineData("passkey", StepNames.MfaPasskey)]
    [InlineData("security_key", StepNames.MfaSecurityKey)]
    public async Task Sign_up_a_verified_sign_ups_continue_for_a_WebAuthn_holder_is_held_at_its_challenge_with_no_Session(string kind, string challenged)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (browser, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        using var verify = verifyStep;
        var user = await flow.UserAsync(Email);
        var link = Assert.Single(host.Jobs.LinksFor(user));

        // Verified in another browser; meanwhile the Tenant moved to Always and the User holds a key or a Passkey.
        var other = new SignUpBrowser(new HostedBrowser(host, HostA), Pkce.New());
        using (var verified = await other.OpenLinkAsync(link))
        {
            Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
        }

        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        using var credential = await MfaWebAuthnFlow.AddAsync(flow, user, kind);

        using var continued = await browser.ContinueAsync(verify);

        Assert.Equal(challenged, SignUpFlow.Name(continued));
        Assert.False(SignUpFlow.Data(continued).GetProperty("otherMethods").GetBoolean());
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"mfa_user_id = '{user}' AND completed_steps[cardinality(completed_steps)] = '{challenged}' AND NOT ('authenticated' = ANY (completed_steps))"));
        using var page = await browser.PageAsync();
        Assert.Equal(challenged, SignUpFlow.Name(page));
    }

    [Fact]
    public async Task A_challenge_route_at_another_step_or_a_stale_version_answers_the_current_step_and_writes_nothing()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var version = SignUpBrowser.Version(step);
        var csrf = SignUpBrowser.Csrf(step);

        // The Passkey's routes at the key's step, and the key's at a stale version.
        foreach (var (path, body) in new (string, object)[]
        {
            (ProtocolContract.MfaPasskeyOptionsPath, new { stepVersion = version }),
            (ProtocolContract.MfaPasskeyPath, new { stepVersion = version, credential = new { type = "public-key", id = "AQ", rawId = "AQ" } }),
            (ProtocolContract.MfaSecurityKeyOptionsPath, new { stepVersion = version - 1 }),
            (ProtocolContract.MfaChoosePath, new { stepVersion = version - 1, method = (string?)null }),
        })
        {
            using var answered = await browser.PostAsync(path, body, csrf);
            Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(answered));
            Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(answered).GetProperty("options").ValueKind);
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Cross_Tenant_As_transaction_at_Tenant_Bs_MFA_routes_is_refused_and_nothing_changes()
    {
        var (flow, user) = await SetUpAsync();
        using var key = await MfaWebAuthnFlow.AddAsync(flow, user, "security_key");
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await MfaWebAuthnFlow.ToChallengeAsync(flow, host, Email, HostA);
        using var _ = step;
        using var options = await MfaWebAuthnFlow.OptionsAsync(browser, step, ProtocolContract.MfaSecurityKeyOptionsPath);
        var before = await EnrolmentFlow.TransactionAsync(flow);
        using var assertion = JsonDocument.Parse(key.Assert(MfaWebAuthnFlow.Options(options), browser.Http.Origin, new AssertionTweaks { OmitUserHandle = true }));
        var credential = assertion.RootElement;

        foreach (var (path, body) in new (string, object)[]
        {
            (ProtocolContract.MfaChoosePath, new { stepVersion = SignUpBrowser.Version(options), method = "security_key" }),
            (ProtocolContract.MfaSecurityKeyOptionsPath, new { stepVersion = SignUpBrowser.Version(options) }),
            (ProtocolContract.MfaSecurityKeyPath, new { stepVersion = SignUpBrowser.Version(options), credential }),
            (ProtocolContract.MfaPasskeyOptionsPath, new { stepVersion = SignUpBrowser.Version(options) }),
            (ProtocolContract.MfaPasskeyPath, new { stepVersion = SignUpBrowser.Version(options), credential }),
        })
        {
            // The cookie carried to B afresh for each route.
            var carried = new HostedBrowser(host, HostB);
            carried.Cookies[ProtocolContract.TransactionCookie] = browser.Http.Cookies[ProtocolContract.TransactionCookie];
            using var foreign = await carried.PostAsync(path, body, SignUpBrowser.Csrf(options));
            Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", "sign_count <> 0"));

        // A's own challenge still takes the key.
        using var redirect = await MfaWebAuthnFlow.AssertAsync(
            browser, options, ProtocolContract.MfaSecurityKeyPath, credential.GetRawText());
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
    }

    private async Task<(SignUpFlow Flow, Guid User)> SetUpAsync()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        return (flow, user);
    }

    /// <summary>The transaction's failures and the failed events are <paramref name="failures"/>, and no Session exists.</summary>
    private static async Task AssertCountedAsync(SignUpFlow flow, Guid user, int failures)
    {
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"mfa_user_id = '{user}' AND mfa_failures = {failures} AND passkey_challenge_sha256 IS NULL"));
        Assert.Equal((long)failures, await flow.EventsAsync(MfaFlow.FailedEvent));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));
    }

    /// <summary>
    /// A verifier whose assertions always pass, advancing the stored counter by one; everything else is the Fido2 adapter's. It
    /// proves the challenge's own owner and kind filters refuse a credential whatever the ceremony says.
    /// </summary>
    private sealed class AlwaysVerifies(IWebAuthnVerifier inner) : IWebAuthnVerifier
    {
        public WebAuthnCreationOptions BeginRegistration(WebAuthnRegistrationBegin request) => inner.BeginRegistration(request);

        public Task<WebAuthnRegistrationResult> FinishRegistrationAsync(WebAuthnRegistrationFinish request, CancellationToken cancellationToken) =>
            inner.FinishRegistrationAsync(request, cancellationToken);

        public WebAuthnRequestOptions BeginAssertion(WebAuthnAssertionBegin request) => inner.BeginAssertion(request);

        public Task<WebAuthnAssertionResult> FinishAssertionAsync(WebAuthnAssertionFinish request, CancellationToken cancellationToken) =>
            Task.FromResult(WebAuthnAssertionResult.Asserted(request.Credential.SignCount + 1, userVerified: true, backupEligible: false, backedUp: false));
    }
}

/// <summary>Story 6.7b's shared steps: a stored credential of a kind, the password path to the challenge, and its requests.</summary>
internal static class MfaWebAuthnFlow
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>
    /// A credential of <paramref name="kind"/> stored for <paramref name="user"/> in Tenant A, as a registration leaves it, and its
    /// authenticator, holding the User's WebAuthn handle.
    /// </summary>
    public static async Task<SoftwareAuthenticator> AddAsync(SignUpFlow flow, Guid user, string kind)
    {
        var authenticator = new SoftwareAuthenticator();
        await SecurityKeyFlow.AddCredentialRowAsync(flow, user, authenticator, kind);
        authenticator.UserHandle = await flow.Database.ScalarAsync<byte[]>(
            $"SELECT webauthn_handle FROM \"user\" WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");
        return authenticator;
    }

    /// <summary>A browser through Login's Continue and Log in, at the MFA challenge's first step.</summary>
    public static async Task<(SignUpBrowser Browser, JsonDocument Step)> ToChallengeAsync(
        SignUpFlow flow, ProtocolHost host, string email, string tenantHost, string? source = null)
    {
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, email, tenantHost, source);
        Assert.True(SignInSteps.IsMfa(SignUpFlow.Name(step)), $"The password answered {SignUpFlow.Name(step)}.");
        return (browser, step);
    }

    /// <summary>"Try another method" (a null method) or a row at "Choose another method", answered 200.</summary>
    public static Task<JsonDocument> ChooseAsync(SignUpBrowser browser, JsonDocument step, string? method) =>
        browser.PostAsync(ProtocolContract.MfaChoosePath, new { stepVersion = SignUpBrowser.Version(step), method }, SignUpBrowser.Csrf(step));

    public static Task<HttpResponseMessage> PostChooseAsync(SignUpBrowser browser, JsonDocument step, string? method) =>
        browser.Http.PostAsync(ProtocolContract.MfaChoosePath, new { stepVersion = SignUpBrowser.Version(step), method }, SignUpBrowser.Csrf(step));

    /// <summary>The 400 Generic error <c>method_unavailable</c>.</summary>
    public static async Task AssertUnavailableAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var step = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(StepNames.GenericError, SignUpFlow.Name(step));
        Assert.Equal(MfaChoiceErrors.MethodUnavailable, SignUpFlow.Data(step).GetProperty("code").GetString());
    }

    public static IEnumerable<string?> Methods(JsonDocument step) =>
        SignUpFlow.Data(step).GetProperty("methods").EnumerateArray().Select(m => m.GetString());

    public static Task<JsonDocument> OptionsAsync(SignUpBrowser browser, JsonDocument step, string path) =>
        browser.PostAsync(path, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

    public static Task<JsonDocument> AssertAsync(SignUpBrowser browser, JsonDocument step, string path, string credential)
    {
        using var parsed = JsonDocument.Parse(credential);
        return browser.PostAsync(path, new { stepVersion = SignUpBrowser.Version(step), credential = parsed.RootElement.Clone() }, SignUpBrowser.Csrf(step));
    }

    /// <summary>The request options a step carries.</summary>
    public static JsonElement Options(JsonDocument step) => SignUpFlow.Data(step).GetProperty("options");

    /// <summary><paramref name="name"/> again with <paramref name="error"/>, no options and no Session.</summary>
    public static void AssertError(JsonDocument step, string name, string error)
    {
        Assert.Equal(name, SignUpFlow.Name(step));
        Assert.Equal(error, SignUpFlow.Data(step).GetProperty("error").GetString());
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("options").ValueKind);
    }
}
