using System.Buffers.Text;
using System.Net;
using System.Text.Json;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.6 (FR-26, FR-48, AD-24): a WebAuthn security key as a first Factor under an MFA policy of Always. The Factor choice
/// lists it when the Tenant allows security keys; choosing it moves to "Use your security key", whose options are a second
/// factor's (cross-platform, no resident key, user verification discouraged), the challenge stored only as its SHA-256. A
/// registered key is stored as <c>kind = 'security_key'</c> and completes the enrolment as an authenticator app's does; a key
/// already set up answers <c>security_key_registered</c>, any other refusal <c>security_key_failed</c>, each storing nothing.
/// A security key never signs in on its own, and the enrolment gate counts it only while the Tenant allows it. Through the real
/// Hosted Login surface, PostgreSQL as <c>gk_hosted</c>, OpenBao and the Fido2 adapter, with a software authenticator that
/// doesn't verify the user. No assertion prints a credential or token.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class SecurityKeyEnrolmentTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.security-key.test";
    private const string HostB = "beta.security-key.test";
    private const string Email = "security.key.user@example.com";
    private const string AddedEvent = "identity.security_key.added";

    /// <summary>A security key's response: user presence only, as a key with no PIN gives.</summary>
    private static readonly AttestationTweaks Touched = new() { UserVerified = false };

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_choice_lists_the_security_key_between_the_Passkey_and_the_authenticator_app()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();

        var (browser, choice) = await SecurityKeyFlow.ToChoiceAsync(flow, host, user, Email, HostA);
        using var _ = choice;

        Assert.Equal(["passkey", "security_key", "totp"], Methods(choice));
        using var page = await browser.PageAsync();
        Assert.Equal(["passkey", "security_key", "totp"], Methods(page));
    }

    [Fact]
    public async Task With_security_keys_disallowed_the_row_is_hidden_and_choosing_one_writes_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await SecurityKeyFlow.AllowAsync(flow, flow.TenantA, allowed: false);
        await using var host = await flow.StartHostAsync();
        var (browser, choice) = await SecurityKeyFlow.ToChoiceAsync(flow, host, user, Email, HostA);
        using var _ = choice;
        Assert.Equal(["passkey", "totp"], Methods(choice));
        var before = await EnrolmentFlow.TransactionAsync(flow);

        using var refused = await EnrolmentFlow.ChooseAsync(browser, choice, "security_key");

        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(refused));
        Assert.Equal(["passkey", "totp"], Methods(refused));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    public async Task Choosing_the_security_key_moves_to_its_step_with_no_options_or_challenge_yet()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();

        var (browser, step) = await SecurityKeyFlow.ToStepAsync(flow, host, user, Email, HostA);
        using var _ = step;

        Assert.Equal(StepNames.EnrolmentSecurityKey, SignUpFlow.Name(step));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("error").ValueKind);
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("options").ValueKind);
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"enrolling_user_id = '{user}' AND 'enrolment_security_key' = ANY (completed_steps) AND passkey_challenge_sha256 IS NULL "
            + "AND authenticated_session_id IS NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));

        // The page shows the same step, never with options.
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.EnrolmentSecurityKey, SignUpFlow.Name(page));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(page).GetProperty("options").ValueKind);
    }

    [Fact]
    public async Task The_options_are_a_second_factors_for_the_Tenants_RP_and_store_only_the_challenges_hash()
    {
        var (flow, user) = await SetUpAsync();
        // A credential the User already holds, of any kind, is excluded.
        using var held = new SoftwareAuthenticator();
        await SecurityKeyFlow.AddCredentialRowAsync(flow, user, held, "security_key");
        await SecurityKeyFlow.AllowAsync(flow, flow.TenantA, allowed: false);
        await using var host = await flow.StartHostAsync();
        var (browser, choice) = await SecurityKeyFlow.ToChoiceAsync(flow, host, user, Email, HostA);
        using var __ = choice;
        await SecurityKeyFlow.AllowAsync(flow, flow.TenantA);
        using var step = await EnrolmentFlow.ChooseAsync(browser, choice, "security_key");
        Assert.Equal(StepNames.EnrolmentSecurityKey, SignUpFlow.Name(step));

        using var options = await SecurityKeyFlow.OptionsAsync(browser, step);

        Assert.Equal(StepNames.EnrolmentSecurityKey, SignUpFlow.Name(options));
        Assert.Equal(SignUpBrowser.Version(step), SignUpBrowser.Version(options));
        var data = SecurityKeyFlow.Options(options);
        Assert.Equal(HostA, data.GetProperty("rp").GetProperty("id").GetString());
        Assert.Equal("none", data.GetProperty("attestation").GetString());
        var selection = data.GetProperty("authenticatorSelection");
        Assert.Equal("discouraged", selection.GetProperty("residentKey").GetString());
        Assert.Equal("discouraged", selection.GetProperty("userVerification").GetString());
        Assert.Equal("cross-platform", selection.GetProperty("authenticatorAttachment").GetString());
        Assert.Equal(Email, data.GetProperty("user").GetProperty("name").GetString());
        var excluded = Assert.Single(data.GetProperty("excludeCredentials").EnumerateArray());
        Assert.Equal(Base64Url.EncodeToString(held.CredentialId), excluded.GetProperty("id").GetString());

        // Only the challenge's SHA-256 is stored, for 5 minutes; a second request replaces it.
        var challenge = Base64Url.DecodeFromChars(data.GetProperty("challenge").GetString()!);
        Assert.Equal(32, challenge.Length);
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"passkey_challenge_sha256 = sha256('\\x{Convert.ToHexStringLower(challenge)}'::bytea) "
            + "AND passkey_challenge_expires_at BETWEEN now() + interval '4 minutes' AND now() + interval '5 minutes 5 seconds'"));
        using var again = await SecurityKeyFlow.OptionsAsync(browser, step);
        var second = Base64Url.DecodeFromChars(SecurityKeyFlow.Options(again).GetProperty("challenge").GetString()!);
        Assert.NotEqual(challenge, second);
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", $"passkey_challenge_sha256 = sha256('\\x{Convert.ToHexStringLower(challenge)}'::bytea)"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"passkey_challenge_sha256 = sha256('\\x{Convert.ToHexStringLower(second)}'::bytea)"));
    }

    [Fact]
    [Trait("FR-48", "Factor added")]
    public async Task A_touched_key_is_stored_as_a_security_key_ends_every_other_Session_and_continues()
    {
        var (flow, user) = await SetUpAsync();
        var earlier = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            "INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at) "
            + $"VALUES ('{flow.TenantA}', '{earlier}', '{user}', sha256(convert_to('{earlier}', 'UTF8')), ARRAY['pwd'], now(), now() + interval '1 hour', now() + interval '8 hours', now())");
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();
        var jobs = host.Jobs.Jobs.Count;

        // No user verification: a security key proves presence, and that is enough.
        using var registered = await SecurityKeyFlow.RegisterAsync(
            browser, options, authenticator.Attest(SecurityKeyFlow.Options(options), browser.Http.Origin, Touched));

        // "Save your recovery codes", the Session's cookie set with this answer.
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(registered));
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        var session = await flow.Database.ScalarAsync<Guid>(
            $"SELECT id FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]");

        // The credential is a security key, from the path chosen; the transaction holds the Session and no challenge.
        Assert.Equal(1L, await flow.RowsAsync(
            "webauthn_credential",
            $"user_id = '{user}' AND kind = 'security_key' AND credential_id = '\\x{Convert.ToHexStringLower(authenticator.CredentialId)}' AND sign_count = 0"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", "kind = 'passkey'"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"passkey_challenge_sha256 IS NULL AND passkey_challenge_expires_at IS NULL AND enrolling_user_id IS NULL AND authenticated_session_id = '{session}' "
            + "AND 'authenticated' = ANY (completed_steps) AND 'recovery_codes_offered' = ANY (completed_steps) AND recovery_codes_ciphertext IS NOT NULL"));

        // Every other Session ends for a credential change; the new one continues.
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"id = '{earlier}' AND end_reason = 'credential_change'"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"id = '{session}' AND ended_at IS NULL"));

        // security_key.added and signin.succeeded by the User, the key's with no detail; never passkey.created.
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{AddedEvent}' AND actor_kind = 'user' AND actor_id = '{user}' "
            + $"AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));
        Assert.Equal(0L, await flow.EventsAsync("identity.passkey.created"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = 'authentication.signin.succeeded' AND actor_kind = 'user' AND actor_id = '{user}'"));

        // The security notice, which carries no credential.
        var notice = Assert.Single(host.Jobs.Jobs.Skip(jobs));
        Assert.Equal(NotificationsContract.SendEmailJob.Value, notice.Type);
        Assert.Equal(NotificationsContract.SecurityNotificationTemplate, notice.TemplateId);
        Assert.Equal(user, notice.UserId);
        Assert.Null(notice.Credential);

        // The options can't be asked for again: the answer is the current step.
        using var after = await browser.PostAsync(
            ProtocolContract.EnrolmentSecurityKeyOptionsPath, new { stepVersion = SignUpBrowser.Version(registered) }, SignUpBrowser.Csrf(registered));
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(after));
    }

    [Fact]
    public async Task With_Recovery_Codes_already_confirmed_a_touched_key_redirects()
    {
        var (flow, user) = await SetUpAsync();
        await flow.Database.ExecuteAsync(
            "INSERT INTO recovery_code (tenant_id, id, user_id, code_hmac, hmac_key_version, confirmed_at) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{user}', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 1, now())");
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();

        using var registered = await SecurityKeyFlow.RegisterAsync(
            browser, options, authenticator.Attest(SecurityKeyFlow.Options(options), browser.Http.Origin, Touched));

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(registered));
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}' AND kind = 'security_key'"));
    }

    /// <summary>Each refusal answers the step again with its error, and writes nothing but the challenge's consumption.</summary>
    [Theory]
    [InlineData("origin")]
    [InlineData("rp")]
    [InlineData("challenge")]
    [InlineData("type")]
    [InlineData("algorithm")]
    [InlineData("presence")]
    [InlineData("malformed")]
    [InlineData("expired")]
    public async Task A_refused_key_answers_security_key_failed_and_stores_nothing(string refusal)
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();
        var jobs = host.Jobs.Jobs.Count;
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");
        if (refusal == "expired")
        {
            await flow.Database.ExecuteAsync(
                $"UPDATE signin_transaction SET passkey_challenge_expires_at = now() - interval '1 second' WHERE tenant_id = '{flow.TenantA}'");
        }

        var data = SecurityKeyFlow.Options(options);
        var body = refusal switch
        {
            "origin" => authenticator.Attest(data, browser.Http.Origin, Touched with { Origin = "https://evil.example" }),
            "rp" => authenticator.Attest(data, browser.Http.Origin, Touched with { RpId = "evil.example" }),
            "challenge" => authenticator.Attest(data, browser.Http.Origin, Touched with { Challenge = Base64Url.EncodeToString(new byte[32]) }),
            "type" => authenticator.Attest(data, browser.Http.Origin, Touched with { Type = "webauthn.get" }),
            "algorithm" => authenticator.Attest(data, browser.Http.Origin, Touched with { Algorithm = -35 }),
            "presence" => authenticator.Attest(data, browser.Http.Origin, Touched with { UserPresent = false }),
            "expired" => authenticator.Attest(data, browser.Http.Origin, Touched),
            _ => """{"id":"AA","rawId":"AA","type":"public-key","response":{"clientDataJSON":"","attestationObject":""}}""",
        };
        using var refused = await SecurityKeyFlow.RegisterAsync(browser, options, body);

        SecurityKeyFlow.AssertError(refused, SecurityKeyErrors.Failed);
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL OR passkey_challenge_expires_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"enrolling_user_id = '{user}' AND 'enrolment_security_key' = ANY (completed_steps)"));

        // The step stands: a good key now has no challenge to answer, so it is refused too.
        using var replay = await SecurityKeyFlow.RegisterAsync(browser, refused, authenticator.Attest(data, browser.Http.Origin, Touched));
        SecurityKeyFlow.AssertError(replay, SecurityKeyErrors.Failed);
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));

        // New options, and the key is set up.
        using var fresh = await SecurityKeyFlow.OptionsAsync(browser, replay);
        using var registered = await SecurityKeyFlow.RegisterAsync(
            browser, fresh, authenticator.Attest(SecurityKeyFlow.Options(fresh), browser.Http.Origin, Touched));
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(registered));
    }

    [Fact]
    public async Task A_key_the_User_already_holds_answers_security_key_registered_and_stores_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();
        // Another transaction set the same key up meanwhile: it is now among the User's excluded credentials.
        await SecurityKeyFlow.AddCredentialRowAsync(flow, user, authenticator, "security_key");
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        using var refused = await SecurityKeyFlow.RegisterAsync(
            browser, options, authenticator.Attest(SecurityKeyFlow.Options(options), browser.Http.Origin, Touched));

        SecurityKeyFlow.AssertError(refused, SecurityKeyErrors.Registered);
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));
    }

    [Fact]
    public async Task A_credential_ID_another_User_holds_answers_security_key_registered_and_stores_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();
        var other = (await flow.AddPasswordUserAsync("other.key@example.com")).UserId;
        await SecurityKeyFlow.AddCredentialRowAsync(flow, other, authenticator, "passkey");
        var jobs = host.Jobs.Jobs.Count;
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        using var refused = await SecurityKeyFlow.RegisterAsync(
            browser, options, authenticator.Attest(SecurityKeyFlow.Options(options), browser.Http.Origin, Touched));

        SecurityKeyFlow.AssertError(refused, SecurityKeyErrors.Registered);
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}'"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Security_keys_disallowed_after_the_choice_store_nothing_and_answer_the_choice_again(bool atFinish)
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();
        await SecurityKeyFlow.AllowAsync(flow, flow.TenantA, allowed: false);

        using var choice = atFinish
            ? await SecurityKeyFlow.RegisterAsync(browser, options, authenticator.Attest(SecurityKeyFlow.Options(options), browser.Http.Origin, Touched))
            : await SecurityKeyFlow.OptionsAsync(browser, options);

        // The choice again, listing what the Tenant allows now; the challenge dropped and nothing stored.
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
        Assert.Equal(["passkey", "totp"], Methods(choice));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync(AddedEvent));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"enrolling_user_id = '{user}' AND passkey_challenge_sha256 IS NULL AND passkey_challenge_expires_at IS NULL "
            + "AND NOT ('enrolment_security_key' = ANY (completed_steps))"));

        // The Passkey can be chosen from it.
        using var offer = await EnrolmentFlow.ChooseAsync(browser, choice, "passkey");
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
        Assert.True(SignUpFlow.Data(offer).GetProperty("required").GetBoolean());
    }

    [Fact]
    public async Task A_User_blocked_before_the_key_gets_Blocked_account_and_nothing_is_kept()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");

        using var blocked = await SecurityKeyFlow.RegisterAsync(
            browser, options, authenticator.Attest(SecurityKeyFlow.Options(options), browser.Http.Origin, Touched));

        Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync(AddedEvent));
        // Nothing is kept, the challenge's clearing included.
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"enrolling_user_id = '{user}' AND passkey_challenge_sha256 IS NOT NULL AND NOT ('authenticated' = ANY (completed_steps))"));
    }

    [Fact]
    public async Task A_deleted_Users_options_answer_Blocked_account_with_no_challenge()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await SecurityKeyFlow.ToStepAsync(flow, host, user, Email, HostA);
        using var _ = step;
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");

        using var blocked = await SecurityKeyFlow.OptionsAsync(browser, step);

        Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));
    }

    [Fact]
    public async Task A_User_deleted_before_the_key_gets_Blocked_account_and_nothing_is_kept()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");

        using var blocked = await SecurityKeyFlow.RegisterAsync(
            browser, options, authenticator.Attest(SecurityKeyFlow.Options(options), browser.Http.Origin, Touched));

        Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync(AddedEvent));
        // Nothing is kept, the challenge's clearing included.
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"enrolling_user_id = '{user}' AND passkey_challenge_sha256 IS NOT NULL AND NOT ('authenticated' = ANY (completed_steps))"));
    }

    [Fact]
    public async Task A_wrong_Origin_or_CSRF_token_is_refused_before_anything_is_read()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await SecurityKeyFlow.ToStepAsync(flow, host, user, Email, HostA);
        using var _ = step;
        using var authenticator = new SoftwareAuthenticator();
        var credential = JsonDocument.Parse(authenticator.Attest(HostA, Base64Url.EncodeToString(new byte[32]), browser.Http.Origin, Touched)).RootElement.Clone();
        var before = await EnrolmentFlow.TransactionAsync(flow);

        foreach (var path in new[] { ProtocolContract.EnrolmentSecurityKeyOptionsPath, ProtocolContract.EnrolmentSecurityKeyPath })
        {
            using (var origin = await browser.Http.PostAsync(
                path, new { stepVersion = SignUpBrowser.Version(step), credential }, SignUpBrowser.Csrf(step), "https://evil.example"))
            {
                Assert.Equal(HttpStatusCode.Forbidden, origin.StatusCode);
            }

            using (var csrf = await browser.Http.PostAsync(path, new { stepVersion = SignUpBrowser.Version(step), credential }, "wrong"))
            {
                Assert.Equal(HttpStatusCode.Forbidden, csrf.StatusCode);
            }
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task A_Connection_disabled_before_the_key_answers_temporarily_unavailable_and_nothing_is_kept()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();
        await flow.Database.ExecuteAsync($"UPDATE application_connection SET enabled = false WHERE tenant_id = '{flow.TenantA}'");

        using var refused = await SecurityKeyFlow.RegisterAsync(
            browser, options, authenticator.Attest(SecurityKeyFlow.Options(options), browser.Http.Origin, Touched));

        Assert.Equal(StepNames.GenericError, SignUpFlow.Name(refused));
        Assert.Equal("temporarily_unavailable", SignUpFlow.Data(refused).GetProperty("code").GetString());
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync(AddedEvent));
    }

    [Fact]
    public async Task The_options_or_the_key_before_choosing_answer_the_current_step_and_write_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, choice) = await SecurityKeyFlow.ToChoiceAsync(flow, host, user, Email, HostA);
        using var _ = choice;
        using var authenticator = new SoftwareAuthenticator();
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var credential = JsonDocument.Parse(authenticator.Attest(HostA, Base64Url.EncodeToString(new byte[32]), browser.Http.Origin, Touched)).RootElement.Clone();

        foreach (var path in new[] { ProtocolContract.EnrolmentSecurityKeyOptionsPath, ProtocolContract.EnrolmentSecurityKeyPath })
        {
            using var answered = await browser.PostAsync(path, new { stepVersion = SignUpBrowser.Version(choice), credential }, SignUpBrowser.Csrf(choice));
            Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(answered));
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));

        // At the step, a stale version gets the step, with no options and nothing stored.
        using var step = await EnrolmentFlow.ChooseAsync(browser, choice, "security_key");
        Assert.Equal(StepNames.EnrolmentSecurityKey, SignUpFlow.Name(step));
        var held = await EnrolmentFlow.TransactionAsync(flow);
        foreach (var path in new[] { ProtocolContract.EnrolmentSecurityKeyOptionsPath, ProtocolContract.EnrolmentSecurityKeyPath })
        {
            using var stale = await browser.PostAsync(path, new { stepVersion = SignUpBrowser.Version(step) - 1, credential }, SignUpBrowser.Csrf(step));
            Assert.Equal(StepNames.EnrolmentSecurityKey, SignUpFlow.Name(stale));
            Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(stale).GetProperty("options").ValueKind);
        }

        Assert.Equal(held, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    public async Task An_enrolled_security_key_is_refused_at_Passkey_sign_in_like_an_unknown_credential()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();
        using (var registered = await SecurityKeyFlow.RegisterAsync(
            browser, options, authenticator.Attest(SecurityKeyFlow.Options(options), browser.Http.Origin, Touched)))
        {
            Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(registered));
        }

        var sessions = await flow.RowsAsync("user_session");

        // A new browser at Login, signing in with the key alone.
        var other = await flow.BeginAsync(host, HostA, source: "198.51.100.66");
        var login = await other.Http.LoginStepAsync();
        using var signInOptions = await other.PostAsync(ProtocolContract.PasskeySignInOptionsPath, new { stepVersion = login.StepVersion }, login.Csrf);
        using var assertion = JsonDocument.Parse(authenticator.Assert(SignUpFlow.Data(signInOptions).GetProperty("passkeyOptions"), other.Http.Origin));
        using var refused = await other.PostAsync(
            ProtocolContract.PasskeySignInPath,
            new { stepVersion = SignUpBrowser.Version(signInOptions), credential = assertion.RootElement.Clone() },
            SignUpBrowser.Csrf(signInOptions));

        Assert.Equal(StepNames.Login, SignUpFlow.Name(refused));
        Assert.Equal(PasskeyErrors.Failed, SignUpFlow.Data(refused).GetProperty("error").GetString());
        Assert.Equal(sessions, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync("authentication.passkey_signin.succeeded"));
    }

    [Fact]
    public async Task Under_Always_a_User_whose_only_security_key_the_Tenant_disallows_enrols_a_replacement()
    {
        var (flow, user) = await SetUpAsync();
        using var key = new SoftwareAuthenticator();
        await SecurityKeyFlow.AddCredentialRowAsync(flow, user, key, "security_key");
        await SecurityKeyFlow.AllowAsync(flow, flow.TenantA, allowed: false);
        await using var host = await flow.StartHostAsync();

        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using var _ = step;

        // The email check, then a choice without the security key.
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(step));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
        using var choice = await EnrolmentFlow.SubmitCodeAsync(browser, step, EnrolmentFlow.CodeFor(host, user));
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
        Assert.Equal(["passkey", "totp"], Methods(choice));
    }

    [Fact]
    public async Task Under_Always_a_User_who_holds_an_allowed_security_key_is_challenged_with_no_enrolment()
    {
        var (flow, user) = await SetUpAsync();
        using var key = new SoftwareAuthenticator();
        await SecurityKeyFlow.AddCredentialRowAsync(flow, user, key, "security_key");
        await using var host = await flow.StartHostAsync();

        var (_, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using var _ = step;

        // Story 6.7b: held at "Use your security key", with no Session.
        Assert.Equal(StepNames.MfaSecurityKey, SignUpFlow.Name(step));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.RowsAsync("email_code"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "enrolling_user_id IS NOT NULL"));
        Assert.Equal(0L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
    }

    [Fact]
    public async Task Tenant_As_transaction_at_Tenant_B_is_refused_and_nothing_changes()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, options) = await SecurityKeyFlow.ToOptionsAsync(flow, host, user, Email, HostA);
        using var _ = options;
        using var authenticator = new SoftwareAuthenticator();
        var credential = JsonDocument.Parse(authenticator.Attest(SecurityKeyFlow.Options(options), browser.Http.Origin, Touched)).RootElement.Clone();
        var before = await EnrolmentFlow.TransactionAsync(flow);

        // A's transaction cookie, carried to B's host, finds no transaction there, for the options and the key alike. Each
        // refusal clears the cookie it was sent, so it is carried again for every path.
        var carried = new HostedBrowser(host, HostB);
        foreach (var path in new[] { ProtocolContract.EnrolmentSecurityKeyOptionsPath, ProtocolContract.EnrolmentSecurityKeyPath })
        {
            carried.Cookies[ProtocolContract.TransactionCookie] = browser.Http.Cookies[ProtocolContract.TransactionCookie];
            using var foreign = await carried.PostAsync(
                path, new { stepVersion = SignUpBrowser.Version(options), credential }, SignUpBrowser.Csrf(options));
            Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
            var body = await foreign.Content.ReadAsStringAsync(Cancellation);
            Assert.DoesNotContain("challenge", body, StringComparison.Ordinal);
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    private static IEnumerable<string?> Methods(JsonDocument step) =>
        SignUpFlow.Data(step).GetProperty("methods").EnumerateArray().Select(m => m.GetString());

    private async Task<(SignUpFlow Flow, Guid User)> SetUpAsync()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        return (flow, user);
    }
}

/// <summary>Story 6.6's shared steps: the Tenant's allowance, the path to "Use your security key", and its two requests.</summary>
internal static class SecurityKeyFlow
{
    /// <summary>Stores whether <paramref name="tenantId"/> allows security keys, its settings row made if it has none.</summary>
    public static Task AllowAsync(SignUpFlow flow, Guid tenantId, bool allowed = true) =>
        flow.Database.ExecuteAsync(
            $"INSERT INTO tenant_settings (tenant_id, mfa_security_key_allowed) VALUES ('{tenantId}', {(allowed ? "true" : "false")}) "
            + $"ON CONFLICT (tenant_id) DO UPDATE SET mfa_security_key_allowed = {(allowed ? "true" : "false")}");

    /// <summary>A credential row of <paramref name="kind"/> for <paramref name="user"/> holding <paramref name="authenticator"/>'s public key.</summary>
    public static Task AddCredentialRowAsync(SignUpFlow flow, Guid user, SoftwareAuthenticator authenticator, string kind) =>
        flow.Database.ExecuteAsync(
            "INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{user}', '{kind}', decode('{Convert.ToHexStringLower(authenticator.CredentialId)}', 'hex'), "
            + $"decode('{Convert.ToHexStringLower(authenticator.CosePublicKey)}', 'hex'), 0, '{authenticator.Aaguid}', false, false)");

    /// <summary>The password path through the email code to "Secure your account".</summary>
    public static async Task<(SignUpBrowser Browser, JsonDocument Choice)> ToChoiceAsync(
        SignUpFlow flow, ProtocolHost host, Guid user, string email, string tenantHost)
    {
        var (browser, codeStep) = await EnrolmentFlow.PasswordAsync(flow, host, email, tenantHost);
        using var _ = codeStep;
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(codeStep));
        var choice = await EnrolmentFlow.SubmitCodeAsync(browser, codeStep, EnrolmentFlow.CodeFor(host, user));
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
        return (browser, choice);
    }

    /// <summary>On through the choice of a security key, to "Use your security key".</summary>
    public static async Task<(SignUpBrowser Browser, JsonDocument Step)> ToStepAsync(
        SignUpFlow flow, ProtocolHost host, Guid user, string email, string tenantHost)
    {
        var (browser, choice) = await ToChoiceAsync(flow, host, user, email, tenantHost);
        using var _ = choice;
        var step = await EnrolmentFlow.ChooseAsync(browser, choice, "security_key");
        Assert.Equal(StepNames.EnrolmentSecurityKey, SignUpFlow.Name(step));
        return (browser, step);
    }

    /// <summary>On through "Use security key"'s options request: the step carrying them.</summary>
    public static async Task<(SignUpBrowser Browser, JsonDocument Options)> ToOptionsAsync(
        SignUpFlow flow, ProtocolHost host, Guid user, string email, string tenantHost)
    {
        var (browser, step) = await ToStepAsync(flow, host, user, email, tenantHost);
        using var _ = step;
        var options = await OptionsAsync(browser, step);
        Assert.Equal(StepNames.EnrolmentSecurityKey, SignUpFlow.Name(options));
        return (browser, options);
    }

    public static Task<JsonDocument> OptionsAsync(SignUpBrowser browser, JsonDocument step) =>
        browser.PostAsync(ProtocolContract.EnrolmentSecurityKeyOptionsPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

    public static Task<JsonDocument> RegisterAsync(SignUpBrowser browser, JsonDocument step, string credential)
    {
        using var parsed = JsonDocument.Parse(credential);
        return browser.PostAsync(
            ProtocolContract.EnrolmentSecurityKeyPath,
            new { stepVersion = SignUpBrowser.Version(step), credential = parsed.RootElement.Clone() },
            SignUpBrowser.Csrf(step));
    }

    /// <summary>The creation options a step carries.</summary>
    public static JsonElement Options(JsonDocument step) => SignUpFlow.Data(step).GetProperty("options");

    /// <summary>The step again with <paramref name="error"/> and no options.</summary>
    public static void AssertError(JsonDocument step, string error)
    {
        Assert.Equal(StepNames.EnrolmentSecurityKey, SignUpFlow.Name(step));
        Assert.Equal(error, SignUpFlow.Data(step).GetProperty("error").GetString());
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("options").ValueKind);
    }
}
