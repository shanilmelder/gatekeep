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
/// Story 6.1 (FR-11, FR-48, AD-24): Hosted Login's Passkey offer after a sign-up's verified email, at the HTTP level, through
/// the real Hosted Login surface, PostgreSQL as <c>gk_hosted</c>, OpenBao and the Fido2 adapter, with a software authenticator.
/// The offer stands between the verified email and the redirect until it is resolved; a created Passkey is stored as public
/// material only, with its event, every other Session of the User ended and a security notice queued; "Not now" resolves it
/// with nothing else written; every refusal answers the offer again with one error and writes nothing but the challenge's
/// consumption. No assertion prints a credential, challenge or token.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class PasskeyCreateTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.passkey.test";
    private const string HostB = "beta.passkey.test";
    private const string Email = "passkey.user@example.com";
    private const string CreatedEvent = "identity.passkey.created";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>
    /// FR-48's "Passkey added" trigger: a Passkey created from the offer ends every other Session and Token Family of the User
    /// through <c>ISessions.RevokeAccessAsync</c>, never the acting one, and the sign-in then completes, once (Story 6.2) the User
    /// saved the Recovery Codes it issued.
    /// </summary>
    [Fact]
    [Trait("FR-48", "Passkey added")]
    public async Task A_created_Passkey_ends_every_other_Session_of_the_User_keeps_the_acting_one_and_continues()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);

        // A second browser signs in with the password: a plain password sign-in is never offered a Passkey.
        var other = await flow.BeginAsync(host, HostA);
        using (var password = await other.IdentifyAsync(Email))
        using (var signedIn = await other.LogInAsync(password, SignUpFlow.Password))
        {
            Assert.Equal(StepNames.Redirect, SignUpFlow.Name(signedIn));
        }

        Assert.Equal(2L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL"));
        var acting = await ActingSessionAsync(flow, user);
        var jobs = host.Jobs.Jobs.Count;

        using var offer = await browser.PageAsync();
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(offer).GetProperty("error").ValueKind);
        using var options = await OptionsAsync(browser, offer);
        using var authenticator = new SoftwareAuthenticator();
        using var created = await CreateAsync(browser, options, authenticator.Attest(Options(options), browser.Http.Origin));

        // Story 6.2: a first Passkey shows the User's new Recovery Codes before the redirect.
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(created));

        // Public material only, of kind passkey, the backup flags as reported.
        Assert.Equal(1L, await flow.RowsAsync(
            "webauthn_credential",
            $"user_id = '{user}' AND kind = 'passkey' AND credential_id = '\\x{Convert.ToHexStringLower(authenticator.CredentialId)}' "
            + $"AND aaguid = '{authenticator.Aaguid}' AND NOT backed_up AND last_used_at IS NULL"));

        // The other Session ended for a credential change, the acting one kept, with one revocation by the User.
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL AND id = '{acting}'"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND end_reason = 'credential_change' AND id <> '{acting}'"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = 'sessions.access.revoked' AND actor_kind = 'user' AND actor_id = '{user}' AND target_id = '{user}'"));

        // The event names the User as Actor and target, with no detail.
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{CreatedEvent}' AND actor_kind = 'user' AND actor_id = '{user}' "
            + $"AND target_kind = 'user' AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));

        // The security notice, queued in the same command, carrying no credential.
        var notice = Assert.Single(host.Jobs.Jobs.Skip(jobs));
        Assert.Equal(NotificationsContract.SecurityNotificationTemplate, notice.TemplateId);
        Assert.Equal(user, notice.UserId);
        Assert.Null(notice.Credential);

        // The challenge is gone, and once the codes are saved the redirect resumes the authorization request with a code.
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));
        using var saved = await browser.PostAsync(
            ProtocolContract.RecoveryCodesConfirmPath, new { stepVersion = SignUpBrowser.Version(created), saved = true }, SignUpBrowser.Csrf(created));
        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(saved));
        using var resumed = await browser.FollowAsync(SignUpFlow.Data(saved).GetProperty("location").GetString()!);
        Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
        Assert.StartsWith(CodeFlowSetup.Callback, resumed.Headers.Location!.OriginalString, StringComparison.Ordinal);
        Assert.Contains("code=", resumed.Headers.Location!.Query, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_options_name_the_Tenants_RP_require_user_verification_ask_no_attestation_and_store_only_the_challenges_hash()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();

        using var options = await OptionsAsync(browser, offer);

        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(options));
        var data = Options(options);
        Assert.Equal(HostA, data.GetProperty("rp").GetProperty("id").GetString());
        Assert.Equal("none", data.GetProperty("attestation").GetString());
        Assert.Equal("required", data.GetProperty("authenticatorSelection").GetProperty("userVerification").GetString());
        Assert.Empty(data.GetProperty("excludeCredentials").EnumerateArray());
        Assert.Equal(Email, data.GetProperty("user").GetProperty("name").GetString());

        // The user handle is the User's 16-byte handle, never its ID.
        var handle = Base64Url.DecodeFromChars(data.GetProperty("user").GetProperty("id").GetString()!);
        Assert.Equal(16, handle.Length);
        Assert.NotEqual(user.ToByteArray(), handle);
        Assert.Equal(1L, await flow.RowsAsync("user", $"id = '{user}' AND webauthn_handle = '\\x{Convert.ToHexStringLower(handle)}'"));

        // Only the challenge's SHA-256 is stored, for 5 minutes.
        var challenge = Base64Url.DecodeFromChars(data.GetProperty("challenge").GetString()!);
        Assert.Equal(32, challenge.Length);
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"passkey_challenge_sha256 = sha256('\\x{Convert.ToHexStringLower(challenge)}'::bytea) "
            + "AND passkey_challenge_expires_at BETWEEN now() + interval '4 minutes' AND now() + interval '5 minutes 5 seconds'"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", $"passkey_challenge_sha256 = '\\x{Convert.ToHexStringLower(challenge)}'"));
    }

    [Fact]
    public async Task I_have_verified_in_the_first_browser_after_the_link_elsewhere_answers_the_offer()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        using var verify = verifyStep;
        var link = Assert.Single(host.Jobs.LinksFor(await flow.UserAsync(Email)));
        using (var verified = await new SignUpBrowser(new HostedBrowser(host, HostA), Pkce.New()).OpenLinkAsync(link))
        {
            Assert.Equal(EmailVerifiedContinuations.Close, SignUpFlow.Data(verified).GetProperty("continueTo").GetString());
        }

        using var continued = await browser.ContinueAsync(verify);

        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(continued));
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task With_the_offer_turned_off_a_verified_sign_up_goes_straight_to_the_redirect()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: true);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host, continueTo: null);

        using var page = await browser.PageAsync();

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(page));
    }

    [Fact]
    public async Task With_email_verification_off_no_Passkey_is_offered()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, verificationOff: true, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();

        var (_, created) = await flow.SignUpAsync(host, HostA, Email);
        using (created)
        {
            Assert.Equal(StepNames.Redirect, SignUpFlow.Name(created));
        }
    }

    [Fact]
    public async Task A_resume_URL_cant_skip_the_offer()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host);
        var resume = await ResumeLocationAsync(flow);

        using var resumed = await browser.FollowAsync(resume);

        Assert.True(HostedBrowser.IsLoginRedirect(resumed), $"The resume answered {(int)resumed.StatusCode}.");
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(page));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "completed_at IS NOT NULL"));
    }

    [Fact]
    public async Task Not_now_resolves_the_offer_writes_nothing_else_and_continues()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();
        var jobs = host.Jobs.Jobs.Count;

        using var skipped = await browser.PostAsync(ProtocolContract.PasskeySkipPath, new { stepVersion = SignUpBrowser.Version(offer) }, SignUpBrowser.Csrf(offer));

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(skipped));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.EventsAsync(CreatedEvent));
        Assert.Equal(0L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NOT NULL"));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);

        using var resumed = await browser.FollowAsync(SignUpFlow.Data(skipped).GetProperty("location").GetString()!);
        Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
        Assert.StartsWith(CodeFlowSetup.Callback, resumed.Headers.Location!.OriginalString, StringComparison.Ordinal);
    }

    /// <summary>Each refusal answers the offer again with the one error, and writes nothing but the challenge's consumption.</summary>
    [Theory]
    [InlineData("origin")]
    [InlineData("rp")]
    [InlineData("challenge")]
    [InlineData("type")]
    [InlineData("unverified")]
    [InlineData("algorithm")]
    [InlineData("malformed")]
    public async Task A_refused_credential_answers_the_offer_with_its_error_and_writes_nothing_else(string refusal)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();
        using var options = await OptionsAsync(browser, offer);
        using var authenticator = new SoftwareAuthenticator();
        var jobs = host.Jobs.Jobs.Count;
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        var body = refusal switch
        {
            "origin" => authenticator.Attest(Options(options), browser.Http.Origin, new AttestationTweaks { Origin = "https://evil.example" }),
            "rp" => authenticator.Attest(Options(options), browser.Http.Origin, new AttestationTweaks { RpId = "evil.example" }),
            "challenge" => authenticator.Attest(Options(options), browser.Http.Origin, new AttestationTweaks { Challenge = Base64Url.EncodeToString(new byte[32]) }),
            "type" => authenticator.Attest(Options(options), browser.Http.Origin, new AttestationTweaks { Type = "webauthn.get" }),
            "unverified" => authenticator.Attest(Options(options), browser.Http.Origin, new AttestationTweaks { UserVerified = false }),
            "algorithm" => authenticator.Attest(Options(options), browser.Http.Origin, new AttestationTweaks { Algorithm = -35 }),
            _ => """{"id":"AA","rawId":"AA","type":"public-key","response":{"clientDataJSON":"","attestationObject":""}}""",
        };
        using var refused = await CreateAsync(browser, options, body);

        AssertFailed(refused);
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NOT NULL"));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));

        // The offer stands: a good credential now has no challenge to answer, so it is refused too.
        using var replay = await CreateAsync(browser, refused, authenticator.Attest(Options(options), browser.Http.Origin));
        AssertFailed(replay);
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
    }

    /// <summary>A credential ID the Tenant already holds, here another User's, is refused like any other, and nothing is written.</summary>
    [Fact]
    public async Task A_credential_ID_already_in_the_Tenant_is_refused_and_writes_nothing_else()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();
        using var options = await OptionsAsync(browser, offer);
        using var authenticator = new SoftwareAuthenticator();
        var otherUser = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at) VALUES ('{flow.TenantA}', '{otherUser}', 'other.passkey@example.com', now()); "
            + "INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{otherUser}', 'passkey', decode('{Convert.ToHexStringLower(authenticator.CredentialId)}', 'hex'), decode('01', 'hex'), 0, gen_random_uuid(), false, false)");
        var jobs = host.Jobs.Jobs.Count;
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        using var refused = await CreateAsync(browser, options, authenticator.Attest(Options(options), browser.Http.Origin));

        AssertFailed(refused);
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}'"));
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NOT NULL"));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));
    }

    /// <summary>With the transaction's Session ended, there is nothing to register to: the options say it didn't work.</summary>
    [Fact]
    public async Task With_the_Session_ended_the_options_answer_the_offer_with_its_error_and_store_no_challenge()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();
        await flow.Database.ExecuteAsync(
            $"UPDATE user_session SET ended_at = now(), end_reason = 'credential_change' WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");

        using var options = await OptionsAsync(browser, offer);

        AssertFailed(options);
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));
    }

    /// <summary>A User's WebAuthn handle never changes, by any role, and no two Users of a Tenant share one.</summary>
    [Fact]
    public async Task A_users_WebAuthn_handle_never_changes_and_is_unique_in_the_Tenant()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        var first = Guid.CreateVersion7();
        var second = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            $"INSERT INTO \"user\" (tenant_id, id) VALUES ('{flow.TenantA}', '{first}'), ('{flow.TenantA}', '{second}')");

        var changed = await Assert.ThrowsAsync<Npgsql.PostgresException>(() => flow.Database.ExecuteAsync(
            $"UPDATE \"user\" SET webauthn_handle = uuid_send(gen_random_uuid()) WHERE tenant_id = '{flow.TenantA}' AND id = '{first}'"));
        Assert.Contains("webauthn_handle never changes", changed.MessageText, StringComparison.Ordinal);

        var shared = await Assert.ThrowsAsync<Npgsql.PostgresException>(() => flow.Database.ExecuteAsync(
            $"INSERT INTO \"user\" (tenant_id, id, webauthn_handle) SELECT tenant_id, gen_random_uuid(), webauthn_handle FROM \"user\" WHERE tenant_id = '{flow.TenantA}' AND id = '{first}'"));
        Assert.Equal(Npgsql.PostgresErrorCodes.UniqueViolation, shared.SqlState);
        Assert.Equal("user_webauthn_handle_unique", shared.ConstraintName);
    }

    [Fact]
    public async Task An_expired_challenge_is_refused()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();
        using var options = await OptionsAsync(browser, offer);
        await flow.Database.ExecuteAsync(
            $"UPDATE signin_transaction SET passkey_challenge_expires_at = now() - interval '1 second' WHERE tenant_id = '{flow.TenantA}' AND passkey_challenge_sha256 IS NOT NULL");
        using var authenticator = new SoftwareAuthenticator();

        using var refused = await CreateAsync(browser, options, authenticator.Attest(Options(options), browser.Http.Origin));

        AssertFailed(refused);
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.EventsAsync(CreatedEvent));
    }

    [Fact]
    public async Task A_second_options_request_replaces_the_challenge()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();
        using var first = await OptionsAsync(browser, offer);
        using var second = await OptionsAsync(browser, offer);
        using var authenticator = new SoftwareAuthenticator();

        using (var stale = await CreateAsync(browser, first, authenticator.Attest(Options(first), browser.Http.Origin)))
        {
            AssertFailed(stale);
        }

        // That consumed the second challenge too: a third request's options work.
        using var third = await OptionsAsync(browser, offer);
        using var created = await CreateAsync(browser, third, authenticator.Attest(Options(third), browser.Http.Origin));
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(created));
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential"));
    }

    /// <summary>With the transaction elsewhere, or a stale step version, each endpoint answers the current step and writes nothing.</summary>
    [Fact]
    public async Task Away_from_the_offer_each_endpoint_answers_the_current_step_and_writes_nothing()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        using var verify = verifyStep;
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        foreach (var path in new[] { ProtocolContract.PasskeyOptionsPath, ProtocolContract.PasskeyPath, ProtocolContract.PasskeySkipPath })
        {
            using var answered = await browser.PostAsync(path, new { stepVersion = SignUpBrowser.Version(verify) }, SignUpBrowser.Csrf(verify));
            Assert.Equal(StepNames.VerifyEmail, SignUpFlow.Name(answered));
        }

        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));

        // At the offer, a stale step version gets the offer, with no options and no challenge.
        var link = Assert.Single(host.Jobs.LinksFor(await flow.UserAsync(Email)));
        (await browser.OpenLinkAsync(link)).Dispose();
        using var offer = await browser.PageAsync();
        using var stale = await browser.PostAsync(
            ProtocolContract.PasskeyOptionsPath, new { stepVersion = SignUpBrowser.Version(offer) - 1 }, SignUpBrowser.Csrf(offer));
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(stale));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(stale).GetProperty("options").ValueKind);
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));
    }

    [Fact]
    public async Task A_wrong_Origin_or_CSRF_token_is_refused_before_anything_is_read()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();

        using (var origin = await browser.Http.PostAsync(
            ProtocolContract.PasskeyOptionsPath, new { stepVersion = SignUpBrowser.Version(offer) }, SignUpBrowser.Csrf(offer), "https://evil.example"))
        {
            Assert.Equal(HttpStatusCode.Forbidden, origin.StatusCode);
        }

        using (var csrf = await browser.Http.PostAsync(ProtocolContract.PasskeySkipPath, new { stepVersion = SignUpBrowser.Version(offer) }, "wrong"))
        {
            Assert.Equal(HttpStatusCode.Forbidden, csrf.StatusCode);
        }

        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "passkey_challenge_sha256 IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "NOT ('passkey' = ANY (completed_steps))"));
    }

    /// <summary>
    /// A browser that signed up for <see cref="Email"/> and opened its link: the email verified and the Session started. Email
    /// verified's Continue goes to Login (<paramref name="continueTo"/>) while the offer stands, else to the Application.
    /// </summary>
    private static async Task<(SignUpBrowser Browser, Guid User)> VerifiedInBrowserAsync(
        SignUpFlow flow, ProtocolHost host, string? continueTo = ProtocolContract.LoginPath)
    {
        var (browser, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        verifyStep.Dispose();
        var user = await flow.UserAsync(Email);
        var link = Assert.Single(host.Jobs.LinksFor(user));
        using var verified = await browser.OpenLinkAsync(link);
        Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
        Assert.Equal(EmailVerifiedContinuations.App, SignUpFlow.Data(verified).GetProperty("continueTo").GetString());
        var location = SignUpFlow.Data(verified).GetProperty("location").GetString()!;
        if (continueTo is not null)
        {
            Assert.Equal(continueTo, location);
        }
        else
        {
            Assert.StartsWith(ProtocolContract.AuthorizePath, location, StringComparison.Ordinal);
        }

        return (browser, user);
    }

    private static Task<Guid> ActingSessionAsync(SignUpFlow flow, Guid user) =>
        flow.Database.ScalarAsync<Guid>(
            $"SELECT authenticated_session_id FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND signup_user_id = '{user}' AND 'passkey_offered' = ANY (completed_steps)");

    /// <summary>The authorization request's resume location, as the redirect step would give it.</summary>
    private static async Task<string> ResumeLocationAsync(SignUpFlow flow)
    {
        var parameters = await flow.Database.ScalarAsync<string>(
            $"SELECT parameters::text FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND 'passkey_offered' = ANY (completed_steps)");
        var kept = JsonSerializer.Deserialize<Dictionary<string, string>>(parameters)!;
        return Gatekeep.Modules.Protocol.Contracts.ProtocolContract.AuthorizePath + Microsoft.AspNetCore.Http.QueryString.Create(
            kept.Select(p => new KeyValuePair<string, string?>(p.Key, p.Value)).Append(new(ProtocolContract.ResumeParameter, "1")));
    }

    private static Task<JsonDocument> OptionsAsync(SignUpBrowser browser, JsonDocument step) =>
        browser.PostAsync(ProtocolContract.PasskeyOptionsPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

    private static Task<JsonDocument> CreateAsync(SignUpBrowser browser, JsonDocument step, string credential)
    {
        using var parsed = JsonDocument.Parse(credential);
        return browser.PostAsync(
            ProtocolContract.PasskeyPath, new { stepVersion = SignUpBrowser.Version(step), credential = parsed.RootElement.Clone() }, SignUpBrowser.Csrf(step));
    }

    private static JsonElement Options(JsonDocument step) => SignUpFlow.Data(step).GetProperty("options");

    private static void AssertFailed(JsonDocument step)
    {
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(step));
        Assert.Equal(PasskeyErrors.Failed, SignUpFlow.Data(step).GetProperty("error").GetString());
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("options").ValueKind);
    }
}
