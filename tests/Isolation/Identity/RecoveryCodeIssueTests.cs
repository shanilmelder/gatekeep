using System.Net;
using System.Text;
using System.Text.Json;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.2 (FR-27, AD-24, NFR-3): the Recovery Codes a User's first Passkey issues, at the HTTP level, through the real Hosted
/// Login surface, PostgreSQL as <c>gk_hosted</c>, OpenBao and the Fido2 adapter, with a software authenticator. The codes are
/// stored only as HMACs under the Tenant's <c>hmac</c> key, unconfirmed, and the pending set only as ciphertext under its
/// <c>totp</c> key on the sign-in transaction; "Save your recovery codes" holds none of them, the reveal returns them, and
/// Continue with <c>saved</c> confirms them, clears the set and writes the event in one command. No code, HMAC or ciphertext
/// reaches a step, a page, a log or an audit row, and no assertion prints one.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class RecoveryCodeIssueTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.codes.test";
    private const string HostB = "beta.codes.test";
    private const string Email = "codes.user@example.com";
    private const string IssuedEvent = "identity.recovery_codes.issued";
    private const string CreatedEvent = "identity.passkey.created";

    private static ReadOnlySpan<byte> Label => "gatekeep-recovery-code\0"u8;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_first_Passkey_issues_8_unconfirmed_HMACs_stores_the_set_as_ciphertext_and_answers_the_step_with_no_code()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);

        using var step = await CreatePasskeyAsync(browser);

        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(step));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("error").ValueKind);
        Assert.False(SignUpFlow.Data(step).TryGetProperty("codes", out _));
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}'"));
        Assert.Equal(8L, await flow.RowsAsync(
            "recovery_code", $"user_id = '{user}' AND confirmed_at IS NULL AND used_at IS NULL AND octet_length(code_hmac) = 32 AND hmac_key_version >= 1"));
        Assert.Equal(8L, await flow.CountAsync($"SELECT count(DISTINCT code_hmac) FROM recovery_code WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            "recovery_codes_ciphertext LIKE 'vault:v%' AND 'recovery_codes_offered' = ANY (completed_steps) AND NOT ('recovery_codes' = ANY (completed_steps))"));

        // Nothing is logged as issued until the User confirms the codes.
        Assert.Equal(0L, await flow.EventsAsync(IssuedEvent));
        Assert.Equal(1L, await flow.EventsAsync(CreatedEvent));
    }

    /// <summary>
    /// Each revealed code, normalized and HMACed under the Tenant's hmac key with the domain label, is exactly one row's
    /// <c>code_hmac</c>; a reload before Continue shows the same step and the same codes.
    /// </summary>
    [Fact]
    public async Task The_reveal_returns_8_distinct_codes_each_matching_one_stored_HMAC_and_a_reload_shows_the_same_set()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        using var step = await CreatePasskeyAsync(browser);

        var codes = await RevealAsync(browser, step);

        Assert.Equal(8, codes.Length);
        Assert.Equal(8, codes.Distinct(StringComparer.Ordinal).Count());
        Assert.All(codes, code => Assert.Matches("^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$", code));
        using var custody = bao.Custody(OpenBaoFixture.Hosted);
        foreach (var code in codes)
        {
            var hmac = await HmacAsync(custody, flow.TenantA, code.Replace("-", string.Empty, StringComparison.Ordinal));
            Assert.Equal(1L, await flow.RowsAsync(
                "recovery_code", $"user_id = '{user}' AND code_hmac = '\\x{Convert.ToHexStringLower(hmac.Value)}' AND hmac_key_version = {hmac.KeyVersion}"));
        }

        // No row holds a code as text, in either form.
        var stored = await flow.Database.ScalarAsync<string>(
            $"SELECT string_agg(to_jsonb(r)::text, ',') FROM recovery_code r WHERE tenant_id = '{flow.TenantA}'");
        AssertNoCode(stored, codes);

        using var reloaded = await browser.PageAsync();
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(reloaded));
        Assert.Equal(codes, await RevealAsync(browser, reloaded));
    }

    /// <summary>The first page on the step, its embedded JSON included, and the step JSON carry no code and no ciphertext.</summary>
    [Fact]
    public async Task The_step_and_the_page_hold_no_code_and_no_ciphertext()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host);
        using var step = await CreatePasskeyAsync(browser);
        var codes = await RevealAsync(browser, step);
        var ciphertext = await flow.Database.ScalarAsync<string>(
            $"SELECT recovery_codes_ciphertext FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND recovery_codes_ciphertext IS NOT NULL");

        using var page = await browser.Http.GetAsync(ProtocolContract.LoginPath);
        var html = await page.Content.ReadAsStringAsync(Cancellation);

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains(StepNames.RecoveryCodes, html, StringComparison.Ordinal);
        AssertNoCode(html, codes);
        Assert.DoesNotContain(ciphertext, html, StringComparison.Ordinal);
        var json = step.RootElement.GetRawText();
        AssertNoCode(json, codes);
        Assert.DoesNotContain(ciphertext, json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Confirm_without_saved_answers_the_step_with_its_error_and_writes_nothing()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        using var step = await CreatePasskeyAsync(browser);
        var before = await StateAsync(flow);

        foreach (object body in new object[]
        {
            new { stepVersion = SignUpBrowser.Version(step), saved = false },
            new { stepVersion = SignUpBrowser.Version(step) },
            new { stepVersion = SignUpBrowser.Version(step), saved = "true" },
        })
        {
            using var refused = await browser.PostAsync(ProtocolContract.RecoveryCodesConfirmPath, body, SignUpBrowser.Csrf(step));
            Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(refused));
            Assert.Equal(RecoveryCodesErrors.Unsaved, SignUpFlow.Data(refused).GetProperty("error").GetString());
        }

        Assert.Equal(before, await StateAsync(flow));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND confirmed_at IS NULL"));
        Assert.Equal(0L, await flow.EventsAsync(IssuedEvent));
    }

    /// <summary>
    /// Continue with <c>saved</c>: the rows confirmed, the set cleared, <c>recovery_codes</c> appended and the event written, in
    /// one command, then the redirect. Afterwards neither the page nor the reveal ever returns the codes again.
    /// </summary>
    [Fact]
    public async Task Confirm_confirms_the_rows_clears_the_set_writes_the_event_and_redirects_and_the_codes_never_return()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        using var step = await CreatePasskeyAsync(browser);
        var codes = await RevealAsync(browser, step);

        using var confirmed = await browser.PostAsync(
            ProtocolContract.RecoveryCodesConfirmPath, new { stepVersion = SignUpBrowser.Version(step), saved = true }, SignUpBrowser.Csrf(step));

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(confirmed));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND confirmed_at IS NOT NULL AND used_at IS NULL"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "recovery_codes_ciphertext IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "'recovery_codes' = ANY (completed_steps)"));

        // Actor and target the User, no detail.
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{IssuedEvent}' AND actor_kind = 'user' AND actor_id = '{user}' "
            + $"AND target_kind = 'user' AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));

        // Back after Continue: the page answers the redirect, and the reveal the current step, never the codes.
        using var page = await browser.Http.GetAsync(ProtocolContract.LoginPath);
        var html = await page.Content.ReadAsStringAsync(Cancellation);
        AssertNoCode(html, codes);
        using var again = await browser.Http.PostAsync(
            ProtocolContract.RecoveryCodesPath, new { stepVersion = SignUpBrowser.Version(confirmed) }, SignUpBrowser.Csrf(step));
        var answered = await again.Content.ReadAsStringAsync(Cancellation);
        AssertNoCode(answered, codes);
        using (var parsed = JsonDocument.Parse(answered))
        {
            Assert.False(parsed.RootElement.TryGetProperty("codes", out _));
        }

        // The redirect resumes the authorization request with a code.
        using var resumed = await browser.FollowAsync(SignUpFlow.Data(confirmed).GetProperty("location").GetString()!);
        Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
        Assert.StartsWith(CodeFlowSetup.Callback, resumed.Headers.Location!.OriginalString, StringComparison.Ordinal);
    }

    /// <summary>The authorization request's resume URL can't skip unconfirmed codes: it goes back to Login, at the step.</summary>
    [Fact]
    public async Task A_resume_URL_cant_skip_the_recovery_codes()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        using var step = await CreatePasskeyAsync(browser);
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(step));
        var resume = await ResumeLocationAsync(flow);

        using var resumed = await browser.FollowAsync(resume);

        Assert.True(HostedBrowser.IsLoginRedirect(resumed), $"The resume answered {(int)resumed.StatusCode}.");
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(page));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "completed_at IS NOT NULL"));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND confirmed_at IS NULL"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "recovery_codes_ciphertext IS NOT NULL"));
        Assert.Equal(0L, await flow.EventsAsync(IssuedEvent));
    }

    [Fact]
    public async Task Not_now_issues_no_codes_and_redirects()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        using var skipped = await browser.PostAsync(ProtocolContract.PasskeySkipPath, new { stepVersion = SignUpBrowser.Version(offer) }, SignUpBrowser.Csrf(offer));

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(skipped));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "recovery_codes_ciphertext IS NOT NULL OR 'recovery_codes_offered' = ANY (completed_steps)"));
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
    }

    [Fact]
    public async Task A_User_who_already_holds_confirmed_codes_gets_none_and_goes_to_the_redirect()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        await flow.Database.ExecuteAsync(
            "INSERT INTO recovery_code (tenant_id, id, user_id, code_hmac, hmac_key_version, confirmed_at) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{user}', sha256('held'), 1, now())");
        var hmacs = host.Custody.Calls(KeyOperation.Hmac);

        using var created = await CreatePasskeyAsync(browser);

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(created));
        Assert.Equal(1L, await flow.RowsAsync("recovery_code", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}'"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "recovery_codes_ciphertext IS NOT NULL"));
        Assert.Equal(hmacs, host.Custody.Calls(KeyOperation.Hmac));
    }

    /// <summary>
    /// Custody down while the first Passkey's codes are issued: 503, and the whole command is kept from the database, the
    /// Passkey, its event, the revocation and the notice included.
    /// </summary>
    [Theory]
    [InlineData(KeyOperation.Hmac)]
    [InlineData(KeyOperation.Encrypt)]
    public async Task Custody_down_at_create_answers_503_and_keeps_nothing(KeyOperation failing)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, user) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();
        using var options = await OptionsAsync(browser, offer);
        using var authenticator = new SoftwareAuthenticator();
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");
        // The capturing enqueuer records uncommitted jobs too: the job table says what was kept.
        var jobs = await flow.RowsAsync("job");
        host.Custody.Failing.Add(failing);

        using var parsed = JsonDocument.Parse(authenticator.Attest(Options(options), browser.Http.Origin));
        using var response = await browser.Http.PostAsync(
            ProtocolContract.PasskeyPath,
            new { stepVersion = SignUpBrowser.Version(options), credential = parsed.RootElement.Clone() },
            SignUpBrowser.Csrf(options));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(0L, await flow.RowsAsync("webauthn_credential"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "recovery_codes_ciphertext IS NOT NULL OR 'passkey' = ANY (completed_steps)"));
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NOT NULL"));
        Assert.Equal(jobs, await flow.RowsAsync("job"));

        // Custody back, the offer still stands.
        host.Custody.Failing.Clear();
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(page));
    }

    [Fact]
    public async Task Custody_down_at_the_reveal_answers_503_and_the_codes_stay_pending()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host);
        using var step = await CreatePasskeyAsync(browser);
        host.Custody.Failing.Add(KeyOperation.Decrypt);

        using var response = await browser.Http.PostAsync(
            ProtocolContract.RecoveryCodesPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "recovery_codes_ciphertext IS NOT NULL"));
        host.Custody.Failing.Clear();
        Assert.Equal(8, (await RevealAsync(browser, step)).Length);
    }

    /// <summary>Away from the step, or with a stale step version, the reveal and the confirm answer the current step and write nothing.</summary>
    [Fact]
    public async Task Away_from_the_step_the_reveal_and_the_confirm_answer_the_current_step_and_write_nothing()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host);
        using var offer = await browser.PageAsync();
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'");

        foreach (var path in new[] { ProtocolContract.RecoveryCodesPath, ProtocolContract.RecoveryCodesConfirmPath })
        {
            using var answered = await browser.PostAsync(path, new { stepVersion = SignUpBrowser.Version(offer), saved = true }, SignUpBrowser.Csrf(offer));
            Assert.Equal(StepNames.Passkey, SignUpFlow.Name(answered));
        }

        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code"));

        // At the step, a stale version gets the step, with no code and nothing confirmed.
        using var step = await CreatePasskeyAsync(browser, offer);
        var before = await StateAsync(flow);
        foreach (var path in new[] { ProtocolContract.RecoveryCodesPath, ProtocolContract.RecoveryCodesConfirmPath })
        {
            using var stale = await browser.PostAsync(path, new { stepVersion = SignUpBrowser.Version(step) - 1, saved = true }, SignUpBrowser.Csrf(step));
            Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(stale));
            Assert.False(stale.RootElement.TryGetProperty("codes", out _));
        }

        Assert.Equal(before, await StateAsync(flow));
    }

    [Fact]
    public async Task A_wrong_Origin_or_CSRF_token_is_refused_before_anything_is_read()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host);
        using var step = await CreatePasskeyAsync(browser);
        var decrypts = host.Custody.Calls(KeyOperation.Decrypt);

        using (var origin = await browser.Http.PostAsync(
            ProtocolContract.RecoveryCodesPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step), "https://evil.example"))
        {
            Assert.Equal(HttpStatusCode.Forbidden, origin.StatusCode);
        }

        using (var csrf = await browser.Http.PostAsync(
            ProtocolContract.RecoveryCodesConfirmPath, new { stepVersion = SignUpBrowser.Version(step), saved = true }, "wrong"))
        {
            Assert.Equal(HttpStatusCode.Forbidden, csrf.StatusCode);
        }

        Assert.Equal(decrypts, host.Custody.Calls(KeyOperation.Decrypt));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "recovery_codes_ciphertext IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code", "confirmed_at IS NOT NULL"));
    }

    /// <summary>NFR-3: through issue, reveal and confirm, no code reaches a log line, an audit row or a job.</summary>
    [Fact]
    public async Task No_code_reaches_a_log_or_an_audit_row()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB, passkeyPromptOff: false);
        await using var host = await flow.StartHostAsync();
        var (browser, _) = await VerifiedInBrowserAsync(flow, host);
        using var step = await CreatePasskeyAsync(browser);
        var codes = await RevealAsync(browser, step);
        var ciphertext = await flow.Database.ScalarAsync<string>(
            $"SELECT recovery_codes_ciphertext FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND recovery_codes_ciphertext IS NOT NULL");
        using (var confirmed = await browser.PostAsync(
            ProtocolContract.RecoveryCodesConfirmPath, new { stepVersion = SignUpBrowser.Version(step), saved = true }, SignUpBrowser.Csrf(step)))
        {
            Assert.Equal(StepNames.Redirect, SignUpFlow.Name(confirmed));
        }

        var logs = string.Join('\n', host.Logs.Lines);
        AssertNoCode(logs, codes);
        Assert.DoesNotContain(ciphertext, logs, StringComparison.Ordinal);
        var audit = await flow.Database.ScalarAsync<string>(
            $"SELECT coalesce(string_agg(to_jsonb(e)::text, ','), '') FROM audit_event e WHERE tenant_id = '{flow.TenantA}'")
            + await flow.Database.ScalarAsync<string>(
                $"SELECT coalesce(string_agg(to_jsonb(d)::text, ','), '') FROM audit_detail d WHERE tenant_id = '{flow.TenantA}'");
        AssertNoCode(audit, codes);
        Assert.DoesNotContain(ciphertext, audit, StringComparison.Ordinal);
        // Nor any job: the only credential a job here carries is the verification link.
        AssertNoCode(string.Join("\n", host.Jobs.Jobs.Select(job => job.Credential ?? string.Empty)), codes);
    }

    /// <summary>No code, in its shown or its normalized form, is in <paramref name="text"/>: reported by position, never by value.</summary>
    private static void AssertNoCode(string? text, IReadOnlyList<string> codes)
    {
        text ??= string.Empty;
        for (var i = 0; i < codes.Count; i++)
        {
            Assert.False(text.Contains(codes[i], StringComparison.OrdinalIgnoreCase), $"Code {i} appears.");
            Assert.False(text.Contains(codes[i].Replace("-", string.Empty, StringComparison.Ordinal), StringComparison.OrdinalIgnoreCase), $"Code {i}, normalized, appears.");
        }
    }

    /// <summary>The Tenant's codes and the transaction, as text, to compare before and after.</summary>
    private static Task<string> StateAsync(SignUpFlow flow) =>
        flow.Database.ScalarAsync<string>($"""
            SELECT concat_ws('|',
              (SELECT string_agg(to_jsonb(r)::text, ',' ORDER BY r.id) FROM recovery_code r WHERE r.tenant_id = '{flow.TenantA}'),
              (SELECT string_agg(to_jsonb(t)::text, ',' ORDER BY t.id) FROM signin_transaction t WHERE t.tenant_id = '{flow.TenantA}'),
              (SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}'))
            """);

    /// <summary>The authorization request's resume location, as the redirect step would give it.</summary>
    private static async Task<string> ResumeLocationAsync(SignUpFlow flow)
    {
        var parameters = await flow.Database.ScalarAsync<string>(
            $"SELECT parameters::text FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND 'recovery_codes_offered' = ANY (completed_steps)");
        var kept = JsonSerializer.Deserialize<Dictionary<string, string>>(parameters)!;
        return ProtocolContract.AuthorizePath + Microsoft.AspNetCore.Http.QueryString.Create(
            kept.Select(p => new KeyValuePair<string, string?>(p.Key, p.Value)).Append(new(ProtocolContract.ResumeParameter, "1")));
    }

    /// <summary>The revealed codes: the reveal's one answer that isn't a step.</summary>
    private static async Task<string[]> RevealAsync(SignUpBrowser browser, JsonDocument step)
    {
        using var response = await browser.Http.PostAsync(
            ProtocolContract.RecoveryCodesPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString() ?? string.Empty, StringComparison.Ordinal);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return [.. body.RootElement.GetProperty("codes").EnumerateArray().Select(c => c.GetString()!)];
    }

    /// <summary>The code's HMAC as the server computes it: under the Tenant's hmac key, after the domain label.</summary>
    private static async Task<KeyHmac> HmacAsync(IKeyCustody custody, Guid tenantId, string normalized)
    {
        var input = new byte[Label.Length + normalized.Length];
        Label.CopyTo(input);
        Encoding.ASCII.GetBytes(normalized, input.AsSpan(Label.Length));
        return await custody.HmacAsync(KeyName.ForTenant(TenantKeyClass.Hmac, tenantId), new Secret<byte[]>(input), Cancellation);
    }

    /// <summary>
    /// A browser that signed up for <see cref="Email"/> and opened its link, at the Passkey offer: the email verified and the
    /// Session started.
    /// </summary>
    private static async Task<(SignUpBrowser Browser, Guid User)> VerifiedInBrowserAsync(SignUpFlow flow, ProtocolHost host)
    {
        var (browser, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        verifyStep.Dispose();
        var user = await flow.UserAsync(Email);
        var link = Assert.Single(host.Jobs.LinksFor(user));
        using var verified = await browser.OpenLinkAsync(link);
        Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
        return (browser, user);
    }

    /// <summary>"Create passkey" on the offer (the page's own when <paramref name="offer"/> is null), with a software authenticator.</summary>
    private static async Task<JsonDocument> CreatePasskeyAsync(SignUpBrowser browser, JsonDocument? offer = null)
    {
        using var page = offer is null ? await browser.PageAsync() : null;
        var at = offer ?? page!;
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(at));
        using var options = await OptionsAsync(browser, at);
        using var authenticator = new SoftwareAuthenticator();
        using var parsed = JsonDocument.Parse(authenticator.Attest(Options(options), browser.Http.Origin));
        return await browser.PostAsync(
            ProtocolContract.PasskeyPath,
            new { stepVersion = SignUpBrowser.Version(options), credential = parsed.RootElement.Clone() },
            SignUpBrowser.Csrf(options));
    }

    private static Task<JsonDocument> OptionsAsync(SignUpBrowser browser, JsonDocument step) =>
        browser.PostAsync(ProtocolContract.PasskeyOptionsPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

    private static JsonElement Options(JsonDocument step) => SignUpFlow.Data(step).GetProperty("options");
}
