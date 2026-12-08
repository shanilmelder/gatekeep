using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.5b (FR-26, AD-24): an authenticator app as a first Factor under an MFA policy of Always. The Factor choice lists it
/// when the Tenant allows TOTP; choosing it holds a new seed as Transit ciphertext under the Tenant's <c>totp</c> key on the sign-in
/// transaction, never in the step; the reveal alone returns the setup key, <c>otpauth</c> URI and QR, the same each time; a right
/// code (the current step or one either side) stores the factor and completes the enrolment as a Passkey's does, and a wrong one
/// keeps the seed and is counted. Through the real Hosted Login surface, PostgreSQL as <c>gk_hosted</c> and OpenBao, on a clock held
/// mid-step so each code's step is certain. No assertion prints a seed, setup key or code.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class TotpEnrolmentTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.totp.test";
    private const string HostB = "beta.totp.test";
    private const string Email = "totp.user@example.com";
    private const string OtherEmail = "totp.other@example.com";
    private const string AddedEvent = "identity.totp_factor.added";

    private static readonly Regex VaultCiphertext = new("^vault:v[0-9]+:[A-Za-z0-9+/=]+$", RegexOptions.CultureInvariant);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_choice_lists_the_authenticator_app_when_the_Tenant_allows_it()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());

        using var choice = await TotpFlow.ToChoiceAsync(flow, host, user, Email);

        Assert.Equal(["passkey", "security_key", "totp"], Methods(choice));
    }

    [Fact]
    public async Task With_TOTP_disallowed_the_row_is_hidden_and_choosing_it_writes_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await flow.Database.ExecuteAsync($"UPDATE tenant_settings SET mfa_totp_allowed = false WHERE tenant_id = '{flow.TenantA}'");
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        var (browser, choice) = await TotpFlow.ToChoiceWithBrowserAsync(flow, host, user, Email);
        using var _ = choice;
        Assert.Equal(["passkey", "security_key"], Methods(choice));
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var encrypts = host.Custody.Calls(KeyOperation.Encrypt);

        using var refused = await EnrolmentFlow.ChooseAsync(browser, choice, "totp");

        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(refused));
        Assert.Equal(["passkey", "security_key"], Methods(refused));
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(encrypts, host.Custody.Calls(KeyOperation.Encrypt));
    }

    [Fact]
    public async Task Choosing_TOTP_holds_a_Transit_seed_on_the_transaction_and_none_in_the_step()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());

        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;

        Assert.Equal(StepNames.EnrolmentTotp, SignUpFlow.Name(step));
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("error").ValueKind);
        var ciphertext = await TotpFlow.HeldCiphertextAsync(flow);
        Assert.Matches(VaultCiphertext, ciphertext);
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"enrolling_user_id = '{user}' AND 'enrolment_totp' = ANY (completed_steps) AND authenticated_session_id IS NULL"));

        // Bound to Tenant A under its totp key: it decrypts there to a 20-byte seed, and never as another Tenant's.
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, ciphertext);
        Assert.Equal(20, seed.Length);
        await Assert.ThrowsAnyAsync<Exception>(() => host.Custody.DecryptAsync(
            KeyName.ForTenant(TenantKeyClass.Totp, flow.TenantA), flow.Flow.B.TenantId, new KeyCiphertext(ciphertext), Cancellation));

        // No seed, setup key or ciphertext in the step, nor in the page it shows; nothing stored as a factor yet.
        var key = Totp.Base32(seed);
        var json = step.RootElement.GetRawText();
        Assert.DoesNotContain(key, json, StringComparison.Ordinal);
        Assert.DoesNotContain(ciphertext, json, StringComparison.Ordinal);
        using var page = await browser.Http.GetAsync(ProtocolContract.LoginPath);
        var html = await page.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains(StepNames.EnrolmentTotp, html, StringComparison.Ordinal);
        Assert.DoesNotContain(key, html, StringComparison.Ordinal);
        Assert.DoesNotContain(ciphertext, html, StringComparison.Ordinal);
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task The_reveal_returns_the_setup_key_URI_and_QR_no_store_and_the_same_seed_each_time()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));

        var first = await TotpFlow.RevealAsync(browser, step);
        var second = await TotpFlow.RevealAsync(browser, step);

        Assert.Equal(Totp.Base32(seed), first.SetupKey);
        Assert.Equal(first, second);
        Assert.Equal(
            $"otpauth://totp/{Uri.EscapeDataString(ProtocolDatabase.TestTenantName)}:{Uri.EscapeDataString(Email)}?secret={first.SetupKey}"
            + $"&issuer={Uri.EscapeDataString(ProtocolDatabase.TestTenantName)}&digits=6&period=30",
            first.OtpauthUri);
        // A version-v symbol is 17 + 4v modules, with 4 light modules either side; the path holds only moves, runs and closes.
        Assert.Equal(0, (first.QrSize - 8 - 17) % 4);
        Assert.InRange(first.QrSize, 29, 8 + 17 + (4 * 40));
        Assert.Matches("^(M[0-9]+ [0-9]+h[0-9]+v1h-[0-9]+z)+$", first.QrPath);
        // Reading writes nothing.
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    [Trait("FR-48", "Factor added")]
    public async Task A_confirmed_authenticator_app_ends_every_other_Session_of_the_User_and_continues()
    {
        var (flow, user) = await SetUpAsync();
        var earlier = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            "INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at) "
            + $"VALUES ('{flow.TenantA}', '{earlier}', '{user}', sha256(convert_to('{earlier}', 'UTF8')), ARRAY['pwd'], now(), now() + interval '1 hour', now() + interval '8 hours', now())");
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var ciphertext = await TotpFlow.HeldCiphertextAsync(flow);
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, ciphertext);
        var jobs = host.Jobs.Jobs.Count;

        using var confirmed = await TotpFlow.ConfirmAsync(browser, step, Totp.Compute(seed, time.Step));

        // "Save your recovery codes", the Session's cookie set with this answer.
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(confirmed));
        Assert.Contains(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        var session = await flow.Database.ScalarAsync<Guid>(
            $"SELECT id FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND ended_at IS NULL AND amr = ARRAY['pwd','mfa']::text[]");

        // The factor holds the same ciphertext and the step it was confirmed at; the transaction holds the seed no longer.
        Assert.Equal(1L, await flow.RowsAsync(
            "totp_factor", $"user_id = '{user}' AND seed_ciphertext = '{ciphertext}' AND key_version >= 1 AND last_used_step = {time.Step} AND last_used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction",
            $"totp_seed_ciphertext IS NULL AND enrolling_user_id IS NULL AND authenticated_session_id = '{session}' "
            + "AND 'authenticated' = ANY (completed_steps) AND 'recovery_codes_offered' = ANY (completed_steps) AND recovery_codes_ciphertext IS NOT NULL"));

        // Every other Session ends for a credential change; the new one continues.
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"id = '{earlier}' AND end_reason = 'credential_change'"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"id = '{session}' AND ended_at IS NULL"));

        // totp_factor.added and signin.succeeded by the User, the factor's with no detail.
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{AddedEvent}' AND actor_kind = 'user' AND actor_id = '{user}' "
            + $"AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = 'authentication.signin.succeeded' AND actor_kind = 'user' AND actor_id = '{user}'"));

        // The security notice, which carries no credential.
        var notice = Assert.Single(host.Jobs.Jobs.Skip(jobs));
        Assert.Equal(NotificationsContract.SendEmailJob.Value, notice.Type);
        Assert.Equal(NotificationsContract.SecurityNotificationTemplate, notice.TemplateId);
        Assert.Equal(user, notice.UserId);
        Assert.Null(notice.Credential);

        // The setup can't be revealed again, and the reveal answers the current step.
        using var again = await browser.Http.PostAsync(
            ProtocolContract.EnrolmentTotpPath, new { stepVersion = SignUpBrowser.Version(confirmed) }, SignUpBrowser.Csrf(confirmed));
        var answered = await again.Content.ReadAsStringAsync(Cancellation);
        Assert.DoesNotContain(Totp.Base32(seed), answered, StringComparison.Ordinal);
        Assert.DoesNotContain("setupKey", answered, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public async Task A_code_one_step_either_side_is_accepted(int offset)
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));

        using var confirmed = await TotpFlow.ConfirmAsync(browser, step, Totp.Compute(seed, time.Step + offset));

        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(confirmed));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND last_used_step = {time.Step + offset}"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pwd','mfa']::text[]"));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public async Task A_code_two_steps_away_is_incorrect(int direction)
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));
        // Two steps away, or the nearest step beyond whose code doesn't happen to equal one the window accepts.
        var window = TotpFlow.WindowCodes(seed, time.Step);
        var far = Enumerable.Range(2, 20).Select(k => Totp.Compute(seed, time.Step + (direction * k))).First(c => !window.Contains(c));

        using var refused = await TotpFlow.ConfirmAsync(browser, step, far);

        Assert.Equal(StepNames.EnrolmentTotp, SignUpFlow.Name(refused));
        Assert.Equal(EnrolmentTotpErrors.Incorrect, SignUpFlow.Data(refused).GetProperty("error").GetString());
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task A_wrong_code_keeps_the_seed_and_the_right_one_then_completes()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var ciphertext = await TotpFlow.HeldCiphertextAsync(flow);
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, ciphertext);
        var shown = await TotpFlow.RevealAsync(browser, step);

        using var wrong = await TotpFlow.ConfirmAsync(browser, step, TotpFlow.Wrong(seed, time.Step));

        Assert.Equal(StepNames.EnrolmentTotp, SignUpFlow.Name(wrong));
        Assert.Equal(EnrolmentTotpErrors.Incorrect, SignUpFlow.Data(wrong).GetProperty("error").GetString());
        Assert.Equal(ciphertext, await TotpFlow.HeldCiphertextAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync(AddedEvent));

        // The same QR and setup key as before; then the right code completes.
        Assert.Equal(shown, await TotpFlow.RevealAsync(browser, wrong));
        using var confirmed = await TotpFlow.ConfirmAsync(browser, wrong, Totp.Compute(seed, time.Step));
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(confirmed));
        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}'"));
    }

    [Fact]
    public async Task Input_that_isnt_six_digits_is_incorrect_and_counts_nothing()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, time: time, configure: services => services.AddSingleton(OneWrongCode));
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email, source: "198.51.100.71");
        using var _ = step;
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));
        var decrypts = host.Custody.Calls(KeyOperation.Decrypt);

        foreach (var malformed in new[] { "12345", "abcdef", "1234567", "12 34 5" })
        {
            using var refused = await TotpFlow.ConfirmAsync(browser, step, malformed);
            Assert.Equal(StepNames.EnrolmentTotp, SignUpFlow.Name(refused));
            Assert.Equal(EnrolmentTotpErrors.Incorrect, SignUpFlow.Data(refused).GetProperty("error").GetString());
        }

        // The seed was never decrypted for them, and none counted: past a limit of one, the right code still completes, its
        // grouping spaces stripped.
        Assert.Equal(decrypts, host.Custody.Calls(KeyOperation.Decrypt));
        var code = Totp.Compute(seed, time.Step);
        using var confirmed = await TotpFlow.ConfirmAsync(browser, step, $"{code[..3]} {code[3..]}");
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(confirmed));
    }

    [Fact]
    public async Task Past_the_source_limit_any_code_answers_429_before_it_is_checked()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, time: time, configure: services => services.AddSingleton(OneWrongCode));
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email, source: "198.51.100.72");
        using var _ = step;
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));

        // The first wrong code is answered, then counted.
        using var first = await TotpFlow.ConfirmAsync(browser, step, TotpFlow.Wrong(seed, time.Step));
        Assert.Equal(EnrolmentTotpErrors.Incorrect, SignUpFlow.Data(first).GetProperty("error").GetString());
        var decrypts = host.Custody.Calls(KeyOperation.Decrypt);

        // Past the limit, any code, wrong or right, is 429 before it is checked: the limit says nothing about the code.
        foreach (var presented in new[] { TotpFlow.Wrong(seed, time.Step), Totp.Compute(seed, time.Step) })
        {
            using var limited = await browser.Http.PostAsync(
                ProtocolContract.EnrolmentTotpConfirmPath, new { stepVersion = SignUpBrowser.Version(first), code = presented }, SignUpBrowser.Csrf(first));
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            Assert.True(limited.Headers.RetryAfter is not null);
        }

        Assert.Equal(decrypts, host.Custody.Calls(KeyOperation.Decrypt));
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", "totp_seed_ciphertext IS NOT NULL AND enrolling_user_id IS NOT NULL"));

        // Another source is still served: its wrong code is checked and answered, not refused.
        var (other, _) = await flow.AddPasswordUserAsync(OtherEmail);
        var (otherBrowser, otherStep) = await TotpFlow.ToTotpAsync(flow, host, other, OtherEmail, source: "198.51.100.73");
        using var __ = otherStep;
        var otherSeed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow, other));
        using var served = await TotpFlow.ConfirmAsync(otherBrowser, otherStep, TotpFlow.Wrong(otherSeed, time.Step));
        Assert.Equal(StepNames.EnrolmentTotp, SignUpFlow.Name(served));
        Assert.Equal(EnrolmentTotpErrors.Incorrect, SignUpFlow.Data(served).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Past_the_Tenant_limit_a_fresh_source_answers_429_before_the_code_is_checked()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        var limits = new TotpLimits(
            new("signin.totp.tenant", 1, TimeSpan.FromMinutes(15)),
            new("signin.totp.source", 10_000, TimeSpan.FromMinutes(15)));
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, time: time, configure: services => services.AddSingleton(limits));
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email, source: "198.51.100.74");
        using var _ = step;
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow, user));
        using var first = await TotpFlow.ConfirmAsync(browser, step, TotpFlow.Wrong(seed, time.Step));
        Assert.Equal(EnrolmentTotpErrors.Incorrect, SignUpFlow.Data(first).GetProperty("error").GetString());

        // A source that never sent a code is refused too: the Tenant is past its limit, whatever the source.
        var (other, _) = await flow.AddPasswordUserAsync(OtherEmail);
        var (otherBrowser, otherStep) = await TotpFlow.ToTotpAsync(flow, host, other, OtherEmail, source: "198.51.100.75");
        using var __ = otherStep;
        var otherSeed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow, other));
        using var limited = await otherBrowser.Http.PostAsync(
            ProtocolContract.EnrolmentTotpConfirmPath,
            new { stepVersion = SignUpBrowser.Version(otherStep), code = Totp.Compute(otherSeed, time.Step) },
            SignUpBrowser.Csrf(otherStep));
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
    }

    [Fact]
    public async Task A_User_blocked_before_the_code_gets_Blocked_account_and_nothing_is_stored()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");

        using var blocked = await TotpFlow.ConfirmAsync(browser, step, Totp.Compute(seed, time.Step));

        Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync(AddedEvent));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"enrolling_user_id = '{user}' AND totp_seed_ciphertext IS NOT NULL"));
    }

    [Fact]
    public async Task Under_Always_a_User_who_holds_an_authenticator_app_is_challenged_with_no_enrolment()
    {
        var (flow, user) = await SetUpAsync();
        await flow.Database.ExecuteAsync(
            "INSERT INTO totp_factor (tenant_id, id, user_id, seed_ciphertext, key_version) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{user}', 'vault:v1:c2VlZGVk', 1)");
        await using var host = await flow.StartHostAsync(time: new MidStepTime());

        var (_, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostA);
        using var _ = step;

        // Story 6.7a: the authenticator app's challenge follows, never an enrolment.
        Assert.Equal(StepNames.MfaTotp, SignUpFlow.Name(step));
        Assert.Equal(0L, await flow.RowsAsync("email_code"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "enrolling_user_id IS NOT NULL"));
        Assert.Equal(0L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
    }

    [Fact]
    public async Task The_reveal_or_confirm_before_choosing_TOTP_answers_the_current_step_and_writes_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        var (browser, choice) = await TotpFlow.ToChoiceWithBrowserAsync(flow, host, user, Email);
        using var _ = choice;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var version = SignUpBrowser.Version(choice);
        var csrf = SignUpBrowser.Csrf(choice);

        foreach (var (path, body) in new (string, object)[]
        {
            (ProtocolContract.EnrolmentTotpPath, new { stepVersion = version }),
            (ProtocolContract.EnrolmentTotpConfirmPath, new { stepVersion = version, code = "123456" }),
        })
        {
            using var answered = await browser.PostAsync(path, body, csrf);
            Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(answered));
            Assert.False(answered.RootElement.TryGetProperty("setupKey", out JsonElement _));
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "totp_seed_ciphertext IS NOT NULL"));

        // At the step, a stale version gets the step, with no setup and nothing stored.
        using var step = await EnrolmentFlow.ChooseAsync(browser, choice, "totp");
        Assert.Equal(StepNames.EnrolmentTotp, SignUpFlow.Name(step));
        var held = await EnrolmentFlow.TransactionAsync(flow);
        foreach (var path in new[] { ProtocolContract.EnrolmentTotpPath, ProtocolContract.EnrolmentTotpConfirmPath })
        {
            using var stale = await browser.PostAsync(path, new { stepVersion = SignUpBrowser.Version(step) - 1, code = "123456" }, SignUpBrowser.Csrf(step));
            Assert.Equal(StepNames.EnrolmentTotp, SignUpFlow.Name(stale));
            Assert.False(stale.RootElement.TryGetProperty("setupKey", out JsonElement _));
        }

        Assert.Equal(held, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    public async Task Tenant_As_transaction_confirmed_at_Tenant_B_is_refused_and_nothing_changes()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));
        var before = await EnrolmentFlow.TransactionAsync(flow);

        // A's transaction cookie, carried to B's host, finds no transaction there, for the reveal and the confirm alike.
        // Each refusal clears the cookie it was sent, so it is carried again for every path.
        var carried = new HostedBrowser(host, HostB);
        foreach (var path in new[] { ProtocolContract.EnrolmentTotpPath, ProtocolContract.EnrolmentTotpConfirmPath })
        {
            carried.Cookies[ProtocolContract.TransactionCookie] = browser.Http.Cookies[ProtocolContract.TransactionCookie];
            using var foreign = await carried.PostAsync(
                path, new { stepVersion = SignUpBrowser.Version(step), code = Totp.Compute(seed, time.Step) }, SignUpBrowser.Csrf(step));
            Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
            var body = await foreign.Content.ReadAsStringAsync(Cancellation);
            Assert.DoesNotContain(Totp.Base32(seed), body, StringComparison.Ordinal);
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task The_revealed_QR_path_draws_QRCoders_symbol_for_the_URI_inside_a_4_module_quiet_zone()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;

        var revealed = await TotpFlow.RevealAsync(browser, step);

        // The grid the path draws: each segment a run of dark modules one row high.
        var drawn = new bool[revealed.QrSize, revealed.QrSize];
        foreach (Match segment in Regex.Matches(revealed.QrPath, "M([0-9]+) ([0-9]+)h([0-9]+)v1h-([0-9]+)z"))
        {
            var (x, y, run) = (int.Parse(segment.Groups[1].Value), int.Parse(segment.Groups[2].Value), int.Parse(segment.Groups[3].Value));
            Assert.Equal(run, int.Parse(segment.Groups[4].Value));
            for (var i = 0; i < run; i++)
            {
                Assert.False(drawn[y, x + i], "A module was drawn twice.");
                drawn[y, x + i] = true;
            }
        }

        // QRCoder's own symbol for the same URI at medium error correction, placed 4 light modules in from every side.
        using var generator = new QRCoder.QRCodeGenerator();
        using var data = generator.CreateQrCode(revealed.OtpauthUri, QRCoder.QRCodeGenerator.ECCLevel.M);
        var modules = 17 + (4 * data.Version);
        var border = (data.ModuleMatrix.Count - modules) / 2;
        Assert.Equal(modules + 8, revealed.QrSize);
        var expected = new bool[revealed.QrSize, revealed.QrSize];
        for (var y = 0; y < modules; y++)
        {
            for (var x = 0; x < modules; x++)
            {
                expected[y + 4, x + 4] = data.ModuleMatrix[y + border][x + border];
            }
        }

        Assert.Equal(expected.Cast<bool>(), drawn.Cast<bool>());
    }

    [Theory]
    [InlineData(KeyOperation.Hmac)]
    [InlineData(KeyOperation.Encrypt)]
    public async Task Custody_down_at_the_confirm_answers_503_and_keeps_nothing(KeyOperation failing)
    {
        var (flow, user) = await SetUpAsync();
        var earlier = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            "INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at) "
            + $"VALUES ('{flow.TenantA}', '{earlier}', '{user}', sha256(convert_to('{earlier}', 'UTF8')), ARRAY['pwd'], now(), now() + interval '1 hour', now() + interval '8 hours', now())");
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var ciphertext = await TotpFlow.HeldCiphertextAsync(flow);
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, ciphertext);
        // The capturing enqueuer records uncommitted jobs too: the job table says what was kept.
        var jobs = await flow.RowsAsync("job");
        host.Custody.Failing.Add(failing);

        using var response = await browser.Http.PostAsync(
            ProtocolContract.EnrolmentTotpConfirmPath,
            new { stepVersion = SignUpBrowser.Version(step), code = Totp.Compute(seed, time.Step) },
            SignUpBrowser.Csrf(step));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
        Assert.Equal(0L, await flow.RowsAsync("recovery_code"));
        Assert.Equal(0L, await flow.EventsAsync(AddedEvent));
        Assert.Equal(0L, await flow.EventsAsync("authentication.signin.succeeded"));
        Assert.Equal(0L, await flow.RowsAsync("user_session", $"id <> '{earlier}'"));
        Assert.Equal(0L, await flow.RowsAsync("user_session", "ended_at IS NOT NULL"));
        Assert.Equal(jobs, await flow.RowsAsync("job"));
        Assert.Equal(ciphertext, await TotpFlow.HeldCiphertextAsync(flow));

        // Custody back, the same code completes.
        host.Custody.Failing.Clear();
        using var confirmed = await TotpFlow.ConfirmAsync(browser, step, Totp.Compute(seed, time.Step));
        Assert.Equal(StepNames.RecoveryCodes, SignUpFlow.Name(confirmed));
    }

    [Fact]
    public async Task Custody_down_at_the_choice_answers_503_and_leaves_the_transaction_unchanged()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        var (browser, choice) = await TotpFlow.ToChoiceWithBrowserAsync(flow, host, user, Email);
        using var _ = choice;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        host.Custody.Failing.Add(KeyOperation.Encrypt);

        using var response = await browser.Http.PostAsync(
            ProtocolContract.EnrolmentChoosePath, new { stepVersion = SignUpBrowser.Version(choice), method = "totp" }, SignUpBrowser.Csrf(choice));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    public async Task Custody_down_at_the_reveal_answers_503_and_the_seed_stays_held()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var before = await EnrolmentFlow.TransactionAsync(flow);
        host.Custody.Failing.Add(KeyOperation.Decrypt);

        using var response = await browser.Http.PostAsync(
            ProtocolContract.EnrolmentTotpPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.DoesNotContain("setupKey", await response.Content.ReadAsStringAsync(Cancellation), StringComparison.Ordinal);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        host.Custody.Failing.Clear();
        Assert.Matches("^[A-Z2-7]{32}$", (await TotpFlow.RevealAsync(browser, step)).SetupKey);
    }

    [Fact]
    public async Task A_Connection_disabled_before_the_code_answers_temporarily_unavailable_and_nothing_is_kept()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));
        await flow.Database.ExecuteAsync($"UPDATE application_connection SET enabled = false WHERE tenant_id = '{flow.TenantA}'");

        using var refused = await TotpFlow.ConfirmAsync(browser, step, Totp.Compute(seed, time.Step));

        Assert.Equal(StepNames.GenericError, SignUpFlow.Name(refused));
        Assert.Equal("temporarily_unavailable", SignUpFlow.Data(refused).GetProperty("code").GetString());
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync(AddedEvent));
        Assert.Equal(1L, await flow.RowsAsync("signin_transaction", $"enrolling_user_id = '{user}' AND totp_seed_ciphertext IS NOT NULL"));
    }

    [Fact]
    public async Task A_deleted_Users_reveal_answers_Blocked_account_with_no_setup()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");

        using var blocked = await browser.PostAsync(ProtocolContract.EnrolmentTotpPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

        Assert.Equal(StepNames.Blocked, SignUpFlow.Name(blocked));
        Assert.False(blocked.RootElement.TryGetProperty("setupKey", out JsonElement _));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task I_have_verified_continue_under_Always_lists_exactly_the_Tenants_methods(bool totpAllowed)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await flow.Database.ExecuteAsync(
            $"UPDATE tenant_settings SET mfa_totp_allowed = {(totpAllowed ? "true" : "false")} WHERE tenant_id = '{flow.TenantA}'");
        await using var host = await flow.StartHostAsync(time: new MidStepTime());
        var (browser, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        using var verify = verifyStep;
        var link = Assert.Single(host.Jobs.LinksFor(await flow.UserAsync(Email)));

        // Verified in another browser; this one's "I've verified, continue" goes on to the choice.
        var other = new SignUpBrowser(new HostedBrowser(host, HostA), Pkce.New());
        using (var verified = await other.OpenLinkAsync(link))
        {
            Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
        }

        using var continued = await browser.ContinueAsync(verify);

        string[] expected = totpAllowed ? ["passkey", "security_key", "totp"] : ["passkey", "security_key"];
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(continued));
        Assert.Equal(expected, Methods(continued));
        using var page = await browser.PageAsync();
        Assert.Equal(expected, Methods(page));
    }

    [Fact]
    public async Task A_User_who_gained_an_authenticator_app_meanwhile_is_told_to_start_over_and_nothing_is_stored()
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));
        // Another transaction stored one first.
        await flow.Database.ExecuteAsync(
            "INSERT INTO totp_factor (tenant_id, id, user_id, seed_ciphertext, key_version) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{user}', 'vault:v1:b3RoZXI=', 1)");
        var events = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code <> 'authentication.signin_transaction.refused'");

        using var response = await browser.Http.PostAsync(
            ProtocolContract.EnrolmentTotpConfirmPath,
            new { stepVersion = SignUpBrowser.Version(step), code = Totp.Compute(seed, time.Step) },
            SignUpBrowser.Csrf(step));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using (var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation)))
        {
            Assert.Equal(StepNames.GenericError, body.RootElement.GetProperty("step").GetString());
            Assert.Equal("invalid_transaction", body.RootElement.GetProperty("data").GetProperty("code").GetString());
        }

        Assert.Equal(1L, await flow.RowsAsync("totp_factor", $"user_id = '{user}' AND seed_ciphertext = 'vault:v1:b3RoZXI='"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(events, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code <> 'authentication.signin_transaction.refused'"));
        Assert.Equal(0L, await flow.EventsAsync(AddedEvent));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TOTP_disallowed_after_the_choice_stores_nothing_and_answers_the_choice_again(bool atConfirm)
    {
        var (flow, user) = await SetUpAsync();
        var time = new MidStepTime();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await TotpFlow.ToTotpAsync(flow, host, user, Email);
        using var _ = step;
        var seed = await TotpFlow.SeedAsync(host, flow.TenantA, await TotpFlow.HeldCiphertextAsync(flow));
        await flow.Database.ExecuteAsync($"UPDATE tenant_settings SET mfa_totp_allowed = false WHERE tenant_id = '{flow.TenantA}'");

        using var choice = atConfirm
            ? await TotpFlow.ConfirmAsync(browser, step, Totp.Compute(seed, time.Step))
            : await browser.PostAsync(ProtocolContract.EnrolmentTotpPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));

        // The choice again, listing what the Tenant allows now; the seed dropped and nothing stored.
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
        Assert.Equal(["passkey", "security_key"], Methods(choice));
        Assert.False(choice.RootElement.TryGetProperty("setupKey", out JsonElement _));
        Assert.Equal(0L, await flow.RowsAsync("totp_factor"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(0L, await flow.EventsAsync(AddedEvent));
        Assert.Equal(1L, await flow.RowsAsync(
            "signin_transaction", $"enrolling_user_id = '{user}' AND totp_seed_ciphertext IS NULL AND NOT ('enrolment_totp' = ANY (completed_steps))"));

        // The Passkey can be chosen from it.
        using var offer = await EnrolmentFlow.ChooseAsync(browser, choice, "passkey");
        Assert.Equal(StepNames.Passkey, SignUpFlow.Name(offer));
        Assert.True(SignUpFlow.Data(offer).GetProperty("required").GetBoolean());
    }

    /// <summary>Limits under which one counted wrong code puts the source over.</summary>
    private static TotpLimits OneWrongCode { get; } = new(
        new("signin.totp.tenant", 10_000, TimeSpan.FromMinutes(15)),
        new("signin.totp.source", 1, TimeSpan.FromMinutes(15)));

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

/// <summary>A clock held still in the middle of a TOTP step, so a code computed for a step is that step's whatever the test's pace.</summary>
internal sealed class MidStepTime : TimeProvider
{
    private readonly DateTimeOffset _now = DateTimeOffset.FromUnixTimeSeconds((Totp.StepAt(DateTimeOffset.UtcNow) * 30) + 15);

    /// <summary>The step the clock is held in.</summary>
    public long Step => Totp.StepAt(_now);

    public override DateTimeOffset GetUtcNow() => _now;
}

/// <summary>Story 6.5b's shared steps: the enrolment path to "Scan with your app", the seed it holds, and its two requests.</summary>
internal static class TotpFlow
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>The password path through the email code to "Secure your account".</summary>
    public static async Task<JsonDocument> ToChoiceAsync(SignUpFlow flow, ProtocolHost host, Guid user, string email)
    {
        var (_, choice) = await ToChoiceWithBrowserAsync(flow, host, user, email);
        return choice;
    }

    public static async Task<(SignUpBrowser Browser, JsonDocument Choice)> ToChoiceWithBrowserAsync(
        SignUpFlow flow, ProtocolHost host, Guid user, string email, string? source = null)
    {
        var (browser, codeStep) = await EnrolmentFlow.PasswordAsync(flow, host, email, "acme.totp.test", source);
        using var _ = codeStep;
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(codeStep));
        var choice = await EnrolmentFlow.SubmitCodeAsync(browser, codeStep, EnrolmentFlow.CodeFor(host, user));
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
        return (browser, choice);
    }

    /// <summary>On through the choice of the authenticator app, to "Scan with your app".</summary>
    public static async Task<(SignUpBrowser Browser, JsonDocument Step)> ToTotpAsync(
        SignUpFlow flow, ProtocolHost host, Guid user, string email, string? source = null)
    {
        var (browser, choice) = await ToChoiceWithBrowserAsync(flow, host, user, email, source);
        using var _ = choice;
        var step = await EnrolmentFlow.ChooseAsync(browser, choice, "totp");
        Assert.Equal(StepNames.EnrolmentTotp, SignUpFlow.Name(step));
        return (browser, step);
    }

    /// <summary>The seed ciphertext Tenant A's one sign-in transaction holds.</summary>
    public static Task<string> HeldCiphertextAsync(SignUpFlow flow, Guid? user = null) =>
        flow.Database.ScalarAsync<string>(
            $"SELECT totp_seed_ciphertext FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND totp_seed_ciphertext IS NOT NULL"
            + (user is { } id ? $" AND enrolling_user_id = '{id}'" : string.Empty));

    /// <summary><paramref name="ciphertext"/> decrypted under <paramref name="tenantId"/>'s totp key, bound to that Tenant.</summary>
    public static async Task<byte[]> SeedAsync(ProtocolHost host, Guid tenantId, string ciphertext)
    {
        var secret = await host.Custody.DecryptAsync(
            KeyName.ForTenant(TenantKeyClass.Totp, tenantId), tenantId, new KeyCiphertext(ciphertext), Cancellation);
        return secret.Use(bytes => bytes.ToArray());
    }

    /// <summary>The codes the window accepts at <paramref name="step"/>.</summary>
    public static IReadOnlyList<string> WindowCodes(byte[] seed, long step) =>
        [Totp.Compute(seed, step - 1), Totp.Compute(seed, step), Totp.Compute(seed, step + 1)];

    /// <summary>Six digits the window doesn't accept at <paramref name="step"/>.</summary>
    public static string Wrong(byte[] seed, long step)
    {
        var accepted = WindowCodes(seed, step);
        return Enumerable.Range(0, 10).Select(d => new string((char)('0' + d), 6)).First(c => !accepted.Contains(c));
    }

    public static Task<JsonDocument> ConfirmAsync(SignUpBrowser browser, JsonDocument step, string code) =>
        browser.PostAsync(ProtocolContract.EnrolmentTotpConfirmPath, new { stepVersion = SignUpBrowser.Version(step), code }, SignUpBrowser.Csrf(step));

    /// <summary>The reveal at <paramref name="step"/>'s version: 200, <c>no-store</c>, and its setup.</summary>
    public static async Task<Revealed> RevealAsync(SignUpBrowser browser, JsonDocument step)
    {
        using var response = await browser.Http.PostAsync(
            ProtocolContract.EnrolmentTotpPath, new { stepVersion = SignUpBrowser.Version(step) }, SignUpBrowser.Csrf(step));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString() ?? string.Empty, StringComparison.Ordinal);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        var root = body.RootElement;
        var qr = root.GetProperty("qr");
        return new Revealed(
            root.GetProperty("setupKey").GetString()!,
            root.GetProperty("otpauthUri").GetString()!,
            qr.GetProperty("size").GetInt32(),
            qr.GetProperty("path").GetString()!);
    }

    /// <summary>A reveal's setup: the setup key, the URI, and the QR's side and path.</summary>
    public sealed record Revealed(string SetupKey, string OtpauthUri, int QrSize, string QrPath);
}
