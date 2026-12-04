using System.Net;
using System.Text;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Npgsql;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 5.3 (FR-31, FR-17): an Admin's account setup link, at the HTTP level, through the real Hosted Login surface,
/// PostgreSQL as <c>gk_hosted</c> and OpenBao. The User and its link are made as Create user and Send verification make them,
/// as <c>gk_admin</c> through Management with Host.Admin's custody, and the link read back from its email job as Host.Worker
/// decrypts it. <c>/login/verify-email</c> opens a usable link at Set your password; Set password checks
/// the policy, then in one transaction creates the User's active password, verifies its email and uses the link, starting
/// no Session; the User then signs in with it. Every Hosted Login row of the story's I/O matrix, the purge row, and the
/// setup link's cross-Tenant case of the "verification link" artifact. No assertion prints a password or link.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class AccountSetupTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.account-setup.test";
    private const string HostB = "beta.account-setup.test";
    private const string Email = "made.by.admin@example.com";
    private const string NewPassword = "Fresh-Lantern-4orbit";
    private const string PasswordSet = "identity.user.password_set";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_link_opens_Set_your_password_with_the_Connections_policy_and_the_Users_email()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (_, link) = await AdminUserWithLinkAsync(flow, Email);
        var state = await StateAsync(flow);

        using var step = await Browser(host, HostA).OpenLinkAsync(link);

        Assert.Equal(StepNames.SetPassword, SignUpFlow.Name(step));
        var data = SignUpFlow.Data(step);
        Assert.Equal(Email, data.GetProperty("email").GetString());
        Assert.Equal(ProtocolDatabase.TestTenantName, data.GetProperty("tenant").GetString());
        Assert.True(data.GetProperty("policy").GetProperty("minLength").GetInt32() > 0);
        Assert.Equal(JsonValueKind.Null, data.GetProperty("error").ValueKind);
        Assert.True(SignUpBrowser.Csrf(step) == SignUpFlow.ResetCsrf(link), "The CSRF token isn't the link-bound one.");

        // Opening it changes nothing, and the page doesn't echo the link.
        Assert.Equal(state, await StateAsync(flow));
        Assert.DoesNotContain(link, step.RootElement.GetRawText(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Set_password_creates_the_active_password_verifies_the_User_uses_the_link_and_starts_no_Session()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (user, link) = await AdminUserWithLinkAsync(flow, Email);
        var browser = Browser(host, HostA);
        using (var open = await browser.OpenLinkAsync(link))
        {
            Assert.Equal(StepNames.SetPassword, SignUpFlow.Name(open));
        }

        var jobs = host.Jobs.Jobs.Count;
        using var set = await CompleteAsync(browser, link, NewPassword);

        Assert.Equal(StepNames.PasswordChanged, SignUpFlow.Name(set));
        Assert.True(SignUpFlow.Data(set).GetProperty("setup").GetBoolean());
        Assert.Equal(PasswordChangedContinuations.Close, SignUpFlow.Data(set).GetProperty("continueTo").GetString());

        var connection = await flow.Database.ScalarAsync<Guid>($"SELECT id FROM connection WHERE tenant_id = '{flow.TenantA}' AND kind = 'database'");
        Assert.Equal(1L, await flow.RowsAsync("user", $"id = '{user}' AND email_verified_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("password_credential", $"user_id = '{user}' AND status = 'active' AND connection_id = '{connection}'"));
        Assert.Equal(1L, await flow.RowsAsync("password_credential", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("password_history", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("one_time_token", $"user_id = '{user}' AND purpose = 'account_setup' AND used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = '{PasswordSet}' AND actor_kind = 'user' "
            + $"AND actor_id = '{user}' AND target_kind = 'user' AND target_id = '{user}'"));

        // No Session, no revocation and no email.
        Assert.DoesNotContain(browser.Http.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(0L, await flow.EventsAsync("identity.password.reset"));
        Assert.Equal(0L, await flow.EventsAsync("identity.user.email_verified"));
    }

    [Fact]
    public async Task After_setup_the_new_password_signs_in_and_the_link_is_link_expired()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (user, link) = await AdminUserWithLinkAsync(flow, Email);
        using (var set = await CompleteAsync(Browser(host, HostA), link, NewPassword))
        {
            Assert.Equal(StepNames.PasswordChanged, SignUpFlow.Name(set));
        }

        var browser = await flow.BeginAsync(host, HostA);
        using var password = await browser.IdentifyAsync(Email);
        using var redirect = await browser.LogInAsync(password, NewPassword);

        Assert.Equal(StepNames.Redirect, SignUpFlow.Name(redirect));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pwd']"));

        var state = await StateAsync(flow);
        var other = Browser(host, HostA);
        using (var again = await other.OpenLinkAsync(link))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(again));
            // A setup link offers no "Send a new link": only an Admin sends one.
            Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(again).GetProperty("token").ValueKind);
        }

        using (var reuse = await CompleteAsync(other, link, "Other-Lantern-5orbit"))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(reuse));
        }

        Assert.Equal(state, await StateAsync(flow));
        Assert.Equal(1L, await flow.EventsAsync(PasswordSet));
    }

    [Fact]
    public async Task A_mismatched_confirmation_is_password_mismatch_and_writes_nothing()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (_, link) = await AdminUserWithLinkAsync(flow, Email);
        var state = await StateAsync(flow);

        using var mismatch = await CompleteAsync(Browser(host, HostA), link, NewPassword, NewPassword + "x");

        Assert.Equal(StepNames.SetPassword, SignUpFlow.Name(mismatch));
        Assert.Equal(ResetPasswordErrors.PasswordMismatch, SignUpFlow.Data(mismatch).GetProperty("error").GetString());
        Assert.Equal(Email, SignUpFlow.Data(mismatch).GetProperty("email").GetString());
        Assert.Equal(state, await StateAsync(flow));
        Assert.Equal(0L, await flow.EventsAsync(PasswordSet));
    }

    [Fact]
    public async Task A_password_the_policy_refuses_is_password_rule_naming_the_rules_and_writes_nothing()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (_, link) = await AdminUserWithLinkAsync(flow, Email);
        var state = await StateAsync(flow);
        var browser = Browser(host, HostA);

        using (var shortOne = await CompleteAsync(browser, link, "Sh0rt!"))
        {
            Assert.Equal(StepNames.SetPassword, SignUpFlow.Name(shortOne));
            Assert.Equal(ResetPasswordErrors.PasswordRule, SignUpFlow.Data(shortOne).GetProperty("error").GetString());
            Assert.Contains("length", SignUpFlow.Data(shortOne).GetProperty("rules").EnumerateArray().Select(r => r.GetString()));
        }

        // Personal data: the email's local part.
        using (var personal = await CompleteAsync(browser, link, "Made.by.admin-Lantern-4"))
        {
            Assert.Contains("personal_data", SignUpFlow.Data(personal).GetProperty("rules").EnumerateArray().Select(r => r.GetString()));
        }

        Assert.Equal(state, await StateAsync(flow));

        // The link still works afterwards.
        using var set = await CompleteAsync(browser, link, NewPassword);
        Assert.Equal(StepNames.PasswordChanged, SignUpFlow.Name(set));
    }

    [Fact]
    public async Task An_expired_link_is_link_expired_at_the_page_and_at_Set_password()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (user, link) = await AdminUserWithLinkAsync(flow, Email);
        Assert.Equal(1L, await flow.RowsAsync("one_time_token", "purpose = 'account_setup' AND expires_at = created_at + interval '24 hours'"));
        await flow.Database.BackdateAsync($"UPDATE one_time_token SET expires_at = now() - interval '1 second' WHERE tenant_id = '{flow.TenantA}'");
        var state = await StateAsync(flow);
        var browser = Browser(host, HostA);

        using (var page = await browser.OpenLinkAsync(link))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(page));
            Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(page).GetProperty("token").ValueKind);
            Assert.Equal(LinkPurposes.Verification, SignUpFlow.Data(page).GetProperty("purpose").GetString());
        }

        using (var set = await CompleteAsync(browser, link, NewPassword))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(set));
        }

        Assert.Equal(state, await StateAsync(flow));
        Assert.Equal(1L, await flow.RowsAsync("user", $"id = '{user}' AND email_verified_at IS NULL"));
    }

    /// <summary>
    /// Story 5.5: the setup link of a User an Admin deleted since is expired at the page and at Set password, and sets
    /// nothing: no credential, no verification, no event and no Session.
    /// </summary>
    [Fact]
    public async Task A_deleted_Users_setup_link_is_link_expired_and_sets_nothing()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (user, link) = await AdminUserWithLinkAsync(flow, Email);
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET deleted_at = now() WHERE id = '{user}'");
        var state = await StateAsync(flow);
        var browser = Browser(host, HostA);

        using (var page = await browser.OpenLinkAsync(link))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(page));
        }

        using (var set = await CompleteAsync(browser, link, NewPassword))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(set));
        }

        Assert.Equal(state, await StateAsync(flow));
        Assert.Equal(0L, await flow.EventsAsync(PasswordSet));
        Assert.Equal(0L, await flow.RowsAsync("password_credential", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("user", $"id = '{user}' AND email_verified_at IS NULL"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task Sending_again_leaves_only_the_newest_link_usable()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (user, first) = await AdminUserWithLinkAsync(flow, Email);
        var second = await IssueAsync(flow, user);
        var browser = Browser(host, HostA);

        using (var old = await browser.OpenLinkAsync(first))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(old));
        }

        using var fresh = await browser.OpenLinkAsync(second);
        Assert.Equal(StepNames.SetPassword, SignUpFlow.Name(fresh));
    }

    [Fact]
    public async Task A_link_whose_User_was_verified_or_given_a_password_meanwhile_is_link_expired()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (verified, verifiedLink) = await AdminUserWithLinkAsync(flow, "verified.meanwhile@example.com");
        var (withPassword, passwordLink) = await AdminUserWithLinkAsync(flow, "password.meanwhile@example.com");
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET email_verified_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{verified}'");
        await flow.Database.ExecuteAsync(
            "INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status) "
            + $"SELECT '{flow.TenantA}', gen_random_uuid(), '{withPassword}', id, '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$meanwhilemeanwhilemea', 'active' "
            + $"FROM connection WHERE tenant_id = '{flow.TenantA}' AND kind = 'database'");
        var state = await StateAsync(flow);
        var browser = Browser(host, HostA);

        foreach (var link in new[] { verifiedLink, passwordLink })
        {
            using var page = await browser.OpenLinkAsync(link);
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(page));
            using var set = await CompleteAsync(browser, link, NewPassword);
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(set));
        }

        Assert.Equal(state, await StateAsync(flow));
    }

    [Fact]
    public async Task Setup_deletes_the_Users_other_verification_links_and_pending_passwords()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (user, link) = await AdminUserWithLinkAsync(flow, Email);

        // The User also signed up meanwhile, unverified: a pending password and its verification link.
        var (_, verifyStep) = await flow.SignUpAsync(host, HostA, Email);
        verifyStep.Dispose();
        Assert.Equal(1L, await flow.RowsAsync("password_credential", $"user_id = '{user}' AND status = 'pending'"));
        var signUpLink = Assert.Single(host.Jobs.LinksFor(user));

        using (var set = await CompleteAsync(Browser(host, HostA), link, NewPassword))
        {
            Assert.Equal(StepNames.PasswordChanged, SignUpFlow.Name(set));
        }

        Assert.Equal(1L, await flow.RowsAsync("password_credential", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("password_credential", $"user_id = '{user}' AND status = 'active'"));
        Assert.Equal(0L, await flow.RowsAsync("one_time_token", $"user_id = '{user}' AND purpose = 'email_verification'"));
        using var stale = await Browser(host, HostA).OpenLinkAsync(signUpLink);
        Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(stale));
    }

    [Fact]
    public async Task A_malformed_or_unknown_token_or_a_missing_CSRF_token_is_refused()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (_, link) = await AdminUserWithLinkAsync(flow, Email);
        var browser = Browser(host, HostA);
        var prefix = PublicId.Format(PublicIdType.Tenant, flow.TenantA);

        foreach (var token in new[] { "nope", prefix + ".short", prefix + "." + new string('A', 43) })
        {
            using var step = await CompleteAsync(browser, token, NewPassword);
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
        }

        var state = await StateAsync(flow);
        using (var forged = await browser.Http.PostAsync(
                   ProtocolContract.SetupCompletePath, new { token = link, password = NewPassword, confirm = NewPassword }, SignUpFlow.LinkCsrf(link)))
        {
            Assert.Equal(HttpStatusCode.Forbidden, forged.StatusCode);
        }

        using (var none = await browser.Http.PostAsync(
                   ProtocolContract.SetupCompletePath, new { token = link, password = NewPassword, confirm = NewPassword }, csrf: null))
        {
            Assert.Equal(HttpStatusCode.Forbidden, none.StatusCode);
        }

        Assert.Equal(state, await StateAsync(flow));
    }

    /// <summary>
    /// The setup link's case of the "verification link" artifact (Story 1.31): Tenant A's setup link at Tenant B's host is
    /// refused by its prefix before any lookup, at the page and at Set password, changing nothing at either Tenant; the same
    /// link still works at A.
    /// </summary>
    [Fact]
    public async Task Tenant_As_setup_link_presented_at_Tenant_B_is_link_expired_and_refused_before_any_lookup()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (_, link) = await AdminUserWithLinkAsync(flow, Email);
        var state = await StateAsync(flow);
        var eventsB = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.Flow.B.TenantId}'");
        var atB = Browser(host, HostB);

        using (var page = await atB.OpenLinkAsync(link))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(page));
        }

        using (var set = await CompleteAsync(atB, link, NewPassword))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(set));
        }

        Assert.Equal(state, await StateAsync(flow));
        Assert.Equal(eventsB, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.Flow.B.TenantId}'"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM password_credential WHERE tenant_id = '{flow.Flow.B.TenantId}'"));

        using var atA = await Browser(host, HostA).OpenLinkAsync(link);
        Assert.Equal(StepNames.SetPassword, SignUpFlow.Name(atA));
    }

    [Fact]
    public async Task A_sign_up_verification_link_still_verifies_as_before()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (_, verifyStep) = await flow.SignUpAsync(host, HostA, "signed.up@example.com");
        verifyStep.Dispose();
        var link = Assert.Single(host.Jobs.LinksFor(await flow.UserAsync("signed.up@example.com")));

        using var verified = await Browser(host, HostA).OpenLinkAsync(link);

        Assert.Equal(StepNames.EmailVerified, SignUpFlow.Name(verified));
    }

    /// <summary>The purge row: an Admin's User, never sent a link, unverified and with no credential, is never purged.</summary>
    [Fact]
    public async Task The_hourly_purge_keeps_an_Admins_User_that_was_never_sent_a_link()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var created = await CreateUserAsync(flow, Email);
        // An abandoned sign-up's User, unverified with no credential, beside it: the purge deletes that one.
        var abandoned = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync($"INSERT INTO \"user\" (tenant_id, id, email) VALUES ('{flow.TenantA}', '{abandoned}', 'abandoned@example.com')");

        await using (var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Worker, flow.Database.Name)))
        await using (var scope = await TenantScope.BeginAsync(source, flow.TenantA, Cancellation))
        {
            await PurgeExpiredAsync(scope.CreateCommandContext());
            await scope.CommitAsync(Cancellation);
        }

        Assert.Equal(1L, await flow.RowsAsync("user", $"id = '{created}'"));
        Assert.Equal(0L, await flow.RowsAsync("user", $"id = '{abandoned}'"));
    }

    /// <summary>
    /// A sign-up User, holding a pending password, whom an Admin then sent a setup link: once the sign-up's link is past its
    /// purge delay, the purge deletes that link and the pending password, but keeps the User, which the live setup link
    /// still names (the reference is ON DELETE RESTRICT), so the Tenant's purge still succeeds.
    /// </summary>
    [Fact]
    public async Task The_purge_keeps_a_sign_up_User_a_live_setup_link_names_and_succeeds()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using (var host = await flow.StartHostAsync())
        {
            (await flow.SignUpAsync(host, HostA, Email)).Step.Dispose();
        }

        var user = await flow.UserAsync(Email);
        Assert.Equal(1L, await flow.RowsAsync("password_credential", $"user_id = '{user}' AND status = 'pending'"));
        await IssueAsync(flow, user);
        // The sign-up's link two hours past its expiry, beyond the purge delay; the setup link still has a day. Its sign-in
        // transaction is gone too, as Sessions' purge removes it, so only the setup link keeps the User.
        await flow.Database.ExecuteAsync(
            $"UPDATE one_time_token SET expires_at = now() - interval '2 hours' WHERE tenant_id = '{flow.TenantA}' AND purpose = 'email_verification'; "
            + $"DELETE FROM signin_transaction WHERE tenant_id = '{flow.TenantA}' AND signup_user_id = '{user}'");

        await using (var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Worker, flow.Database.Name)))
        await using (var scope = await TenantScope.BeginAsync(source, flow.TenantA, Cancellation))
        {
            await PurgeExpiredAsync(scope.CreateCommandContext());
            await scope.CommitAsync(Cancellation);
        }

        Assert.Equal(1L, await flow.RowsAsync("user", $"id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("one_time_token", $"user_id = '{user}' AND purpose = 'account_setup' AND used_at IS NULL"));
        Assert.Equal(0L, await flow.RowsAsync("one_time_token", $"user_id = '{user}' AND purpose = 'email_verification'"));
        Assert.Equal(0L, await flow.RowsAsync("password_credential", $"user_id = '{user}'"));
    }

    [Fact]
    public async Task With_the_database_Connection_disabled_the_link_is_link_expired_and_nothing_is_written()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (user, link) = await AdminUserWithLinkAsync(flow, Email);
        await flow.Database.ExecuteAsync($"UPDATE connection SET enabled = false WHERE tenant_id = '{flow.TenantA}'");
        var state = await StateAsync(flow);
        var browser = Browser(host, HostA);

        using (var page = await browser.OpenLinkAsync(link))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(page));
        }

        using (var set = await CompleteAsync(browser, link, NewPassword))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(set));
        }

        Assert.Equal(state, await StateAsync(flow));
        Assert.Equal(1L, await flow.RowsAsync("one_time_token", $"user_id = '{user}' AND purpose = 'account_setup' AND used_at IS NULL"));
        Assert.Equal(0L, await flow.EventsAsync(PasswordSet));
    }

    [Theory]
    [InlineData("no-csrf", null, "csrf_mismatch")]
    [InlineData("right", "https://evil.account-setup.test", "origin_mismatch")]
    public async Task Set_password_without_its_CSRF_token_or_with_a_wrong_Origin_is_refused_with_403(string csrf, string? origin, string code)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync();
        var (_, link) = await AdminUserWithLinkAsync(flow, Email);
        var state = await StateAsync(flow);

        using var refused = await Browser(host, HostA).Http.PostAsync(
            ProtocolContract.SetupCompletePath,
            new { token = link, password = NewPassword, confirm = NewPassword },
            csrf == "right" ? SignUpFlow.ResetCsrf(link) : null,
            origin);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        using var step = await HostedBrowser.StepAsync(refused);
        Assert.Equal(code, SignUpFlow.Data(step).GetProperty("code").GetString());
        Assert.Equal(state, await StateAsync(flow));
    }

    /// <summary>Set password is counted as Reset password is: per source, then per Tenant, before any lookup or hash.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Set_password_past_the_source_or_Tenant_limit_is_429_and_writes_nothing(bool bySource)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var limits = bySource
            ? new PasswordResetLimits(SignUpFlow.GenerousReset.Tenant, new("reset.request.source", 2, TimeSpan.FromMinutes(15)), SignUpFlow.GenerousReset.Recipient)
            : new PasswordResetLimits(new("reset.request.tenant", 2, TimeSpan.FromMinutes(15)), SignUpFlow.GenerousReset.Source, SignUpFlow.GenerousReset.Recipient);
        await using var host = await flow.StartHostAsync(resetLimits: limits);
        var (_, link) = await AdminUserWithLinkAsync(flow, Email);

        for (var i = 0; i < 2; i++)
        {
            var browser = new SignUpBrowser(new HostedBrowser(host, HostA) { Source = bySource ? "198.51.100.60" : $"198.51.100.{70 + i}" }, Pkce.New());
            using var mismatch = await CompleteAsync(browser, link, NewPassword, NewPassword + "x");
            Assert.Equal(ResetPasswordErrors.PasswordMismatch, SignUpFlow.Data(mismatch).GetProperty("error").GetString());
        }

        var state = await StateAsync(flow);
        var last = new SignUpBrowser(new HostedBrowser(host, HostA) { Source = bySource ? "198.51.100.60" : "198.51.100.80" }, Pkce.New());
        using (var limited = await last.Http.PostAsync(
                   ProtocolContract.SetupCompletePath, new { token = link, password = NewPassword, confirm = NewPassword }, SignUpFlow.ResetCsrf(link)))
        {
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            var retryAfter = Assert.Single(limited.Headers.GetValues("Retry-After"));
            Assert.True(int.TryParse(retryAfter, out var seconds) && seconds is >= 1 and <= 900, $"Retry-After is {retryAfter}.");
            using var step = await HostedBrowser.StepAsync(limited);
            Assert.Equal(StepNames.GenericError, SignUpFlow.Name(step));
            Assert.Equal("temporarily_unavailable", SignUpFlow.Data(step).GetProperty("code").GetString());
        }

        Assert.Equal(state, await StateAsync(flow));
        Assert.Equal(0L, await flow.EventsAsync(PasswordSet));
    }

    [Fact]
    public async Task With_the_hashing_budget_full_Set_password_is_temporarily_unavailable_and_writes_nothing()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        await using var host = await flow.StartHostAsync(
            hashLimits: new Gatekeep.Modules.Authentication.Contracts.PasswordHashLimits(concurrency: 0, tenantShare: 0, wait: TimeSpan.Zero));
        var (_, link) = await AdminUserWithLinkAsync(flow, Email);
        var state = await StateAsync(flow);

        using var refused = await CompleteAsync(Browser(host, HostA), link, NewPassword);

        Assert.Equal(StepNames.GenericError, SignUpFlow.Name(refused));
        Assert.Equal("temporarily_unavailable", SignUpFlow.Data(refused).GetProperty("code").GetString());
        Assert.Equal(state, await StateAsync(flow));
        Assert.Equal(0L, await flow.EventsAsync(PasswordSet));
    }

    private static SignUpBrowser Browser(ProtocolHost host, string tenantHost) => new(new HostedBrowser(host, tenantHost), Pkce.New());

    private static Task<JsonDocument> CompleteAsync(SignUpBrowser browser, string token, string password, string? confirm = null) =>
        browser.PostAsync(ProtocolContract.SetupCompletePath, new { token, password, confirm = confirm ?? password }, SignUpFlow.ResetCsrf(token));

    /// <summary>A User of Tenant A as Create user makes one, as <c>gk_admin</c>, and its setup link, as Send verification issues it.</summary>
    private async Task<(Guid User, string Link)> AdminUserWithLinkAsync(SignUpFlow flow, string email)
    {
        var user = await CreateUserAsync(flow, email);
        return (user, await IssueAsync(flow, user));
    }

    /// <summary>Create user through Management, as <c>gk_admin</c>, by a machine principal of Tenant A.</summary>
    private async Task<Guid> CreateUserAsync(SignUpFlow flow, string email)
    {
        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, flow.Database.Name));
        await using var scope = await TenantScope.BeginAsync(source, flow.TenantA, Cancellation);
        var created = await Users().CreateAsync(
            scope.CreateCommandContext(), TestOnlyMachinePrincipal.For(flow.TenantA), null, flow.TenantA, email, Cancellation);
        await scope.CommitAsync(Cancellation);
        Assert.Equal(UserCreateStatus.Done, created.Status);
        return created.User!.Id;
    }

    /// <summary>
    /// Send verification through Management, as <c>gk_admin</c> with Host.Admin's custody, then the link from the email job it
    /// queued, decrypted as Host.Worker does.
    /// </summary>
    private async Task<string> IssueAsync(SignUpFlow flow, Guid user)
    {
        using (var admin = bao.Custody(OpenBaoFixture.Admin))
        {
            await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, flow.Database.Name));
            await using var scope = await TenantScope.BeginAsync(source, flow.TenantA, Cancellation);
            var status = await Users().SendVerificationAsync(
                scope.CreateCommandContext(), admin, TestOnlyMachinePrincipal.For(flow.TenantA), null, flow.TenantA, user, Cancellation);
            await scope.CommitAsync(Cancellation);
            Assert.Equal(UserVerificationStatus.Sent, status);
        }

        var ciphertext = await flow.Database.ScalarAsync<string>(
            "SELECT p.ciphertext FROM job_payload p JOIN job j ON j.tenant_id = p.tenant_id AND j.id = p.job_id "
            + $"WHERE p.tenant_id = '{flow.TenantA}' AND j.type = 'notifications.email.send' ORDER BY j.id DESC LIMIT 1");
        using var worker = bao.Custody(OpenBaoFixture.Worker);
        var link = await worker.DecryptAsync(
            KeyName.ForTenant(TenantKeyClass.Payload, flow.TenantA), flow.TenantA, new KeyCiphertext(ciphertext), Cancellation);
        return link.Use(static bytes => Encoding.ASCII.GetString(bytes));
    }

    private static IUserManagement Users() => ManagementContract.CreateUsers(AuditContract.CreateAppender());

    /// <summary>Identity's expired-state purge, by reflection: this project reaches Identity only through other modules.</summary>
    private static Task<int> PurgeExpiredAsync(CommandContext context) =>
        (Task<int>)Type.GetType("Gatekeep.Modules.Identity.Contracts.IdentityContract, Gatekeep.Modules.Identity", throwOnError: true)!
            .GetMethod("PurgeExpiredStateAsync")!
            .Invoke(null, [context, DateTimeOffset.UtcNow, Cancellation])!;

    /// <summary>Tenant A's Users, credentials, history, links and Sessions, as text: equal only when none changed.</summary>
    private static Task<string> StateAsync(SignUpFlow flow) =>
        flow.Database.ScalarAsync<string>(
            "SELECT coalesce(string_agg(r, ';' ORDER BY r), '') FROM ("
            + $"SELECT to_jsonb(u)::text AS r FROM \"user\" u WHERE tenant_id = '{flow.TenantA}' "
            + $"UNION ALL SELECT to_jsonb(c)::text FROM password_credential c WHERE tenant_id = '{flow.TenantA}' "
            + $"UNION ALL SELECT to_jsonb(h)::text FROM password_history h WHERE tenant_id = '{flow.TenantA}' "
            + $"UNION ALL SELECT to_jsonb(t)::text FROM one_time_token t WHERE tenant_id = '{flow.TenantA}' "
            + $"UNION ALL SELECT to_jsonb(s)::text FROM user_session s WHERE tenant_id = '{flow.TenantA}') rows");
}
