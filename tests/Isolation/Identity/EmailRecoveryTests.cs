using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Protocol;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.9b (FR-27, FR-48, NFR-20): a Passkey-only User's recovery by email, where the Tenant allows it (MFA policy Never and
/// email recovery allowed). Forgot password sends the offer in place of a reset link, behind the same neutral confirmation; the
/// offer's page starts nothing on a GET, and "Start recovery" starts a recovery due in 24 hours, its notice carrying a cancel
/// link, and a delayed job that, when it runs, re-reads the recovery and sends the single-use enrol link only while the User and
/// Tenant still qualify. Enrolling a Passkey there replaces every other credential, ends every Session, re-issues the Recovery
/// Codes and notifies, with no Session started. Every refusal is one Link expired. Through the real Hosted Login surface,
/// PostgreSQL as <c>gk_hosted</c> and <c>gk_worker</c>, OpenBao and the Fido2 adapter.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class EmailRecoveryTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.email-recovery.test";
    private const string HostB = "beta.email-recovery.test";
    private const string Email = "passkey.only@example.com";
    private const string PasswordEmail = "has.password@example.com";
    private const string KeyOnlyEmail = "key.only@example.com";
    private const string UnknownEmail = "nobody.here@example.com";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("passkey_only", "allowed", "offer")]
    [InlineData("passkey_only", "always", "none")]
    [InlineData("passkey_only", "not_allowed", "none")]
    [InlineData("password", "allowed", "reset")]
    [InlineData("security_key_only", "allowed", "none")]
    [InlineData("unknown", "allowed", "none")]
    public async Task Forgot_password_sends_the_offer_only_to_an_eligible_User_behind_the_same_confirmation(string account, string tenant, string sent)
    {
        var (flow, _) = await SetUpAsync(allow: tenant == "allowed");
        if (tenant == "always")
        {
            await flow.Database.ExecuteAsync(
                $"INSERT INTO tenant_settings (tenant_id, mfa_policy, email_recovery_allowed) VALUES ('{flow.TenantA}', 'always', true) "
                + "ON CONFLICT (tenant_id) DO UPDATE SET mfa_policy = 'always', email_recovery_allowed = true");
        }

        await flow.AddPasswordUserAsync(PasswordEmail);
        await RecoveryLoginFlow.AddPasskeyOnlyUserAsync(flow, KeyOnlyEmail, kind: "security_key");
        await using var host = await flow.StartHostAsync();
        var email = account switch
        {
            "passkey_only" => Email,
            "password" => PasswordEmail,
            "security_key_only" => KeyOnlyEmail,
            _ => UnknownEmail,
        };
        var jobs = host.Jobs.Jobs.Count;

        var (_, step) = await flow.RequestResetAsync(host, HostA, email);
        using var _ = step;

        // The neutral confirmation, whatever went out.
        Assert.Equal(StepNames.LinkSent, SignUpFlow.Name(step));
        Assert.True(SignUpFlow.Data(step).GetProperty("back").GetBoolean());

        var queued = host.Jobs.Jobs.Skip(jobs).ToList();
        switch (sent)
        {
            case "offer":
                var offer = Assert.Single(queued);
                Assert.Equal(NotificationsContract.EmailRecoveryOfferTemplate, offer.TemplateId);
                Assert.NotNull(offer.Credential);
                Assert.Equal(1L, await flow.RowsAsync("one_time_token", "purpose = 'email_recovery_offer' AND used_at IS NULL AND email_recovery_id IS NULL"));
                break;
            case "reset":
                Assert.Equal(NotificationsContract.PasswordResetTemplate, Assert.Single(queued).TemplateId);
                Assert.Equal(0L, await flow.RowsAsync("one_time_token", "purpose LIKE 'email_recovery%'"));
                break;
            default:
                Assert.Empty(queued);
                Assert.Equal(0L, await flow.RowsAsync("one_time_token", "purpose LIKE 'email_recovery%'"));
                break;
        }

        // Nothing is started by the request itself.
        Assert.Equal(0L, await flow.RowsAsync("email_recovery"));
        Assert.Equal(0L, await flow.EventsAsync(EmailRecoveryFlow.StartedEvent));
    }

    [Fact]
    public async Task The_three_link_pages_write_nothing_and_an_unusable_link_is_Link_expired_without_a_new_link()
    {
        var (flow, user) = await SetUpAsync();
        var seeded = await EmailRecoveryFlow.SeedReadyAsync(flow.Database, flow.TenantA, user);
        await using var host = await flow.StartHostAsync();
        var before = await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA);
        var jobs = host.Jobs.Jobs.Count;
        var browser = new HostedBrowser(host, HostA);

        foreach (var (path, token, expected) in new[]
        {
            (ProtocolContract.RecoverPath, seeded.Offer, StepNames.EmailRecoveryOffer),
            (ProtocolContract.RecoverCancelPath, seeded.Cancel, StepNames.EmailRecoveryCancel),
            (ProtocolContract.RecoverEnrolPath, seeded.Enrol, StepNames.EmailRecoveryEnrol),
        })
        {
            // Twice, as a mail scanner and then the User would open it.
            for (var i = 0; i < 2; i++)
            {
                using var page = await browser.GetAsync($"{path}?token={Uri.EscapeDataString(token)}");
                using var step = await SignUpFlow.PageStepAsync(page);
                Assert.Equal(expected, SignUpFlow.Name(step));
                Assert.Equal(EmailRecoveryFlow.Csrf(path, token), SignUpBrowser.Csrf(step));
                Assert.DoesNotContain(token, step.RootElement.GetRawText(), StringComparison.Ordinal);
            }

            // Another page's link, an unknown one, and none at all: Link expired, with no "Send a new link".
            foreach (var other in new[] { path == ProtocolContract.RecoverPath ? seeded.Cancel : seeded.Offer, EmailRecoveryFlow.Mint(flow.TenantA), string.Empty })
            {
                using var page = await browser.GetAsync(other.Length == 0 ? path : $"{path}?token={Uri.EscapeDataString(other)}");
                using var step = await SignUpFlow.PageStepAsync(page);
                Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
                Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(step).GetProperty("token").ValueKind);
                Assert.Equal(JsonValueKind.Null, step.RootElement.GetProperty("csrfToken").ValueKind);
            }
        }

        Assert.Equal(before, await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Empty(browser.SetCookies);
    }

    [Fact]
    public async Task Start_recovery_starts_one_recovery_with_its_notice_and_its_delayed_job_and_a_second_start_adds_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(resetLimits: SignUpFlow.GenerousReset);
        var offer = await EmailRecoveryFlow.OfferAsync(flow, host, user);
        var browser = new HostedBrowser(host, HostA);
        var jobs = host.Jobs.Jobs.Count;

        using (var waiting = await EmailRecoveryFlow.StartAsync(browser, offer))
        {
            Assert.Equal(StepNames.EmailRecoveryWaiting, SignUpFlow.Name(waiting));
            Assert.Equal(JsonValueKind.Null, waiting.RootElement.GetProperty("csrfToken").ValueKind);
        }

        // One recovery, due in 24 hours; the offer link used.
        Assert.Equal(1L, await flow.RowsAsync(
            "email_recovery",
            $"user_id = '{user}' AND ready_at BETWEEN created_at + interval '23 hours 59 minutes' AND created_at + interval '24 hours 1 minute' "
            + "AND ready_sent_at IS NULL AND cancelled_at IS NULL AND completed_at IS NULL AND ended_at IS NULL"));
        Assert.Equal(1L, await flow.RowsAsync("one_time_token", "purpose = 'email_recovery_offer' AND used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{EmailRecoveryFlow.StartedEvent}' "
            + $"AND actor_kind = 'anonymous' AND actor_id IS NULL AND target_kind = 'user' AND target_id = '{user}' "
            + "AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));

        // The notice now, with its cancel link; the ready job when the delay ends, carrying the enrol link.
        var queued = host.Jobs.Jobs.Skip(jobs).ToList();
        Assert.Equal(2, queued.Count);
        var notice = queued.Single(j => j.Type == NotificationsContract.SendEmailJob.Value);
        Assert.Equal(NotificationsContract.EmailRecoveryStartedTemplate, notice.TemplateId);
        Assert.Equal(user, notice.UserId);
        var ready = queued.Single(j => j.Type == NotificationsContract.EmailRecoveryReadyJob.Value);
        Assert.Equal(NotificationsContract.EmailRecoveryReadyTemplate, ready.TemplateId);
        Assert.Equal(user, ready.UserId);
        Assert.NotEqual(notice.Credential, ready.Credential);
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM job j JOIN email_recovery r ON r.tenant_id = j.tenant_id WHERE j.tenant_id = '{flow.TenantA}' "
            + $"AND j.id = '{ready.Id}' AND abs(extract(epoch FROM j.run_after - r.ready_at)) < 1"));

        // The cancel link opens its page now; the enrol link opens nothing until the recovery is ready.
        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverCancelPath}?token={Uri.EscapeDataString(notice.Credential!)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.EmailRecoveryCancel, SignUpFlow.Name(step));
        }

        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverEnrolPath}?token={Uri.EscapeDataString(ready.Credential!)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
        }

        // The used offer link is Link expired; a fresh one gets the same waiting answer and starts nothing.
        using (var replayed = await EmailRecoveryFlow.StartAsync(browser, offer))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(replayed));
        }

        var second = await EmailRecoveryFlow.OfferAsync(flow, host, user);
        var afterOffer = host.Jobs.Jobs.Count;
        using (var waiting = await EmailRecoveryFlow.StartAsync(browser, second))
        {
            Assert.Equal(StepNames.EmailRecoveryWaiting, SignUpFlow.Name(waiting));
        }

        Assert.Equal(afterOffer, host.Jobs.Jobs.Count);
        Assert.Equal(1L, await flow.RowsAsync("email_recovery"));
        Assert.Equal(1L, await flow.EventsAsync(EmailRecoveryFlow.StartedEvent));
    }

    [Fact]
    public async Task Cancel_before_the_ready_job_means_the_job_sends_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var started = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);
        var browser = new HostedBrowser(host, HostA);

        using (var cancelled = await EmailRecoveryFlow.CancelAsync(browser, started.Cancel))
        {
            Assert.Equal(StepNames.EmailRecoveryCancelled, SignUpFlow.Name(cancelled));
        }

        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "cancelled_at IS NOT NULL"));
        Assert.Equal(0L, await flow.RowsAsync("one_time_token", "email_recovery_id IS NOT NULL AND used_at IS NULL"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = '{EmailRecoveryFlow.CancelledEvent}' "
            + $"AND actor_kind = 'anonymous' AND actor_id IS NULL AND target_id = '{user}'"));

        // A second cancel, and the page, are Link expired.
        using (var again = await EmailRecoveryFlow.CancelAsync(browser, started.Cancel))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(again));
        }

        var sender = await EmailRecoveryFlow.RunJobsAsync(flow, bao);
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "ready_sent_at IS NULL AND cancelled_at IS NOT NULL AND ended_at IS NULL"));
        Assert.Equal(0L, await EmailRecoveryFlow.ReadySendsAsync(flow));
        Assert.Equal("done", await flow.Database.ScalarAsync<string>(
            $"SELECT status FROM job WHERE tenant_id = '{flow.TenantA}' AND type = '{NotificationsContract.EmailRecoveryReadyJob.Value}'"));
        Assert.DoesNotContain(sender.Sends, s => EmailRecoveryFlow.Carries(s, started.Enrol));
    }

    [Fact]
    public async Task Cancel_deletes_the_Users_unused_offer_links_so_an_earlier_offer_is_Link_expired()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(resetLimits: SignUpFlow.GenerousReset);
        var started = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);

        // An offer the User was sent while the recovery waits, still unused.
        var offer = await EmailRecoveryFlow.OfferAsync(flow, host, user);
        Assert.Equal(1L, await flow.RowsAsync("one_time_token", "purpose = 'email_recovery_offer' AND used_at IS NULL"));
        var browser = new HostedBrowser(host, HostA);

        using (var cancelled = await EmailRecoveryFlow.CancelAsync(browser, started.Cancel))
        {
            Assert.Equal(StepNames.EmailRecoveryCancelled, SignUpFlow.Name(cancelled));
        }

        Assert.Equal(0L, await flow.RowsAsync("one_time_token", "purpose = 'email_recovery_offer' AND used_at IS NULL"));
        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverPath}?token={Uri.EscapeDataString(offer)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
        }

        using var replayed = await EmailRecoveryFlow.StartAsync(browser, offer);
        Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(replayed));
        Assert.Equal(1L, await flow.RowsAsync("email_recovery"));
    }

    [Fact]
    public async Task A_pending_recovery_whose_ready_job_never_ran_is_replaced_once_its_window_is_over()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(resetLimits: SignUpFlow.GenerousReset);
        await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);
        var old = await flow.Database.ScalarAsync<Guid>($"SELECT id FROM email_recovery WHERE tenant_id = '{flow.TenantA}'");
        var browser = new HostedBrowser(host, HostA);

        // The ready job never runs (no Worker, or it went dead): the recovery stays pending, never ready.
        // Within the enrol link's lifetime past its due time, a new Start still waits on it.
        await flow.Database.BackdateAsync(
            $"UPDATE email_recovery SET created_at = now() - interval '47 hours', ready_at = now() - interval '23 hours' WHERE id = '{old}'");
        using (var waiting = await EmailRecoveryFlow.StartAsync(browser, await EmailRecoveryFlow.OfferAsync(flow, host, user)))
        {
            Assert.Equal(StepNames.EmailRecoveryWaiting, SignUpFlow.Name(waiting));
        }

        Assert.Equal(1L, await flow.RowsAsync("email_recovery"));

        // Past it, a new Start ends the stuck recovery and starts another.
        await flow.Database.BackdateAsync(
            $"UPDATE email_recovery SET created_at = now() - interval '49 hours', ready_at = now() - interval '25 hours' WHERE id = '{old}'");
        using (var waiting = await EmailRecoveryFlow.StartAsync(browser, await EmailRecoveryFlow.OfferAsync(flow, host, user)))
        {
            Assert.Equal(StepNames.EmailRecoveryWaiting, SignUpFlow.Name(waiting));
        }

        Assert.Equal(1L, await flow.RowsAsync("email_recovery", $"id = '{old}' AND ended_at IS NOT NULL AND ended_reason = 'expired' AND ready_sent_at IS NULL"));
        Assert.Equal(1L, await flow.RowsAsync(
            "email_recovery", $"id <> '{old}' AND ready_sent_at IS NULL AND cancelled_at IS NULL AND completed_at IS NULL AND ended_at IS NULL"));
        Assert.Equal(2L, await flow.EventsAsync(EmailRecoveryFlow.StartedEvent));
    }

    [Fact]
    public async Task The_ready_job_makes_the_enrol_link_work_and_a_cancel_after_it_invalidates_the_link()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var started = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);
        await EmailRecoveryFlow.RunJobsAsync(flow, bao);

        // The enrol email delivered, and only then the recovery ready.
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "ready_sent_at IS NOT NULL AND ended_at IS NULL AND cancelled_at IS NULL"));
        Assert.Equal(1L, await EmailRecoveryFlow.ReadySendsAsync(flow));

        var browser = new HostedBrowser(host, HostA);
        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverEnrolPath}?token={Uri.EscapeDataString(started.Enrol)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.EmailRecoveryEnrol, SignUpFlow.Name(step));
        }

        using (var cancelled = await EmailRecoveryFlow.CancelAsync(browser, started.Cancel))
        {
            Assert.Equal(StepNames.EmailRecoveryCancelled, SignUpFlow.Name(cancelled));
        }

        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverEnrolPath}?token={Uri.EscapeDataString(started.Enrol)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
        }

        using var options = await EmailRecoveryFlow.OptionsAsync(browser, started.Enrol);
        Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(options));
        Assert.Equal(1L, await flow.RowsAsync("one_time_token", "purpose = 'email_recovery_enrol' AND used_at IS NOT NULL"));
    }

    [Theory]
    [InlineData("always")]
    [InlineData("not_allowed")]
    [InlineData("password")]
    [InlineData("blocked")]
    [InlineData("passkey_removed")]
    public async Task The_ready_job_ends_a_recovery_that_no_longer_qualifies_and_sends_nothing(string change)
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var started = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);

        switch (change)
        {
            case "always":
                await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
                break;
            case "not_allowed":
                await flow.Database.ExecuteAsync($"UPDATE tenant_settings SET email_recovery_allowed = false WHERE tenant_id = '{flow.TenantA}'");
                break;
            case "password":
                var hash = await AuthenticationContract.HashPasswordAsync(new Gatekeep.Kernel.Secrets.Secret<string>(SignUpFlow.Password));
                await flow.Database.ExecuteAsync(
                    "INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status) "
                    + $"SELECT '{flow.TenantA}', gen_random_uuid(), '{user}', id, '{hash}', 'active' FROM connection WHERE tenant_id = '{flow.TenantA}' AND kind = 'database'");
                break;
            case "blocked":
                await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");
                break;
            default:
                await flow.Database.ExecuteAsync($"DELETE FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'");
                break;
        }

        await EmailRecoveryFlow.RunJobsAsync(flow, bao);

        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "ended_at IS NOT NULL AND ended_reason = 'ineligible' AND ready_sent_at IS NULL"));
        Assert.Equal(0L, await EmailRecoveryFlow.ReadySendsAsync(flow));

        // The enrol link opens nothing, and a fresh request may start again only once the User qualifies again.
        var browser = new HostedBrowser(host, HostA);
        using var page = await browser.GetAsync($"{ProtocolContract.RecoverEnrolPath}?token={Uri.EscapeDataString(started.Enrol)}");
        using var step = await SignUpFlow.PageStepAsync(page);
        Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
    }

    [Fact]
    public async Task An_enrol_email_that_ends_undelivered_ends_the_recovery_and_never_makes_it_ready()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(resetLimits: SignUpFlow.GenerousReset);
        var started = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);

        // Tenant A has no provider: the enrol email ends undelivered.
        var sender = await EmailRecoveryFlow.RunJobsAsync(flow, bao, provider: false);

        Assert.Empty(sender.Sends);
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "ended_at IS NOT NULL AND ended_reason = 'undelivered' AND ready_sent_at IS NULL"));
        Assert.Equal("done", await flow.Database.ScalarAsync<string>(
            $"SELECT status FROM job WHERE tenant_id = '{flow.TenantA}' AND type = '{NotificationsContract.EmailRecoveryReadyJob.Value}'"));

        var browser = new HostedBrowser(host, HostA);
        foreach (var (path, token) in new[] { (ProtocolContract.RecoverEnrolPath, started.Enrol), (ProtocolContract.RecoverCancelPath, started.Cancel) })
        {
            using var page = await browser.GetAsync($"{path}?token={Uri.EscapeDataString(token)}");
            using var step = await SignUpFlow.PageStepAsync(page);
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
        }

        // The step alone: an undelivered send ends a qualifying recovery; nothing is marked ready.
        var second = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);
        Assert.NotEqual(started.Enrol, second.Enrol);
        await EmailRecoveryFlow.MakeDueAsync(flow);
        var recovery = await flow.Database.ScalarAsync<Guid>(
            $"SELECT id FROM email_recovery WHERE tenant_id = '{flow.TenantA}' AND ended_at IS NULL AND cancelled_at IS NULL");
        Assert.Equal(EmailRecoveryReadyStatus.Undelivered, await EmailRecoveryFlow.ReadyAsync(flow, recovery, delivered: false));
        Assert.Equal(2L, await flow.RowsAsync("email_recovery", "ended_reason = 'undelivered' AND ready_sent_at IS NULL"));
    }

    [Fact]
    public async Task A_ready_job_later_than_the_enrol_links_window_ends_the_recovery_and_sends_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var started = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);
        var browser = new HostedBrowser(host, HostA);

        // Due, the job not yet run: the cancel link still works, as the recovery is live.
        await flow.Database.BackdateAsync(
            $"UPDATE email_recovery SET created_at = now() - interval '47 hours', ready_at = now() - interval '23 hours' WHERE tenant_id = '{flow.TenantA}'");
        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverCancelPath}?token={Uri.EscapeDataString(started.Cancel)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.EmailRecoveryCancel, SignUpFlow.Name(step));
        }

        // The job runs more than the enrol link's lifetime past the due time: too late to give the link its full window.
        await flow.Database.BackdateAsync(
            $"UPDATE email_recovery SET created_at = now() - interval '49 hours', ready_at = now() - interval '25 hours' WHERE tenant_id = '{flow.TenantA}'; "
            + $"UPDATE job SET run_after = now() WHERE tenant_id = '{flow.TenantA}' AND type = '{NotificationsContract.EmailRecoveryReadyJob.Value}'");
        var sender = await EmailRecoveryFlow.RunJobsAsync(flow, bao, makeDue: false);

        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "ended_at IS NOT NULL AND ended_reason = 'expired' AND ready_sent_at IS NULL"));
        Assert.DoesNotContain(sender.Sends, s => EmailRecoveryFlow.Carries(s, started.Enrol));
        Assert.Equal("done", await flow.Database.ScalarAsync<string>(
            $"SELECT status FROM job WHERE tenant_id = '{flow.TenantA}' AND type = '{NotificationsContract.EmailRecoveryReadyJob.Value}'"));

        // Ended, so neither link opens anything now.
        foreach (var (path, token) in new[] { (ProtocolContract.RecoverEnrolPath, started.Enrol), (ProtocolContract.RecoverCancelPath, started.Cancel) })
        {
            using var page = await browser.GetAsync($"{path}?token={Uri.EscapeDataString(token)}");
            using var step = await SignUpFlow.PageStepAsync(page);
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
        }
    }

    [Fact]
    public async Task A_changed_address_ends_the_recovery_at_the_ready_job_and_refuses_the_enrol_link_after_it()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync(resetLimits: SignUpFlow.GenerousReset);
        var first = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);

        // Changed before the ready job: it ends the recovery and sends no enrol link.
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET email = 'moved.away@example.com' WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");
        var sender = await EmailRecoveryFlow.RunJobsAsync(flow, bao);
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "ended_at IS NOT NULL AND ended_reason = 'address_changed' AND ready_sent_at IS NULL"));
        Assert.DoesNotContain(sender.Sends, s => EmailRecoveryFlow.Carries(s, first.Enrol));

        // A case-only difference is the same address; changed after the ready job, the enrol page and both buttons refuse.
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET email = '{Email.ToUpperInvariant()}' WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");
        var second = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);
        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET email = '{Email}' WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");
        await EmailRecoveryFlow.RunJobsAsync(flow, bao);
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "ready_sent_at IS NOT NULL AND ended_at IS NULL"));

        var browser = new HostedBrowser(host, HostA);
        using var options = await EmailRecoveryFlow.OptionsAsync(browser, second.Enrol);
        Assert.Equal(StepNames.EmailRecoveryEnrol, SignUpFlow.Name(options));
        var creation = SignUpFlow.Data(options).GetProperty("options").Clone();

        await flow.Database.ExecuteAsync($"UPDATE \"user\" SET email = 'moved.again@example.com' WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");
        var credentials = await flow.CountAsync($"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}'");
        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverEnrolPath}?token={Uri.EscapeDataString(second.Enrol)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
        }

        using (var refused = await EmailRecoveryFlow.OptionsAsync(browser, second.Enrol))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(refused));
        }

        using var authenticator = new SoftwareAuthenticator();
        using (var refused = await EmailRecoveryFlow.CreateAsync(browser, second.Enrol, authenticator.Attest(creation, browser.Origin)))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(refused));
        }

        Assert.Equal(credentials, await flow.CountAsync($"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.RowsAsync("email_recovery", "completed_at IS NOT NULL"));
        Assert.Equal(0L, await flow.EventsAsync(EmailRecoveryFlow.SucceededEvent));
    }

    [Theory]
    [InlineData("always")]
    [InlineData("password")]
    [InlineData("blocked")]
    public async Task A_User_or_Tenant_that_stops_qualifying_between_the_offer_and_Start_gets_Link_expired_and_nothing_changes(string change)
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var offer = await EmailRecoveryFlow.OfferAsync(flow, host, user);
        await StopQualifyingAsync(flow, user, change);
        var before = await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA);
        var jobs = host.Jobs.Jobs.Count;

        using var refused = await EmailRecoveryFlow.StartAsync(new HostedBrowser(host, HostA), offer);

        Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(refused));
        Assert.Equal(before, await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(0L, await flow.RowsAsync("email_recovery"));
    }

    [Theory]
    [InlineData("always")]
    [InlineData("password")]
    [InlineData("blocked")]
    public async Task A_User_or_Tenant_that_stops_qualifying_after_ready_gets_Link_expired_on_the_page_and_both_buttons(string change)
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var started = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);
        await EmailRecoveryFlow.RunJobsAsync(flow, bao);
        var browser = new HostedBrowser(host, HostA);
        using var options = await EmailRecoveryFlow.OptionsAsync(browser, started.Enrol);
        Assert.Equal(StepNames.EmailRecoveryEnrol, SignUpFlow.Name(options));
        var creation = SignUpFlow.Data(options).GetProperty("options").Clone();

        await StopQualifyingAsync(flow, user, change);
        var credentials = await flow.CountAsync($"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}'");

        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverEnrolPath}?token={Uri.EscapeDataString(started.Enrol)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
        }

        using (var refused = await EmailRecoveryFlow.OptionsAsync(browser, started.Enrol))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(refused));
        }

        using var authenticator = new SoftwareAuthenticator();
        using (var refused = await EmailRecoveryFlow.CreateAsync(browser, started.Enrol, authenticator.Attest(creation, browser.Origin)))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(refused));
        }

        Assert.Equal(credentials, await flow.CountAsync($"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(1L, await flow.RowsAsync("one_time_token", "purpose = 'email_recovery_enrol' AND used_at IS NULL"));
        Assert.Equal(0L, await flow.RowsAsync("email_recovery", "completed_at IS NOT NULL"));
        Assert.Equal(0L, await flow.EventsAsync(EmailRecoveryFlow.SucceededEvent));
    }

    [Fact]
    public async Task Forgot_password_runs_the_same_Transit_encryptions_for_an_offer_a_reset_and_an_unknown_address()
    {
        var (flow, _) = await SetUpAsync();
        await flow.AddPasswordUserAsync(PasswordEmail);
        await using var host = await flow.StartHostAsync(resetLimits: SignUpFlow.GenerousReset);

        var counts = new List<int>();
        foreach (var email in new[] { Email, PasswordEmail, UnknownEmail })
        {
            var browser = await flow.BeginAsync(host, HostA);
            using var password = await browser.IdentifyAsync(email);
            using var forgot = await browser.ForgotAsync(password);
            var before = host.Custody.Calls(Gatekeep.Kernel.Secrets.KeyOperation.Encrypt);
            using var sent = await browser.RequestResetAsync(forgot, email);
            Assert.Equal(StepNames.LinkSent, SignUpFlow.Name(sent));
            counts.Add(host.Custody.Calls(Gatekeep.Kernel.Secrets.KeyOperation.Encrypt) - before);
        }

        // The offer, the reset link and the unknown address's stand-in each run the same encryptions.
        Assert.All(counts, c => Assert.Equal(counts[0], c));
        Assert.True(counts[0] > 0);
    }

    [Fact]
    public async Task The_ready_step_is_idempotent_and_waits_for_its_due_time()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);
        var recovery = await flow.Database.ScalarAsync<Guid>($"SELECT id FROM email_recovery WHERE tenant_id = '{flow.TenantA}'");

        // Not yet due: refused so the runner retries, nothing written.
        await Assert.ThrowsAsync<InvalidOperationException>(() => EmailRecoveryFlow.ReadyAsync(flow, recovery));
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "ready_sent_at IS NULL AND ended_at IS NULL"));

        await EmailRecoveryFlow.MakeDueAsync(flow);
        Assert.Equal(EmailRecoveryReadyStatus.Sent, await EmailRecoveryFlow.ReadyAsync(flow, recovery));
        var sentAt = await flow.Database.ScalarAsync<DateTime>($"SELECT ready_sent_at FROM email_recovery WHERE id = '{recovery}'");

        Assert.Equal(EmailRecoveryReadyStatus.Skipped, await EmailRecoveryFlow.ReadyAsync(flow, recovery));
        Assert.Equal(sentAt, await flow.Database.ScalarAsync<DateTime>($"SELECT ready_sent_at FROM email_recovery WHERE id = '{recovery}'"));
        Assert.Equal(EmailRecoveryReadyStatus.Skipped, await EmailRecoveryFlow.ReadyAsync(flow, Guid.CreateVersion7()));
    }

    [Fact]
    [Trait("FR-48", "Passkey added")]
    public async Task Enrolling_a_Passkey_replaces_every_other_credential_ends_every_Session_reissues_codes_and_notifies()
    {
        var (flow, user) = await SetUpAsync();
        var (other, _) = await flow.AddPasswordUserAsync(PasswordEmail);
        await flow.Database.ExecuteAsync(
            "INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up) "
            + $"VALUES ('{flow.TenantA}', gen_random_uuid(), '{user}', 'security_key', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), decode('01', 'hex'), 0, "
            + "gen_random_uuid(), false, false)");
        await using var host = await flow.StartHostAsync();
        var oldCodes = await MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user, count: 3);
        await RecoveryLoginFlow.AddSessionsAsync(flow, user, 2);
        var family = await RecoveryLoginFlow.AddSessionWithFamilyAsync(flow, user);
        await RecoveryLoginFlow.AddSessionsAsync(flow, other, 1);
        var started = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);
        await EmailRecoveryFlow.RunJobsAsync(flow, bao);
        var browser = new HostedBrowser(host, HostA);
        var jobs = host.Jobs.Jobs.Count;

        using var options = await EmailRecoveryFlow.OptionsAsync(browser, started.Enrol);
        Assert.Equal(StepNames.EmailRecoveryEnrol, SignUpFlow.Name(options));
        var creation = SignUpFlow.Data(options).GetProperty("options");
        Assert.Equal("required", creation.GetProperty("authenticatorSelection").GetProperty("userVerification").GetString());
        Assert.Equal(2, creation.GetProperty("excludeCredentials").GetArrayLength());
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "passkey_challenge_sha256 IS NOT NULL"));

        using var authenticator = new SoftwareAuthenticator();
        using var revealed = await EmailRecoveryFlow.CreateAsync(browser, started.Enrol, authenticator.Attest(creation, browser.Origin));

        // The fresh Recovery Codes, once, in their own no-store answer; no Session, no cookie.
        var codes = revealed.RootElement.GetProperty("codes").EnumerateArray().Select(c => c.GetString()!).ToList();
        Assert.Equal(8, codes.Count);
        Assert.Empty(codes.Intersect(oldCodes, StringComparer.OrdinalIgnoreCase));
        Assert.DoesNotContain(browser.SetCookies, c => c.StartsWith(ProtocolContract.SessionCookie + "=", StringComparison.Ordinal));
        Assert.Equal(0L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND ended_at IS NULL"));

        // The new Passkey alone remains: the old Passkey and the security key removed, each with its event.
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}' AND kind = 'passkey'"));
        Assert.Equal(1L, await flow.RowsAsync("webauthn_credential", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.EventsAsync(RecoveryLoginFlow.PasskeyRemovedEvent));
        Assert.Equal(1L, await flow.EventsAsync(RecoveryLoginFlow.SecurityKeyRemovedEvent));

        // Every Session and Token Family of the User ended for a credential change; another User's untouched.
        Assert.Equal(3L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND end_reason = 'credential_change'"));
        Assert.Equal(1L, await flow.RowsAsync("authorization", $"id = '{family.Family}' AND status = 'revoked'"));
        Assert.Equal(1L, await flow.RowsAsync("token", $"id = '{family.Token}' AND status = 'revoked'"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{other}' AND ended_at IS NULL"));

        // The old codes retired, the new set confirmed.
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}'"));
        Assert.Equal(8L, await flow.RowsAsync("recovery_code", $"user_id = '{user}' AND confirmed_at IS NOT NULL AND used_at IS NULL"));

        // The link used, the recovery completed, the notice queued and the event written.
        Assert.Equal(1L, await flow.RowsAsync("one_time_token", "purpose = 'email_recovery_enrol' AND used_at IS NOT NULL"));
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "completed_at IS NOT NULL AND passkey_challenge_sha256 IS NULL"));
        var notice = Assert.Single(host.Jobs.Jobs.Skip(jobs));
        Assert.Equal(NotificationsContract.SecurityNotificationTemplate, notice.TemplateId);
        Assert.Equal(user, notice.UserId);
        Assert.Null(notice.Credential);
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = '{EmailRecoveryFlow.SucceededEvent}' "
            + $"AND actor_kind = 'user' AND actor_id = '{user}' AND target_id = '{user}'"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.TenantA}' AND type_code = 'sessions.access.revoked' AND actor_id = '{user}'"));
        Assert.DoesNotContain(host.Logs.Lines, l => codes.Any(c => l.Contains(c, StringComparison.OrdinalIgnoreCase)));

        // Single use: the page and both buttons are Link expired now.
        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverEnrolPath}?token={Uri.EscapeDataString(started.Enrol)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
        }

        using var replayed = await EmailRecoveryFlow.OptionsAsync(browser, started.Enrol);
        Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(replayed));
        using var again = await EmailRecoveryFlow.CreateAsync(browser, started.Enrol, authenticator.Attest(creation, browser.Origin));
        Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(again));
        Assert.Equal(1L, await flow.EventsAsync(EmailRecoveryFlow.SucceededEvent));
    }

    [Fact]
    public async Task A_refused_attestation_or_an_expired_enrol_link_is_Link_expired_and_changes_no_credential()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var started = await EmailRecoveryFlow.StartRecoveryAsync(flow, host, user);
        await EmailRecoveryFlow.RunJobsAsync(flow, bao);
        var browser = new HostedBrowser(host, HostA);
        var credentials = await flow.CountAsync($"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}'");

        // Without user verification: refused, the challenge spent, nothing else changed.
        using (var options = await EmailRecoveryFlow.OptionsAsync(browser, started.Enrol))
        {
            using var authenticator = new SoftwareAuthenticator();
            using var refused = await EmailRecoveryFlow.CreateAsync(
                browser,
                started.Enrol,
                authenticator.Attest(SignUpFlow.Data(options).GetProperty("options"), browser.Origin, new AttestationTweaks { UserVerified = false }));
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(refused));
        }

        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "passkey_challenge_sha256 IS NULL AND completed_at IS NULL"));
        Assert.Equal(credentials, await flow.CountAsync($"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.EventsAsync(EmailRecoveryFlow.SucceededEvent));

        // The link is still usable until its 24 hours from the ready email are over; then Link expired.
        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverEnrolPath}?token={Uri.EscapeDataString(started.Enrol)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.EmailRecoveryEnrol, SignUpFlow.Name(step));
        }

        await flow.Database.BackdateAsync($"UPDATE email_recovery SET ready_sent_at = now() - interval '24 hours 1 minute' WHERE tenant_id = '{flow.TenantA}'");
        using (var page = await browser.GetAsync($"{ProtocolContract.RecoverEnrolPath}?token={Uri.EscapeDataString(started.Enrol)}"))
        using (var step = await SignUpFlow.PageStepAsync(page))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
        }

        using var expired = await EmailRecoveryFlow.OptionsAsync(browser, started.Enrol);
        Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(expired));

        // A new request ends the stale recovery and starts another.
        var second = await EmailRecoveryFlow.OfferAsync(flow, host, user);
        using var waiting = await EmailRecoveryFlow.StartAsync(browser, second);
        Assert.Equal(StepNames.EmailRecoveryWaiting, SignUpFlow.Name(waiting));
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "ended_at IS NOT NULL AND ended_reason = 'expired'"));
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "ended_at IS NULL AND cancelled_at IS NULL AND completed_at IS NULL"));
    }

    [Fact]
    public async Task A_wrong_CSRF_token_or_Origin_is_refused_before_any_lookup()
    {
        var (flow, user) = await SetUpAsync();
        var seeded = await EmailRecoveryFlow.SeedReadyAsync(flow.Database, flow.TenantA, user);
        await using var host = await flow.StartHostAsync();
        var before = await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA);
        var browser = new HostedBrowser(host, HostA);

        // Another page's CSRF token: each page's token is bound to its own label.
        using (var response = await browser.PostAsync(
            ProtocolContract.EmailRecoveryCancelPath, new { token = seeded.Cancel }, EmailRecoveryFlow.Csrf(ProtocolContract.RecoverPath, seeded.Cancel)))
        {
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        using (var response = await browser.PostAsync(
            ProtocolContract.EmailRecoveryStartPath,
            new { token = seeded.Offer },
            EmailRecoveryFlow.Csrf(ProtocolContract.RecoverPath, seeded.Offer),
            "https://evil.example.test"))
        {
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        // Nothing changed but the refusal's own Log entry, one for each refused request (as every Hosted check refusal writes).
        var beforeParts = before.Split(" | ");
        var afterParts = (await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA)).Split(" | ");
        Assert.Equal(beforeParts.Length, afterParts.Length);
        var auditIndex = beforeParts.Length - 2;
        for (var i = 0; i < beforeParts.Length; i++)
        {
            if (i != auditIndex)
            {
                Assert.Equal(beforeParts[i], afterParts[i]);
            }
        }

        Assert.Equal(long.Parse(beforeParts[auditIndex], CultureInfo.InvariantCulture) + 2, long.Parse(afterParts[auditIndex], CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task Each_route_counts_per_source_under_its_own_policy_and_past_it_a_request_is_429_before_any_lookup()
    {
        var (flow, user) = await SetUpAsync();
        var seeded = await EmailRecoveryFlow.SeedReadyAsync(flow.Database, flow.TenantA, user);
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(EmailRecoveryFlow.OneRequest));
        var browser = new HostedBrowser(host, HostA) { Source = "198.51.100.61" };
        var unknown = EmailRecoveryFlow.Mint(flow.TenantA);

        // One request of each route from one source: start, options and Passkey with links that open nothing, each counted.
        foreach (var (api, page) in new[]
        {
            (ProtocolContract.EmailRecoveryStartPath, ProtocolContract.RecoverPath),
            (ProtocolContract.EmailRecoveryPasskeyOptionsPath, ProtocolContract.RecoverEnrolPath),
            (ProtocolContract.EmailRecoveryPasskeyPath, ProtocolContract.RecoverEnrolPath),
        })
        {
            using var first = await browser.PostAsync(api, new { token = unknown, credential = new { } }, EmailRecoveryFlow.Csrf(page, unknown));
            Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        }

        // Each of those routes is now past its own limit for this source.
        var before = await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA);
        foreach (var (api, page, token) in new[]
        {
            (ProtocolContract.EmailRecoveryStartPath, ProtocolContract.RecoverPath, seeded.Offer),
            (ProtocolContract.EmailRecoveryPasskeyOptionsPath, ProtocolContract.RecoverEnrolPath, seeded.Enrol),
            (ProtocolContract.EmailRecoveryPasskeyPath, ProtocolContract.RecoverEnrolPath, seeded.Enrol),
        })
        {
            using var limited = await browser.PostAsync(api, new { token, credential = new { } }, EmailRecoveryFlow.Csrf(page, token));
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            Assert.NotNull(limited.Headers.RetryAfter);
        }

        Assert.Equal(before, await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA));

        // Cancel counts under its own policy: those requests used none of it, so its first request is served.
        using (var cancelled = await EmailRecoveryFlow.CancelAsync(browser, seeded.Cancel))
        {
            Assert.Equal(StepNames.EmailRecoveryCancelled, SignUpFlow.Name(cancelled));
        }

        // A second cancel from the source is past its limit, before any lookup.
        using (var limited = await browser.PostAsync(
            ProtocolContract.EmailRecoveryCancelPath, new { token = seeded.Cancel }, EmailRecoveryFlow.Csrf(ProtocolContract.RecoverCancelPath, seeded.Cancel)))
        {
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        }

        // Another source is still served.
        var other = new HostedBrowser(host, HostA) { Source = "198.51.100.62" };
        using var page2 = await EmailRecoveryFlow.StartAsync(other, seeded.Offer);
        Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(page2));
    }

    [Fact]
    public async Task Start_options_and_Passkey_count_per_Tenant_but_a_flood_across_the_Tenant_never_stops_a_cancel()
    {
        var (flow, user) = await SetUpAsync();
        var seeded = await EmailRecoveryFlow.SeedReadyAsync(flow.Database, flow.TenantA, user);
        await using var host = await ProtocolHost.StartAsync(
            flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(EmailRecoveryFlow.OneTenantRequest));
        var unknown = EmailRecoveryFlow.Mint(flow.TenantA);

        // One start from one source uses up the Tenant's limit.
        using (var first = await EmailRecoveryFlow.StartAsync(new HostedBrowser(host, HostA) { Source = "198.51.100.71" }, unknown))
        {
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(first));
        }

        // Start, options and Passkey from other sources are each 429, before any lookup.
        var before = await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA);
        var source = 72;
        foreach (var (api, page, token) in new[]
        {
            (ProtocolContract.EmailRecoveryStartPath, ProtocolContract.RecoverPath, seeded.Offer),
            (ProtocolContract.EmailRecoveryPasskeyOptionsPath, ProtocolContract.RecoverEnrolPath, seeded.Enrol),
            (ProtocolContract.EmailRecoveryPasskeyPath, ProtocolContract.RecoverEnrolPath, seeded.Enrol),
        })
        {
            var browser = new HostedBrowser(host, HostA) { Source = $"198.51.100.{source++}" };
            using var limited = await browser.PostAsync(api, new { token, credential = new { } }, EmailRecoveryFlow.Csrf(page, token));
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        }

        Assert.Equal(before, await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA));

        // Cancel counts per source only: it still cancels.
        using var cancelled = await EmailRecoveryFlow.CancelAsync(new HostedBrowser(host, HostA) { Source = "198.51.100.90" }, seeded.Cancel);
        Assert.Equal(StepNames.EmailRecoveryCancelled, SignUpFlow.Name(cancelled));
        Assert.Equal(1L, await flow.RowsAsync("email_recovery", "cancelled_at IS NOT NULL"));
    }

    [Fact]
    public async Task Tenant_As_email_recovery_links_presented_at_Tenant_B_are_link_expired_and_change_nothing()
    {
        var (flow, user) = await SetUpAsync();
        await EmailRecoveryFlow.AllowAsync(flow, flow.Flow.B.TenantId);
        var seeded = await EmailRecoveryFlow.SeedReadyAsync(flow.Database, flow.TenantA, user);
        await using var host = await flow.StartHostAsync();
        var before = await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA);
        var eventsB = await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.Flow.B.TenantId}'");
        var atB = new HostedBrowser(host, HostB);

        foreach (var (page, api, token) in new[]
        {
            (ProtocolContract.RecoverPath, ProtocolContract.EmailRecoveryStartPath, seeded.Offer),
            (ProtocolContract.RecoverCancelPath, ProtocolContract.EmailRecoveryCancelPath, seeded.Cancel),
            (ProtocolContract.RecoverEnrolPath, ProtocolContract.EmailRecoveryPasskeyOptionsPath, seeded.Enrol),
            (ProtocolContract.RecoverEnrolPath, ProtocolContract.EmailRecoveryPasskeyPath, seeded.Enrol),
        })
        {
            using (var opened = await atB.GetAsync($"{page}?token={Uri.EscapeDataString(token)}"))
            using (var step = await SignUpFlow.PageStepAsync(opened))
            {
                Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(step));
            }

            using var answered = await new SignUpBrowser(atB, Pkce.New()).PostAsync(api, new { token, credential = new { } }, EmailRecoveryFlow.Csrf(page, token));
            Assert.Equal(StepNames.LinkExpired, SignUpFlow.Name(answered));
        }

        Assert.Equal(before, await EmailRecoveryFlow.SnapshotAsync(flow.Database, flow.TenantA));
        Assert.Equal(eventsB, await flow.CountAsync($"SELECT count(*) FROM audit_event WHERE tenant_id = '{flow.Flow.B.TenantId}'"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM email_recovery WHERE tenant_id = '{flow.Flow.B.TenantId}'"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Use_a_recovery_code_at_Login_shows_No_codes_Recover_by_email_only_while_the_Tenant_allows_it(bool allowed)
    {
        var (flow, _) = await SetUpAsync(allow: allowed);
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);

        using var step = await RecoveryLoginFlow.StartAsync(browser);
        Assert.Equal(allowed, SignUpFlow.Data(step).GetProperty("emailRecovery").GetBoolean());

        // Under Always the setting no longer counts.
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        using var page = await browser.PageAsync();
        Assert.Equal(StepNames.RecoveryLogin, SignUpFlow.Name(page));
        Assert.False(SignUpFlow.Data(page).GetProperty("emailRecovery").GetBoolean());
    }

    /// <summary>The User or Tenant A no longer qualifies: MFA policy Always, an active password, or the User blocked.</summary>
    private static async Task StopQualifyingAsync(SignUpFlow flow, Guid user, string change)
    {
        switch (change)
        {
            case "always":
                await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
                break;
            case "password":
                var hash = await AuthenticationContract.HashPasswordAsync(new Gatekeep.Kernel.Secrets.Secret<string>(SignUpFlow.Password));
                await flow.Database.ExecuteAsync(
                    "INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status) "
                    + $"SELECT '{flow.TenantA}', gen_random_uuid(), '{user}', id, '{hash}', 'active' FROM connection WHERE tenant_id = '{flow.TenantA}' AND kind = 'database'");
                break;
            default:
                await flow.Database.ExecuteAsync($"UPDATE \"user\" SET blocked_at = now() WHERE tenant_id = '{flow.TenantA}' AND id = '{user}'");
                break;
        }
    }

    /// <summary>Tenant A, its database Connection on, a Passkey-only User, and email recovery allowed under Never unless not.</summary>
    private async Task<(SignUpFlow Flow, Guid User)> SetUpAsync(bool allow = true)
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var user = await RecoveryLoginFlow.AddPasskeyOnlyUserAsync(flow, Email);
        if (allow)
        {
            await EmailRecoveryFlow.AllowAsync(flow, flow.TenantA);
        }

        return (flow, user);
    }
}

/// <summary>Story 6.9b's shared steps: the setting, the links, their pages' buttons, the ready job and a seeded recovery.</summary>
internal static class EmailRecoveryFlow
{
    public const string StartedEvent = "authentication.email_recovery.started";
    public const string CancelledEvent = "authentication.email_recovery.cancelled";
    public const string SucceededEvent = "authentication.email_recovery.succeeded";

    /// <summary>Tenant A's host in <see cref="EmailRecoveryTests"/>.</summary>
    public const string HostA = "acme.email-recovery.test";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>Limits under which one request of a route puts the source over for that route.</summary>
    public static EmailRecoveryLimits OneRequest { get; } = new(
        new(EmailRecoveryLimits.TenantPolicy.Code, 10_000, TimeSpan.FromMinutes(15)),
        new(EmailRecoveryLimits.StartSourcePolicy.Code, 1, TimeSpan.FromMinutes(15)),
        new(EmailRecoveryLimits.CancelSourcePolicy.Code, 1, TimeSpan.FromMinutes(15)),
        new(EmailRecoveryLimits.OptionsSourcePolicy.Code, 1, TimeSpan.FromMinutes(15)),
        new(EmailRecoveryLimits.PasskeySourcePolicy.Code, 1, TimeSpan.FromMinutes(15)));

    /// <summary>Limits under which one request puts the Tenant over, and no source ever is.</summary>
    public static EmailRecoveryLimits OneTenantRequest { get; } = new(
        new(EmailRecoveryLimits.TenantPolicy.Code, 1, TimeSpan.FromMinutes(15)),
        new(EmailRecoveryLimits.StartSourcePolicy.Code, 10_000, TimeSpan.FromMinutes(15)),
        new(EmailRecoveryLimits.CancelSourcePolicy.Code, 10_000, TimeSpan.FromMinutes(15)),
        new(EmailRecoveryLimits.OptionsSourcePolicy.Code, 10_000, TimeSpan.FromMinutes(15)),
        new(EmailRecoveryLimits.PasskeySourcePolicy.Code, 10_000, TimeSpan.FromMinutes(15)));

    /// <summary>Whether <paramref name="send"/> carried <paramref name="link"/>, as an email's link carries it.</summary>
    public static bool Carries(Gatekeep.Tests.Isolation.Notifications.RecordedSend send, string link) =>
        send.Message.Body.Contains(Uri.EscapeDataString(link), StringComparison.Ordinal);

    /// <summary>
    /// Tenant A's email provider, its secret under A's email key, so the runner's sends reach the recording sender as delivered.
    /// Idempotent.
    /// </summary>
    public static async Task ProviderAsync(SignUpFlow flow, OpenBaoFixture bao)
    {
        if (await flow.RowsAsync("email_provider") > 0)
        {
            return;
        }

        using var admin = bao.Custody(OpenBaoFixture.Admin);
        var ciphertext = await admin.EncryptAsync(
            Gatekeep.Kernel.Secrets.KeyName.ForTenant(Gatekeep.Kernel.Secrets.TenantKeyClass.Email, flow.TenantA),
            flow.TenantA,
            new Gatekeep.Kernel.Secrets.Secret<byte[]>(Encoding.UTF8.GetBytes("provider-secret")),
            Cancellation);
        await flow.Database.ExecuteAsync(
            "INSERT INTO email_provider (tenant_id, kind, settings, from_address, secret_ciphertext) "
            + $"VALUES ('{flow.TenantA}', 'sendgrid', '{{\"region\":\"global\"}}', 'no-reply@example.test', '{ciphertext.Value}')");
    }

    /// <summary>A recovery's three links, and its User and ID.</summary>
    public sealed record Seeded(Guid User, Guid Recovery, string Offer, string Cancel, string Enrol);

    /// <summary>A started recovery's two links, as its notice and its ready job carry them.</summary>
    public sealed record Started(string Cancel, string Enrol);

    /// <summary>MFA policy Never with email recovery allowed for <paramref name="tenantId"/> (Story 6.9a).</summary>
    public static Task AllowAsync(SignUpFlow flow, Guid tenantId) =>
        flow.Database.ExecuteAsync(
            $"INSERT INTO tenant_settings (tenant_id, mfa_policy, email_recovery_allowed) VALUES ('{tenantId}', 'never', true) "
            + "ON CONFLICT (tenant_id) DO UPDATE SET mfa_policy = 'never', email_recovery_allowed = true");

    /// <summary>The link-bound CSRF token of <paramref name="token"/> on <paramref name="page"/>'s buttons, as the server derives it.</summary>
    public static string Csrf(string page, string token)
    {
        var label = page switch
        {
            ProtocolContract.RecoverPath => "gatekeep-recover-csrf\0",
            ProtocolContract.RecoverCancelPath => "gatekeep-recover-cancel-csrf\0",
            ProtocolContract.RecoverEnrolPath => "gatekeep-recover-enrol-csrf\0",
            _ => throw new ArgumentOutOfRangeException(nameof(page)),
        };
        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(token));
        return Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(SHA256.HashData([.. Encoding.ASCII.GetBytes(label), .. hash]));
    }

    /// <summary>Forgot password for the Passkey-only User at Tenant A's host, and the offer link it emailed.</summary>
    public static async Task<string> OfferAsync(SignUpFlow flow, ProtocolHost host, Guid user)
    {
        var email = await flow.Database.ScalarAsync<string>($"SELECT email FROM \"user\" WHERE id = '{user}'");
        var (_, step) = await flow.RequestResetAsync(host, HostA, email);
        step.Dispose();
        return host.Jobs.Jobs.Last(j => j.UserId == user && j.TemplateId == NotificationsContract.EmailRecoveryOfferTemplate).Credential!;
    }

    /// <summary>The offer, then "Start recovery": the cancel link its notice carries and the enrol link its ready job carries.</summary>
    public static async Task<Started> StartRecoveryAsync(SignUpFlow flow, ProtocolHost host, Guid user)
    {
        var offer = await OfferAsync(flow, host, user);
        using var waiting = await StartAsync(new HostedBrowser(host, HostA), offer);
        Assert.Equal(StepNames.EmailRecoveryWaiting, SignUpFlow.Name(waiting));
        var cancel = host.Jobs.Jobs.Last(j => j.UserId == user && j.TemplateId == NotificationsContract.EmailRecoveryStartedTemplate).Credential!;
        var enrol = host.Jobs.Jobs.Last(j => j.Type == NotificationsContract.EmailRecoveryReadyJob.Value && j.UserId == user).Credential!;
        return new Started(cancel, enrol);
    }

    public static Task<JsonDocument> StartAsync(HostedBrowser browser, string token) =>
        new SignUpBrowser(browser, Pkce.New()).PostAsync(ProtocolContract.EmailRecoveryStartPath, new { token }, Csrf(ProtocolContract.RecoverPath, token));

    public static Task<JsonDocument> CancelAsync(HostedBrowser browser, string token) =>
        new SignUpBrowser(browser, Pkce.New()).PostAsync(ProtocolContract.EmailRecoveryCancelPath, new { token }, Csrf(ProtocolContract.RecoverCancelPath, token));

    public static Task<JsonDocument> OptionsAsync(HostedBrowser browser, string token) =>
        new SignUpBrowser(browser, Pkce.New()).PostAsync(
            ProtocolContract.EmailRecoveryPasskeyOptionsPath, new { token }, Csrf(ProtocolContract.RecoverEnrolPath, token));

    public static Task<JsonDocument> CreateAsync(HostedBrowser browser, string token, string credential)
    {
        using var parsed = JsonDocument.Parse(credential);
        return new SignUpBrowser(browser, Pkce.New()).PostAsync(
            ProtocolContract.EmailRecoveryPasskeyPath, new { token, credential = parsed.RootElement.Clone() }, Csrf(ProtocolContract.RecoverEnrolPath, token));
    }

    /// <summary>Makes Tenant A's live recovery and its ready job due now.</summary>
    public static Task MakeDueAsync(SignUpFlow flow) =>
        flow.Database.BackdateAsync(
            $"UPDATE email_recovery SET created_at = now() - interval '2 days', ready_at = now() - interval '1 second' WHERE tenant_id = '{flow.TenantA}' "
            + "AND ready_sent_at IS NULL; "
            + $"UPDATE job SET run_after = now() WHERE tenant_id = '{flow.TenantA}' AND type = '{NotificationsContract.EmailRecoveryReadyJob.Value}'");

    /// <summary>
    /// Makes the ready job due, then runs every due job as Host.Worker does, with a recording sender that accepts every email.
    /// Tenant A gets its provider first, unless <paramref name="provider"/> is false, when every send ends undelivered.
    /// </summary>
    public static async Task<Gatekeep.Tests.Isolation.Notifications.RecordingEmailSender> RunJobsAsync(
        SignUpFlow flow, OpenBaoFixture bao, bool provider = true, bool makeDue = true)
    {
        if (provider)
        {
            await ProviderAsync(flow, bao);
        }

        if (makeDue)
        {
            await MakeDueAsync(flow);
        }

        var sender = new Gatekeep.Tests.Isolation.Notifications.RecordingEmailSender();
        using var custody = bao.Custody(OpenBaoFixture.Worker);
        await using var runner = OperationsContract.CreateRunner(
            OperationsContract.ProductionRegistry,
            new JobDatabases(
                flow.Database.Role(TableRegistry.Dispatch),
                flow.Database.Role(TableRegistry.Worker),
                flow.Database.Role(TableRegistry.Sealer),
                flow.Database.Role(TableRegistry.Retention)),
            Gatekeep.Tests.Isolation.Jobs.JobDatabase.FastOptions,
            custody,
            logger: null,
            email: sender);
        for (var i = 0; i < 20 && await runner.RunOnceAsync(Cancellation); i++)
        {
        }

        return sender;
    }

    /// <summary>
    /// The ready step alone, as <c>gk_worker</c> in Tenant A's scope, committed, with a send that answers
    /// <paramref name="delivered"/>; <paramref name="sends"/> counts its calls.
    /// </summary>
    public static async Task<EmailRecoveryReadyStatus> ReadyAsync(SignUpFlow flow, Guid recovery, bool delivered = true, StrongBox<int>? sends = null)
    {
        await using var source = NpgsqlDataSource.Create(flow.Database.Role(TableRegistry.Worker));
        await using var scope = await TenantScope.BeginAsync(source, flow.TenantA, Cancellation);
        var status = await AuthenticationContract.RunEmailRecoveryReadyAsync(
            scope.CreateCommandContext(),
            recovery,
            Gatekeep.Modules.Audit.Contracts.AuditContract.CreateAppender(),
            TimeProvider.System,
            _ =>
            {
                if (sends is not null)
                {
                    sends.Value++;
                }

                return Task.FromResult(delivered);
            },
            Cancellation);
        await scope.CommitAsync(Cancellation);
        return status;
    }

    /// <summary>How many of Tenant A's recoveries the ready job marked ready, which it does just before it sends the enrol email.</summary>
    public static Task<long> ReadySendsAsync(SignUpFlow flow) => flow.RowsAsync("email_recovery", "ready_sent_at IS NOT NULL");

    /// <summary>
    /// A ready recovery for <paramref name="user"/> (by default a new Passkey-only User) of <paramref name="tenantId"/>, inserted as
    /// the superuser, with an unused offer link and its cancel and enrol links, each minted as the server mints one.
    /// </summary>
    public static async Task<Seeded> SeedReadyAsync(ProtocolDatabase database, Guid tenantId, Guid? user = null)
    {
        var owner = user ?? Guid.CreateVersion7();
        if (user is null)
        {
            await database.ExecuteAsync(
                $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at) VALUES ('{tenantId}', '{owner}', 'seeded.{owner:N}@example.com', now()); "
                + "INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up) "
                + $"VALUES ('{tenantId}', gen_random_uuid(), '{owner}', 'passkey', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), decode('01', 'hex'), 0, "
                + "gen_random_uuid(), false, false)");
        }

        var recovery = Guid.CreateVersion7();
        var (offer, cancel, enrol) = (Mint(tenantId), Mint(tenantId), Mint(tenantId));
        await database.ExecuteAsync(
            "INSERT INTO email_recovery (tenant_id, id, user_id, created_at, ready_at, ready_sent_at, email_sha256) "
            + $"SELECT '{tenantId}', '{recovery}', '{owner}', now() - interval '2 days', now() - interval '1 day', now() - interval '1 hour', "
            + $"sha256(convert_to(lower(email), 'UTF8')) FROM \"user\" WHERE tenant_id = '{tenantId}' AND id = '{owner}'; "
            + "INSERT INTO one_time_token (tenant_id, id, user_id, purpose, token_hash, email_recovery_id, expires_at, created_at) VALUES "
            + $"('{tenantId}', gen_random_uuid(), '{owner}', 'email_recovery_offer', '\\x{Hex(offer)}', NULL, now() + interval '1 hour', now()), "
            + $"('{tenantId}', gen_random_uuid(), '{owner}', 'email_recovery_cancel', '\\x{Hex(cancel)}', '{recovery}', now() + interval '1 day', now()), "
            + $"('{tenantId}', gen_random_uuid(), '{owner}', 'email_recovery_enrol', '\\x{Hex(enrol)}', '{recovery}', now() + interval '1 day', now())");
        return new Seeded(owner, recovery, offer, cancel, enrol);
    }

    /// <summary>Everything a link's request could change in <paramref name="tenantId"/>, as text.</summary>
    public static Task<string> SnapshotAsync(ProtocolDatabase database, Guid tenantId) =>
        database.ScalarAsync<string>(
            $"SELECT concat_ws(' | ', "
            + $"(SELECT string_agg(to_jsonb(t)::text, ';' ORDER BY t.id) FROM one_time_token t WHERE t.tenant_id = '{tenantId}'), "
            + $"(SELECT string_agg(to_jsonb(r)::text, ';' ORDER BY r.id) FROM email_recovery r WHERE r.tenant_id = '{tenantId}'), "
            + $"(SELECT string_agg(to_jsonb(w)::text, ';' ORDER BY w.id) FROM webauthn_credential w WHERE w.tenant_id = '{tenantId}'), "
            + $"(SELECT count(*)::text FROM audit_event e WHERE e.tenant_id = '{tenantId}'), "
            + $"(SELECT count(*)::text FROM job j WHERE j.tenant_id = '{tenantId}'))");

    /// <summary>A link token of <paramref name="tenantId"/>'s shape, as Identity mints one: its public ID, a dot, 32 random bytes.</summary>
    public static string Mint(Guid tenantId) =>
        Gatekeep.Kernel.Identifiers.PublicId.Format(Gatekeep.Kernel.Identifiers.PublicIdType.Tenant, tenantId) + "."
        + System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    private static string Hex(string token) => SignUpFlow.HashHex(token);
}
