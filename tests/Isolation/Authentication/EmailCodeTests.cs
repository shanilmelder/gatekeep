using System.Net;
using System.Text.Json;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.Identity;
using Gatekeep.Tests.Isolation.Protocol;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Gatekeep.Tests.Isolation.Authentication;

/// <summary>
/// Story 6.5a (AD-24, FR-8): the one-time email code of a first-Factor enrolment at sign-in, through Hosted Login's
/// "Confirm it's your email". A code is six digits, stored only as its HMAC under the Tenant's <c>hmac</c> key, good once,
/// for 10 minutes and 5 attempts that a new code keeps; wrong codes count after the check under
/// <see cref="EmailCodeLimits"/>; one Tenant's code is never another's. No assertion prints a code.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class EmailCodeTests(PostgresFixture postgres, OpenBaoFixture bao)
{
    private const string HostA = "acme.enrolment.test";
    private const string HostB = "beta.enrolment.test";
    private const string Email = "email.code@example.com";

    [Fact]
    public async Task Wrong_codes_count_down_and_the_fifth_spends_the_code_with_one_failed_event()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        var code = EnrolmentFlow.CodeFor(host, user);
        var wrong = Wrong(code);

        var current = step;
        foreach (var left in new[] { 4, 3, 2, 1 })
        {
            var next = await EnrolmentFlow.SubmitCodeAsync(browser, current, wrong);
            current.Dispose();
            current = next;
            Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(current));
            Assert.Equal(EnrolmentCodeErrors.Incorrect, SignUpFlow.Data(current).GetProperty("error").GetString());
            Assert.Equal(left, SignUpFlow.Data(current).GetProperty("attemptsLeft").GetInt32());
            Assert.Equal(0L, await flow.EventsAsync(EnrolmentFlow.FailedEvent));
        }

        using (var exhausted = await EnrolmentFlow.SubmitCodeAsync(browser, current, wrong))
        {
            Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(exhausted));
            Assert.Equal(EnrolmentCodeErrors.AttemptsExhausted, SignUpFlow.Data(exhausted).GetProperty("error").GetString());
        }

        Assert.Equal(1L, await flow.RowsAsync("email_code", $"user_id = '{user}' AND attempts = 5 AND consumed_at IS NOT NULL"));
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM audit_event e WHERE tenant_id = '{flow.TenantA}' AND type_code = '{EnrolmentFlow.FailedEvent}' AND actor_kind = 'anonymous' "
            + $"AND target_id = '{user}' AND NOT EXISTS (SELECT 1 FROM audit_detail d WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id)"));

        // The right code no longer works.
        using (var late = await EnrolmentFlow.SubmitCodeAsync(browser, current, code))
        {
            Assert.Equal(EnrolmentCodeErrors.AttemptsExhausted, SignUpFlow.Data(late).GetProperty("error").GetString());
        }

        // "Send a new code" once they are used up issues, sends and logs nothing, and says so.
        var jobs = host.Jobs.Jobs.Count;
        using (var resent = await EnrolmentFlow.ResendAsync(browser, current))
        {
            Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(resent));
            Assert.Equal(EnrolmentCodeErrors.AttemptsExhausted, SignUpFlow.Data(resent).GetProperty("error").GetString());
        }

        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(1L, await flow.RowsAsync("email_code"));
        Assert.Equal(1L, await flow.EventsAsync(EnrolmentFlow.SentEvent));

        current.Dispose();
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "'enrolment_choice' = ANY (completed_steps)"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
    }

    [Fact]
    public async Task A_code_past_its_10_minutes_is_expired_and_counts_nothing()
    {
        var (flow, user) = await SetUpAsync();
        var time = new ShiftedTimeProvider();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;

        time.Advance(TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(5));
        using var expired = await EnrolmentFlow.SubmitCodeAsync(browser, step, EnrolmentFlow.CodeFor(host, user));

        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(expired));
        Assert.Equal(EnrolmentCodeErrors.Expired, SignUpFlow.Data(expired).GetProperty("error").GetString());
        Assert.Equal(1L, await flow.RowsAsync("email_code", $"user_id = '{user}' AND attempts = 0 AND consumed_at IS NULL"));

        // A new code, asked for now, works.
        using var resent = await EnrolmentFlow.ResendAsync(browser, step);
        Assert.True(SignUpFlow.Data(resent).GetProperty("resent").GetBoolean());
        using var choice = await EnrolmentFlow.SubmitCodeAsync(browser, resent, EnrolmentFlow.CodeFor(host, user));
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
    }

    [Fact]
    public async Task A_new_code_spends_the_old_one_and_keeps_its_attempts()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;
        var old = EnrolmentFlow.CodeFor(host, user);
        using var once = await EnrolmentFlow.SubmitCodeAsync(browser, step, Wrong(old));
        Assert.Equal(4, SignUpFlow.Data(once).GetProperty("attemptsLeft").GetInt32());

        using var resent = await EnrolmentFlow.ResendAsync(browser, once);
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(resent));
        Assert.True(SignUpFlow.Data(resent).GetProperty("resent").GetBoolean());
        var fresh = EnrolmentFlow.CodeFor(host, user);
        Assert.Equal(2L, await flow.RowsAsync("email_code", $"user_id = '{user}'"));
        Assert.Equal(1L, await flow.RowsAsync("email_code", $"user_id = '{user}' AND consumed_at IS NULL AND attempts = 1"));
        Assert.Equal(2L, await flow.EventsAsync(EnrolmentFlow.SentEvent));

        // The old code is refused, and its attempt counts against the new one.
        if (old != fresh)
        {
            using var refused = await EnrolmentFlow.SubmitCodeAsync(browser, resent, old);
            Assert.Equal(EnrolmentCodeErrors.Incorrect, SignUpFlow.Data(refused).GetProperty("error").GetString());
            Assert.Equal(3, SignUpFlow.Data(refused).GetProperty("attemptsLeft").GetInt32());
        }

        // The new one, typed with spaces, works once.
        using var choice = await EnrolmentFlow.SubmitCodeAsync(browser, resent, $"{fresh[..3]} {fresh[3..]}");
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
        Assert.Equal(0L, await flow.RowsAsync("email_code", $"user_id = '{user}' AND consumed_at IS NULL"));

        // Presented again, it is refused: the transaction has moved on, and nothing changes.
        var transaction = await EnrolmentFlow.TransactionAsync(flow);
        using var again = await EnrolmentFlow.SubmitCodeAsync(browser, choice, fresh);
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(again));
        Assert.Equal(transaction, await EnrolmentFlow.TransactionAsync(flow));
    }

    [Fact]
    public async Task Past_the_source_limit_any_code_answers_429_before_it_is_checked()
    {
        var (flow, user) = await SetUpAsync();
        var limits = new EmailCodeLimits(
            new("signin.email_code.tenant", 10_000, TimeSpan.FromMinutes(15)),
            new("signin.email_code.source", 1, TimeSpan.FromMinutes(15)));
        await using var host = await ProtocolHost.StartAsync(flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(limits));
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email, source: "198.51.100.61");
        using var _ = step;
        var code = EnrolmentFlow.CodeFor(host, user);

        using var first = await EnrolmentFlow.SubmitCodeAsync(browser, step, Wrong(code));
        Assert.Equal(EnrolmentCodeErrors.Incorrect, SignUpFlow.Data(first).GetProperty("error").GetString());

        // Past the limit, any code, wrong or right, is 429 before it is checked: the limit says nothing about the code.
        foreach (var presented in new[] { Wrong(code), code })
        {
            using var limited = await browser.Http.PostAsync(
                ProtocolContract.EnrolmentCodePath, new { stepVersion = SignUpBrowser.Version(first), code = presented }, SignUpBrowser.Csrf(first));
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            Assert.True(limited.Headers.RetryAfter is not null);
        }

        Assert.Equal(1L, await flow.RowsAsync("email_code", $"user_id = '{user}' AND attempts = 1 AND consumed_at IS NULL"));
        Assert.Equal(0L, await flow.RowsAsync("signin_transaction", "'enrolment_choice' = ANY (completed_steps)"));
    }

    [Fact]
    public async Task Send_a_new_code_past_the_source_limit_sends_nothing_and_answers_alike()
    {
        var (flow, user) = await SetUpAsync();
        var limits = new EmailCodeLimits(
            new("signin.email_code.tenant", 10_000, TimeSpan.FromMinutes(15)),
            new("signin.email_code.source", 1, TimeSpan.FromMinutes(15)));
        await using var host = await ProtocolHost.StartAsync(flow.Database.Hosted, flow.Flow.Bao, configure: services => services.AddSingleton(limits));
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email, source: "198.51.100.62");
        using var _ = step;

        using var sent = await EnrolmentFlow.ResendAsync(browser, step);
        Assert.Equal(2L, await flow.RowsAsync("email_code", $"user_id = '{user}'"));
        var jobs = host.Jobs.Jobs.Count;
        var events = await flow.EventsAsync(EnrolmentFlow.SentEvent);

        using var limited = await EnrolmentFlow.ResendAsync(browser, sent);

        Assert.Equal(sent.RootElement.GetProperty("step").GetString(), SignUpFlow.Name(limited));
        Assert.True(SignUpFlow.Data(limited).GetProperty("resent").GetBoolean());
        Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(limited).GetProperty("error").ValueKind);
        Assert.Equal(2L, await flow.RowsAsync("email_code", $"user_id = '{user}'"));
        Assert.Equal(jobs, host.Jobs.Jobs.Count);
        Assert.Equal(events, await flow.EventsAsync(EnrolmentFlow.SentEvent));
    }

    [Fact]
    public async Task A_restarted_sign_in_after_exhaustion_stays_exhausted_until_the_code_life_ends()
    {
        var (flow, user) = await SetUpAsync();
        var time = new ShiftedTimeProvider();
        await using var host = await flow.StartHostAsync(time: time);
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        var current = step;
        var wrong = Wrong(EnrolmentFlow.CodeFor(host, user));
        for (var i = 0; i < 5; i++)
        {
            var next = await EnrolmentFlow.SubmitCodeAsync(browser, current, wrong);
            current.Dispose();
            current = next;
        }

        Assert.Equal(EnrolmentCodeErrors.AttemptsExhausted, SignUpFlow.Data(current).GetProperty("error").GetString());
        current.Dispose();
        var jobs = host.Jobs.Jobs.Count;

        // A new authorization request and the stolen password again: no new code, and every guess is refused as used up.
        var (again, restarted) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using (restarted)
        {
            Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(restarted));
            Assert.Equal(jobs, host.Jobs.Jobs.Count);
            using var refused = await EnrolmentFlow.SubmitCodeAsync(again, restarted, wrong);
            Assert.Equal(EnrolmentCodeErrors.AttemptsExhausted, SignUpFlow.Data(refused).GetProperty("error").GetString());
        }

        Assert.Equal(1L, await flow.RowsAsync("email_code", $"user_id = '{user}'"));

        // Once the exhausted code's 10 minutes are over, a restart gets a fresh code with all its attempts.
        time.Advance(TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(5));
        var (later, fresh) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var __ = fresh;
        Assert.Equal(jobs + 1, host.Jobs.Jobs.Count);
        using var choice = await EnrolmentFlow.SubmitCodeAsync(later, fresh, EnrolmentFlow.CodeFor(host, user));
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
    }

    [Fact]
    public async Task Input_that_isnt_six_digits_spends_no_attempt_and_any_whitespace_is_ignored()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;
        var code = EnrolmentFlow.CodeFor(host, user);

        foreach (var typed in new[] { "12\t34", "1234567", "abc def", " " })
        {
            using var refused = await EnrolmentFlow.SubmitCodeAsync(browser, step, typed);
            Assert.Equal(EnrolmentCodeErrors.Incorrect, SignUpFlow.Data(refused).GetProperty("error").GetString());
            Assert.Equal(5, SignUpFlow.Data(refused).GetProperty("attemptsLeft").GetInt32());
        }

        Assert.Equal(1L, await flow.RowsAsync("email_code", $"user_id = '{user}' AND attempts = 0"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM tenant_attempt WHERE tenant_id = '{flow.TenantA}' AND policy LIKE 'signin.email_code.%'"));

        // A tab and a no-break space inside the right code are only typing.
        using var choice = await EnrolmentFlow.SubmitCodeAsync(browser, step, $"{code[..3]}\u00a0\t{code[3..]}");
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
    }

    [Fact]
    public async Task The_primitive_refuses_a_spent_code_on_a_second_check()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var codes = Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.CreateEmailCodes(
            Gatekeep.Modules.Audit.Contracts.AuditContract.CreateAppender(), TimeProvider.System, host.Custody);
        var transaction = Guid.CreateVersion7();
        await using var source = Npgsql.NpgsqlDataSource.Create(flow.Database.Hosted);

        Secret<string> code;
        await using (var scope = await Gatekeep.Kernel.Persistence.TenantScope.BeginAsync(source, flow.TenantA, Cancellation))
        {
            code = (await codes.IssueAsync(scope.CreateCommandContext(), EmailCodePurpose.Enrolment, user, transaction, Cancellation))!;
            await scope.CommitAsync(Cancellation);
        }

        foreach (var expected in new[] { EmailCodeStatus.Verified, EmailCodeStatus.Expired })
        {
            await using var scope = await Gatekeep.Kernel.Persistence.TenantScope.BeginAsync(source, flow.TenantA, Cancellation);
            var check = await codes.VerifyAsync(scope.CreateCommandContext(), EmailCodePurpose.Enrolment, user, transaction, code, Cancellation);
            await scope.CommitAsync(Cancellation);
            Assert.Equal(expected, check.Status);
        }

        Assert.Equal(1L, await flow.RowsAsync("email_code", $"user_id = '{user}' AND consumed_at IS NOT NULL AND attempts = 0"));
    }

    [Fact]
    public async Task Each_enrolment_request_needs_its_step_and_its_CSRF_token()
    {
        var (flow, user) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var (browser, step) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var _ = step;
        var code = EnrolmentFlow.CodeFor(host, user);
        var before = await EnrolmentFlow.TransactionAsync(flow);

        foreach (var path in new[] { ProtocolContract.EnrolmentCodePath, ProtocolContract.EnrolmentCodeResendPath, ProtocolContract.EnrolmentChoosePath })
        {
            using var forged = await browser.Http.PostAsync(path, new { stepVersion = SignUpBrowser.Version(step), code, method = "passkey" }, "forged");
            Assert.Equal(HttpStatusCode.Forbidden, forged.StatusCode);

            // A stale version gets the current step, writing nothing.
            using var stale = await browser.PostAsync(path, new { stepVersion = SignUpBrowser.Version(step) - 1, code, method = "passkey" }, SignUpBrowser.Csrf(step));
            Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(stale));
            Assert.Equal(JsonValueKind.Null, SignUpFlow.Data(stale).GetProperty("error").ValueKind);
        }

        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(1L, await flow.RowsAsync("email_code", $"attempts = 0 AND consumed_at IS NULL"));
    }

    [Fact]
    public async Task Custody_down_at_the_password_answers_503_and_keeps_nothing()
    {
        var (flow, _) = await SetUpAsync();
        await using var host = await flow.StartHostAsync();
        var browser = await flow.BeginAsync(host, HostA);
        using var password = await browser.IdentifyAsync(Email);
        var before = await EnrolmentFlow.TransactionAsync(flow);
        var jobs = await flow.RowsAsync("job");
        host.Custody.Failing.Add(KeyOperation.Hmac);

        using var response = await browser.Http.PostAsync(
            ProtocolContract.PasswordPath, new { stepVersion = SignUpBrowser.Version(password), password = SignUpFlow.Password }, SignUpBrowser.Csrf(password));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(before, await EnrolmentFlow.TransactionAsync(flow));
        Assert.Equal(0L, await flow.RowsAsync("email_code"));
        Assert.Equal(0L, await flow.RowsAsync("user_session"));
        Assert.Equal(jobs, await flow.RowsAsync("job"));
        Assert.Equal(0L, await flow.EventsAsync(EnrolmentFlow.RequiredEvent));
    }

    /// <summary>FR-8: a code Tenant A emailed, presented at Tenant B's code check, is refused there, and A's code is untouched.</summary>
    [Fact]
    public async Task Tenant_As_email_code_presented_at_Tenant_B_is_refused()
    {
        var (flow, userA) = await SetUpAsync();
        var tenantB = flow.Flow.B.TenantId;
        await EnrolmentFlow.SetAlwaysAsync(flow, tenantB);
        var clientB = await flow.Database.CreateWebClientAsync(tenantB, [CodeFlowSetup.Callback]);
        await flow.Database.ExecuteAsync(TestTenants.EnableConnectionsSql(tenantB));
        var hash = await Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.HashPasswordAsync(new Secret<string>(SignUpFlow.Password));
        var userB = Guid.CreateVersion7();
        await flow.Database.ExecuteAsync(
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at) VALUES ('{tenantB}', '{userB}', '{Email}', now()); "
            + "INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status) "
            + $"SELECT '{tenantB}', gen_random_uuid(), '{userB}', id, '{hash}', 'active' FROM connection WHERE tenant_id = '{tenantB}' AND kind = 'database'");
        await using var host = await flow.StartHostAsync();

        var (atA, stepA) = await EnrolmentFlow.PasswordAsync(flow, host, Email);
        using var __ = stepA;
        var codeA = EnrolmentFlow.CodeFor(host, userA);
        var (atB, stepB) = await EnrolmentFlow.PasswordAsync(flow, host, Email, HostB, clientId: clientB.ClientId);
        using var ___ = stepB;
        Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(stepB));
        var codeB = EnrolmentFlow.CodeFor(host, userB);
        var rowA = await flow.Database.ScalarAsync<string>($"SELECT to_jsonb(c)::text FROM email_code c WHERE tenant_id = '{flow.TenantA}'");

        if (codeA != codeB)
        {
            using var refused = await EnrolmentFlow.SubmitCodeAsync(atB, stepB, codeA);
            Assert.Equal(StepNames.EnrolmentCode, SignUpFlow.Name(refused));
            Assert.Equal(EnrolmentCodeErrors.Incorrect, SignUpFlow.Data(refused).GetProperty("error").GetString());
        }

        // A's transaction cookie, carried to B's host, finds no transaction there.
        var carried = new HostedBrowser(host, HostB);
        carried.Cookies[ProtocolContract.TransactionCookie] = atA.Http.Cookies[ProtocolContract.TransactionCookie];
        using (var foreign = await carried.PostAsync(
            ProtocolContract.EnrolmentCodePath, new { stepVersion = SignUpBrowser.Version(stepA), code = codeA }, SignUpBrowser.Csrf(stepA)))
        {
            Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
        }

        Assert.Equal(rowA, await flow.Database.ScalarAsync<string>($"SELECT to_jsonb(c)::text FROM email_code c WHERE tenant_id = '{flow.TenantA}'"));
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM signin_transaction WHERE tenant_id = '{tenantB}' AND 'enrolment_choice' = ANY (completed_steps)"));
        Assert.Equal(0L, await flow.CountAsync("SELECT count(*) FROM user_session"));

        // A's code still works at A.
        using var choice = await EnrolmentFlow.SubmitCodeAsync(atA, stepA, codeA);
        Assert.Equal(StepNames.EnrolmentChoice, SignUpFlow.Name(choice));
    }

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private async Task<(SignUpFlow Flow, Guid User)> SetUpAsync()
    {
        var flow = await SignUpFlow.CreateAsync(postgres, bao, HostA, HostB);
        var (user, _) = await flow.AddPasswordUserAsync(Email);
        await EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        return (flow, user);
    }

    /// <summary>Six digits that aren't <paramref name="code"/>.</summary>
    private static string Wrong(string code) => code == "000000" ? "111111" : "000000";
}
