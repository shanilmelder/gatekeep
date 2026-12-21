using System.Net;
using System.Text.Json;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;
using Gatekeep.Tests.Isolation.Admins;
using Npgsql;
using Xunit;
using static Gatekeep.Tests.Isolation.Tenancy.TenantRequests;

namespace Gatekeep.Tests.Isolation.Tenancy;

/// <summary>
/// Story 6.4 (FR-25, FR-46, AD-5) on the real Host.Admin and PostgreSQL, with software authenticators: <c>GET</c> and
/// <c>PUT /api/v1/tenants/{tenantId}/settings/mfa</c>, a Tenant's MFA policy and allowed Factors. Any Tenant Role reads;
/// only the Tenant Owner saves, each change one command with one Tenant-targeted event, and an unchanged save nothing.
/// Lowering Always to Never needs a fresh assertion bound to that Session, action and Tenant; nothing else does, and any
/// other save uses up an unused grant. Story 6.9a: the optional email recovery switch, kept as stored when left out,
/// counting only under Never; allowing it under Never, or moving to Never with it allowed, is a lowering too.
/// </summary>
public sealed class MfaPolicyApiTests(PostgresFixture postgres)
{
    private const string Updated = "tenancy.tenant.mfa_policy_updated";
    private const string Lowered = "tenancy.tenant.mfa_policy_lowered";
    private const string Action = "tenant.mfa_policy.manage";

    private const string Never = """{"policy":"never","factors":{"totp":true,"securityKey":true},"emailRecovery":false}""";
    private const string Always = """{"policy":"always","factors":{"totp":true,"securityKey":true},"emailRecovery":false}""";
    private const string NeverWithRecovery = """{"policy":"never","factors":{"totp":true,"securityKey":true},"emailRecovery":true}""";
    private const string AlwaysWithRecovery = """{"policy":"always","factors":{"totp":true,"securityKey":true},"emailRecovery":true}""";

    // As a client from before Story 6.9a sends them: no emailRecovery member.
    private const string NeverLeftOut = """{"policy":"never","factors":{"totp":true,"securityKey":true}}""";
    private const string AlwaysLeftOut = """{"policy":"always","factors":{"totp":true,"securityKey":true}}""";

    /// <summary>A well-formed body over the 1024-byte limit: padded with spaces before its closing brace.</summary>
    public static TheoryData<string> OverLongBody =>
        ["""{"policy":"always","factors":{"totp":true,"securityKey":true}""" + new string(' ', 1024) + "}"];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Every_role_reads_Never_with_both_Factors_by_default()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        var settingsRow = await InsertAsync(host, "dev");
        await PostgresFixture.ExecuteAsync(host.Superuser, $"INSERT INTO tenant_settings (tenant_id) VALUES ('{settingsRow}')");

        foreach (var id in new[] { tenant, settingsRow })
        {
            foreach (var role in new[] { "viewer", "editor", "owner" })
            {
                var (cookie, _, _) = await RoleSessionAsync(host, id, role);
                using var response = await host.SendAsync(HttpMethod.Get, MfaPath(id), cookie);
                Assert.Equal(Never, (await OkAsync(response)).GetRawText());
            }
        }

        Assert.Equal(
            "never true true",
            await host.ScalarAsync<string>(
                $"SELECT mfa_policy || ' ' || mfa_totp_allowed || ' ' || mfa_security_key_allowed FROM tenant_settings WHERE tenant_id = '{settingsRow}'"));
    }

    [Fact]
    public async Task Raising_to_Always_writes_one_updated_event_needs_no_grant_and_uses_up_an_unused_one()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "prod");
        var (cookie, csrf, owner, authenticators) = await OwnerOfAsync(host, tenant);
        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], tenant);

        using (var response = await PutAsync(host, cookie, csrf, tenant, Always))
        {
            Assert.Equal(Always, (await OkAsync(response)).GetRawText());
        }

        Assert.Equal("always", await StoredPolicyAsync(host, tenant));
        Assert.Equal(
            $"1 admin {owner} tenant {tenant}",
            await host.ScalarAsync<string>(
                $"SELECT count(*) || ' ' || min(actor_kind) || ' ' || min(actor_id::text) || ' ' || min(target_kind) || ' ' || min(target_id::text) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Updated}'"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Lowered));
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_detail d JOIN audit_event e ON e.id = d.event_id WHERE e.tenant_id = '{tenant}' AND e.type_code LIKE 'tenancy.tenant.mfa_policy_%'"));
        Assert.Equal(0L, await GrantsAsync(host));

        // A reload shows the saved values.
        using var read = await host.SendAsync(HttpMethod.Get, MfaPath(tenant), cookie);
        Assert.Equal(Always, (await OkAsync(read)).GetRawText());
        Assert.All(authenticators, a => a.Dispose());
    }

    [Theory]
    [InlineData("never", """{"policy":"never","factors":{"totp":false,"securityKey":true},"emailRecovery":false}""")]
    [InlineData("never", """{"policy":"never","factors":{"totp":true,"securityKey":false},"emailRecovery":false}""")]
    [InlineData("always", """{"policy":"always","factors":{"totp":false,"securityKey":false},"emailRecovery":false}""")]
    public async Task A_Factor_only_change_writes_one_updated_event_and_needs_no_grant(string policy, string body)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, policy);
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        using (var response = await PutAsync(host, cookie, csrf, tenant, body))
        {
            Assert.Equal(body, (await OkAsync(response)).GetRawText());
        }

        using var read = await host.SendAsync(HttpMethod.Get, MfaPath(tenant), cookie);
        Assert.Equal(body, (await OkAsync(read)).GetRawText());
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Updated));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Lowered));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Theory]
    [InlineData("never", Never, Never)]
    [InlineData("always", Always, Always)]
    [InlineData("never", NeverLeftOut, Never)]
    [InlineData("always", AlwaysLeftOut, Always)]
    public async Task An_unchanged_save_is_200_with_no_write_or_event_and_discards_an_unused_grant(string policy, string body, string answer)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, policy);
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);
        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], tenant);
        var xmin = await host.ScalarAsync<string>($"SELECT xmin::text FROM tenant_settings WHERE tenant_id = '{tenant}'");

        using (var response = await PutAsync(host, cookie, csrf, tenant, body))
        {
            Assert.Equal(answer, (await OkAsync(response)).GetRawText());
        }

        Assert.Equal(xmin, await host.ScalarAsync<string>($"SELECT xmin::text FROM tenant_settings WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await GrantsAsync(host));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Theory]
    [InlineData(Never)]
    [InlineData(NeverLeftOut)]
    public async Task Lowering_without_a_grant_is_403_fresh_assertion_required_and_changes_nothing(string body)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "always");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        using var response = await PutAsync(host, cookie, csrf, tenant, body);

        await FreshAssertionTests.AssertProblemAsync(response, HttpStatusCode.Forbidden, "fresh_assertion_required");
        Assert.Equal("always", await StoredPolicyAsync(host, tenant));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM deployment_audit_event WHERE type_code = 'admin.access.denied'"));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Theory]
    [InlineData("""{"policy":"never","factors":{"totp":false,"securityKey":true},"emailRecovery":false}""")]
    [InlineData("""{"policy":"never","factors":{"totp":false,"securityKey":true}}""")]
    public async Task Lowering_after_a_Tenant_confirmation_writes_one_lowered_event_and_uses_the_grant_once(string body)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "always");
        var (cookie, csrf, owner, authenticators) = await OwnerOfAsync(host, tenant);
        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], tenant);

        // Lowered, whatever the Factors do with it.
        using (var response = await PutAsync(host, cookie, csrf, tenant, body))
        {
            Assert.Equal("""{"policy":"never","factors":{"totp":false,"securityKey":true},"emailRecovery":false}""", (await OkAsync(response)).GetRawText());
        }

        Assert.Equal("never", await StoredPolicyAsync(host, tenant));
        Assert.Equal(
            $"1 admin {owner} tenant {tenant}",
            await host.ScalarAsync<string>(
                $"SELECT count(*) || ' ' || min(actor_kind) || ' ' || min(actor_id::text) || ' ' || min(target_kind) || ' ' || min(target_id::text) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Lowered}'"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Updated));
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_detail d JOIN audit_event e ON e.id = d.event_id WHERE e.tenant_id = '{tenant}' AND e.type_code = '{Lowered}'"));
        Assert.Equal(0L, await GrantsAsync(host));

        // Raised again, then a second lowering needs a new grant.
        using (var raised = await PutAsync(host, cookie, csrf, tenant, Always))
        {
            await OkAsync(raised);
        }

        using var again = await PutAsync(host, cookie, csrf, tenant, Never);
        await FreshAssertionTests.AssertProblemAsync(again, HttpStatusCode.Forbidden, "fresh_assertion_required");
        Assert.Equal("always", await StoredPolicyAsync(host, tenant));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Lowered));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Updated));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task A_grant_for_another_Tenant_never_lowers_this_one()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host, "dev");
        var b = await InsertAsync(host, "dev");
        await SetStoredAsync(host, a, "always");
        await SetStoredAsync(host, b, "always");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, a, b);
        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], b);

        using var response = await PutAsync(host, cookie, csrf, a, Never);

        await FreshAssertionTests.AssertProblemAsync(response, HttpStatusCode.Forbidden, "fresh_assertion_required");
        Assert.Equal("always", await StoredPolicyAsync(host, a));
        Assert.Equal("always", await StoredPolicyAsync(host, b));
        Assert.Equal(1L, await GrantsAsync(host));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM audit_event WHERE type_code LIKE 'tenancy.tenant.mfa_policy_%'"));
        Assert.All(authenticators, x => x.Dispose());
    }

    [Theory]
    [InlineData("editor")]
    [InlineData("viewer")]
    public async Task An_Editor_or_Viewer_reads_but_a_save_is_403_access_denied_and_nothing_is_written(string role)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, role);

        using (var read = await host.SendAsync(HttpMethod.Get, MfaPath(tenant), cookie))
        {
            Assert.Equal(Never, (await OkAsync(read)).GetRawText());
        }

        using var response = await PutAsync(host, cookie, csrf, tenant, Always);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("access_denied", await CodeAsync(response));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM tenant_settings WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM deployment_audit_event WHERE type_code = 'admin.access.denied' AND actor_id = '{admin}' AND target_id = '{tenant}'"));
    }

    [Fact]
    public async Task An_Owner_of_another_Tenant_only_is_refused_and_this_Tenant_is_unchanged()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host, "dev");
        var b = await InsertAsync(host, "dev");
        var (cookie, csrf, _) = await RoleSessionAsync(host, b, "owner");

        using (var response = await PutAsync(host, cookie, csrf, a, Always))
        {
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        using (var read = await host.SendAsync(HttpMethod.Get, MfaPath(a), cookie))
        {
            Assert.Equal(HttpStatusCode.Forbidden, read.StatusCode);
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM tenant_settings WHERE tenant_id = '{a}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM audit_event WHERE type_code LIKE 'tenancy.tenant.mfa_policy_%'"));
    }

    [Theory]
    [InlineData("""{"policy":"adaptive","factors":{"totp":true,"securityKey":true}}""")]
    [InlineData("""{"policy":"Always","factors":{"totp":true,"securityKey":true}}""")]
    [InlineData("""{"policy":null,"factors":{"totp":true,"securityKey":true}}""")]
    [InlineData("""{"factors":{"totp":true,"securityKey":true}}""")]
    [InlineData("""{"policy":"always"}""")]
    [InlineData("""{"policy":"always","factors":{"totp":true}}""")]
    [InlineData("""{"policy":"always","factors":{"securityKey":true}}""")]
    [InlineData("""{"policy":"always","factors":{"totp":null,"securityKey":true}}""")]
    [InlineData("""{"policy":"always","factors":{"totp":"yes","securityKey":true}}""")]
    [InlineData("""{"policy":1,"factors":{"totp":true,"securityKey":true}}""")]
    [InlineData("""{"policy":"always","factors":true}""")]
    [InlineData("""{"policy":"always","factors":{"totp":true,"securityKey":true},"emailRecovery":"yes"}""")]
    [InlineData("""{"policy":"never","factors":{"totp":true,"securityKey":true},"emailRecovery":null}""")]
    [InlineData("""{"policy":"never","factors":{"totp":true,"securityKey":true},"emailRecovery":1}""")]
    [InlineData("""{"policy":"never","factors":{"totp":true,"securityKey":true},"emailRecovery":true,"recovery":true}""")]
    [InlineData("""{"policy":"always","factors":{"totp":true,"securityKey":true,"sms":true}}""")]
    [InlineData("""{"policy":"always","factors":null}""")]
    [InlineData("{}")]
    [InlineData("not json")]
    [MemberData(nameof(OverLongBody))]
    public async Task A_malformed_body_is_400_and_nothing_is_written(string body)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        using var response = await PutAsync(host, cookie, csrf, tenant, body);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("tenant_settings_invalid", await CodeAsync(response));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM tenant_settings WHERE tenant_id = '{tenant}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task A_creating_Tenant_is_409_and_nothing_is_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev", status: "creating");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        using var response = await PutAsync(host, cookie, csrf, tenant, Always);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("tenant_not_active", await CodeAsync(response));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM tenant_settings WHERE tenant_id = '{tenant}'"));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task A_deleting_Tenant_is_409_and_nothing_is_written()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "never");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);
        await PostgresFixture.ExecuteAsync(host.Superuser, $"SET session_replication_role = replica; UPDATE tenant SET status = 'deleting' WHERE id = '{tenant}'; SET session_replication_role = DEFAULT");

        using var response = await PutAsync(host, cookie, csrf, tenant, Always);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("tenant_not_active", await CodeAsync(response));
        Assert.Equal("never", await StoredPolicyAsync(host, tenant));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task A_change_at_one_Tenant_leaves_anothers_settings_and_events_unchanged()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host, "dev");
        var b = await InsertAsync(host, "dev");
        await SetStoredAsync(host, b, "never");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, a, b);
        var before = await host.ScalarAsync<string>($"SELECT row_to_json(s)::text FROM tenant_settings s WHERE tenant_id = '{b}'");

        using (var response = await PutAsync(host, cookie, csrf, a, """{"policy":"always","factors":{"totp":false,"securityKey":true},"emailRecovery":true}"""))
        {
            await OkAsync(response);
        }

        Assert.Equal("always", await StoredPolicyAsync(host, a));
        Assert.Equal(before, await host.ScalarAsync<string>($"SELECT row_to_json(s)::text FROM tenant_settings s WHERE tenant_id = '{b}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{b}'"));
        Assert.Equal(1L, await TenantEventsAsync(host, a, Updated));
        Assert.All(authenticators, x => x.Dispose());
    }

    /// <summary>
    /// Management decides again (AD-5): no machine principal holds <c>tenant.mfa_policy.manage</c>, not even the path
    /// Tenant's own, nor an Admin with no grant; nothing is written and no gate is called. A machine still reads.
    /// </summary>
    [Fact]
    public async Task Management_refuses_every_machine_principal_and_an_Admin_without_the_role()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var a = Guid.CreateVersion7();
        var b = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(postgres.SuperuserConnection(database), TestTenants.InsertSql(a, b));
        var settings = ManagementContract.CreateTenantSettings(AuditContract.CreateAppender());

        await using var source = NpgsqlDataSource.Create(postgres.RoleConnection(TableRegistry.Admin, database));
        await using var scope = await TenantScope.BeginAsync(source, a, Cancellation);
        var context = scope.CreateCommandContext();
        var admin = new Gatekeep.Modules.Admins.Contracts.AdminPrincipal(Guid.CreateVersion7(), DeploymentOwner: true);
        var gateCalls = 0;

        foreach (var principal in new Gatekeep.Modules.Admins.Contracts.Principal[] { TestOnlyMachinePrincipal.For(a), TestOnlyMachinePrincipal.For(b), admin })
        {
            var result = await settings.SaveMfaAsync(
                context,
                principal,
                null,
                a,
                new TenantMfaSaveInput("always", true, true, true),
                _ =>
                {
                    gateCalls++;
                    return Task.FromResult(true);
                },
                Cancellation);
            Assert.Equal(ConnectionStatus.Forbidden, result.Status);
        }

        var read = await settings.GetMfaAsync(context, TestOnlyMachinePrincipal.For(a), null, a, Cancellation);
        Assert.Equal(ConnectionStatus.Done, read.Status);
        Assert.Equal(new ManagedMfaSettings("never", true, true, false), read.Settings);
        await scope.CommitAsync(Cancellation);

        Assert.Equal(0, gateCalls);
        Assert.Equal(0L, await PostgresFixture.ScalarAsync<long>(postgres.SuperuserConnection(database), $"SELECT count(*) FROM tenant_settings WHERE tenant_id = '{a}'"));
        Assert.Equal(0L, await PostgresFixture.ScalarAsync<long>(postgres.SuperuserConnection(database), "SELECT count(*) FROM audit_event"));
    }

    [Fact]
    public async Task Email_recovery_round_trips_and_is_false_by_default()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "never", emailRecovery: true);
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        using (var read = await host.SendAsync(HttpMethod.Get, MfaPath(tenant), cookie))
        {
            Assert.Equal(NeverWithRecovery, (await OkAsync(read)).GetRawText());
        }

        // Turned off: no lowering, so no grant.
        using (var response = await PutAsync(host, cookie, csrf, tenant, Never))
        {
            Assert.Equal(Never, (await OkAsync(response)).GetRawText());
        }

        using (var read = await host.SendAsync(HttpMethod.Get, MfaPath(tenant), cookie))
        {
            Assert.Equal(Never, (await OkAsync(read)).GetRawText());
        }

        Assert.False(await StoredRecoveryAsync(host, tenant));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Updated));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Lowered));

        // A new Tenant's column default.
        var fresh = await InsertAsync(host, "dev");
        await PostgresFixture.ExecuteAsync(host.Superuser, $"INSERT INTO tenant_settings (tenant_id) VALUES ('{fresh}')");
        Assert.False(await StoredRecoveryAsync(host, fresh));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Theory]
    [InlineData("""{"policy":"never","factors":{"totp":false,"securityKey":true}}""", """{"policy":"never","factors":{"totp":false,"securityKey":true},"emailRecovery":true}""")]
    [InlineData("""{"policy":"never","factors":{"totp":true,"securityKey":true}}""", NeverWithRecovery)]
    public async Task Email_recovery_left_out_keeps_the_stored_value(string body, string answer)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "never", emailRecovery: true);
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        using (var response = await PutAsync(host, cookie, csrf, tenant, body))
        {
            Assert.Equal(answer, (await OkAsync(response)).GetRawText());
        }

        Assert.True(await StoredRecoveryAsync(host, tenant));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Lowered));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task Allowing_email_recovery_under_Never_without_a_grant_is_403_and_changes_nothing()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "never");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        using var response = await PutAsync(host, cookie, csrf, tenant, NeverWithRecovery);

        await FreshAssertionTests.AssertProblemAsync(response, HttpStatusCode.Forbidden, "fresh_assertion_required");
        Assert.False(await StoredRecoveryAsync(host, tenant));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task Allowing_email_recovery_under_Never_after_a_Tenant_confirmation_writes_one_lowered_event()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        var (cookie, csrf, owner, authenticators) = await OwnerOfAsync(host, tenant);
        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], tenant);

        using (var response = await PutAsync(host, cookie, csrf, tenant, NeverWithRecovery))
        {
            Assert.Equal(NeverWithRecovery, (await OkAsync(response)).GetRawText());
        }

        Assert.True(await StoredRecoveryAsync(host, tenant));
        Assert.Equal(
            $"1 admin {owner} tenant {tenant}",
            await host.ScalarAsync<string>(
                $"SELECT count(*) || ' ' || min(actor_kind) || ' ' || min(actor_id::text) || ' ' || min(target_kind) || ' ' || min(target_id::text) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Lowered}'"));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Updated));
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_detail d JOIN audit_event e ON e.id = d.event_id WHERE e.tenant_id = '{tenant}' AND e.type_code = '{Lowered}'"));
        Assert.Equal(0L, await GrantsAsync(host));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task Under_Always_email_recovery_is_stored_but_never_effective_and_moving_to_Never_with_it_is_a_lowering()
    {
        Assert.False(new TenantMfaSettings(MfaPolicy.Always, true, true, EmailRecoveryAllowed: true).EmailRecoveryEffective);
        Assert.True(new TenantMfaSettings(MfaPolicy.Never, true, true, EmailRecoveryAllowed: true).EmailRecoveryEffective);

        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "always");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);

        // Saved under Always: no grant needed, and no lowering.
        using (var response = await PutAsync(host, cookie, csrf, tenant, AlwaysWithRecovery))
        {
            Assert.Equal(AlwaysWithRecovery, (await OkAsync(response)).GetRawText());
        }

        Assert.True(await StoredRecoveryAsync(host, tenant));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Updated));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Lowered));

        // Always to Never with it stored, the field left out: a lowering, refused without a grant.
        using (var refused = await PutAsync(host, cookie, csrf, tenant, NeverLeftOut))
        {
            await FreshAssertionTests.AssertProblemAsync(refused, HttpStatusCode.Forbidden, "fresh_assertion_required");
        }

        Assert.Equal("always", await StoredPolicyAsync(host, tenant));

        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], tenant);
        using (var lowered = await PutAsync(host, cookie, csrf, tenant, NeverLeftOut))
        {
            Assert.Equal(NeverWithRecovery, (await OkAsync(lowered)).GetRawText());
        }

        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Lowered));
        Assert.Equal(0L, await GrantsAsync(host));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Theory]
    [InlineData("editor")]
    [InlineData("viewer")]
    public async Task An_Editor_or_Viewer_cant_allow_email_recovery(string role)
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "never");
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, role);

        using var response = await PutAsync(host, cookie, csrf, tenant, NeverWithRecovery);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("access_denied", await CodeAsync(response));
        Assert.False(await StoredRecoveryAsync(host, tenant));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
    }

    [Fact]
    public async Task Another_Tenants_Owner_can_neither_read_nor_allow_email_recovery_here()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host, "dev");
        var b = await InsertAsync(host, "dev");
        await SetStoredAsync(host, a, "never");
        await SetStoredAsync(host, b, "never", emailRecovery: true);
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, b);
        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], b);
        var before = await host.ScalarAsync<string>($"SELECT row_to_json(s)::text FROM tenant_settings s WHERE tenant_id = '{a}'");

        using (var read = await host.SendAsync(HttpMethod.Get, MfaPath(a), cookie))
        {
            Assert.Equal(HttpStatusCode.Forbidden, read.StatusCode);
            Assert.Equal("access_denied", await CodeAsync(read));
        }

        // With B's fresh grant in hand, allowing it at A is still refused.
        using (var response = await PutAsync(host, cookie, csrf, a, NeverWithRecovery))
        {
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        // B's own Owner sees B's value, never A's.
        using (var own = await host.SendAsync(HttpMethod.Get, MfaPath(b), cookie))
        {
            Assert.Equal(NeverWithRecovery, (await OkAsync(own)).GetRawText());
        }

        Assert.Equal(before, await host.ScalarAsync<string>($"SELECT row_to_json(s)::text FROM tenant_settings s WHERE tenant_id = '{a}'"));
        Assert.False(await StoredRecoveryAsync(host, a));
        Assert.Equal(1L, await GrantsAsync(host));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM audit_event WHERE type_code LIKE 'tenancy.tenant.mfa_policy_%'"));
        Assert.All(authenticators, x => x.Dispose());
    }

    [Fact]
    public async Task Raising_to_Always_with_email_recovery_on_writes_one_updated_event_and_uses_up_an_unused_grant()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "never", emailRecovery: true);
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);
        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], tenant);

        using (var response = await PutAsync(host, cookie, csrf, tenant, AlwaysWithRecovery))
        {
            Assert.Equal(AlwaysWithRecovery, (await OkAsync(response)).GetRawText());
        }

        Assert.Equal("always", await StoredPolicyAsync(host, tenant));
        Assert.True(await StoredRecoveryAsync(host, tenant));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Updated));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Lowered));
        Assert.Equal(0L, await GrantsAsync(host));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task Turning_email_recovery_off_uses_up_an_unused_grant()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "never", emailRecovery: true);
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);
        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], tenant);

        using (var response = await PutAsync(host, cookie, csrf, tenant, Never))
        {
            Assert.Equal(Never, (await OkAsync(response)).GetRawText());
        }

        Assert.False(await StoredRecoveryAsync(host, tenant));
        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Updated));
        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Lowered));
        Assert.Equal(0L, await GrantsAsync(host));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task A_used_grant_never_allows_email_recovery()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host, "dev");
        await SetStoredAsync(host, tenant, "never");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, tenant);
        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], tenant);

        // An unchanged save uses the grant up.
        using (var unchanged = await PutAsync(host, cookie, csrf, tenant, Never))
        {
            await OkAsync(unchanged);
        }

        Assert.Equal(0L, await GrantsAsync(host));

        using var response = await PutAsync(host, cookie, csrf, tenant, NeverWithRecovery);

        await FreshAssertionTests.AssertProblemAsync(response, HttpStatusCode.Forbidden, "fresh_assertion_required");
        Assert.False(await StoredRecoveryAsync(host, tenant));
        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}'"));
        Assert.All(authenticators, a => a.Dispose());
    }

    [Fact]
    public async Task A_grant_for_another_Tenant_never_allows_email_recovery_here()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host, "dev");
        var b = await InsertAsync(host, "dev");
        await SetStoredAsync(host, a, "never");
        await SetStoredAsync(host, b, "never");
        var (cookie, csrf, _, authenticators) = await OwnerOfAsync(host, a, b);
        await ConfirmMfaAsync(host, cookie, csrf, authenticators[0], b);

        using var response = await PutAsync(host, cookie, csrf, a, NeverWithRecovery);

        await FreshAssertionTests.AssertProblemAsync(response, HttpStatusCode.Forbidden, "fresh_assertion_required");
        Assert.False(await StoredRecoveryAsync(host, a));
        Assert.False(await StoredRecoveryAsync(host, b));
        Assert.Equal(1L, await GrantsAsync(host));
        Assert.Equal(0L, await host.ScalarAsync<long>("SELECT count(*) FROM audit_event WHERE type_code LIKE 'tenancy.tenant.mfa_policy_%'"));
        Assert.All(authenticators, x => x.Dispose());
    }

    /// <summary>Confirms <c>tenant.mfa_policy.manage</c> in the Tenant: the Tenant begin, the sheet and the Deployment complete, which must pass.</summary>
    private static async Task ConfirmMfaAsync(AdminHost host, string cookie, string csrf, SoftwareAuthenticator authenticator, Guid tenant)
    {
        var (begin, options) = await BeginAsync(host, cookie, csrf, tenant, $$"""{"action":"{{Action}}","target":null}""");
        using (begin)
        {
            Assert.Equal(HttpStatusCode.OK, begin.StatusCode);
        }

        using var complete = await host.CompleteAssertionAsync(cookie, csrf, authenticator.Assert(options, AdminHost.Origin));
        Assert.Equal(HttpStatusCode.NoContent, complete.StatusCode);
    }

    /// <summary>Stores <paramref name="policy"/> with both Factors allowed, and email recovery as given, as the superuser.</summary>
    private static Task SetStoredAsync(AdminHost host, Guid tenant, string policy, bool emailRecovery = false) =>
        PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO tenant_settings (tenant_id, mfa_policy, email_recovery_allowed) VALUES ('{tenant}', '{policy}', {(emailRecovery ? "true" : "false")}) "
            + "ON CONFLICT (tenant_id) DO UPDATE SET mfa_policy = EXCLUDED.mfa_policy, email_recovery_allowed = EXCLUDED.email_recovery_allowed");

    private static Task<bool> StoredRecoveryAsync(AdminHost host, Guid tenant) =>
        host.ScalarAsync<bool>($"SELECT email_recovery_allowed FROM tenant_settings WHERE tenant_id = '{tenant}'");

    private static Task<string> StoredPolicyAsync(AdminHost host, Guid tenant) =>
        host.ScalarAsync<string>($"SELECT mfa_policy FROM tenant_settings WHERE tenant_id = '{tenant}'");

    private static string MfaPath(Guid tenant) => $"/api/v1/tenants/{Id(tenant)}/settings/mfa";

    private static Task<HttpResponseMessage> PutAsync(AdminHost host, string cookie, string csrf, Guid tenant, string body) =>
        SetBodyAsync(host, cookie, csrf, MfaPath(tenant), body, Id(tenant));

    private static async Task<JsonElement> OkAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return json.RootElement.Clone();
    }
}
