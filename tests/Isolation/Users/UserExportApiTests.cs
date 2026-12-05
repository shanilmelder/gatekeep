using System.Globalization;
using System.Net;
using System.Text.Json;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Tests.Isolation.Admins;
using Xunit;
using static Gatekeep.Tests.Isolation.Tenancy.TenantRequests;

namespace Gatekeep.Tests.Isolation.Users;

/// <summary>
/// Story 5.8 (FR-49, NFR-14) on the real Host.Admin and PostgreSQL: <c>POST …/users/{userId}/export</c>, Tenant Owners only.
/// The event <c>identity.user.exported</c> is committed first, naming the Admin and the User with no detail; then the
/// document, format <c>gatekeep.user-export.v1</c>, is streamed from current state as a no-store JSON download. It holds the
/// User's profile, credential metadata, Roles and Permissions, every Session row with its Token Families and every Log event
/// naming the User, and none of its stored secrets. One test or more per row of the story's API I/O matrix; the registry row
/// is <see cref="UserExportRegistryTests"/>'.
/// </summary>
public sealed class UserExportApiTests(PostgresFixture postgres)
{
    private const string Exported = "identity.user.exported";
    private const string Seeded = "test.user.seeded";
    private const string PasswordHash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$exportactivehashexporta";
    private const string HistoryHash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$exporthistoryhashexport";
    private const string ReferenceId = "ZXhwb3J0cmVmZXJlbmNlaWRleHBvcnRyZWZlcmVuY2U";
    private const string Payload = "eyJhbGciOiJub25lIn0.exportpayloadexportpayload.";
    private const string TermsUrl = "https://terms.example.com/v3";
    private const string Ip = "203.0.113.77";
    private const string UserAgent = "ExportAgent/1.0";
    // Story 6.1: the seeded Passkey's stored bytes, none of which the export may hold.
    private const string PasskeyCredentialId = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";
    private const string PasskeyPublicKey = "a5010203262001215820deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    private const string PasskeyAaguid = "7a1e5c0d-0b4f-4c8e-9a51-6e2f1d3c4b5a";
    private const string Timestamp = @"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$";

    private static readonly string[] Members = ["credentials", "exportedAt", "format", "log", "permissions", "roles", "sessions", "tenant", "user"];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>
    /// "Export": an Owner exports a User holding a password, 2 Sessions (1 ended) with a Token Family, 1 Role and Log events
    /// with detail. 200, no-store, a named attachment; the document holds all of it and, first in its Log, the new event, which
    /// names the Admin and the User with no detail.
    /// </summary>
    [Fact]
    public async Task An_Owner_exports_everything_held_about_the_User_after_logging_it()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, "owner");
        var seeded = await SeedFullUserAsync(host, tenant);

        using var response = await ExportAsync(host, cookie, csrf, tenant, Public(seeded.User));
        var (root, _) = await DocumentAsync(response, seeded.User);

        Assert.Equal("gatekeep.user-export.v1", root.GetProperty("format").GetString());
        Assert.Matches(Timestamp, root.GetProperty("exportedAt").GetString()!);
        Assert.Equal(Id(tenant), root.GetProperty("tenant").GetProperty("id").GetString());

        var user = root.GetProperty("user");
        Assert.Equal(Public(seeded.User), user.GetProperty("id").GetString());
        Assert.Equal("full@x.test", user.GetProperty("email").GetString());
        Assert.True(user.GetProperty("emailVerified").GetBoolean());
        Assert.Matches(Timestamp, user.GetProperty("emailVerifiedAt").GetString()!);
        Assert.Equal("active", user.GetProperty("status").GetString());
        Assert.Matches(Timestamp, user.GetProperty("createdAt").GetString()!);
        Assert.Matches(Timestamp, user.GetProperty("createdByAdminAt").GetString()!);
        Assert.Equal(JsonValueKind.Null, user.GetProperty("blockedAt").ValueKind);
        Assert.Equal(TermsUrl, user.GetProperty("termsAccepted").GetProperty("url").GetString());
        Assert.Matches(Timestamp, user.GetProperty("termsAccepted").GetProperty("at").GetString()!);

        var credentials = root.GetProperty("credentials");
        Assert.Equal("database", credentials.GetProperty("password").GetProperty("connection").GetString());
        Assert.Matches(Timestamp, credentials.GetProperty("password").GetProperty("createdAt").GetString()!);
        Assert.Matches(Timestamp, credentials.GetProperty("password").GetProperty("updatedAt").GetString()!);
        Assert.Equal(1L, credentials.GetProperty("passwordHistoryCount").GetInt64());
        var passkey = Assert.Single(credentials.GetProperty("passkeys").EnumerateArray());
        Assert.Equal("passkey", passkey.GetProperty("kind").GetString());
        Assert.Matches(Timestamp, passkey.GetProperty("createdAt").GetString()!);
        Assert.Equal(JsonValueKind.Null, passkey.GetProperty("lastUsedAt").ValueKind);
        Assert.True(passkey.GetProperty("backedUp").GetBoolean());
        Assert.Equal(["backedUp", "createdAt", "kind", "lastUsedAt"], passkey.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));

        var role = Assert.Single(root.GetProperty("roles").EnumerateArray());
        Assert.Equal(PublicId.Format(PublicIdType.Role, seeded.Role), role.GetProperty("id").GetString());
        Assert.Equal("Support", role.GetProperty("name").GetString());
        var permission = Assert.Single(root.GetProperty("permissions").EnumerateArray());
        Assert.Equal("orders:read", permission.GetProperty("value").GetString());
        Assert.Equal("Orders", permission.GetProperty("api").GetProperty("name").GetString());

        // Both Sessions, the live one (newer) first, each by its ses_ ID.
        var sessions = root.GetProperty("sessions").EnumerateArray().ToList();
        Assert.Equal([Session(seeded.LiveSession), Session(seeded.EndedSession)], sessions.Select(s => s.GetProperty("id").GetString()));
        var live = sessions[0];
        Assert.Equal(["pwd"], live.GetProperty("methods").EnumerateArray().Select(m => m.GetString()));
        Assert.Equal("database", live.GetProperty("connection").GetString());
        Assert.Equal(JsonValueKind.Null, live.GetProperty("endedAt").ValueKind);
        Assert.Equal(JsonValueKind.Null, live.GetProperty("endReason").ValueKind);
        foreach (var member in new[] { "startedAt", "authenticatedAt", "idleExpiresAt", "absoluteExpiresAt" })
        {
            Assert.Matches(Timestamp, live.GetProperty(member).GetString()!);
        }

        var family = Assert.Single(live.GetProperty("authorizations").EnumerateArray());
        Assert.Equal(PublicId.Format(PublicIdType.Application, seeded.Application), family.GetProperty("application").GetProperty("id").GetString());
        Assert.Equal("Test Application", family.GetProperty("application").GetProperty("name").GetString());
        Assert.Equal(["openid", "profile"], family.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()));
        Assert.Equal("valid", family.GetProperty("status").GetString());
        Assert.Matches(Timestamp, family.GetProperty("createdAt").GetString()!);

        var ended = sessions[1];
        Assert.Matches(Timestamp, ended.GetProperty("endedAt").GetString()!);
        Assert.Equal("logout", ended.GetProperty("endReason").GetString());
        Assert.Equal(JsonValueKind.Null, ended.GetProperty("connection").ValueKind);
        Assert.Empty(ended.GetProperty("authorizations").EnumerateArray());

        // The Log, newest first: this export's own event, then the seeded one with its detail.
        var log = root.GetProperty("log").EnumerateArray().ToList();
        Assert.Equal([Exported, Seeded], log.Select(e => e.GetProperty("type").GetString()));
        var exported = log[0];
        Assert.StartsWith("evt_", exported.GetProperty("id").GetString(), StringComparison.Ordinal);
        Assert.Matches(Timestamp, exported.GetProperty("occurredAt").GetString()!);
        Assert.Equal("admin", exported.GetProperty("actor").GetProperty("kind").GetString());
        Assert.Equal(PublicId.Format(PublicIdType.Admin, admin), exported.GetProperty("actor").GetProperty("id").GetString());
        Assert.Equal("user", exported.GetProperty("target").GetProperty("kind").GetString());
        Assert.Equal(Public(seeded.User), exported.GetProperty("target").GetProperty("id").GetString());
        Assert.Equal(JsonValueKind.Null, exported.GetProperty("detail").ValueKind);
        var signedIn = log[1];
        Assert.Equal(Public(seeded.User), signedIn.GetProperty("actor").GetProperty("id").GetString());
        Assert.Equal(Ip, signedIn.GetProperty("detail").GetProperty("ipAddress").GetString());
        Assert.Equal(UserAgent, signedIn.GetProperty("detail").GetProperty("userAgent").GetString());
        Assert.Equal("full@x.test", signedIn.GetProperty("detail").GetProperty("email").GetString());

        // The event was committed: one, by the Admin, on the User, with no detail row.
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{tenant}' AND type_code = '{Exported}' AND actor_kind = 'admin' "
            + $"AND actor_id = '{admin}' AND target_kind = 'user' AND target_id = '{seeded.User}'"));
        Assert.Equal(0L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_detail d JOIN audit_event e ON e.tenant_id = d.tenant_id AND e.id = d.event_id WHERE e.type_code = '{Exported}'"));
    }

    /// <summary>"No secrets": no hash, Session identifier hash, token reference, payload or link hash appears anywhere in the body.</summary>
    [Fact]
    public async Task The_document_holds_none_of_the_Users_stored_secrets()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, "owner");
        var seeded = await SeedFullUserAsync(host, tenant);

        using var response = await ExportAsync(host, cookie, csrf, tenant, Public(seeded.User));
        var (_, body) = await DocumentAsync(response, seeded.User);

        var hidden = new List<string>
        {
            PasswordHash,
            HistoryHash,
            ReferenceId,
            Payload,
            seeded.User.ToString("D"),
            seeded.User.ToString("N"),
            admin.ToString("D"),
            seeded.LiveSession.ToString("D"),
            seeded.EndedSession.ToString("D"),
            seeded.Family.ToString("D"),
            PasskeyAaguid,
            PasskeyCredentialId,
            PasskeyPublicKey,
        };
        foreach (var bytes in new[] { Convert.FromHexString(PasskeyCredentialId), Convert.FromHexString(PasskeyPublicKey) })
        {
            hidden.Add(Convert.ToBase64String(bytes));
            hidden.Add(Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_'));
        }
        foreach (var hash in new[] { seeded.LiveIdHash, seeded.EndedIdHash, seeded.LinkHash })
        {
            hidden.Add(Convert.ToHexString(hash));
            hidden.Add(Convert.ToBase64String(hash));
            hidden.Add(Convert.ToBase64String(hash).TrimEnd('=').Replace('+', '-').Replace('/', '_'));
        }

        foreach (var value in hidden)
        {
            Assert.False(body.Contains(value, StringComparison.OrdinalIgnoreCase), $"The export holds {value}.");
        }

        Assert.DoesNotContain("argon2", body, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>"Editor": tenant.users.manage isn't enough. 403 access_denied, audited, and no export event.</summary>
    [Fact]
    public async Task An_Editor_is_403_and_nothing_is_exported_or_logged_as_exported()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, editor) = await RoleSessionAsync(host, tenant, "editor");
        var user = await InsertUserAsync(host, tenant, "editor.target@x.test");

        using (var response = await ExportAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Equal("access_denied", await CodeAsync(response));
            Assert.Null(response.Content.Headers.ContentDisposition);
        }

        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Exported));
        Assert.Equal(1L, await host.ScalarAsync<long>(
            $"SELECT count(*) FROM deployment_audit_event WHERE type_code = 'admin.access.denied' AND actor_id = '{editor}' AND target_id = '{tenant}'"));
    }

    /// <summary>"Viewer": 403 access_denied, and no export event.</summary>
    [Fact]
    public async Task A_Viewer_is_403()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "viewer");
        var user = await InsertUserAsync(host, tenant, "viewer.target@x.test");

        using (var response = await ExportAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Equal("access_denied", await CodeAsync(response));
        }

        Assert.Equal(0L, await TenantEventsAsync(host, tenant, Exported));
    }

    /// <summary>"Foreign / unknown / deleted / malformed": the same 404 not_found, and no event anywhere.</summary>
    [Fact]
    public async Task Another_Tenants_unknown_deleted_and_malformed_Users_are_the_same_404_with_no_event()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var a = await InsertAsync(host);
        var b = await InsertAsync(host);
        var userOfA = await InsertUserAsync(host, a, "theirs@x.test");
        var deleted = await InsertUserAsync(host, b, "gone@x.test");
        await PostgresFixture.ExecuteAsync(host.Superuser, $"UPDATE \"user\" SET deleted_at = now() WHERE id = '{deleted}'");
        var (cookie, csrf, _) = await RoleSessionAsync(host, b, "owner");

        foreach (var user in new[] { Public(userOfA), Public(deleted), Public(Guid.CreateVersion7()), "usr_x", "abc", PublicId.Format(PublicIdType.Session, Guid.CreateVersion7()) })
        {
            using var response = await ExportAsync(host, cookie, csrf, b, user);
            Assert.True(response.StatusCode == HttpStatusCode.NotFound, $"{user} answered {response.StatusCode}");
            Assert.Equal("not_found", await CodeAsync(response));
            Assert.Null(response.Content.Headers.ContentDisposition);
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code = '{Exported}'"));
    }

    /// <summary>"Minimal User": unverified, no password, Session, Role or Log but the export's own event.</summary>
    [Fact]
    public async Task A_minimal_User_exports_nulls_empty_lists_and_one_Log_event()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");
        var user = await InsertUserAsync(host, tenant, "minimal@x.test", verified: false);

        using var response = await ExportAsync(host, cookie, csrf, tenant, Public(user));
        var (root, _) = await DocumentAsync(response, user);

        var profile = root.GetProperty("user");
        Assert.Equal("unverified", profile.GetProperty("status").GetString());
        Assert.False(profile.GetProperty("emailVerified").GetBoolean());
        foreach (var member in new[] { "emailVerifiedAt", "createdByAdminAt", "blockedAt", "termsAccepted" })
        {
            Assert.Equal(JsonValueKind.Null, profile.GetProperty(member).ValueKind);
        }

        Assert.Equal(JsonValueKind.Null, root.GetProperty("credentials").GetProperty("password").ValueKind);
        Assert.Equal(0L, root.GetProperty("credentials").GetProperty("passwordHistoryCount").GetInt64());
        Assert.Empty(root.GetProperty("credentials").GetProperty("passkeys").EnumerateArray());
        Assert.Empty(root.GetProperty("roles").EnumerateArray());
        Assert.Empty(root.GetProperty("permissions").EnumerateArray());
        Assert.Empty(root.GetProperty("sessions").EnumerateArray());
        Assert.Equal(Exported, Assert.Single(root.GetProperty("log").EnumerateArray()).GetProperty("type").GetString());
    }

    /// <summary>"Many": 120 Sessions and 130 Log events, more than two pages of each, all present and newest first.</summary>
    [Fact]
    public async Task Every_Session_and_Log_event_is_exported_newest_first_across_pages()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");
        var user = await InsertUserAsync(host, tenant, "many@x.test");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, idle_expires_at, absolute_expires_at, created_at, ended_at, end_reason)
            SELECT '{tenant}', uuidv7(), '{user}', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), ARRAY['pwd'],
                   now() - g * interval '1 minute', now() + interval '1 day', now() + interval '7 days', now() - g * interval '1 minute',
                   CASE WHEN g % 2 = 0 THEN now() END, CASE WHEN g % 2 = 0 THEN 'logout' END
            FROM generate_series(1, 120) AS g;
            INSERT INTO audit_event (tenant_id, id, type_code, actor_kind, actor_id, target_kind, target_id)
            SELECT '{tenant}', uuidv7(), '{Seeded}', 'user', '{user}', CASE WHEN g % 2 = 0 THEN 'user' END, CASE WHEN g % 2 = 0 THEN '{user}'::uuid END
            FROM generate_series(1, 130) AS g;
            """);

        using var response = await ExportAsync(host, cookie, csrf, tenant, Public(user));
        var (root, _) = await DocumentAsync(response, user);

        var sessions = await host.ScalarAsync<string>(
            $"SELECT string_agg(id::text, ',' ORDER BY created_at DESC, id DESC) FROM user_session WHERE tenant_id = '{tenant}' AND user_id = '{user}'");
        Assert.Equal(
            sessions.Split(',').Select(id => Session(Guid.Parse(id))),
            root.GetProperty("sessions").EnumerateArray().Select(s => s.GetProperty("id").GetString()));

        var events = await host.ScalarAsync<string>(
            $"SELECT string_agg(id::text, ',' ORDER BY id DESC) FROM audit_event WHERE tenant_id = '{tenant}' "
            + $"AND ((actor_kind = 'user' AND actor_id = '{user}') OR (target_kind = 'user' AND target_id = '{user}'))");
        var log = root.GetProperty("log").EnumerateArray().ToList();
        Assert.Equal(131, log.Count);
        Assert.Equal(Exported, log[0].GetProperty("type").GetString());
        Assert.Equal(
            events.Split(',').Select(id => PublicId.Format(PublicIdType.AuditEvent, Guid.Parse(id))),
            log.Select(e => e.GetProperty("id").GetString()));
    }

    /// <summary>"Event fails": the audit append throws, so nothing is read or sent: 503 with no body, and no event.</summary>
    [Fact]
    public async Task A_failed_event_is_503_with_no_body_and_nothing_exported()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");
        var user = await InsertUserAsync(host, tenant, "unlogged@x.test");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            CREATE FUNCTION test_refuse_export() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              IF NEW.type_code = '{Exported}' THEN RAISE EXCEPTION 'export event refused'; END IF;
              RETURN NEW;
            END $$;
            CREATE TRIGGER test_refuse_export BEFORE INSERT ON audit_event FOR EACH ROW EXECUTE FUNCTION test_refuse_export();
            """);

        using (var response = await ExportAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
            Assert.Empty(await response.Content.ReadAsByteArrayAsync(Cancellation));
            Assert.Null(response.Content.Headers.ContentDisposition);
        }

        Assert.Equal(0L, await host.ScalarAsync<long>($"SELECT count(*) FROM audit_event WHERE type_code = '{Exported}'"));
    }

    /// <summary>
    /// Other Actors by public ID only: an event an Admin caused on the User, with a detail row, is exported with
    /// <c>detail: null</c>, while the event the User itself caused keeps its detail.
    /// </summary>
    [Fact]
    public async Task Another_Actors_event_on_the_User_is_exported_without_its_detail()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, admin) = await RoleSessionAsync(host, tenant, "owner");
        var seeded = await SeedFullUserAsync(host, tenant);
        var other = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            INSERT INTO audit_event (tenant_id, id, type_code, actor_kind, actor_id, target_kind, target_id)
            VALUES ('{tenant}', '{other}', 'test.admin.acted', 'admin', '{admin}', 'user', '{seeded.User}');
            INSERT INTO audit_detail (tenant_id, event_id, ip_address, user_agent, email)
            VALUES ('{tenant}', '{other}', '198.51.100.9'::inet, 'AdminAgent/9.9', 'admin@x.test');
            """);

        using var response = await ExportAsync(host, cookie, csrf, tenant, Public(seeded.User));
        var (root, body) = await DocumentAsync(response, seeded.User);

        var log = root.GetProperty("log").EnumerateArray().ToList();
        var byAdmin = Assert.Single(log, e => e.GetProperty("id").GetString() == PublicId.Format(PublicIdType.AuditEvent, other));
        Assert.Equal(PublicId.Format(PublicIdType.Admin, admin), byAdmin.GetProperty("actor").GetProperty("id").GetString());
        Assert.Equal(JsonValueKind.Null, byAdmin.GetProperty("detail").ValueKind);
        var byUser = Assert.Single(log, e => e.GetProperty("type").GetString() == Seeded);
        Assert.Equal(Ip, byUser.GetProperty("detail").GetProperty("ipAddress").GetString());
        foreach (var hidden in new[] { "198.51.100.9", "AdminAgent/9.9", "admin@x.test" })
        {
            Assert.DoesNotContain(hidden, body, StringComparison.Ordinal);
        }
    }

    /// <summary>A blocked User's status is blocked, whatever its verification, with when it was blocked.</summary>
    [Fact]
    public async Task A_blocked_User_exports_as_blocked_with_its_block_time()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");
        var user = await InsertUserAsync(host, tenant, "blocked@x.test");
        await PostgresFixture.ExecuteAsync(host.Superuser, $"UPDATE \"user\" SET blocked_at = now() WHERE id = '{user}'");

        using var response = await ExportAsync(host, cookie, csrf, tenant, Public(user));
        var (root, _) = await DocumentAsync(response, user);

        var profile = root.GetProperty("user");
        Assert.Equal("blocked", profile.GetProperty("status").GetString());
        Assert.True(profile.GetProperty("emailVerified").GetBoolean());
        Assert.Matches(Timestamp, profile.GetProperty("blockedAt").GetString()!);
    }

    /// <summary>
    /// A User deleted after the event commits and before the read: 404 not_found before any of the body, with no file name,
    /// and the event stays, since the request was made.
    /// </summary>
    [Fact]
    public async Task A_User_deleted_between_the_event_and_the_read_is_404_and_the_event_stays()
    {
        await using var host = await AdminHost.StartAsync(postgres);
        var tenant = await InsertAsync(host);
        var (cookie, csrf, _) = await RoleSessionAsync(host, tenant, "owner");
        var user = await InsertUserAsync(host, tenant, "vanishing@x.test");
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            CREATE FUNCTION test_delete_on_export() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
            BEGIN
              IF NEW.type_code = '{Exported}' THEN
                UPDATE "user" SET deleted_at = now() WHERE tenant_id = NEW.tenant_id AND id = NEW.target_id;
              END IF;
              RETURN NULL;
            END $$;
            CREATE TRIGGER test_delete_on_export AFTER INSERT ON audit_event FOR EACH ROW EXECUTE FUNCTION test_delete_on_export();
            """);

        using (var response = await ExportAsync(host, cookie, csrf, tenant, Public(user)))
        {
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal("not_found", await CodeAsync(response));
            Assert.Null(response.Content.Headers.ContentDisposition);
        }

        Assert.Equal(1L, await TenantEventsAsync(host, tenant, Exported));
        Assert.Equal(1L, await host.ScalarAsync<long>($"SELECT count(*) FROM \"user\" WHERE id = '{user}' AND deleted_at IS NOT NULL"));
    }

    /// <summary>The 200's headers, the file name and the body's members; the body as text too, for scans.</summary>
    private static async Task<(JsonElement Root, string Body)> DocumentAsync(HttpResponseMessage response, Guid user)
    {
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{response.StatusCode}: {body}");
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        var disposition = response.Content.Headers.ContentDisposition;
        Assert.NotNull(disposition);
        Assert.Equal("attachment", disposition.DispositionType);
        Assert.Matches(
            $@"^gatekeep-user-{Public(user)}-\d{{8}}T\d{{6}}Z\.json$",
            disposition.FileName!.Trim('"'));
        var stamp = disposition.FileName!.Trim('"')[^21..^5];
        var named = DateTimeOffset.ParseExact(stamp, "yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
        Assert.InRange(named, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(1));

        using var json = JsonDocument.Parse(body);
        var root = json.RootElement.Clone();
        Assert.Equal(Members, root.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        return (root, body);
    }

    private sealed record SeededUser(
        Guid User,
        Guid Application,
        Guid Role,
        Guid LiveSession,
        byte[] LiveIdHash,
        Guid EndedSession,
        byte[] EndedIdHash,
        Guid Family,
        byte[] LinkHash);

    /// <summary>
    /// A verified User an Admin created, with terms accepted, an active password and one earlier one, a backed-up Passkey, a pending link, a Role
    /// holding one Permission, a live Session with a Token Family and a refresh token, an older ended Session, and one Log
    /// event it caused, with detail.
    /// </summary>
    private static async Task<SeededUser> SeedFullUserAsync(AdminHost host, Guid tenant)
    {
        var seeded = new SeededUser(
            Guid.CreateVersion7(),
            Guid.CreateVersion7(),
            Guid.CreateVersion7(),
            Guid.CreateVersion7(),
            System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
            Guid.CreateVersion7(),
            System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
            Guid.CreateVersion7(),
            System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var credential = Guid.CreateVersion7();
        var api = Guid.CreateVersion7();
        var t = tenant;
        var u = seeded.User;
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"""
            {TestTenants.ApplicationSql(t, seeded.Application)};
            {TestTenants.DatabaseConnectionSql(t)};
            INSERT INTO "user" (tenant_id, id, email, email_verified_at, created_at, created_by_admin_at, terms_accepted_url, terms_accepted_at)
            VALUES ('{t}', '{u}', 'full@x.test', now(), now() - interval '1 day', now() - interval '1 day', '{TermsUrl}', now() - interval '1 day');
            INSERT INTO password_credential (tenant_id, id, user_id, connection_id, password_hash, status)
            SELECT '{t}', '{credential}', '{u}', id, '{PasswordHash}', 'active' FROM connection WHERE tenant_id = '{t}' AND kind = 'database';
            INSERT INTO password_history (tenant_id, id, user_id, password_hash) VALUES ('{t}', gen_random_uuid(), '{u}', '{HistoryHash}');
            INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up)
            VALUES ('{t}', gen_random_uuid(), '{u}', 'passkey', '\x{PasskeyCredentialId}', '\x{PasskeyPublicKey}', 0, '{PasskeyAaguid}', true, true);
            INSERT INTO one_time_token (tenant_id, id, user_id, credential_id, purpose, token_hash, expires_at)
            VALUES ('{t}', gen_random_uuid(), '{u}', '{credential}', 'password_reset', '\x{Convert.ToHexString(seeded.LinkHash)}', now() + interval '30 minutes');
            INSERT INTO api (tenant_id, id, name, identifier, rbac, created_at) VALUES ('{t}', '{api}', 'Orders', 'https://orders.example.com', true, now());
            INSERT INTO permission (tenant_id, api_id, value, description, created_at) VALUES ('{t}', '{api}', 'orders:read', 'Read orders', now());
            INSERT INTO role (tenant_id, id, name, description, created_at) VALUES ('{t}', '{seeded.Role}', 'Support', 'Front line', now());
            INSERT INTO role_permission (tenant_id, role_id, api_id, value) VALUES ('{t}', '{seeded.Role}', '{api}', 'orders:read');
            INSERT INTO user_role (tenant_id, user_id, role_id) VALUES ('{t}', '{u}', '{seeded.Role}');
            INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, connection_id, idle_expires_at, absolute_expires_at, created_at, ended_at, end_reason)
            VALUES ('{t}', '{seeded.EndedSession}', '{u}', '\x{Convert.ToHexString(seeded.EndedIdHash)}', ARRAY['pwd'], now() - interval '2 hours', NULL,
                    now() + interval '1 day', now() + interval '7 days', now() - interval '2 hours', now() - interval '1 hour', 'logout');
            INSERT INTO user_session (tenant_id, id, user_id, id_hash, amr, auth_time, connection_id, idle_expires_at, absolute_expires_at, created_at)
            SELECT '{t}', '{seeded.LiveSession}', '{u}', '\x{Convert.ToHexString(seeded.LiveIdHash)}', ARRAY['pwd'], now() - interval '10 minutes', id,
                   now() + interval '1 day', now() + interval '7 days', now() - interval '10 minutes'
            FROM connection WHERE tenant_id = '{t}' AND kind = 'database';
            INSERT INTO "authorization" (tenant_id, id, application_id, user_session_id, subject, status, type, scopes, creation_date, concurrency_token)
            VALUES ('{t}', '{seeded.Family}', '{seeded.Application}', '{seeded.LiveSession}', '{Public(u)}', 'valid', 'ad-hoc', ARRAY['openid', 'profile'],
                    now() - interval '10 minutes', gen_random_uuid());
            INSERT INTO token (tenant_id, id, application_id, authorization_id, subject, type, status, reference_id, payload, concurrency_token)
            VALUES ('{t}', gen_random_uuid(), '{seeded.Application}', '{seeded.Family}', '{Public(u)}', 'refresh_token', 'valid', '{ReferenceId}', '{Payload}', gen_random_uuid());
            WITH logged AS (
              INSERT INTO audit_event (tenant_id, id, type_code, actor_kind, actor_id, target_kind, target_id)
              VALUES ('{t}', uuidv7(), '{Seeded}', 'user', '{u}', 'user', '{u}') RETURNING tenant_id, id
            )
            INSERT INTO audit_detail (tenant_id, event_id, ip_address, user_agent, email)
            SELECT tenant_id, id, '{Ip}'::inet, '{UserAgent}', 'full@x.test' FROM logged;
            """);
        return seeded;
    }

    private static async Task<Guid> InsertUserAsync(AdminHost host, Guid tenant, string email, bool verified = true)
    {
        var id = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at, created_at) VALUES ('{tenant}', '{id}', '{email}', {(verified ? "now()" : "NULL")}, now())");
        return id;
    }

    private static Task<HttpResponseMessage> ExportAsync(AdminHost host, string cookie, string csrf, Guid tenant, string user) =>
        host.SendAsync(HttpMethod.Post, $"/api/v1/tenants/{Id(tenant)}/users/{user}/export", cookie, csrf, AdminHost.Origin, headers: [(Header, Id(tenant))]);

    private static string Public(Guid user) => PublicId.Format(PublicIdType.User, user);

    private static string Session(Guid session) => PublicId.Format(PublicIdType.Session, session);
}
