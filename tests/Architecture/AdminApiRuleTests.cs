using System.Collections;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using Xunit;

namespace Gatekeep.Tests.Architecture;

/// <summary>
/// Story 1.21: <c>admin</c> and <c>admin_session</c> in the AD-3 registry with exactly their grants
/// and no delete; the committed OpenAPI document naming the Session cookie, the CSRF header and the
/// problem responses on every Admin API operation; and the request checks covering every mapped
/// <c>/api/v1/deployment</c> endpoint. Tests reference no adapter or host, so the registry is read
/// by reflection and the host's source as text.
/// </summary>
public class AdminApiRuleTests
{
    private const string Document = "docs/api/openapi-v1.json";
    private const string Api = "src/Gatekeep.Host.Admin/AdminApi.cs";

    private static readonly string Root = EdgeList.FindRepositoryRoot(AppContext.BaseDirectory);

    private static readonly string[] StateChanging = ["post", "put", "patch", "delete"];

    [Theory]
    [InlineData("admin", new[] { "gk_admin INSERT", "gk_admin SELECT", "gk_cli SELECT" }, new[] { "gk_admin UPDATE setup_completed_at,webauthn_handle" })]
    [InlineData(
        "admin_session",
        new[] { "gk_admin INSERT", "gk_admin SELECT" },
        new[]
        {
            "gk_admin UPDATE end_reason,ended_at,idle_expires_at,kind,registration_challenge_expires_at,registration_challenge_sha256",
            // Story 12.3: gatekeep restore ends every live Admin Session.
            "gk_cli SELECT absolute_expires_at,admin_id,ended_at,idle_expires_at",
            "gk_cli UPDATE end_reason,ended_at",
        })]
    // Story 1.26: removal under the floor, and the BS flag at each assertion.
    [InlineData(
        "admin_credential",
        new[] { "gk_admin DELETE", "gk_admin INSERT", "gk_admin SELECT" },
        new[] { "gk_admin UPDATE backed_up,backup_eligible,last_used_at,sign_count" })]
    // Story 1.23: DELETE and no UPDATE: taking a challenge deletes it. Story 1.26's grants work the same way.
    [InlineData("admin_signin_challenge", new[] { "gk_admin DELETE", "gk_admin INSERT", "gk_admin SELECT" }, new string[0], true)]
    // Story 1.24: read-only to gk_admin. Story 1.27 adds INSERT, the creator's Owner role; Story 1.29 DELETE, every role
    // of a Tenant whose deletion starts; Story 8.4 UPDATE.
    [InlineData("tenant_role", new[] { "gk_admin DELETE", "gk_admin INSERT", "gk_admin SELECT" }, new string[0])]
    [InlineData("admin_fresh_assertion", new[] { "gk_admin DELETE", "gk_admin INSERT", "gk_admin SELECT" }, new string[0], true)]
    // Story 1.32 took back gk_cli's SELECT, granted for recover-admin, which reads no code.
    [InlineData(
        "admin_recovery_code",
        new[] { "gk_admin DELETE", "gk_admin INSERT", "gk_admin SELECT" },
        new[] { "gk_admin UPDATE confirmed_at,used_at" })]
    // Story 1.32: only gk_cli issues an enrolment; gk_admin reads it and marks it used. Nobody deletes.
    [InlineData(
        "admin_enrolment",
        new[] { "gk_admin SELECT", "gk_cli INSERT", "gk_cli SELECT" },
        new[] { "gk_admin UPDATE used_at" })]
    public void Registry_lists_the_Admins_tables_with_exactly_their_grants(string table, string[] grants, string[] columns, bool unlogged = false)
    {
        var entry = Entry(table);

        Assert.Equal("Control", Get(entry, "Class")!.ToString());
        Assert.Equal("Admins", Get(entry, "Owner"));
        Assert.Equal(unlogged, (bool)Get(entry, "Unlogged")!);

        var tableGrants = ((IEnumerable)Get(entry, "Grants")!)
            .Cast<object>()
            .SelectMany(g => ((IEnumerable<string>)Get(g, "Value")!).Select(p => $"{Get(g, "Key")} {p}"))
            .Order(StringComparer.Ordinal);
        Assert.Equal(grants, tableGrants);

        var columnGrants = ((IEnumerable?)Get(entry, "ColumnGrants") ?? Array.Empty<object>())
            .Cast<object>()
            .SelectMany(g => ((IEnumerable)Get(g, "Value")!).Cast<object>().Select(c =>
                $"{Get(g, "Key")} {Get(c, "Privilege")} {string.Join(",", ((IEnumerable<string>)Get(c, "Columns")!).Order(StringComparer.Ordinal))}"))
            .Order(StringComparer.Ordinal);
        Assert.Equal(columns, columnGrants);
    }

    /// <summary>
    /// Story 1.27: the Tenancy tables with exactly their grants. Only Host.Admin creates a Tenant and
    /// its host; only the creation Operation's completion, as gk_worker, sets its status and inserts
    /// its settings; nobody updates or deletes a host, and gk_hosted only reads.
    /// </summary>
    [Theory]
    [InlineData(
        "tenant",
        "Control",
        new[] { "gk_admin INSERT", "gk_admin SELECT", "gk_cli SELECT", "gk_hosted SELECT", "gk_worker SELECT" },
        new[] { "gk_admin UPDATE label,status", "gk_sealer SELECT id", "gk_worker UPDATE status" },
        new[] { "tenant_guard_insert", "tenant_guard_update" })]
    [InlineData(
        "tenant_host",
        "Control",
        new[] { "gk_admin INSERT", "gk_admin SELECT", "gk_hosted SELECT", "gk_worker SELECT" },
        new string[0],
        new[] { "tenant_host_guard", "tenant_host_guard_insert", "tenant_host_refuse_truncate" })]
    [InlineData(
        "tenant_settings",
        "Tenant",
        new[] { "gk_admin INSERT", "gk_admin SELECT", "gk_admin UPDATE", "gk_hosted SELECT", "gk_worker DELETE", "gk_worker INSERT", "gk_worker SELECT" },
        new string[0],
        new[] { "tenant_row_guard", "tenant_settings_guard_delete", "tenant_settings_guard_update" })]
    public void Registry_lists_the_Tenancy_tables_with_exactly_their_grants(
        string table,
        string tableClass,
        string[] grants,
        string[] columns,
        string[] triggers)
    {
        var entry = Entry(table);

        Assert.Equal(tableClass, Get(entry, "Class")!.ToString());
        Assert.Equal("Tenancy", Get(entry, "Owner"));
        Assert.False((bool)Get(entry, "Unlogged")!);
        Assert.Equal(grants, TableGrants(entry));
        Assert.Equal(columns, ColumnGrants(entry));
        Assert.Equal(triggers, ((IEnumerable<string>?)Get(entry, "Triggers") ?? []).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Nobody_may_update_or_delete_a_tenant_host()
    {
        var entry = Entry("tenant_host");

        Assert.DoesNotContain(TableGrants(entry), g => g.EndsWith(" UPDATE", StringComparison.Ordinal) || g.EndsWith(" DELETE", StringComparison.Ordinal));
        Assert.Empty(ColumnGrants(entry));
        Assert.True(UpdatesOrDeletes(["gk_admin INSERT", "gk_worker UPDATE"]), "The check misses an UPDATE grant.");
        Assert.True(UpdatesOrDeletes(["gk_admin DELETE"]), "The check misses a DELETE grant.");
        Assert.False(UpdatesOrDeletes(TableGrants(entry)));
    }

    private static bool UpdatesOrDeletes(IEnumerable<string> grants) =>
        grants.Any(g => g.EndsWith(" UPDATE", StringComparison.Ordinal) || g.EndsWith(" DELETE", StringComparison.Ordinal));

    /// <summary>
    /// Story 3.5: an Application's deletion, as gk_admin, sets only <c>deleted_at</c> and revokes by status alone,
    /// reading only the references the revocation's WHERE names; its purge, as gk_worker, reads only the references
    /// its deletes name. Never a secret, hash, subject, payload or token reference.
    /// </summary>
    [Theory]
    [InlineData(
        "application",
        new[]
        {
            "gk_admin UPDATE access_token_lifetime,deleted_at,grant_types,id_token_lifetime,post_logout_redirect_uris,redirect_uris,refresh_token_absolute_lifetime,refresh_token_inactivity_lifetime,web_origins",
            "gk_worker SELECT deleted_at,id,kind,tenant_id",
        })]
    [InlineData("client_secret", new[] { "gk_admin UPDATE expires_at,revoked_at", "gk_worker SELECT application_id,tenant_id" })]
    [InlineData(
        "authorization",
        new[]
        {
            // Story 5.4: and the Session a family belongs to, which the revocation path's Session and User scopes name.
            // Story 5.8: and its scopes and creation time, which a User's data export lists, never its subject or properties.
            "gk_admin SELECT application_id,creation_date,id,scopes,status,tenant_id,user_session_id",
            "gk_admin UPDATE concurrency_token,status",
            // Story 12.3: gatekeep restore revokes every family of a Tenant by the one revocation path.
            "gk_cli SELECT status,tenant_id",
            "gk_cli UPDATE concurrency_token,status",
            "gk_hosted UPDATE concurrency_token,status",
            // Story 5.5: and a family's subject, by which a deleted User's purge finds its families.
            "gk_worker SELECT application_id,id,subject,tenant_id,user_session_id",
        })]
    [InlineData(
        "token",
        new[]
        {
            "gk_admin SELECT application_id,authorization_id,status,tenant_id",
            "gk_admin UPDATE concurrency_token,status",
            // Story 12.3: gatekeep restore revokes every token of a Tenant by the one revocation path.
            "gk_cli SELECT status,tenant_id",
            "gk_cli UPDATE concurrency_token,status",
            "gk_hosted UPDATE concurrency_token,payload,redemption_date,reference_id,status",
            "gk_worker SELECT application_id,authorization_id,expiration_date,subject,tenant_id",
        })]
    [InlineData("signin_transaction", new[] { "gk_worker SELECT application_id,authenticated_session_id,enrolling_user_id,expires_at,identifier,signup_user_id,tenant_id" })]
    public void Registry_holds_an_Application_deletion_and_its_purge_to_their_columns(string table, string[] columns)
    {
        Assert.Equal(columns, ColumnGrants(Entry(table)));
    }

    /// <summary>
    /// Story 3.6: an API's identifier is never updatable. gk_admin updates only its offline access, RBAC and lifetimes,
    /// and adds and removes Permissions without editing one; gk_worker reads only what finds the built-in Management API.
    /// Story 3.7: gk_admin sets and removes grants, never updating one; gk_hosted reads only what resolving a token's API
    /// needs, never an API's name or a Permission's description; gk_worker reads only what its purges' WHEREs name.
    /// Story 5.7: gk_hosted reads an API's RBAC setting too, and of Roles only user_role and role_permission's keys, never a
    /// Role's name or description, and writes none of them.
    /// </summary>
    [Theory]
    [InlineData(
        "api",
        new[] { "gk_admin INSERT", "gk_admin SELECT", "gk_worker DELETE", "gk_worker INSERT" },
        new[]
        {
            "gk_admin UPDATE access_token_lifetime,id_token_lifetime,offline_access,rbac,refresh_token_absolute_lifetime,refresh_token_inactivity_lifetime",
            "gk_hosted SELECT access_token_lifetime,built_in,id,id_token_lifetime,identifier,offline_access,rbac,refresh_token_absolute_lifetime,refresh_token_inactivity_lifetime,tenant_id",
            "gk_worker SELECT built_in,id,tenant_id",
        })]
    [InlineData(
        "permission",
        new[] { "gk_admin DELETE", "gk_admin INSERT", "gk_admin SELECT", "gk_worker DELETE", "gk_worker INSERT" },
        new[] { "gk_hosted SELECT api_id,tenant_id,value", "gk_worker SELECT api_id,tenant_id,value" })]
    [InlineData(
        "api_grant",
        new[] { "gk_admin DELETE", "gk_admin INSERT", "gk_admin SELECT", "gk_hosted SELECT", "gk_worker DELETE" },
        new[] { "gk_worker SELECT application_id,tenant_id" })]
    // Story 5.6: gk_admin creates, renames and deletes Roles and adds and removes their Permissions, never updating one;
    // gk_worker only purges, reading tenant_id. Story 5.7: gk_hosted reads role_permission's keys and user_role, never role;
    // gk_admin assigns and removes Roles, never updating an assignment; gk_worker purges them by Tenant or User.
    [InlineData(
        "role",
        new[] { "gk_admin DELETE", "gk_admin INSERT", "gk_admin SELECT", "gk_worker DELETE" },
        new[] { "gk_admin UPDATE description,name", "gk_worker SELECT tenant_id" })]
    [InlineData(
        "role_permission",
        new[] { "gk_admin DELETE", "gk_admin INSERT", "gk_admin SELECT", "gk_worker DELETE" },
        new[] { "gk_hosted SELECT api_id,role_id,tenant_id,value", "gk_worker SELECT tenant_id" })]
    [InlineData(
        "user_role",
        new[] { "gk_admin DELETE", "gk_admin INSERT", "gk_admin SELECT", "gk_worker DELETE" },
        new[] { "gk_hosted SELECT role_id,tenant_id,user_id", "gk_worker SELECT tenant_id,user_id" })]
    public void Registry_holds_APIs_and_Permissions_to_their_grants(string table, string[] grants, string[] columns)
    {
        var entry = Entry(table);

        Assert.Equal("Tenant", Get(entry, "Class")!.ToString());
        Assert.Equal("Directory", Get(entry, "Owner"));
        Assert.Equal(grants, TableGrants(entry));
        Assert.Equal(columns, ColumnGrants(entry));
        Assert.DoesNotContain(ColumnGrants(entry), g => g.Contains("UPDATE", StringComparison.Ordinal) && g.Contains("identifier", StringComparison.Ordinal));
        Assert.DoesNotContain(TableGrants(entry), g => g.EndsWith(" UPDATE", StringComparison.Ordinal));
    }

    private static IEnumerable<string> TableGrants(object entry) =>
        ((IEnumerable)Get(entry, "Grants")!)
            .Cast<object>()
            .SelectMany(g => ((IEnumerable<string>)Get(g, "Value")!).Select(p => $"{Get(g, "Key")} {p}"))
            .Order(StringComparer.Ordinal)
            .ToList();

    private static IEnumerable<string> ColumnGrants(object entry) =>
        ((IEnumerable?)Get(entry, "ColumnGrants") ?? Array.Empty<object>())
            .Cast<object>()
            .SelectMany(g => ((IEnumerable)Get(g, "Value")!).Cast<object>().Select(c =>
                $"{Get(g, "Key")} {Get(c, "Privilege")} {string.Join(",", ((IEnumerable<string>)Get(c, "Columns")!).Order(StringComparer.Ordinal))}"))
            .Order(StringComparer.Ordinal)
            .ToList();

    [Fact]
    public void Document_names_the_session_cookie_and_the_CSRF_header()
    {
        using var document = Load();
        var schemes = document.RootElement.GetProperty("components").GetProperty("securitySchemes");

        var session = schemes.GetProperty("adminSession");
        Assert.Equal("apiKey", session.GetProperty("type").GetString());
        Assert.Equal("cookie", session.GetProperty("in").GetString());
        Assert.Equal("__Host-gk-admin", session.GetProperty("name").GetString());

        var csrf = schemes.GetProperty("csrf");
        Assert.Equal("apiKey", csrf.GetProperty("type").GetString());
        Assert.Equal("header", csrf.GetProperty("in").GetString());
        Assert.Equal("X-Gatekeep-CSRF", csrf.GetProperty("name").GetString());

        Assert.Equal(
            ["code", "traceId", "errors", "retryAfterSeconds", "detail"],
            document.RootElement.GetProperty("components").GetProperty("schemas").GetProperty("ApiProblem")
                .GetProperty("properties").EnumerateObject().Select(p => p.Name));
    }

    [Fact]
    public void Every_operation_states_its_auth_and_only_the_claim_and_sign_in_have_none()
    {
        using var document = Load();
        var operations = Operations(document).ToList();

        foreach (var sessionless in Sessionless)
        {
            Assert.Contains(operations, o => o.Path == sessionless && o.Method == "post");
        }

        // The Tenant surface (Story 1.24) is covered too: it always needs a Session.
        Assert.Contains(operations, o => o.Path == TenantCapabilities && o.Method == "get");

        foreach (var (path, method, operation) in operations)
        {
            var schemes = operation.GetProperty("security").EnumerateArray()
                .SelectMany(r => r.EnumerateObject().Select(s => s.Name))
                .Order(StringComparer.Ordinal)
                .ToList();

            if (Sessionless.Contains(path))
            {
                Assert.Empty(schemes);
                continue;
            }

            Assert.Equal(
                StateChanging.Contains(method) ? ["adminSession", "csrf"] : ["adminSession"],
                schemes);
            Assert.True(operation.GetProperty("responses").TryGetProperty("401", out _), $"{method} {path} has no 401.");
        }
    }

    [Fact]
    public void Problem_responses_use_the_problem_schema()
    {
        using var document = Load();

        var refusals = Operations(document)
            .SelectMany(o => o.Operation.GetProperty("responses").EnumerateObject())
            .Where(r => r.Value.TryGetProperty("content", out _))
            .Where(r => r.Name.StartsWith('4'))
            .ToList();

        // 403 carries a problem on capability operations, access_denied (Story 1.24), and on
        // fresh-assertion ones, fresh_assertion_required; 404 is a sub-resource the Tenant has none of,
        // not_found (Story 3.1), and from Story 9.3 a key ID that names no published Signing Key; 409 is the credential floor and maximum (Story 1.26), and from Story 3.3 a client
        // secret that isn't applicable or over its limit, and from Story 9.2 a Signing Key rotation whose next key
        // is too young (signing_key_not_ready, with retryAfterSeconds).
        Assert.Equal(["400", "403", "404", "409", "429"], refusals.Select(r => r.Name).Distinct().Order(StringComparer.Ordinal));
        foreach (var refusal in refusals)
        {
            Assert.Equal(
                "#/components/schemas/ApiProblem",
                refusal.Value.GetProperty("content").GetProperty("application/problem+json").GetProperty("schema").GetProperty("$ref").GetString());
        }
    }

    [Fact]
    public void Every_deployment_endpoint_is_behind_the_request_checks()
    {
        var source = File.ReadAllText(Path.Combine(Root, Api));
        var maps = Regex.Matches(source, @"\.Map(?:Get|Post|Put|Patch|Delete)\(\s*""(?<route>[^""]+)""(?<rest>.*?);", RegexOptions.Singleline);

        Assert.NotEmpty(maps);
        foreach (Match map in maps)
        {
            var route = map.Groups["route"].Value;
            var rest = map.Groups["rest"].Value;

            // One access declaration each (Story 1.24): a capability, self-service, or sessionless.
            var declarations = new[] { "new RequiresCapability(", "SelfService.Instance", "BootstrapClaimEndpoint.Instance", "SignInEndpoint.Instance" }
                .Sum(d => Regex.Matches(rest, Regex.Escape(d)).Count);
            Assert.True(declarations == 1, $"{route} declares {declarations} access kinds, not one.");

            if (route.StartsWith("/api/v1/tenants/{tenantId}/", StringComparison.Ordinal))
            {
                // The Tenant surface: a Tenant capability only, never self-service or sessionless.
                Assert.Contains("TenantApiEndpoint.Instance", rest);
                Assert.DoesNotContain("DeploymentApiEndpoint.Instance", rest);
                Assert.Matches(@"new RequiresCapability\(AdminCapabilities\.Tenant[A-Za-z]+\)", rest);
                continue;
            }

            Assert.StartsWith("/api/v1/deployment/", route);
            Assert.Contains("DeploymentApiEndpoint.Instance", rest);
            Assert.DoesNotContain("TenantApiEndpoint.Instance", rest);
            Assert.DoesNotMatch(@"new RequiresCapability\(AdminCapabilities\.Tenant", rest);
        }

        // Self-service is the reviewed list: every Admin needs these, the Owner or not (Story 1.24).
        // Any other Deployment route declares a Deployment capability, which only the Owner holds.
        Assert.Equal(
            [
                "/api/v1/deployment/assertions",
                "/api/v1/deployment/assertions/complete",
                "/api/v1/deployment/capabilities",
                "/api/v1/deployment/credentials",
                "/api/v1/deployment/credentials/recovery-code",
                "/api/v1/deployment/credentials/recovery-code/confirm",
                "/api/v1/deployment/credentials/registration",
                "/api/v1/deployment/credentials/registration/complete",
                "/api/v1/deployment/credentials/{credentialId}",
                "/api/v1/deployment/my-tenants",
                "/api/v1/deployment/session",
                "/api/v1/deployment/session",
            ],
            maps.Where(m => m.Groups["rest"].Value.Contains("SelfService.Instance")).Select(m => m.Groups["route"].Value).Order(StringComparer.Ordinal));

        // No setup-allowed route declares a capability: a restricted Session holds none.
        Assert.DoesNotContain(
            maps,
            m => m.Groups["rest"].Value.Contains("SetupAllowed.Instance") && m.Groups["rest"].Value.Contains("new RequiresCapability("));

        // Setup-allowed is the reviewed short list: GET of the Session endpoint, and credential
        // registration's begin and complete (Story 1.22), and the Recovery Code's issue and confirm (Story
        // 1.26). From Story 1.26 sign-out (DELETE) is setup-allowed and recovery-allowed too: any Session can end itself.
        Assert.Equal(
            [
                "/api/v1/deployment/credentials/recovery-code",
                "/api/v1/deployment/credentials/recovery-code/confirm",
                "/api/v1/deployment/credentials/registration",
                "/api/v1/deployment/credentials/registration/complete",
                "/api/v1/deployment/session",
                "/api/v1/deployment/session",
            ],
            maps.Where(m => m.Groups["rest"].Value.Contains("SetupAllowed.Instance")).Select(m => m.Groups["route"].Value).Order(StringComparer.Ordinal));

        // Recovery-allowed is shorter still (Story 1.26): a Recovery Code leads only to the Session
        // read, sign-out and credential registration, and every one is setup-allowed too.
        var recovery = maps.Where(m => m.Groups["rest"].Value.Contains("RecoveryAllowed.Instance")).ToList();
        Assert.Equal(
            ["/api/v1/deployment/credentials/registration", "/api/v1/deployment/credentials/registration/complete", "/api/v1/deployment/session", "/api/v1/deployment/session"],
            recovery.Select(m => m.Groups["route"].Value).Order(StringComparer.Ordinal));
        Assert.All(recovery, m => Assert.Contains("SetupAllowed.Instance", m.Groups["rest"].Value));

        // Sessionless is the reviewed short list too: the claim (Story 1.21) and sign-in's begin and
        // complete (Story 1.23). None of them is setup-allowed: no Session reaches them.
        Assert.Equal(
            Sessionless.Order(StringComparer.Ordinal),
            maps.Where(m => m.Groups["rest"].Value.Contains("BootstrapClaimEndpoint.Instance") || m.Groups["rest"].Value.Contains("SignInEndpoint.Instance"))
                .Select(m => m.Groups["route"].Value)
                .Order(StringComparer.Ordinal));
        Assert.DoesNotContain(
            maps,
            m => m.Groups["rest"].Value.Contains("SignInEndpoint.Instance") && m.Groups["rest"].Value.Contains("SetupAllowed.Instance"));
    }

    /// <summary>
    /// Story 1.32 (AD-31): an enrolment is issued only by <c>gatekeep recover-admin</c>, which sends
    /// its Security Alert and off-server record first. No host, job or other source, in the Admins
    /// module or not, but the three that define it names the issuer's factory, its interface or its class, so no route or job
    /// can issue one.
    /// </summary>
    [Fact]
    public void Only_the_Cli_references_the_enrolment_issuer()
    {
        var references = new[] { "src", "tests/Isolation" }
            .SelectMany(d => SourceFiles(Path.Combine(Root, d)))
            .Select(f => (Path: Path.GetRelativePath(Root, f).Replace('\\', '/'), Text: File.ReadAllText(f)))
            .Where(f => !IssuerDefinitions.Contains(f.Path))
            .Where(f => IssuerReference.IsMatch(f.Text))
            .Select(f => f.Path)
            .ToList();

        Assert.Equal(["src/Gatekeep.Cli/RecoverAdminCommand.cs"], references.Where(p => p.StartsWith("src/", StringComparison.Ordinal)));
        Assert.All(references, p => Assert.True(
            p.StartsWith("src/Gatekeep.Cli/", StringComparison.Ordinal) || p.StartsWith("tests/", StringComparison.Ordinal),
            $"{p} references the enrolment issuer."));
        Assert.Contains("CreateEnrolmentIssuer", File.ReadAllText(Path.Combine(Root, "src/Gatekeep.Cli/RecoverAdminCommand.cs")));

        // The edge list agrees: no host or module reaches the Cli; only the isolation tests do.
        Assert.Equal(["Tests.Isolation"], EdgeList.Load(Root).Where(e => e.To == "Cli").Select(e => e.From));
    }

    [Theory]
    [InlineData("var issuer = AdminsContract.CreateEnrolmentIssuer(appender);", true)]
    [InlineData("IAdminEnrolmentIssuer issuer", true)]
    [InlineData("new EnrolmentIssuer(appender)", true)]
    [InlineData("services.Enrolments.RedeemAsync(context, value, null, ct)", false)]
    [InlineData("AdminsContract.CreateEnrolments(appender)", false)]
    public void Issuer_reference_detection(string source, bool expected)
    {
        Assert.Equal(expected, IssuerReference.IsMatch(source));
    }

    /// <summary>The files that define the issuer, its interface and its factory: every other file is scanned, the rest of the Admins module included.</summary>
    private static readonly string[] IssuerDefinitions =
    [
        "src/Modules/Admins/Contracts/AdminsContract.cs",
        "src/Modules/Admins/Contracts/IAdminEnrolments.cs",
        "src/Modules/Admins/Core/AdminEnrolments.cs",
    ];

    private static readonly Regex IssuerReference = new(@"\b(?:CreateEnrolmentIssuer|IAdminEnrolmentIssuer|EnrolmentIssuer)\b", RegexOptions.Compiled);

    private static readonly string[] SkippedDirectories = ["bin", "obj", "node_modules"];

    private static IEnumerable<string> SourceFiles(string directory) =>
        Directory.EnumerateFiles(directory, "*.cs")
            .Concat(Directory.EnumerateDirectories(directory)
                .Where(d => !SkippedDirectories.Contains(Path.GetFileName(d)))
                .SelectMany(SourceFiles));

    /// <summary>The operations with no Session: they need the exact Admin Origin only.</summary>
    private static readonly string[] Sessionless =
    [
        "/api/v1/deployment/bootstrap",
        "/api/v1/deployment/signin",
        "/api/v1/deployment/signin/complete",
        "/api/v1/deployment/signin/enrolment",
        "/api/v1/deployment/signin/recovery-code",
    ];

    private const string TenantCapabilities = "/api/v1/tenants/{tenantId}/capabilities";

    private static JsonDocument Load() => JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, Document)));

    private static IEnumerable<(string Path, string Method, JsonElement Operation)> Operations(JsonDocument document) =>
        document.RootElement.GetProperty("paths").EnumerateObject()
            .SelectMany(p => p.Value.EnumerateObject().Select(o => (p.Name, o.Name, o.Value)));

    private static object Entry(string table)
    {
        var output = Path.GetRelativePath(
            Path.Combine(Root, "tests/Architecture"),
            AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        var assembly = Assembly.LoadFrom(Path.Combine(Root, "src/Adapters/Postgres", output, "Gatekeep.Adapters.Postgres.dll"));
        var registry = assembly.GetType("Gatekeep.Adapters.Postgres.Schema.TableRegistry", throwOnError: true)!;
        var tables = (IEnumerable)registry.GetField("Tables")!.GetValue(null)!;

        return Assert.Single(tables.Cast<object>(), t => (string)Get(t, "Name")! == table);
    }

    private static object? Get(object target, string name) => target.GetType().GetProperty(name)!.GetValue(target);
}
