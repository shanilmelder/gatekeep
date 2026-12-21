using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Gatekeep.Adapters.AlertChannel;
using Gatekeep.Adapters.Logging;
using Gatekeep.Adapters.OpenBao;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Cli;
using Gatekeep.Kernel.Alerts;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Email;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Tests.Isolation.Audit;
using Gatekeep.Tests.Isolation.Hosting;
using Gatekeep.Tests.Isolation.Jobs;
using Gatekeep.Tests.Isolation.OffServer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using Xunit;

namespace Gatekeep.Tests.Isolation.Canary;

/// <summary>The production surfaces every credential-equivalent value could enter by.</summary>
internal enum SurfaceKind
{
    JobType,
    OperationType,
    CliCommand,
    HostStartup,
    Route,
}

internal sealed record CanarySurface(SurfaceKind Kind, string Name)
{
    public override string ToString() => $"{Kind} {Name}";
}

/// <summary>
/// A reviewed reason a surface handles no credential-equivalent value, so it needs no canary
/// flow. A reason for a surface that no longer exists fails a test, so the list can't go stale.
/// </summary>
internal sealed record NoCredentialReason(CanarySurface Surface, string Reason, string Reviewer, DateOnly Date);

/// <summary>What one run of a flow planted, and everything it left to scan.</summary>
internal sealed class FlowRun
{
    private readonly List<Canary> _canaries = [];
    private readonly List<CanarySource> _outputs = [];

    public IReadOnlyList<Canary> Canaries => _canaries;

    public IReadOnlyList<CanarySource> Outputs => _outputs;

    /// <summary>The database the run wrote to, scanned table by table. Null when it reached none.</summary>
    public string? Database { get; set; }

    /// <summary>A fresh canary of <paramref name="kind"/>: 16 characters at least, and no known default.</summary>
    public Canary Plant(string kind) => Plant(kind, $"cnry-{kind}-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}");

    /// <summary>A value the run passes that it didn't make, such as the test database's role password.</summary>
    public Canary Plant(string kind, string value)
    {
        var canary = new Canary(kind, value, value);
        _canaries.Add(canary);
        return canary;
    }

    public void Capture(string source, string text) => _outputs.Add(new CanarySource(source, text));

    public void Capture(string command, CliResult result)
    {
        Capture($"{command} stdout", result.StandardOutput);
        Capture($"{command} stderr", result.StandardError);
    }
}

/// <summary>What a flow can use: the database cluster, the Object Lock bucket, OpenBao, a scratch folder, and the test's cancellation.</summary>
internal sealed class CanaryFlowContext(PostgresFixture postgres, string directory, OffServer.ObjectLockFixture bucket, Gatekeep.Tests.Isolation.Custody.OpenBaoFixture? bao = null) : IDisposable
{
    private readonly List<IDisposable> _owned = [];

    public PostgresFixture Postgres => postgres;

    /// <summary>The Object Lock bucket (Story 1.30), whose objects a flow scans with their metadata.</summary>
    public OffServer.ObjectLockFixture Bucket => bucket;

    /// <summary>The real OpenBao, for a flow that signs through Transit (Story 2.5).</summary>
    public Gatekeep.Tests.Isolation.Custody.OpenBaoFixture Bao => bao ?? throw new InvalidOperationException("This run has no OpenBao.");

    public static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public string File(string contents)
    {
        var path = Path.Combine(directory, Guid.NewGuid().ToString("N"));
        System.IO.File.WriteAllText(path, contents);
        return path;
    }

    /// <summary>A fresh, empty, owner-only folder under the scratch folder.</summary>
    public string NewDirectory()
    {
        var path = Path.Combine(directory, Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(path);
        if (!OperatingSystem.IsWindows())
        {
            System.IO.File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        return path;
    }

    public FakeOpenBaoSocket Socket(int status = 200)
    {
        var socket = new FakeOpenBaoSocket(status);
        _owned.Add(socket);
        return socket;
    }

    public void Dispose()
    {
        foreach (var owned in _owned)
        {
            owned.Dispose();
        }
    }
}

/// <summary>
/// Runs one flow, normally when <paramref name="failing"/> is false, otherwise forced down its own
/// failure path: a refused database, a Transit error, an exhausted job, a refused insert. Trace
/// logging is on in both. The flow plants its canaries in <paramref name="run"/> and captures its
/// output there, and asserts it really took the path it names.
/// </summary>
internal delegate Task FlowBody(CanaryFlowContext context, FlowRun run, bool failing);

/// <summary>One code-owned canary flow, and the production surfaces it covers.</summary>
internal sealed record CanaryFlow(string Name, IReadOnlyList<CanarySurface> Surfaces, FlowBody RunAsync)
{
    public override string ToString() => Name;
}

/// <summary>
/// The canary flow registry (NFR-3, AR-33, T-42). Every production surface has a flow here, or a
/// reviewed reason in <see cref="NoCredentialSurfaces"/>: <c>CanarySurfaceTests</c> fails on any
/// other. Each flow plants its canaries through the real path and <c>CanaryFlowTests</c> scans every
/// table, log, stream and response it left, normal and failing, at Trace.
/// </summary>
internal static class CanaryFlows
{
    private const string HealthEndpoint = "/healthz";

    /// <summary>The <c>migrate</c>, <c>audit verify</c>, <c>init</c> and <c>rotate-transit-keys</c> commands, from the Cli's <c>args switch</c>.</summary>
    private const string CliProgram = "src/Gatekeep.Cli/Program.cs";

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    private static readonly Guid TenantA = Guid.Parse("01900000-0000-7000-8000-0000000007a8");

    /// <summary>The Cli has no logger, but it gets the hosts' Trace switch too, so nothing it might read is missed.</summary>
    private static readonly Dictionary<string, string> DebugEnvironment = new()
    {
        ["Logging__LogLevel__Default"] = "Trace",
    };

    private static readonly string[] DebugArguments =
        ["--Logging:LogLevel:Default=Trace", "--Logging:LogLevel:Microsoft=Trace", "--Logging:LogLevel:Microsoft.AspNetCore=Trace"];

    private static readonly Regex CliPattern = new(
        @"\A\s*\[\s*""(?<first>[A-Za-z0-9_][A-Za-z0-9_-]*)""(?:\s*,\s*""(?<second>[A-Za-z0-9_][A-Za-z0-9_-]*)"")?",
        RegexOptions.Compiled);

    /// <summary>A route registered with a literal pattern: <c>MapGet("/x", …)</c> and its kin.</summary>
    private static readonly Regex MappedRoute = new(
        @"\bMap(?:Get|Post|Put|Patch|Delete|Methods)?\s*\(\s*@?""(?<route>[^""]*)""",
        RegexOptions.Compiled);

    /// <summary>The health endpoint matches its path itself, as no route is mapped for it.</summary>
    private const string HealthSource = "src/Adapters/Hosting/HealthEndpoint.cs";

    private static readonly Regex HealthPath = new(@"\bconst\s+string\s+Path\s*=\s*""(?<route>/[^""]*)""", RegexOptions.Compiled);

    public static readonly IReadOnlyList<CanaryFlow> All =
    [
        new("cli.migrate", [new(SurfaceKind.CliCommand, "migrate")], MigrateAsync),
        new("cli.audit-verify", [new(SurfaceKind.CliCommand, "audit verify")], AuditVerifyAsync),
        new("cli.init", [new(SurfaceKind.CliCommand, "init")], InitAsync),
        new("cli.rotate-transit-keys", [new(SurfaceKind.CliCommand, "rotate-transit-keys")], RotateTransitKeysAsync),
        new("alerts.channel", [new(SurfaceKind.CliCommand, "alerts test")], AlertsChannelAsync),
        new("records.objectlock", [new(SurfaceKind.CliCommand, "records test")], RecordsObjectLockAsync),
        new("openbao.audit.ship", [new(SurfaceKind.CliCommand, "audit-ship")], AuditShipAsync),
        new("backup.ship", [new(SurfaceKind.CliCommand, "backup-ship")], BackupShipAsync),
        new("restore.fetch", [new(SurfaceKind.CliCommand, "restore fetch")], RestoreFetchAsync),
        new("restore.complete", [new(SurfaceKind.CliCommand, "restore")], RestoreCompleteAsync),
        new("host.hosted", [new(SurfaceKind.HostStartup, "Hosted"), new(SurfaceKind.Route, HealthEndpoint)], HostAsync("Hosted")),
        new("host.admin", [new(SurfaceKind.HostStartup, "Admin"), new(SurfaceKind.Route, HealthEndpoint)], HostAsync("Admin")),
        new("host.worker", [new(SurfaceKind.HostStartup, "Worker"), new(SurfaceKind.Route, HealthEndpoint)], HostAsync("Worker")),
        new(
            "admin.bootstrap",
            [
                new(SurfaceKind.Route, "/api/v1/deployment/bootstrap"),
                new(SurfaceKind.Route, "/api/v1/deployment/session"),
                new(SurfaceKind.Route, "/api/v1/deployment/capabilities"),
            ],
            BootstrapClaimAsync),
        new(
            "admin.credentials",
            [
                new(SurfaceKind.Route, "/api/v1/deployment/credentials/registration"),
                new(SurfaceKind.Route, "/api/v1/deployment/credentials/registration/complete"),
            ],
            CredentialRegistrationAsync),
        new(
            "admin.signin",
            [
                new(SurfaceKind.Route, "/api/v1/deployment/signin"),
                new(SurfaceKind.Route, "/api/v1/deployment/signin/complete"),
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/capabilities"),
            ],
            SignInAsync),
        new(
            "admin.fresh-assertions",
            [
                new(SurfaceKind.Route, "/api/v1/deployment/assertions"),
                new(SurfaceKind.Route, "/api/v1/deployment/assertions/complete"),
                new(SurfaceKind.Route, "/api/v1/deployment/credentials"),
                new(SurfaceKind.Route, "/api/v1/deployment/credentials/{credentialId}"),
            ],
            FreshAssertionAsync),
        new(
            "admin.recovery-code",
            [
                new(SurfaceKind.Route, "/api/v1/deployment/credentials/recovery-code"),
                new(SurfaceKind.Route, "/api/v1/deployment/credentials/recovery-code/confirm"),
                new(SurfaceKind.Route, "/api/v1/deployment/signin/recovery-code"),
            ],
            RecoveryCodeAsync),
        new(
            "admin.enrolment",
            [
                new(SurfaceKind.CliCommand, "recover-admin"),
                new(SurfaceKind.Route, "/api/v1/deployment/signin/enrolment"),
            ],
            EnrolmentAsync),
        new(
            "admin.tenants",
            [
                new(SurfaceKind.Route, "/api/v1/deployment/tenants"),
                new(SurfaceKind.Route, "/api/v1/deployment/operations/{operationId}/retry"),
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/operations/{operationId}"),
            ],
            TenantsAsync),
        new(
            "admin.tenant-label",
            [
                new(SurfaceKind.Route, "/api/v1/deployment/my-tenants"),
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/label"),
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/assertions"),
            ],
            TenantLabelAsync),
        new(
            "admin.tenant-deletion",
            [
                new(SurfaceKind.Route, "/api/v1/deployment/tenants/{targetTenantId}/deletion"),
                new(SurfaceKind.Route, "/api/v1/deployment/tenants/{targetTenantId}/deletion/retry"),
            ],
            TenantDeletionAsync),
        new(
            "admin.tenant-logs",
            [
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/logs"),
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/logs/{eventId}"),
            ],
            TenantLogsAsync),
        new(
            "admin.tenant-users",
            [
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users"),
                // The detail, and since Story 5.5 Delete user, of a throwaway User.
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users/{userId}"),
                // Story 5.3: Send verification. Create user shares the list's route.
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users/{userId}/verification"),
                // Story 5.4: Block, Unblock and the Session revokes.
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users/{userId}/block"),
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users/{userId}/unblock"),
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users/{userId}/sessions/{sessionId}"),
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users/{userId}/sessions"),
            ],
            TenantUsersAsync),
        new(
            "admin.deployment-logs",
            [
                new(SurfaceKind.Route, "/api/v1/deployment/logs"),
                new(SurfaceKind.Route, "/api/v1/deployment/logs/{eventId}"),
            ],
            DeploymentLogsAsync),

        new(
            "admin.application-secrets",
            [
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/applications/{applicationId}/secrets"),
                new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/applications/{applicationId}/secrets/{secretId}/revoke"),
            ],
            ApplicationSecretsAsync),

        // The runner's credential path with a test type: enqueue, decrypt, run, retry and dead, as every one takes it.
        new("jobs.credential", [], CredentialJobAsync),

        // Story 4.5: the first production type carrying a credential, a link token, plus the provider's secret.
        new("notifications.email", [new(SurfaceKind.JobType, "notifications.email.send")], EmailSendAsync),
        new("notifications.email_recovery", [new(SurfaceKind.JobType, "notifications.email_recovery.ready")], EmailRecoveryReadyAsync),
        new("custody.openbao", [], CustodyAsync),
        new("audit.appender", [], AppenderAsync),

        // OpenIddict's routes are no Map… literal, so the token endpoint names no surface: it is covered here.
        new("protocol.client_credentials", [], ClientCredentialsAsync),
        new("protocol.authorization_code", [], AuthorizationCodeAsync),
        new("protocol.refresh_token", [], RefreshTokenAsync),
        new("protocol.userinfo_and_revocation", [], UserinfoAndRevocationAsync),
        // Story 4.7: sign-up and its verification link, through Hosted Login's own routes.
        new("protocol.sign_up", [], SignUpAsync),
        // Story 4.9: password sign-in, its Session and the code it resumes to, through Hosted Login's own routes.
        new("protocol.sign_in", [], PasswordSignInAsync),
        // Story 6.5a: a first-Factor enrolment under Always: the emailed code, the choice and the required Passkey.
        new("protocol.enrolment", [], FirstFactorEnrolmentAsync),
        // Story 6.5b: an authenticator app as that first Factor: the choice, the setup's reveal and the confirming code.
        new("protocol.totp_enrolment", [], TotpEnrolmentAsync),
        // Story 6.6: a security key as that first Factor: the choice, the key's options and its registration.
        new("protocol.security_key_enrolment", [], SecurityKeyEnrolmentAsync),
        // Story 6.7a: the MFA challenge after a password sign-in under Always: an authenticator app's code starts the Session.
        new("protocol.mfa_totp", [], MfaTotpChallengeAsync),
        // Story 6.7b: the MFA challenge for a security key: "Try another method", the picker, the key's options and assertion.
        new("protocol.mfa_security_key", [], MfaSecurityKeyChallengeAsync),
        // Story 6.8a: a Recovery Code at the MFA challenge: "Try another method", its row and "Use a recovery code".
        new("protocol.mfa_recovery_code", [], MfaRecoveryCodeChallengeAsync),
        // Story 6.8b: a Recovery Code from Login for a Passkey-only User: "Use a recovery code", its Continue and the new Passkey.
        new("protocol.recovery_login", [], RecoveryLoginAsync),
        // Story 4.11: a password reset, its link and the new password, through Hosted Login's own routes.
        new("protocol.password_reset", [], PasswordResetAsync),
        // Story 4.13: RP-Initiated Logout, its confirmation and "Log out", through the end-session endpoint and Hosted Login.
        new("protocol.logout", [], LogoutAsync),
    ];

    private static readonly DateOnly Reviewed = new(2026, 11, 2);

    private const string Reviewer = "Story 7.8 build review";

    public static readonly IReadOnlyList<NoCredentialReason> NoCredentialSurfaces =
    [
        new(
            new(SurfaceKind.JobType, "operations.job.purge"),
            "Deployment-wide, so it carries no payload. Deletes done job rows by age only.",
            Reviewer,
            Reviewed),
        new(
            new(SurfaceKind.JobType, "operations.operation.run"),
            "Deployment-wide, so it carries no payload. Its only parameter is the operation_id.",
            Reviewer,
            Reviewed),
        new(
            new(SurfaceKind.JobType, "operations.operation.step"),
            "May not carry a credential: its payload is the operation_id and step_id only, as the registry and the job_payload CHECK enforce.",
            Reviewer,
            Reviewed),
        new(
            new(SurfaceKind.JobType, "audit.retention.sweep"),
            "Deployment-wide, so it carries no payload. Reads Tenant IDs and enqueues ID-only jobs.",
            Reviewer,
            Reviewed),
        new(
            new(SurfaceKind.JobType, "audit.retention.apply"),
            "Carries no payload and may not carry a credential. Cuts its own chain by seq and writes a checkpoint of IDs and a hash.",
            Reviewer,
            Reviewed),
        new(
            new(SurfaceKind.JobType, "audit.retention.deployment"),
            "Deployment-wide, so it carries no payload. Cuts the Deployment chain by seq.",
            Reviewer,
            Reviewed),
        new(
            new(SurfaceKind.JobType, "audit.chain.purge"),
            "Carries no payload and may not carry a credential. Deletes one Tenant's sealed chain by its Tenant ID.",
            Reviewer,
            Reviewed),
        new(
            new(SurfaceKind.OperationType, "audit.chain.purge"),
            "Its one Tenant stage stores only fixed result codes, and enqueues the ID-only purge job.",
            Reviewer,
            Reviewed),
        new(
            new(SurfaceKind.JobType, "keys.tenant_keys.backfill"),
            "Deployment-wide, so it carries no payload. Reads active Tenant IDs; per Tenant it creates keys by name in custody "
            + "and stores only key names, versions and Transit's wrapped ciphertext, with an ID-only event. No key material leaves custody.",
            "Story 2.3 build review",
            new DateOnly(2026, 11, 5)),
        new(
            new(SurfaceKind.JobType, "keys.signing_keys.rotate"),
            "Deployment-wide, so it carries no payload. Reads active Tenant IDs; per Tenant it changes key row states and times, "
            + "creates keys by name in custody, stores only names and versions, enqueues ID-only jobs and writes ID-only events. No key material leaves custody.",
            "Story 2.4 build review",
            new DateOnly(2026, 11, 5)),
        new(
            new(SurfaceKind.JobType, "keys.signing_key.destroy"),
            "May not carry a credential: its payload is one signing_key row ID. It deletes a key by the name the row's own IDs make "
            + "and writes ID-only events. Failures are logged by type only.",
            "Story 2.4 build review",
            new DateOnly(2026, 11, 5)),
        new(
            new(SurfaceKind.JobType, "keys.transit_keys.sweep"),
            "Deployment-wide, so it carries no payload. Lists key names and creation times in custody, deletes unnamed old sig-/mgmt- keys "
            + "and writes ID-only Deployment events. Failures are logged by type only, never a key name.",
            "Story 2.4 build review",
            new DateOnly(2026, 11, 5)),
        new(
            new(SurfaceKind.JobType, "sessions.expired_state.sweep"),
            "Deployment-wide, so it carries no payload. Reads active Tenant IDs and enqueues ID-only jobs. It deletes nothing. "
            + "Story 5.5: it reads only whether a Tenant has a deleted User, and starts or retries that Tenant's "
            + "identity.user.purge Operation, which stores fixed result codes only.",
            "Story 4.3 build review",
            new DateOnly(2026, 11, 16)),
        new(
            new(SurfaceKind.JobType, "sessions.expired_state.purge"),
            "Carries no payload and may not carry a credential. Deletes expired rows by their expiry and references only, "
            + "never reading a token payload, Session hash, transaction parameter or kept email, and writes one ID-free event.",
            "Story 4.3 build review",
            new DateOnly(2026, 11, 16)),
        new(
            new(SurfaceKind.OperationType, "tenancy.tenant.create"),
            "Its Tenant stages create the six secret class keys, then the Signing and Management keys and the wrapped token "
            + "protection key, by name only, storing key names, versions, Transit's ciphertext and fixed result codes; its "
            + "completion inserts an empty settings row, sets the status and writes an ID-only event. No key material leaves custody.",
            "Story 2.3 build review",
            new DateOnly(2026, 11, 5)),
        new(
            new(SurfaceKind.OperationType, "identity.user.purge"),
            "Its one Tenant stage deletes the rows of the Tenant's deleted Users by their IDs, Session IDs, subjects and emails, "
            + "in each owning module, User by User, and stores fixed result codes. It reads only row IDs, references and a "
            + "deleted User's email, never a hash, payload or token value, and has no completion.",
            "Story 5.5 build review",
            new DateOnly(2026, 12, 4)),
        new(
            new(SurfaceKind.OperationType, "directory.application.purge"),
            "Its one Tenant stage deletes the rows of the Tenant's deleted Applications by their IDs, in each owning module, "
            + "and stores fixed result codes. It reads only row IDs and Application and family references, never a secret, "
            + "hash, payload or token value, and has no completion.",
            "Story 3.5 build review",
            new DateOnly(2026, 11, 14)),
        new(
            new(SurfaceKind.OperationType, "tenancy.tenant.delete"),
            "Its two Tenant stages delete the Tenant's rows by its ID and destroy its six secret class keys and its Signing and "
            + "Management keys by name only, and store fixed result codes; its completion sets the status, writes an ID-only event "
            + "and enqueues the ID-only purge job.",
            "Story 1.29 build review",
            new DateOnly(2026, 11, 5)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/signing-keys"),
            "A read with no body: it returns the path Tenant's signing rows' key IDs, fixed algorithm, states and creation times, "
            + "never key material, ciphertext or a Management key, and writes nothing. Refusals are logged by fixed code only.",
            "Story 9.1 build review",
            new DateOnly(2026, 11, 6)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/signing-keys/jwks"),
            "A read with no body: it returns the public halves custody gives for the path Tenant's published Signing Keys, as JWKS "
            + "members, never a private member or a Management key, and writes nothing. A custody failure logs one fixed message with "
            + "the trace ID, never a key name or version.",
            "Story 9.1 build review",
            new DateOnly(2026, 11, 6)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/signing-keys/rotate"),
            "A write with no body: it creates one new Signing Key in custody by name only, moves the path Tenant's signing rows' "
            + "states and writes three ID-only events, and returns the rows' key IDs, fixed algorithm, states and creation times, "
            + "never key material, ciphertext or a Management key. A refusal is logged by fixed code only, and a custody failure "
            + "as one fixed message with the trace ID, never a key name or version.",
            "Story 9.2 build review",
            new DateOnly(2026, 11, 14)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/signing-keys/{keyId}/revoke"),
            "A write whose body is one boolean: it moves the path Tenant's signing rows' states, creates at most one new Signing "
            + "Key in custody by name only, enqueues one ID-only destroy job, optionally revokes the Tenant's Sessions and tokens by "
            + "status and time only through the one revocation path, and writes ID-only events. It returns the rows' key IDs, fixed "
            + "algorithm, states and creation times, never key material, ciphertext or a Management key. A refusal is logged by fixed "
            + "code only, and a custody failure as one fixed message with the trace ID, never a key name or version.",
            "Story 9.3 build review",
            new DateOnly(2026, 11, 14)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/email-provider"),
            "The read has no body and returns the path Tenant's provider kind, non-secret settings, From address and name, "
            + "update time and whether a secret is stored, never the secret or its ciphertext, which gk_admin can't select. The "
            + "save encrypts the secret in custody under the Tenant's email key before any write, stores only Transit's "
            + "ciphertext and writes an ID-only event; the secret is held as Secret<T> and is never returned or logged. The "
            + "removal has no body and writes an ID-only event. A refused field is named by field and reason, never its value; "
            + "refusals are logged by fixed code only, and a custody failure as one fixed message with the trace ID.",
            "Story 4.4 build review",
            new DateOnly(2026, 11, 16)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/connections/database"),
            "A read with no body: it returns the path Tenant's database Connection's fixed name, switches, password policy "
            + "numbers and switches and update time, and writes nothing. No credential, password or hash is held or returned.",
            "Story 4.6 build review",
            new DateOnly(2026, 11, 16)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/connections/database/settings"),
            "A write whose body is one boolean: it sets the sign-up switch and writes an ID-only event, returning the Connection "
            + "as the read does. Refusals are logged by fixed code only.",
            "Story 4.6 build review",
            new DateOnly(2026, 11, 16)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/connections/database/applications"),
            "A read with no body: it returns the IDs, names and types of the path Tenant's visible Applications the database "
            + "Connection is enabled for, and writes nothing. No credential, secret or password is held or returned.",
            "Story 4.12 build review",
            new DateOnly(2026, 11, 22)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/applications/{applicationId}/connections"),
            "A read with no body: it returns each Connection's kind, fixed name and two switches for the path Application, and "
            + "writes nothing. No credential, secret or password is held or returned.",
            "Story 4.12 build review",
            new DateOnly(2026, 11, 22)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/applications/{applicationId}/connections/{connectionId}"),
            "A write whose body is one boolean: it sets the Application's switch for the Connection and writes an ID-only event, "
            + "returning the row as the read does. Refusals are logged by fixed code only.",
            "Story 4.12 build review",
            new DateOnly(2026, 11, 22)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/connections/database/password-policy"),
            "A write whose body is policy numbers, a fixed strength and switches: no password is taken, held or checked. It writes "
            + "an ID-only event and returns the Connection; a refused field is named with its fixed rule text, never its value, "
            + "and refusals are logged by fixed code only.",
            "Story 4.6 build review",
            new DateOnly(2026, 11, 16)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/settings"),
            "The read has no body and returns the path Tenant's terms URL, default audience and verification switch; the save takes "
            + "those three, writes them and an ID-only event. No credential or token is held or returned; a refused field is named "
            + "with its fixed rule text, never its value, and refusals are logged by fixed code only.",
            "Story 4.6 build review",
            new DateOnly(2026, 11, 16)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/settings/passkeys"),
            "The read has no body and returns one boolean, whether Hosted Login's Passkey offer is off; the save takes that boolean, "
            + "writes it and an ID-only event only when it changes. No credential, credential ID, public key or challenge is held or "
            + "returned, and refusals are logged by fixed code only.",
            "Story 6.1 build review",
            new DateOnly(2026, 12, 5)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/settings/mfa"),
            "The read has no body and returns the MFA policy, never or always, two Factor switches and the email recovery switch "
            + "(Story 6.9a); the save takes those, writes them and one ID-only event only when they change. No credential, seed, code or assertion is held or returned, and "
            + "refusals are logged by fixed code only.",
            "Story 6.4 build review",
            new DateOnly(2026, 12, 6)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/applications"),
            "The list reads the path Tenant's Applications' IDs, names, types and creation times; the create takes a name and a "
            + "type only, writes the row and an ID-only event, and creates no client secret. Neither returns or logs a credential: "
            + "refusals are logged by fixed code only, never the name.",
            "Story 3.1 build review",
            new DateOnly(2026, 11, 11)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/applications/{applicationId}"),
            "The read has no body: it returns one of the path Tenant's Applications' ID, name, type and creation time, never a "
            + "secret or hash, and writes nothing. The delete (Story 3.5) has no body: it sets deleted_at, revokes the secrets, "
            + "families and tokens by status and time only, writes ID-only events and starts an ID-only purge Operation, and "
            + "answers that Operation's codes and IDs. Refusals are logged by fixed code only.",
            "Story 3.5 build review",
            new DateOnly(2026, 11, 14)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/applications/{applicationId}/settings"),
            "The save takes URLs and grant types only, writes them and ID-only events, and returns the Application's settings, "
            + "never a secret or hash. A refused line is named by field, index and reason, never its value; refusals are logged "
            + "by fixed code only, never a URL.",
            "Story 3.2 build review",
            new DateOnly(2026, 11, 12)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/applications/{applicationId}/tokens"),
            "The save takes four whole-second lifetimes only, writes them and an ID-only event, and returns the Application, "
            + "never a secret or hash. A refused lifetime is named by field, reason and limit; refusals are logged by fixed code "
            + "only.",
            "Story 3.4 build review",
            new DateOnly(2026, 11, 13)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/apis"),
            "The list reads the path Tenant's APIs' IDs, names, identifiers, settings and lifetimes; the create takes a name and "
            + "an identifier only, writes the row and an ID-only event. An API holds no credential, and refusals are logged by "
            + "fixed code only, never the name or identifier.",
            "Story 3.6 build review",
            new DateOnly(2026, 11, 14)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/apis/{apiId}"),
            "The read has no body: it returns one of the path Tenant's APIs and its Permission values and descriptions, and "
            + "writes nothing. No credential is held or returned; refusals are logged by fixed code only.",
            "Story 3.6 build review",
            new DateOnly(2026, 11, 14)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/apis/{apiId}/settings"),
            "The save takes two switches and four whole-second lifetimes only, writes them and an ID-only event, and returns the "
            + "API. A refused lifetime is named by field, reason and limit; refusals are logged by fixed code only.",
            "Story 3.6 build review",
            new DateOnly(2026, 11, 14)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/apis/{apiId}/permissions"),
            "The add takes a resource:action value and a description only, writes them and an ID-only event, and returns the "
            + "API with its Permissions. Refusals are logged by fixed code only, never the value.",
            "Story 3.6 build review",
            new DateOnly(2026, 11, 14)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/apis/{apiId}/permissions/{value}"),
            "The removal has no body: it deletes one Permission row and writes an ID-only event, answering 204. Refusals are "
            + "logged by fixed code only, never the value.",
            "Story 3.6 build review",
            new DateOnly(2026, 11, 14)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/apis/{apiId}/grants/{applicationId}"),
            "The set takes resource:action values only and the removal no body; each writes grant rows and an ID-only event, "
            + "and returns the API with its Permissions and its grants' Application IDs and names. No credential or token is "
            + "held or returned; refusals are logged by fixed code only, never a value.",
            "Story 3.7 build review",
            new DateOnly(2026, 11, 14)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/roles"),
            "The list reads the path Tenant's Roles' IDs, names, descriptions and Permission counts; the create takes a name and "
            + "a description only, writes the row and an ID-only event. A Role holds no credential, and refusals are logged by "
            + "fixed code only, never the name or description.",
            "Story 5.6 build review",
            new DateOnly(2026, 12, 4)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/roles/{roleId}"),
            "The read has no body and writes nothing; the rename takes a name and a description only; the deletion has no body. "
            + "Each write changes Role rows and writes an ID-only event. Answers carry the Role and its Permissions' API IDs, "
            + "names, identifiers, values and descriptions, never a credential; refusals are logged by fixed code only.",
            "Story 5.6 build review",
            new DateOnly(2026, 12, 4)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/roles/{roleId}/permissions"),
            "The add takes an API ID and a resource:action value only, writes one row and an ID-only event, and answers 204. "
            + "Refusals are logged by fixed code only, never the value.",
            "Story 5.6 build review",
            new DateOnly(2026, 12, 4)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/roles/{roleId}/permissions/{apiId}/{value}"),
            "The removal has no body: it deletes one row and writes an ID-only event, answering 204. Refusals are logged by "
            + "fixed code only, never the value.",
            "Story 5.6 build review",
            new DateOnly(2026, 12, 4)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users/{userId}/roles"),
            "The read answers the User's Roles' IDs, names and descriptions and its effective Permissions' API IDs, names, "
            + "identifiers, RBAC settings, values and descriptions, never a credential or token; the assignment takes a Role ID "
            + "only, writes one row and an ID-only event, and answers 204. Refusals are logged by fixed code only.",
            "Story 5.7 build review",
            new DateOnly(2026, 12, 4)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users/{userId}/roles/{roleId}"),
            "The removal has no body: it deletes one row and writes an ID-only event, answering 204. Refusals are logged by "
            + "fixed code only.",
            "Story 5.7 build review",
            new DateOnly(2026, 12, 4)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/apis/{apiId}/roles"),
            "The RBAC matrix has no body and writes nothing: it answers the API's ID, name, identifier and RBAC setting, its "
            + "Permissions' values and descriptions, and the Roles' IDs, names and held values, never a credential.",
            "Story 5.7 build review",
            new DateOnly(2026, 12, 4)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users/{userId}/export"),
            "The export has no body: it writes one ID-only event, then streams the User's profile, credential metadata (times "
            + "and a count, never a hash), Roles, Session rows and Token Families (IDs, times, scopes, never an identifier, hash "
            + "or token) and its Log events. UserExportApiTests scans the whole document for every stored secret of the User. "
            + "Nothing of it is stored or logged; refusals are logged by fixed code only.",
            "Story 5.8 build review",
            new DateOnly(2026, 12, 5)),
        new(
            new(SurfaceKind.Route, "/api/v1/tenants/{tenantId}/users/{userId}/erase"),
            "The erasure has no body: it sets two timestamps on the User, revokes its access through the one revocation path "
            + "and writes ID-only events, then answers the purge Operation's ID, type, status and times, as Delete user does. "
            + "The purge deletes rows and Log detail and writes no value; refusals are logged by fixed code only.",
            "Story 5.9 build review",
            new DateOnly(2026, 12, 5)),
    ];

    /// <summary>Every production surface: the job and Operation registries, the Cli's commands and the hosts.</summary>
    public static IReadOnlyList<CanarySurface> ProductionSurfaces() =>
        Surfaces(
            OperationsContract.ProductionRegistry,
            OperationsContract.ProductionOperationRegistry,
            CliCommands(File.ReadAllText(Path.Combine(BuildOutput.RepositoryRoot(), CliProgram))),
            Hosts(BuildOutput.RepositoryRoot()),
            Routes(BuildOutput.RepositoryRoot()));

    public static IReadOnlyList<CanarySurface> Surfaces(
        JobRegistry jobs,
        OperationRegistry operations,
        IEnumerable<string> cliCommands,
        IEnumerable<string> hosts,
        IEnumerable<string> routes) =>
        [
            .. jobs.Definitions.Select(d => new CanarySurface(SurfaceKind.JobType, d.Type.Value)),
            .. operations.Definitions.Select(d => new CanarySurface(SurfaceKind.OperationType, d.Type.Value)),
            .. cliCommands.Select(c => new CanarySurface(SurfaceKind.CliCommand, c)),
            .. hosts.Select(h => new CanarySurface(SurfaceKind.HostStartup, h)),
            .. routes.Select(r => new CanarySurface(SurfaceKind.Route, r)),
        ];

    /// <summary>
    /// Each command a case of the Cli's <c>args switch</c> starts with: its leading literal
    /// words, before any option. <c>["migrate", "--connection-file", var path]</c> is <c>migrate</c>.
    /// </summary>
    public static IReadOnlyList<string> CliCommands(string program)
    {
        var start = program.IndexOf("args switch", StringComparison.Ordinal);
        if (start < 0)
        {
            throw new InvalidOperationException($"{CliProgram} has no args switch.");
        }

        var end = program.IndexOf("};", start, StringComparison.Ordinal);
        var cases = program[start..(end < 0 ? program.Length : end)];

        var commands = new List<string>();
        foreach (var line in cases.ReplaceLineEndings("\n").Split('\n').Where(l => l.TrimStart().StartsWith('[')))
        {
            // An arm the rule can't read would hide a command, so it fails rather than being skipped.
            var match = CliPattern.Match(line);
            if (!match.Success)
            {
                throw new InvalidOperationException($"{CliProgram} has an args switch arm the canary surface rule can't read: {line.Trim()}");
            }

            commands.Add(match.Groups["second"].Success ? $"{match.Groups["first"].Value} {match.Groups["second"].Value}" : match.Groups["first"].Value);
        }

        return [.. commands.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];
    }

    /// <summary>
    /// Every HTTP route in <c>src</c>: each literal <c>Map…("…")</c> pattern, and the health
    /// endpoint's path, which it matches itself.
    /// </summary>
    public static IReadOnlyList<string> Routes(string root)
    {
        var sources = Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Any(p => p is "bin" or "obj"))
            .Select(File.ReadAllText);

        var health = HealthPath.Match(File.ReadAllText(Path.Combine(root, HealthSource)));
        if (!health.Success)
        {
            throw new InvalidOperationException($"{HealthSource} no longer declares its path.");
        }

        return [.. sources.SelectMany(RoutesIn)
            .Append(health.Groups["route"].Value)
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)];
    }

    public static IEnumerable<string> RoutesIn(string source) =>
        MappedRoute.Matches(source).Select(m => m.Groups["route"].Value);

    /// <summary>Each <c>src/Gatekeep.Host.*</c> project, by the name its startup refusal uses.</summary>
    public static IReadOnlyList<string> Hosts(string root) =>
        [.. Directory.EnumerateDirectories(Path.Combine(root, "src"), "Gatekeep.Host.*")
            .Select(d => Path.GetFileName(d)["Gatekeep.Host.".Length..])
            .Order(StringComparer.Ordinal)];

    /// <summary>
    /// Every way the surfaces, flows and reasons disagree: a surface with neither a flow nor a
    /// reason, a surface with both, a reason for a surface that no longer exists, two reasons for
    /// one surface, a reason missing its text, reviewer or date, and a no-credential reason for a
    /// job type in <paramref name="jobs"/> that may carry a credential. Empty when they agree.
    /// </summary>
    public static IReadOnlyList<string> SurfaceProblems(
        IReadOnlyList<CanarySurface> surfaces,
        IEnumerable<CanaryFlow> flows,
        IEnumerable<NoCredentialReason> reasons,
        JobRegistry jobs)
    {
        var covered = flows.SelectMany(f => f.Surfaces).ToHashSet();
        var reasonList = reasons.ToList();
        var reasoned = reasonList.Select(r => r.Surface).ToHashSet();
        var existing = surfaces.ToHashSet();
        var credentialTypes = jobs.Definitions
            .Where(d => d.MayCarryCredential)
            .Select(d => new CanarySurface(SurfaceKind.JobType, d.Type.Value))
            .ToHashSet();

        return
        [
            .. SurfaceProblems(surfaces, covered, reasonList, reasoned, existing),
            .. reasonList
                .GroupBy(r => r.Surface)
                .Where(g => g.Count() > 1)
                .Select(g => $"{g.Key} has {g.Count()} no-credential reasons: keep one."),
            .. reasonList
                .Where(r => credentialTypes.Contains(r.Surface))
                .Select(r => $"{r.Surface} may carry a credential, so it needs a canary flow, not a no-credential reason."),
        ];
    }

    private static IEnumerable<string> SurfaceProblems(
        IReadOnlyList<CanarySurface> surfaces,
        HashSet<CanarySurface> covered,
        List<NoCredentialReason> reasonList,
        HashSet<CanarySurface> reasoned,
        HashSet<CanarySurface> existing)
    {

        return
        [
            .. surfaces
                .Where(s => !covered.Contains(s) && !reasoned.Contains(s))
                .Select(s => $"{s} has no canary flow and no reviewed reason it handles no credential-equivalent value."),
            .. surfaces
                .Where(s => covered.Contains(s) && reasoned.Contains(s))
                .Select(s => $"{s} has a canary flow and a no-credential reason: keep one."),
            .. covered
                .Where(s => !existing.Contains(s))
                .Select(s => $"A canary flow covers {s}, which no longer exists."),
            .. reasonList
                .Where(r => !existing.Contains(r.Surface))
                .Select(r => $"{r.Surface} has a no-credential reason but no longer exists: remove the reason."),
            .. reasonList
                .Where(r => string.IsNullOrWhiteSpace(r.Reason) || string.IsNullOrWhiteSpace(r.Reviewer) || r.Date == default)
                .Select(r => $"{r.Surface} has a no-credential reason with no text, reviewer or date."),
        ];
    }

    private static async Task MigrateAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        string connection;
        Canary password;
        if (failing)
        {
            password = run.Plant("password-file");
            connection = RefusedConnection(TableRegistry.Migrator);
        }
        else
        {
            run.Database = await context.Postgres.NewUnmigratedDatabaseAsync();
            password = run.Plant("role-password", PostgresFixture.Password);
            connection = Passwordless(context.Postgres.RoleConnection(TableRegistry.Migrator, run.Database));
        }

        var result = await CliProcess.RunCapturedAsync(
            DebugEnvironment, "migrate", "--connection-file", context.File(connection), "--password-file", context.File(password.Value + "\n"));
        run.Capture("migrate", result);

        Assert.True(result.ExitCode == (failing ? 1 : 0), result.StandardOutput + result.StandardError);
    }

    private static async Task AuditVerifyAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        string connection;
        Canary password;
        if (failing)
        {
            password = run.Plant("password-file");
            connection = RefusedConnection(TableRegistry.Cli);
        }
        else
        {
            var chains = await AuditChains.CreateAsync(context.Postgres, AuditChains.TenantA);
            await chains.SealedChainAsync(AuditChains.TenantA, 2);
            await chains.SealedChainAsync(null, 1);
            run.Database = chains.Name;
            password = run.Plant("role-password", PostgresFixture.Password);
            connection = Passwordless(chains.Connection(TableRegistry.Cli));
        }

        var result = await CliProcess.RunCapturedAsync(
            DebugEnvironment, "audit", "verify", "--connection-file", context.File(connection), "--password-file", context.File(password.Value + "\n"));
        run.Capture("audit verify", result);

        Assert.True(result.ExitCode == (failing ? 1 : 0), result.StandardOutput + result.StandardError);
    }

    /// <summary>
    /// <c>gatekeep rotate-transit-keys</c> (Story 12.7) at Trace, with a canary AppRole secret ID and
    /// OpenBao token on the stand-in socket, as <c>gk_cli</c>, which answers every rotation. Failing,
    /// the database refuses the connection before any key is touched.
    /// </summary>
    private static async Task RotateTransitKeysAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        var secretId = run.Plant("approle-secret-id");
        var token = run.Plant("openbao-token");
        var socket = context.Socket();
        socket.Body = $$$"""{"auth":{"client_token":"{{{token.Value}}}","lease_duration":900},"data":{}}""";

        string connection;
        Canary password;
        if (failing)
        {
            password = run.Plant("password-file");
            connection = RefusedConnection(TableRegistry.Cli);
        }
        else
        {
            run.Database = await context.Postgres.NewMigratedDatabaseAsync();
            await TestTenants.InsertAsync(context.Postgres.SuperuserConnection(run.Database), TenantA);
            password = run.Plant("role-password", PostgresFixture.Password);
            connection = Passwordless(context.Postgres.RoleConnection(TableRegistry.Cli, run.Database));
        }

        var environment = new Dictionary<string, string>(DebugEnvironment)
        {
            ["GATEKEEP_CLI_CONNECTION_FILE"] = context.File(connection),
            ["GATEKEEP_CLI_PASSWORD_FILE"] = context.File(password.Value + "\n"),
            ["GATEKEEP_CUSTODY_SOCKET"] = socket.Path,
            ["GATEKEEP_CUSTODY_ROLE_ID_FILE"] = context.File(Guid.NewGuid().ToString()),
            ["GATEKEEP_CUSTODY_SECRET_ID_FILE"] = context.File(secretId.Value + "\n"),
        };

        var result = await CliProcess.RunCapturedAsync(environment, "rotate-transit-keys");
        run.Capture("rotate-transit-keys", result);

        Assert.True(result.ExitCode == (failing ? 1 : 0), result.StandardOutput + result.StandardError);
    }

    /// <summary>
    /// <c>gatekeep init</c> at Trace, with a canary AppRole secret ID and OpenBao token on the
    /// stand-in socket, as <c>gk_cli</c>. The token it issues is read back from its file and
    /// scanned for too. Failing, the database refuses the connection after the keys are ensured.
    /// </summary>
    private static async Task InitAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        var secretId = run.Plant("approle-secret-id");
        var token = run.Plant("openbao-token");
        var socket = context.Socket();
        // One body answers the AppRole login and every key creation, the signing key's included.
        const string Keys = """{"keys":{"1":{"public_key":"-----BEGIN PUBLIC KEY-----\nQ05SWQ==\n-----END PUBLIC KEY-----\n"}}}""";
        socket.Body = $$"""{"auth":{"client_token":"{{token.Value}}","lease_duration":900},"data":""" + Keys + "}";

        string connection;
        Canary password;
        if (failing)
        {
            password = run.Plant("password-file");
            connection = RefusedConnection(TableRegistry.Cli);
        }
        else
        {
            run.Database = await context.Postgres.NewMigratedDatabaseAsync();
            password = run.Plant("role-password", PostgresFixture.Password);
            connection = Passwordless(context.Postgres.RoleConnection(TableRegistry.Cli, run.Database));
        }

        var directory = context.NewDirectory();
        var environment = new Dictionary<string, string>(DebugEnvironment)
        {
            ["GATEKEEP_CLI_CONNECTION_FILE"] = context.File(connection),
            ["GATEKEEP_CLI_PASSWORD_FILE"] = context.File(password.Value + "\n"),
            ["GATEKEEP_CUSTODY_SOCKET"] = socket.Path,
            ["GATEKEEP_CUSTODY_ROLE_ID_FILE"] = context.File(Guid.NewGuid().ToString()),
            ["GATEKEEP_CUSTODY_SECRET_ID_FILE"] = context.File(secretId.Value + "\n"),
        };

        var result = await CliProcess.RunCapturedAsync(environment, "init", "--token-dir", directory);
        run.Capture("init", result);

        Assert.True(result.ExitCode == (failing ? 1 : 0), result.StandardOutput + result.StandardError);

        var file = Path.Combine(directory, "bootstrap-token");
        Assert.Equal(!failing, File.Exists(file));
        if (!failing)
        {
            run.Plant("bootstrap-token", (await File.ReadAllTextAsync(file, CanaryFlowContext.Cancellation)).TrimEnd('\n'));
        }
    }

    /// <summary>
    /// Starts the host at Trace with a canary password in every connection string and a canary
    /// AppRole secret ID, then asks <c>/healthz</c>. Failing, the database refuses the connection.
    /// </summary>
    private static FlowBody HostAsync(string host) => async (context, run, failing) =>
    {
        var secretId = run.Plant("approle-secret-id");
        var socket = context.Socket();
        var health = HostProcess.FreePort();

        var arguments = new List<string>(DebugArguments)
        {
            $"--Custody:SocketPath={socket.Path}",
            $"--Custody:RoleIdFile={context.File(Guid.NewGuid().ToString())}",
            $"--Custody:SecretIdFile={context.File(secretId.Value + "\n")}",
            $"--Gatekeep:HealthPort={health}",
            $"--Gatekeep:PublicPort={HostProcess.FreePort()}",
        };

        if (failing)
        {
            var password = run.Plant("connection-password");
            var closed = HostProcess.FreePort();
            arguments.AddRange(Databases(host).Select(d =>
                $"--ConnectionStrings:{d.Name}=Host=127.0.0.1;Port={closed};Database=gatekeep;Username={d.Role};Password={password.Value}"));
        }
        else
        {
            var database = await context.Postgres.NewMigratedDatabaseAsync();
            run.Database = database;
            run.Plant("role-password", PostgresFixture.Password);
            arguments.AddRange(Databases(host).Select(d => $"--ConnectionStrings:{d.Name}={context.Postgres.RoleConnection(d.Role, database)}"));
        }

        using var process = HostProcess.Start(host, arguments);
        var (status, body) = await process.GetAsync(health, HealthEndpoint, Timeout, CanaryFlowContext.Cancellation);
        run.Capture($"{host} {HealthEndpoint} response", $"{(int)status} {body}");

        // Let a running Worker take a few passes of its loops before it's stopped.
        await Task.Delay(TimeSpan.FromSeconds(2), CanaryFlowContext.Cancellation);
        await process.StopAsync(Timeout, CanaryFlowContext.Cancellation);
        run.Capture($"{host} stdout", process.StandardOutput);
        run.Capture($"{host} stderr", process.StandardError);

        Assert.Equal(
            failing ? (HttpStatusCode.ServiceUnavailable, "unhealthy: database") : (HttpStatusCode.OK, "healthy"),
            (status, body));
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", process.StandardOutput);
    };

    /// <summary>
    /// Story 1.21's claim on the real Host.Admin at Trace, with a token issued as <c>gatekeep init</c>
    /// does. Normally the right token claims, then the setup Session reads the Session endpoint and
    /// is refused capabilities, then signs out, which any Session may; the token must appear in no response, and the Session
    /// ID and both CSRF tokens, planted once they're issued, in no log or table. Failing, a wrong
    /// token is refused and an unissued Session cookie is refused, with every response scanned.
    /// </summary>
    private static async Task BootstrapClaimAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        var token = run.Plant("bootstrap-token", await host.IssueTokenAsync());

        if (failing)
        {
            var wrong = run.Plant("wrong-bootstrap-token", Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)));
            using var refused = await host.ClaimAsync(wrong.Value);
            run.Capture("refused claim response", await ResponseTextAsync(refused));
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);

            var unissued = run.Plant("unissued-session-id", Admins.AdminHost.Unissued());
            using var unknown = await host.SendAsync(HttpMethod.Get, "/api/v1/deployment/session", unissued.Value);
            run.Capture("unknown session response", await ResponseTextAsync(unknown));
            Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        }
        else
        {
            using var claimed = await host.ClaimAsync(token.Value);
            Assert.Equal(HttpStatusCode.Created, claimed.StatusCode);
            // The response carries the Session ID and CSRF token by design, but never the token.
            Assert.DoesNotContain(token.Value, await ResponseTextAsync(claimed), StringComparison.Ordinal);
            var (cookie, csrf, _) = await Admins.AdminHost.ReadClaimAsync(claimed);

            using var session = await host.SendAsync(HttpMethod.Get, "/api/v1/deployment/session", cookie);
            Assert.Equal(HttpStatusCode.OK, session.StatusCode);
            Assert.DoesNotContain(token.Value, await ResponseTextAsync(session), StringComparison.Ordinal);
            using var json = System.Text.Json.JsonDocument.Parse(await session.Content.ReadAsStringAsync(CanaryFlowContext.Cancellation));
            var rotated = json.RootElement.GetProperty("csrfToken").GetString()!;

            using var capabilities = await host.SendAsync(HttpMethod.Get, "/api/v1/deployment/capabilities", cookie);
            run.Capture("capabilities response", await ResponseTextAsync(capabilities));
            Assert.Equal(HttpStatusCode.Forbidden, capabilities.StatusCode);

            // A setup Session can always sign out (Story 1.26).
            using var signOut = await host.SendAsync(HttpMethod.Delete, "/api/v1/deployment/session", cookie, rotated, Admins.AdminHost.Origin);
            run.Capture("sign-out response", await ResponseTextAsync(signOut));
            Assert.Equal(HttpStatusCode.NoContent, signOut.StatusCode);

            run.Plant("admin-session-id", cookie);
            run.Plant("admin-csrf-token", csrf);
            run.Plant("admin-rotated-csrf-token", rotated);
        }

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 1.22's credential registration on the real Host.Admin at Trace, with a software
    /// authenticator. Normally the setup Session registers two credentials, which completes setup;
    /// failing, a response for another origin and a malformed body are refused. The Session ID and
    /// CSRF token, planted once they're issued, must appear in no log or table, and no response
    /// may echo them but where they're designed to be.
    /// </summary>
    private static async Task CredentialRegistrationAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        var (cookie, csrf, _) = await host.ClaimedAsync();
        using var first = new Admins.SoftwareAuthenticator();
        using var second = new Admins.SoftwareAuthenticator();

        var (begin, options) = await host.BeginRegistrationAsync(cookie, csrf);
        using (begin)
        {
            run.Capture("registration options response", await ResponseTextAsync(begin));
            Assert.Equal(HttpStatusCode.OK, begin.StatusCode);
        }

        if (failing)
        {
            using var foreign = await host.CompleteRegistrationAsync(
                cookie,
                csrf,
                first.Attest(options, Admins.AdminHost.Origin, new Admins.AttestationTweaks { Origin = "https://elsewhere.test" }));
            run.Capture("refused registration response", await ResponseTextAsync(foreign));
            Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);

            using var malformed = await host.CompleteRegistrationAsync(cookie, csrf, $$"""{"id":"{{csrf}}","rawId":"!","type":"public-key"}""");
            run.Capture("malformed registration response", await ResponseTextAsync(malformed));
            Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
        }
        else
        {
            using (var complete = await host.CompleteRegistrationAsync(cookie, csrf, first.Attest(options, Admins.AdminHost.Origin)))
            {
                run.Capture("first registration response", await ResponseTextAsync(complete));
                Assert.Equal(HttpStatusCode.OK, complete.StatusCode);
            }

            var (again, more) = await host.BeginRegistrationAsync(cookie, csrf);
            again.Dispose();
            using var last = await host.CompleteRegistrationAsync(cookie, csrf, second.Attest(more, Admins.AdminHost.Origin));
            run.Capture("second registration response", await ResponseTextAsync(last));
            Assert.Equal(HttpStatusCode.OK, last.StatusCode);
        }

        run.Plant("admin-session-id", cookie);
        run.Plant("admin-csrf-token", csrf);

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 1.23's Admin sign-in on the real Host.Admin at Trace, with a software authenticator.
    /// Normally an Admin with two credentials signs in and out; failing, an assertion with a bad
    /// signature and a malformed body are refused. The binding cookie, the new Session ID and its
    /// CSRF token, planted once issued, must appear in no log or table, and no captured response
    /// may echo them.
    /// </summary>
    private static async Task SignInAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        using var first = new Admins.SoftwareAuthenticator();
        using var second = new Admins.SoftwareAuthenticator();
        var (setup, _) = await host.AdminWithCredentialsAsync(first, second);
        run.Plant("admin-setup-session-id", setup);

        // The begin's response holds the binding by design, so only its body is captured.
        var (begin, options, binding) = await host.BeginSignInAsync();
        using (begin)
        {
            Assert.Equal(HttpStatusCode.OK, begin.StatusCode);
            run.Capture("sign-in options", await begin.Content.ReadAsStringAsync(CanaryFlowContext.Cancellation));
        }

        run.Plant("admin-signin-binding", binding!);
        if (failing)
        {
            using var forged = await host.CompleteSignInAsync(binding, first.Assert(options, Admins.AdminHost.Origin, new Admins.AssertionTweaks { OtherKey = true }));
            run.Capture("refused sign-in response", await ResponseTextAsync(forged));
            Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);

            var (again, _, rebound) = await host.BeginSignInAsync();
            again.Dispose();
            run.Plant("admin-signin-second-binding", rebound!);
            using var malformed = await host.CompleteSignInAsync(rebound, $$"""{"id":"{{rebound}}","rawId":"!","type":"public-key"}""");
            run.Capture("malformed sign-in response", await ResponseTextAsync(malformed));
            Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
        }
        else
        {
            string cookie;
            string csrf;
            using (var complete = await host.CompleteSignInAsync(binding, first.Assert(options, Admins.AdminHost.Origin)))
            {
                Assert.Equal(HttpStatusCode.OK, complete.StatusCode);
                cookie = Admins.AdminHost.CookieValue(complete, Admins.AdminHost.Cookie)!;
                using var json = System.Text.Json.JsonDocument.Parse(await complete.Content.ReadAsStringAsync(CanaryFlowContext.Cancellation));
                csrf = json.RootElement.GetProperty("csrfToken").GetString()!;
            }

            // Story 1.24: the Session on the Tenant surface, refused and audited in a Tenant it holds no role in.
            var tenant = Gatekeep.Kernel.Identifiers.PublicId.Format(Gatekeep.Kernel.Identifiers.PublicIdType.Tenant, Guid.CreateVersion7());
            using (var denied = await host.SendAsync(HttpMethod.Get, $"/api/v1/tenants/{tenant}/capabilities", cookie))
            {
                run.Capture("tenant capabilities response", await ResponseTextAsync(denied));
                Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
            }

            using var signOut = await host.SendAsync(HttpMethod.Delete, "/api/v1/deployment/session", cookie, csrf, Admins.AdminHost.Origin);
            run.Capture("sign-out response", await ResponseTextAsync(signOut));
            Assert.Equal(HttpStatusCode.NoContent, signOut.StatusCode);

            run.Plant("admin-session-id", cookie);
            run.Plant("admin-csrf-token", csrf);
        }

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 1.26's fresh assertions and Your credentials on the real Host.Admin at Trace, with
    /// software authenticators. Normally the Owner confirms a removal, removes a credential, which
    /// ends their other Session, and reads the list; failing, a forged assertion is refused and a
    /// removal with no grant is 403. The Session IDs and CSRF tokens, planted once issued, must
    /// appear in no log or table, and no captured response may echo them.
    /// </summary>
    private static async Task FreshAssertionAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        var (cookie, csrf, _, authenticators) = await host.OwnerWithCredentialsAsync(3);
        var (other, otherCsrf) = await host.SignInAsync(authenticators[1]);
        var ids = await host.CredentialIdsAsync(cookie);

        var (begin, options) = await host.BeginAssertionAsync(cookie, csrf, "self.credentials.remove", ids[2]);
        using (begin)
        {
            run.Capture("fresh assertion options", await ResponseTextAsync(begin));
            Assert.Equal(HttpStatusCode.OK, begin.StatusCode);
        }

        if (failing)
        {
            using var forged = await host.CompleteAssertionAsync(
                cookie, csrf, authenticators[0].Assert(options, Admins.AdminHost.Origin, new Admins.AssertionTweaks { OtherKey = true }));
            run.Capture("refused fresh assertion response", await ResponseTextAsync(forged));
            Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);

            using var unconfirmed = await host.RemoveCredentialAsync(cookie, csrf, ids[2]);
            run.Capture("unconfirmed removal response", await ResponseTextAsync(unconfirmed));
            Assert.Equal(HttpStatusCode.Forbidden, unconfirmed.StatusCode);
        }
        else
        {
            using (var complete = await host.CompleteAssertionAsync(cookie, csrf, authenticators[0].Assert(options, Admins.AdminHost.Origin)))
            {
                run.Capture("fresh assertion response", await ResponseTextAsync(complete));
                Assert.Equal(HttpStatusCode.NoContent, complete.StatusCode);
            }

            using (var removed = await host.RemoveCredentialAsync(cookie, csrf, ids[2]))
            {
                run.Capture("removal response", await ResponseTextAsync(removed));
                Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
            }

            using var list = await host.SendAsync(HttpMethod.Get, Admins.AdminHost.CredentialsPath, cookie);
            run.Capture("credentials response", await ResponseTextAsync(list));
            Assert.Equal(HttpStatusCode.OK, list.StatusCode);
        }

        run.Plant("admin-session-id", cookie);
        run.Plant("admin-csrf-token", csrf);
        run.Plant("admin-other-session-id", other);
        run.Plant("admin-other-csrf-token", otherCsrf);
        foreach (var authenticator in authenticators)
        {
            authenticator.Dispose();
        }

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 1.32's <c>gatekeep recover-admin</c> through the Cli's core, with the alert token, the
    /// bucket credential and the database password planted, to the AlertSink and the Object Lock
    /// bucket, then its redemption on the real Host.Admin at Trace. The enrolment's value is planted:
    /// it must appear in no table, log, alert, record, error or response. Only the Cli's standard
    /// output holds it, by design, as the link, so it alone is left out. Normally the value is
    /// redeemed for a recovery Session; failing, the alert is refused, so nothing is issued, and an
    /// unknown value is refused at redemption.
    /// </summary>
    private static async Task EnrolmentAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        var (cookie, csrf, _) = await host.ClaimedAsync();
        run.Plant("admin-setup-session-id", cookie);
        run.Plant("admin-setup-csrf-token", csrf);

        var token = run.Plant("alert-token");
        await using var sink = await AlertSinkFixture.StartAsync();
        sink.Status = failing ? 500 : 204;
        var bucket = context.Bucket;
        run.Plant("bucket-access-key-id", bucket.AccessKeyId);
        run.Plant("bucket-secret-key", bucket.SecretAccessKey);
        using var store = bucket.Store();
        var output = new StringWriter();
        var error = new StringWriter();

        var exit = await RecoverAdminCommand.RunAsync(
            new RecoverAdminOptions
            {
                ConnectionString = context.Postgres.RoleConnection(TableRegistry.Cli, host.Database),
                Alerts = new WebhookAlertOptions { Url = sink.Url, TokenFile = context.File(token.Value + "\n") },
            },
            new AlertDeployment("admin.gatekeep-admin.test"),
            ObjectLockFixture.Permitted(),
            new SigningCustody(),
            store,
            TimeProvider.System,
            output,
            error,
            CanaryFlowContext.Cancellation);
        run.Capture("recover-admin stderr", error.ToString());
        var request = Assert.Single(sink.Requests);
        Assert.Equal($"Bearer {token.Value}", request.Headers["Authorization"]);
        run.Capture("alert body", Encoding.UTF8.GetString(request.Body));
        run.Capture("alert headers", string.Join('\n', request.Headers.Where(h => h.Key != "Authorization").Select(h => $"{h.Key}: {h.Value}")));

        if (failing)
        {
            Assert.Equal(1, exit);
            Assert.Equal(RecoverAdminCommand.AlertRejected, error.ToString().Trim());
            Assert.Empty(output.ToString());

            using var refused = await host.RedeemEnrolmentAsync(run.Plant("unissued-enrolment", Admins.AdminHost.Unissued()).Value);
            run.Capture("unknown enrolment response", await ResponseTextAsync(refused));
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        }
        else
        {
            Assert.Equal(0, exit);
            // The link is the one place the value is meant to be: standard output, shown once.
            var printed = output.ToString();
            var value = Regex.Match(printed, @"/recover#(?<value>[A-Za-z0-9_-]{43})").Groups["value"].Value;
            run.Plant("admin-enrolment", value);

            var key = Regex.Match(printed, @"(?<key>records/admin_recovery/\S+\.json)").Groups["key"].Value;
            foreach (var (name, text) in await bucket.DumpAsync(key))
            {
                run.Capture(name, text);
            }

            // The redeem's response holds the new Session by design, so it isn't captured; it mustn't hold the value.
            using var redeemed = await host.RedeemEnrolmentAsync(value, session: cookie);
            Assert.Equal(HttpStatusCode.OK, redeemed.StatusCode);
            var body = await redeemed.Content.ReadAsStringAsync(CanaryFlowContext.Cancellation);
            Assert.DoesNotContain(value, body, StringComparison.Ordinal);
            using (var json = System.Text.Json.JsonDocument.Parse(body))
            {
                run.Plant("admin-enrolment-csrf-token", json.RootElement.GetProperty("csrfToken").GetString()!);
            }

            run.Plant("admin-enrolment-session-id", Admins.AdminHost.CookieValue(redeemed, Admins.AdminHost.Cookie)!);

            using var again = await host.RedeemEnrolmentAsync(value);
            run.Capture("used enrolment response", await ResponseTextAsync(again));
            Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);
        }

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 1.26's Admin Recovery Codes on the real Host.Admin at Trace, with the OpenBao stand-in
    /// computing the Deployment HMAC. A seeded Admin who isn't the Owner issues a code; normally
    /// they confirm and redeem it, getting a recovery Session; failing, a wrong code and the
    /// unconfirmed one are refused. The code, in both its spellings, must appear in no log or
    /// table, and no captured response but the issue's, which holds it by design and is left out.
    /// </summary>
    private static async Task RecoveryCodeAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        await host.ClaimedAsync();
        var (cookie, csrf, _) = await host.InsertSetupAdminAsync();
        using var key = new Admins.SoftwareAuthenticator();
        await host.RegisterAsync(cookie, csrf, key);

        var (code, issueId) = await host.IssueRecoveryCodeAsync(cookie, csrf);
        run.Plant("admin-recovery-code", code);
        run.Plant("admin-recovery-code-normalized", code.Replace("-", string.Empty, StringComparison.Ordinal));

        if (failing)
        {
            var wrong = run.Plant("admin-wrong-recovery-code", "ZZZZ-ZZZY-ZZZX-ZZZW");
            using var refused = await host.RedeemAsync(wrong.Value);
            run.Capture("wrong recovery code response", await ResponseTextAsync(refused));
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);

            using var unconfirmed = await host.RedeemAsync(code);
            run.Capture("unconfirmed recovery code response", await ResponseTextAsync(unconfirmed));
            Assert.Equal(HttpStatusCode.BadRequest, unconfirmed.StatusCode);
        }
        else
        {
            using (var confirmed = await host.ConfirmRecoveryCodeAsync(cookie, csrf, issueId))
            {
                run.Capture("confirm response", await ResponseTextAsync(confirmed));
                Assert.Equal(HttpStatusCode.NoContent, confirmed.StatusCode);
            }

            // The redeem's response holds the new Session by design, so only its body is captured.
            using var redeemed = await host.RedeemAsync(code.ToLowerInvariant());
            Assert.Equal(HttpStatusCode.OK, redeemed.StatusCode);
            var recovery = Admins.AdminHost.CookieValue(redeemed, Admins.AdminHost.Cookie)!;
            var body = await redeemed.Content.ReadAsStringAsync(CanaryFlowContext.Cancellation);
            Assert.DoesNotContain(code, body, StringComparison.OrdinalIgnoreCase);
            using (var json = System.Text.Json.JsonDocument.Parse(body))
            {
                run.Plant("admin-recovery-csrf-token", json.RootElement.GetProperty("csrfToken").GetString()!);
            }

            run.Plant("admin-recovery-session-id", recovery);
        }

        run.Plant("admin-setup-session-id", cookie);
        run.Plant("admin-setup-csrf-token", csrf);

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 1.27: the Owner's Session and CSRF token through every Tenant route: a creation, the
    /// list, the Operation on the Tenant path and a retry, or each one's refusals.
    /// </summary>
    private static async Task TenantsAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        var (cookie, csrf, _) = await host.OwnerSessionAsync();
        run.Plant("admin-session-id", cookie);
        run.Plant("admin-csrf-token", csrf);

        const string tenants = "/api/v1/deployment/tenants";
        var unknown = Gatekeep.Kernel.Identifiers.PublicId.Format(Gatekeep.Kernel.Identifiers.PublicIdType.Operation, Guid.CreateVersion7());

        if (failing)
        {
            using (var reserved = await host.SendAsync(HttpMethod.Post, tenants, cookie, csrf, Admins.AdminHost.Origin, """{"name":"Acme","subdomain":"admin","label":"dev"}"""))
            {
                run.Capture("refused creation response", await ResponseTextAsync(reserved));
                Assert.Equal(HttpStatusCode.BadRequest, reserved.StatusCode);
            }

            using (var malformed = await host.SendAsync(HttpMethod.Post, tenants, cookie, csrf, Admins.AdminHost.Origin, "{"))
            {
                run.Capture("malformed creation response", await ResponseTextAsync(malformed));
                Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
            }

            using (var cursor = await host.SendAsync(HttpMethod.Get, $"{tenants}?cursor=nope", cookie))
            {
                run.Capture("malformed cursor response", await ResponseTextAsync(cursor));
                Assert.Equal(HttpStatusCode.BadRequest, cursor.StatusCode);
            }

            using var retry = await host.SendAsync(HttpMethod.Post, $"/api/v1/deployment/operations/{unknown}/retry", cookie, csrf, Admins.AdminHost.Origin);
            run.Capture("unknown retry response", await ResponseTextAsync(retry));
            Assert.Equal(HttpStatusCode.NotFound, retry.StatusCode);
        }
        else
        {
            string tenant;
            string operation;
            using (var created = await host.SendAsync(HttpMethod.Post, tenants, cookie, csrf, Admins.AdminHost.Origin, """{"name":"Acme","subdomain":"acme","label":"dev"}"""))
            {
                var text = await ResponseTextAsync(created);
                run.Capture("creation response", text);
                Assert.Equal(HttpStatusCode.Accepted, created.StatusCode);
                using var json = System.Text.Json.JsonDocument.Parse(await created.Content.ReadAsStringAsync(CanaryFlowContext.Cancellation));
                tenant = json.RootElement.GetProperty("tenant").GetProperty("id").GetString()!;
                operation = json.RootElement.GetProperty("operation").GetProperty("id").GetString()!;
            }

            using (var list = await host.SendAsync(HttpMethod.Get, tenants, cookie))
            {
                run.Capture("list response", await ResponseTextAsync(list));
                Assert.Equal(HttpStatusCode.OK, list.StatusCode);
            }

            using (var read = await host.SendAsync(HttpMethod.Get, $"/api/v1/tenants/{tenant}/operations/{operation}", cookie))
            {
                run.Capture("operation response", await ResponseTextAsync(read));
                Assert.Equal(HttpStatusCode.OK, read.StatusCode);
            }

            using var retry = await host.SendAsync(HttpMethod.Post, $"/api/v1/deployment/operations/{operation}/retry", cookie, csrf, Admins.AdminHost.Origin);
            run.Capture("retry response", await ResponseTextAsync(retry));
            Assert.Equal(HttpStatusCode.Conflict, retry.StatusCode);
        }

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 1.28: the Owner's Session and CSRF token through the switcher's list, the label read,
    /// the Tenant-surface begin and complete and a Prod removal; failing, a mismatched page Tenant, a
    /// malformed body, an unconfirmed removal and a refused begin.
    /// </summary>
    private static async Task TenantLabelAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        var tenant = await Tenancy.TenantRequests.InsertAsync(host, "prod");
        var (cookie, csrf, _, authenticators) = await Tenancy.TenantRequests.OwnerOfAsync(host, tenant);
        run.Plant("admin-session-id", cookie);
        run.Plant("admin-csrf-token", csrf);
        var id = Tenancy.TenantRequests.Id(tenant);

        using (var list = await host.SendAsync(HttpMethod.Get, Tenancy.TenantRequests.MyTenantsPath, cookie))
        {
            run.Capture("my tenants response", await ResponseTextAsync(list));
            Assert.Equal(HttpStatusCode.OK, list.StatusCode);
        }

        using (var read = await Tenancy.TenantRequests.GetLabelAsync(host, cookie, tenant))
        {
            run.Capture("label response", await ResponseTextAsync(read));
            Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        }

        if (failing)
        {
            using (var mismatch = await Tenancy.TenantRequests.SetLabelAsync(host, cookie, csrf, tenant, "dev", "ten_other"))
            {
                run.Capture("mismatch response", await ResponseTextAsync(mismatch));
                Assert.Equal(HttpStatusCode.Conflict, mismatch.StatusCode);
            }

            using (var malformed = await Tenancy.TenantRequests.SetBodyAsync(host, cookie, csrf, Tenancy.TenantRequests.LabelPath(tenant), "{", id))
            {
                run.Capture("malformed label response", await ResponseTextAsync(malformed));
                Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
            }

            using (var unconfirmed = await Tenancy.TenantRequests.SetLabelAsync(host, cookie, csrf, tenant, "dev"))
            {
                run.Capture("unconfirmed removal response", await ResponseTextAsync(unconfirmed));
                Assert.Equal(HttpStatusCode.Forbidden, unconfirmed.StatusCode);
            }

            var (refused, _) = await Tenancy.TenantRequests.BeginAsync(host, cookie, csrf, tenant, """{"action":"self.credentials.add","target":null}""");
            using (refused)
            {
                run.Capture("refused begin response", await ResponseTextAsync(refused));
                Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            }
        }
        else
        {
            var (begin, options) = await Tenancy.TenantRequests.BeginAsync(host, cookie, csrf, tenant, """{"action":"tenant.label.manage","target":null}""");
            using (begin)
            {
                run.Capture("tenant begin response", await ResponseTextAsync(begin));
                Assert.Equal(HttpStatusCode.OK, begin.StatusCode);
            }

            using (var complete = await host.CompleteAssertionAsync(cookie, csrf, authenticators[0].Assert(options, Admins.AdminHost.Origin)))
            {
                run.Capture("complete response", await ResponseTextAsync(complete));
                Assert.Equal(HttpStatusCode.NoContent, complete.StatusCode);
            }

            using var removed = await Tenancy.TenantRequests.SetLabelAsync(host, cookie, csrf, tenant, "staging");
            run.Capture("removal response", await ResponseTextAsync(removed));
            Assert.Equal(HttpStatusCode.OK, removed.StatusCode);
        }

        foreach (var authenticator in authenticators)
        {
            authenticator.Dispose();
        }

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 7.4: a Viewer's Session reading the Tenant's Log by outcome; failing, a cross-Tenant read,
    /// which writes the rejection to the other Tenant's Log, and malformed filters, cursor and range.
    /// Story 7.5: the Viewer and an Editor open one event, the Editor's with its raw detail; failing,
    /// an unknown event, a malformed event ID, another Tenant's event through this Tenant's path
    /// (the RLS 404), and an event read on a Tenant path the Admin holds no role in (the 403).
    /// </summary>
    private static async Task TenantLogsAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        var tenant = await host.InsertTenantAsync();
        var (cookie, csrf, _) = await Tenancy.TenantRequests.RoleSessionAsync(host, tenant, "viewer");
        run.Plant("admin-session-id", cookie);
        run.Plant("admin-csrf-token", csrf);
        var path = $"/api/v1/tenants/{Tenancy.TenantRequests.Id(tenant)}/logs";
        var eventId = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO audit_event (tenant_id, id, type_code, actor_kind) VALUES ('{tenant}', '{eventId}', 'operations.job.dead', 'system')");
        var eventPath = $"{path}/{PublicId.Format(PublicIdType.AuditEvent, eventId)}";

        if (failing)
        {
            // An unknown event and a malformed ID read nothing.
            using (var unknown = await host.SendAsync(HttpMethod.Get, $"{path}/{PublicId.Format(PublicIdType.AuditEvent, Guid.CreateVersion7())}", cookie))
            {
                run.Capture("unknown event response", await ResponseTextAsync(unknown));
                Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
            }

            using (var malformed = await host.SendAsync(HttpMethod.Get, $"{path}/evt_x", cookie))
            {
                run.Capture("malformed event response", await ResponseTextAsync(malformed));
                Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
            }

            // Another Tenant's event, through this Tenant's path, is found as an unknown one is: 404.
            var other = await host.InsertTenantAsync();
            var theirs = Guid.CreateVersion7();
            await PostgresFixture.ExecuteAsync(
                host.Superuser,
                $"INSERT INTO audit_event (tenant_id, id, type_code, actor_kind) VALUES ('{other}', '{theirs}', 'operations.job.dead', 'system')");
            using (var hidden = await host.SendAsync(HttpMethod.Get, $"{path}/{PublicId.Format(PublicIdType.AuditEvent, theirs)}", cookie))
            {
                run.Capture("other Tenant's event response", await ResponseTextAsync(hidden));
                Assert.Equal(HttpStatusCode.NotFound, hidden.StatusCode);
            }

            // An event read on a Tenant path the Admin holds no role in is the 403 role refusal,
            // which writes the rejection to that Tenant's Log; so is the search, and malformed
            // filters read nothing.
            using (var refusedEvent = await host.SendAsync(HttpMethod.Get, $"/api/v1/tenants/{Tenancy.TenantRequests.Id(other)}/logs/{PublicId.Format(PublicIdType.AuditEvent, eventId)}", cookie))
            {
                run.Capture("role-less Tenant event response", await ResponseTextAsync(refusedEvent));
                Assert.Equal(HttpStatusCode.Forbidden, refusedEvent.StatusCode);
            }

            using (var refused = await host.SendAsync(HttpMethod.Get, $"/api/v1/tenants/{Tenancy.TenantRequests.Id(other)}/logs", cookie))
            {
                run.Capture("cross-Tenant logs response", await ResponseTextAsync(refused));
                Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
            }

            foreach (var query in new[] { "?outcome=maybe", "?cursor=evt_x", "?user=not%20an%20id", "?from=2026-01-01" })
            {
                using var malformed = await host.SendAsync(HttpMethod.Get, path + query, cookie);
                run.Capture($"malformed logs response {query}", await ResponseTextAsync(malformed));
                Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
            }
        }
        else
        {
            using var read = await host.SendAsync(HttpMethod.Get, path + "?outcome=failure", cookie);
            run.Capture("logs response", await ResponseTextAsync(read));
            Assert.Equal(HttpStatusCode.OK, read.StatusCode);

            using var summary = await host.SendAsync(HttpMethod.Get, eventPath, cookie);
            run.Capture("event summary response", await ResponseTextAsync(summary));
            Assert.Equal(HttpStatusCode.OK, summary.StatusCode);

            var (editorCookie, editorCsrf, _) = await Tenancy.TenantRequests.RoleSessionAsync(host, tenant, "editor");
            run.Plant("editor-session-id", editorCookie);
            run.Plant("editor-csrf-token", editorCsrf);
            using var detail = await host.SendAsync(HttpMethod.Get, eventPath, editorCookie);
            run.Capture("event detail response", await ResponseTextAsync(detail));
            Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
        }

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 5.1: a User signs up through Hosted Login with a canary password, then a Viewer's Session lists the Tenant's
    /// Users and searches them by every field. The password, the verification link, the Admin Session and every response
    /// are scanned: no response holds the password, its stored hash, the link or the User's internal UUID. Failing,
    /// malformed searches and another Tenant's path (the audited 403) are sent first. Story 5.2: the link, opened in the
    /// browser that signed up, verifies the User and signs it in, so it has a live Session; the Viewer then opens the
    /// User's detail, which must hold none of the above, nor the Session cookie, its row UUID or its identifier hash in hex
    /// or base64; since Story 5.4 it holds the Session's public <c>ses_</c> ID. Failing, a malformed and an unknown User ID
    /// (404) and another Tenant's path (403). Story 5.4: an Editor revokes that Session by its <c>ses_</c> ID, revokes all,
    /// blocks and unblocks the User; failing, an unknown Session (404), a second block (409) and an unblock of a User not
    /// blocked (409). No response or log holds the identifier hash or the cookie.
    /// </summary>
    private static async Task TenantUsersAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.users.test";
        const string hostB = "canary-b.users.test";
        const string email = "canary.users@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        var password = run.Plant("signup-password");

        var captured = new CapturedConsole();
        // Hosted stays up until the User, still unverified, has been searched by status: then its link signs it in.
        await using var hosted = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        });
        var browser = await flow.BeginAsync(hosted, hostA);
        using (var signup = await browser.OpenAsync(email))
        using (var verify = await browser.CreateAsync(signup, email, password.Value))
        {
            Assert.Equal("verify_email", verify.RootElement.GetProperty("step").GetString());
        }

        var link = hosted.Jobs.LastLink();
        run.Plant("verification-link", link);
        run.Plant("verification-link-random", link[(link.IndexOf('.', StringComparison.Ordinal) + 1)..]);

        var userId = await flow.Database.ScalarAsync<Guid>($"SELECT id FROM \"user\" WHERE tenant_id = '{flow.TenantA}' AND email = '{email}'");
        var hash = await flow.Database.ScalarAsync<string>($"SELECT password_hash FROM password_credential WHERE tenant_id = '{flow.TenantA}' AND user_id = '{userId}'");

        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, flow.Database.Name, DebugArguments);
        var (cookie, csrf, _) = await Tenancy.TenantRequests.RoleSessionAsync(host, flow.TenantA, "viewer");
        run.Plant("admin-session-id", cookie);
        run.Plant("admin-csrf-token", csrf);
        var path = $"/api/v1/tenants/{Tenancy.TenantRequests.Id(flow.TenantA)}/users";

        if (failing)
        {
            foreach (var query in new[] { "?field=name&value=x", "?value=x", "?field=status&value=suspended", "?field=user&value=abc", "?field=connection&value=google", "?cursor=abc" })
            {
                using var malformed = await host.SendAsync(HttpMethod.Get, path + query, cookie);
                run.Capture($"malformed users response {query}", await ResponseTextAsync(malformed));
                Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
            }

            // Another Tenant's path, where the Admin holds no role: the audited 403, which reads nothing.
            using var refused = await host.SendAsync(HttpMethod.Get, $"/api/v1/tenants/{Tenancy.TenantRequests.Id(flow.Flow.B.TenantId)}/users", cookie);
            run.Capture("cross-Tenant users response", await ResponseTextAsync(refused));
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        }

        var publicId = PublicId.Format(PublicIdType.User, userId);

        // Story 5.1's status search, while the User is still unverified.
        using (var unverified = await host.SendAsync(HttpMethod.Get, path + "?field=status&value=unverified", cookie))
        {
            var text = await ResponseTextAsync(unverified);
            run.Capture("users response ?field=status&value=unverified", text);
            Assert.Equal(HttpStatusCode.OK, unverified.StatusCode);
            Assert.Contains(publicId, text, StringComparison.Ordinal);
            Assert.DoesNotContain(hash, text, StringComparison.Ordinal);
            Assert.DoesNotContain(userId.ToString("D"), text, StringComparison.OrdinalIgnoreCase);
        }

        // Story 5.2: the link in the browser that signed up verifies the User and starts its Session (Story 4.7).
        using (var verified = await browser.OpenLinkAsync(link))
        {
            run.Plant("session-cookie", browser.Http.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);
        }

        foreach (var query in new[]
        {
            string.Empty,
            "?field=email&value=CANARY.USERS%40example.test",
            $"?field=user&value={publicId}",
            "?field=connection&value=database",
            "?field=status&value=active",
        })
        {
            using var read = await host.SendAsync(HttpMethod.Get, path + query, cookie);
            var text = await ResponseTextAsync(read);
            run.Capture($"users response {query}", text);
            Assert.Equal(HttpStatusCode.OK, read.StatusCode);
            Assert.Contains(publicId, text, StringComparison.Ordinal);
            Assert.DoesNotContain(hash, text, StringComparison.Ordinal);
            Assert.DoesNotContain(userId.ToString("D"), text, StringComparison.OrdinalIgnoreCase);
        }

        // Story 5.2: the signed-in User's detail.
        var sessionId = await flow.Database.ScalarAsync<Guid>($"SELECT id FROM user_session WHERE tenant_id = '{flow.TenantA}' AND user_id = '{userId}'");
        var idHash = await flow.Database.ScalarAsync<byte[]>($"SELECT id_hash FROM user_session WHERE tenant_id = '{flow.TenantA}' AND id = '{sessionId}'");
        if (failing)
        {
            foreach (var id in new[] { "abc", PublicId.Format(PublicIdType.User, Guid.CreateVersion7()), PublicId.Format(PublicIdType.Session, sessionId) })
            {
                using var missing = await host.SendAsync(HttpMethod.Get, $"{path}/{id}", cookie);
                run.Capture($"unknown user response {id}", await ResponseTextAsync(missing));
                Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
            }

            using var refused = await host.SendAsync(
                HttpMethod.Get, $"/api/v1/tenants/{Tenancy.TenantRequests.Id(flow.Flow.B.TenantId)}/users/{publicId}", cookie);
            run.Capture("cross-Tenant user response", await ResponseTextAsync(refused));
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        }

        using (var detail = await host.SendAsync(HttpMethod.Get, $"{path}/{publicId}", cookie))
        {
            var text = await ResponseTextAsync(detail);
            run.Capture("user detail response", text);
            Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
            Assert.Contains(publicId, text, StringComparison.Ordinal);
            // The live Session is listed, by its times, method and, since Story 5.4, its public ses_ ID for Revoke.
            Assert.Contains(PublicId.Format(PublicIdType.Session, sessionId), text, StringComparison.Ordinal);
            Assert.Contains("\"methods\":[\"pwd\"]", text, StringComparison.Ordinal);
            foreach (var hidden in new[]
            {
                hash,
                userId.ToString("D"),
                sessionId.ToString("D"),
                sessionId.ToString("N"),
                Convert.ToHexString(idHash),
                Convert.ToBase64String(idHash),
                Convert.ToBase64String(idHash).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
            })
            {
                Assert.DoesNotContain(hidden, text, StringComparison.OrdinalIgnoreCase);
            }
        }

        // Story 5.3: an Editor creates a User and sends it a setup link, which Hosted Login opens to set a canary password.
        // The link goes only to custody, recorded by the stand-in as the job's credential; it and its hash, and the password
        // and its hash, must appear in no response, log or table.
        var transit = new Users.UserCreateApiTests.PayloadTransit(host);
        var (editor, editorCsrf, _) = await Tenancy.TenantRequests.RoleSessionAsync(host, flow.TenantA, "editor");
        run.Plant("editor-session-id", editor);
        run.Plant("editor-csrf-token", editorCsrf);
        IEnumerable<(string, string)> page = [(Tenancy.TenantRequests.Header, Tenancy.TenantRequests.Id(flow.TenantA))];
        const string adminEmail = "canary.created@example.test";

        string createdId;
        using (var created = await host.SendAsync(HttpMethod.Post, path, editor, editorCsrf, Admins.AdminHost.Origin, $$"""{"email":"{{adminEmail}}"}""", page))
        {
            var text = await ResponseTextAsync(created);
            run.Capture("create user response", text);
            Assert.Equal(HttpStatusCode.Created, created.StatusCode);
            using var json = System.Text.Json.JsonDocument.Parse(await created.Content.ReadAsStringAsync(CanaryFlowContext.Cancellation));
            createdId = json.RootElement.GetProperty("id").GetString()!;
        }

        if (failing)
        {
            using var taken = await host.SendAsync(HttpMethod.Post, path, editor, editorCsrf, Admins.AdminHost.Origin, $$"""{"email":"{{adminEmail.ToUpperInvariant()}}"}""", page);
            run.Capture("duplicate create user response", await ResponseTextAsync(taken));
            Assert.Equal(HttpStatusCode.Conflict, taken.StatusCode);

            using var invalid = await host.SendAsync(HttpMethod.Post, path, editor, editorCsrf, Admins.AdminHost.Origin, """{"email":"x"}""", page);
            run.Capture("invalid create user response", await ResponseTextAsync(invalid));
            Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);

            // The signed-in User is verified: 409, and no link.
            using var verifiedUser = await host.SendAsync(HttpMethod.Post, $"{path}/{publicId}/verification", editor, editorCsrf, Admins.AdminHost.Origin, headers: page);
            run.Capture("verified user verification response", await ResponseTextAsync(verifiedUser));
            Assert.Equal(HttpStatusCode.Conflict, verifiedUser.StatusCode);

            using var unknown = await host.SendAsync(
                HttpMethod.Post, $"{path}/{PublicId.Format(PublicIdType.User, Guid.CreateVersion7())}/verification", editor, editorCsrf, Admins.AdminHost.Origin, headers: page);
            run.Capture("unknown user verification response", await ResponseTextAsync(unknown));
            Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        }

        using (var sent = await host.SendAsync(HttpMethod.Post, $"{path}/{createdId}/verification", editor, editorCsrf, Admins.AdminHost.Origin, headers: page))
        {
            run.Capture("send verification response", await ResponseTextAsync(sent));
            Assert.Equal(HttpStatusCode.Accepted, sent.StatusCode);
        }

        var setupLink = Assert.Single(transit.Encrypted).Plaintext;
        run.Plant("setup-link", setupLink);
        run.Plant("setup-link-random", setupLink[(setupLink.IndexOf('.', StringComparison.Ordinal) + 1)..]);
        // Its stored hash is in one_time_token by design, so it isn't a canary: no response or log may hold it.
        var setupLinkHash = SHA256.HashData(Encoding.ASCII.GetBytes(setupLink));
        var setupPassword = run.Plant("setup-password");

        var setupBrowser = new Identity.SignUpBrowser(new Protocol.HostedBrowser(hosted, hostA), Protocol.Pkce.New());
        using (var opened = await setupBrowser.OpenLinkAsync(setupLink))
        {
            run.Capture("set password step", opened.RootElement.GetRawText());
            Assert.Equal(Gatekeep.Modules.Protocol.Contracts.StepNames.SetPassword, opened.RootElement.GetProperty("step").GetString());
        }

        if (failing)
        {
            using var mismatch = await setupBrowser.PostAsync(
                Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SetupCompletePath,
                new { token = setupLink, password = setupPassword.Value, confirm = setupPassword.Value + "x" },
                Identity.SignUpFlow.ResetCsrf(setupLink));
            run.Capture("set password mismatch step", mismatch.RootElement.GetRawText());
            Assert.Equal(Gatekeep.Modules.Protocol.Contracts.StepNames.SetPassword, mismatch.RootElement.GetProperty("step").GetString());
        }

        using (var set = await setupBrowser.PostAsync(
                   Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SetupCompletePath,
                   new { token = setupLink, password = setupPassword.Value, confirm = setupPassword.Value },
                   Identity.SignUpFlow.ResetCsrf(setupLink)))
        {
            run.Capture("password set step", set.RootElement.GetRawText());
            Assert.Equal(Gatekeep.Modules.Protocol.Contracts.StepNames.PasswordChanged, set.RootElement.GetProperty("step").GetString());
        }

        Assert.True(PublicId.TryParse(PublicIdType.User, createdId, out var createdUser));
        var setupHash = await flow.Database.ScalarAsync<string>(
            $"SELECT password_hash FROM password_credential WHERE tenant_id = '{flow.TenantA}' AND user_id = '{createdUser}' AND status = 'active'");

        using (var createdDetail = await host.SendAsync(HttpMethod.Get, $"{path}/{createdId}", cookie))
        {
            run.Capture("created user detail response", await ResponseTextAsync(createdDetail));
            Assert.Equal(HttpStatusCode.OK, createdDetail.StatusCode);
        }

        // Story 5.4: the Editor revokes the signed-in User's Session by its ses_ ID, then all of them, then blocks and unblocks
        // the User. Each is a 204 with no body.
        var userPath = $"{path}/{publicId}";
        var sessionPublicId = PublicId.Format(PublicIdType.Session, sessionId);
        if (failing)
        {
            foreach (var id in new[] { "abc", PublicId.Format(PublicIdType.Session, Guid.CreateVersion7()), PublicId.Format(PublicIdType.User, userId) })
            {
                using var unknownSession = await host.SendAsync(HttpMethod.Delete, $"{userPath}/sessions/{id}", editor, editorCsrf, Admins.AdminHost.Origin, headers: page);
                run.Capture($"unknown session revoke response {id}", await ResponseTextAsync(unknownSession));
                Assert.Equal(HttpStatusCode.NotFound, unknownSession.StatusCode);
            }

            using var notBlocked = await host.SendAsync(HttpMethod.Post, $"{userPath}/unblock", editor, editorCsrf, Admins.AdminHost.Origin, headers: page);
            run.Capture("unblock of a User not blocked response", await ResponseTextAsync(notBlocked));
            Assert.Equal(HttpStatusCode.Conflict, notBlocked.StatusCode);

            // A Viewer can't revoke: the audited 403.
            using var viewerRevoke = await host.SendAsync(HttpMethod.Delete, $"{userPath}/sessions/{sessionPublicId}", cookie, csrf, Admins.AdminHost.Origin, headers: page);
            run.Capture("viewer session revoke response", await ResponseTextAsync(viewerRevoke));
            Assert.Equal(HttpStatusCode.Forbidden, viewerRevoke.StatusCode);
        }

        foreach (var (method, route, name) in new[]
        {
            (HttpMethod.Delete, $"{userPath}/sessions/{sessionPublicId}", "session revoke"),
            (HttpMethod.Delete, $"{userPath}/sessions", "revoke all sessions"),
            (HttpMethod.Post, $"{userPath}/block", "block"),
        })
        {
            using var done = await host.SendAsync(method, route, editor, editorCsrf, Admins.AdminHost.Origin, headers: page);
            var text = await ResponseTextAsync(done);
            run.Capture($"{name} response", text);
            Assert.Equal(HttpStatusCode.NoContent, done.StatusCode);
        }

        if (failing)
        {
            using var again = await host.SendAsync(HttpMethod.Post, $"{userPath}/block", editor, editorCsrf, Admins.AdminHost.Origin, headers: page);
            run.Capture("second block response", await ResponseTextAsync(again));
            Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        }

        using (var blockedDetail = await host.SendAsync(HttpMethod.Get, userPath, cookie))
        {
            var text = await ResponseTextAsync(blockedDetail);
            run.Capture("blocked user detail response", text);
            Assert.Equal(HttpStatusCode.OK, blockedDetail.StatusCode);
            Assert.Contains("\"status\":\"blocked\"", text, StringComparison.Ordinal);
            Assert.Contains("\"sessions\":[]", text, StringComparison.Ordinal);
        }

        using (var blockedSearch = await host.SendAsync(HttpMethod.Get, path + "?field=status&value=blocked", cookie))
        {
            var text = await ResponseTextAsync(blockedSearch);
            run.Capture("users response ?field=status&value=blocked", text);
            Assert.Equal(HttpStatusCode.OK, blockedSearch.StatusCode);
            Assert.Contains(publicId, text, StringComparison.Ordinal);
        }

        using (var unblocked = await host.SendAsync(HttpMethod.Post, $"{userPath}/unblock", editor, editorCsrf, Admins.AdminHost.Origin, headers: page))
        {
            run.Capture("unblock response", await ResponseTextAsync(unblocked));
            Assert.Equal(HttpStatusCode.NoContent, unblocked.StatusCode);
        }

        // Story 5.5: the Editor deletes the throwaway User it created, never the signed-in one: a 202 with the Tenant's
        // purge Operation, and the User is unknown at once. Its password hash, still in its table until the purge, is in
        // nothing answered or logged.
        var createdPath = $"{path}/{createdId}";
        if (failing)
        {
            using var viewerDelete = await host.SendAsync(HttpMethod.Delete, createdPath, cookie, csrf, Admins.AdminHost.Origin, headers: page);
            run.Capture("viewer delete user response", await ResponseTextAsync(viewerDelete));
            Assert.Equal(HttpStatusCode.Forbidden, viewerDelete.StatusCode);

            using var unknownDelete = await host.SendAsync(
                HttpMethod.Delete, $"{path}/{PublicId.Format(PublicIdType.User, Guid.CreateVersion7())}", editor, editorCsrf, Admins.AdminHost.Origin, headers: page);
            run.Capture("unknown delete user response", await ResponseTextAsync(unknownDelete));
            Assert.Equal(HttpStatusCode.NotFound, unknownDelete.StatusCode);
        }

        using (var deleted = await host.SendAsync(HttpMethod.Delete, createdPath, editor, editorCsrf, Admins.AdminHost.Origin, headers: page))
        {
            var text = await ResponseTextAsync(deleted);
            run.Capture("delete user response", text);
            Assert.Equal(HttpStatusCode.Accepted, deleted.StatusCode);
            Assert.Contains("\"type\":\"identity.user.purge\"", text, StringComparison.Ordinal);
            Assert.DoesNotContain(createdUser.ToString("D"), text, StringComparison.OrdinalIgnoreCase);
        }

        if (failing)
        {
            using var again = await host.SendAsync(HttpMethod.Delete, createdPath, editor, editorCsrf, Admins.AdminHost.Origin, headers: page);
            run.Capture("second delete user response", await ResponseTextAsync(again));
            Assert.Equal(HttpStatusCode.NotFound, again.StatusCode);
        }

        using (var deletedDetail = await host.SendAsync(HttpMethod.Get, createdPath, cookie))
        {
            run.Capture("deleted user detail response", await ResponseTextAsync(deletedDetail));
            Assert.Equal(HttpStatusCode.NotFound, deletedDetail.StatusCode);
        }

        // The signed-in User is untouched by the deletion.
        using (var kept = await host.SendAsync(HttpMethod.Get, userPath, cookie))
        {
            run.Capture("kept user detail response", await ResponseTextAsync(kept));
            Assert.Equal(HttpStatusCode.OK, kept.StatusCode);
        }

        // The stored hashes, by design in their tables, are in nothing this flow answered or logged.
        foreach (var output in run.Outputs.Append(new CanarySource("Hosted log", captured.Text)))
        {
            foreach (var hidden in new[]
            {
                Convert.ToHexString(idHash),
                Convert.ToBase64String(idHash),
                Convert.ToBase64String(idHash).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
                setupHash,
                Convert.ToHexString(setupLinkHash),
                Convert.ToBase64String(setupLinkHash),
                Convert.ToBase64String(setupLinkHash).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
            })
            {
                Assert.False(output.Text.Contains(hidden, StringComparison.OrdinalIgnoreCase), $"{output.Name} holds a stored hash.");
            }
        }

        // Everything Hosted logged, the sign-up and the link's sign-in both.
        run.Capture("Hosted log", captured.Text);
        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 7.7: the Deployment Owner's Session searching the Deployment Log and opening an event,
    /// with its raw detail; failing, malformed filters, an unknown and a malformed event ID, and both
    /// routes refused to an Admin who isn't the Deployment Owner (the audited 403).
    /// </summary>
    private static async Task DeploymentLogsAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        var (cookie, csrf, _) = await host.OwnerSessionAsync();
        run.Plant("admin-session-id", cookie);
        run.Plant("admin-csrf-token", csrf);
        const string path = "/api/v1/deployment/logs";
        var eventId = Guid.CreateVersion7();
        await PostgresFixture.ExecuteAsync(
            host.Superuser,
            $"INSERT INTO deployment_audit_event (id, type_code, actor_kind) VALUES ('{eventId}', 'operations.job.dead', 'system')");
        var eventPath = $"{path}/{PublicId.Format(PublicIdType.AuditEvent, eventId)}";

        if (failing)
        {
            using (var unknown = await host.SendAsync(HttpMethod.Get, $"{path}/{PublicId.Format(PublicIdType.AuditEvent, Guid.CreateVersion7())}", cookie))
            {
                run.Capture("unknown event response", await ResponseTextAsync(unknown));
                Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
            }

            using (var malformed = await host.SendAsync(HttpMethod.Get, $"{path}/evt_x", cookie))
            {
                run.Capture("malformed event response", await ResponseTextAsync(malformed));
                Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
            }

            foreach (var query in new[] { "?outcome=maybe", "?cursor=evt_x", "?admin=not%20an%20id", "?tenant=ten_x", "?from=2026-01-01" })
            {
                using var refused = await host.SendAsync(HttpMethod.Get, path + query, cookie);
                run.Capture($"malformed deployment logs response {query}", await ResponseTextAsync(refused));
                Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            }

            // Another Admin, Owner of a Tenant but not the Deployment Owner, is refused both routes.
            var tenant = await host.InsertTenantAsync();
            var (other, otherCsrf, _) = await Tenancy.TenantRequests.RoleSessionAsync(host, tenant, "owner");
            run.Plant("other-session-id", other);
            run.Plant("other-csrf-token", otherCsrf);
            foreach (var refusedPath in new[] { path, eventPath })
            {
                using var refused = await host.SendAsync(HttpMethod.Get, refusedPath, other);
                run.Capture($"non-Owner response {refusedPath}", await ResponseTextAsync(refused));
                Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
            }
        }
        else
        {
            using var read = await host.SendAsync(HttpMethod.Get, path, cookie);
            run.Capture("deployment logs response", await ResponseTextAsync(read));
            Assert.Equal(HttpStatusCode.OK, read.StatusCode);

            using var opened = await host.SendAsync(HttpMethod.Get, eventPath, cookie);
            run.Capture("deployment event response", await ResponseTextAsync(opened));
            Assert.Equal(HttpStatusCode.OK, opened.StatusCode);
        }

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 3.3: an Application's client secrets on the real Host.Admin at Trace and the real Protocol pipeline
    /// through the hosts' scrubbing logging. Normally an Owner creates a secret, uses it for a token, rotates,
    /// uses both, ends the old one now and revokes the new one; failing, a create with no fresh assertion, a
    /// rotation over the limit, a refused revoked secret at the token endpoint, and a revoke of an unknown
    /// secret. Each value and its random part must appear in no table, log or response but the 201 that shows
    /// it, whose items only are captured; a token response holds its token by design, so only its other fields are.
    /// </summary>
    private static async Task ApplicationSecretsAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string tenantHost = "canary.secrets.test";

        var database = await Protocol.ProtocolDatabase.CreateAsync(context.Postgres);
        run.Database = database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        var tenant = (await database.AddTenantAsync(tenantHost)).TenantId;
        Assert.True(await database.ProvisionAsync(context.Bao, tenant));

        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, database.Name, DebugArguments);
        var (cookie, csrf, _, authenticators) = await Tenancy.TenantRequests.OwnerOfAsync(host, tenant);
        run.Plant("admin-session-id", cookie);
        run.Plant("admin-csrf-token", csrf);
        var id = Tenancy.TenantRequests.Id(tenant);
        IEnumerable<(string, string)> page = [(Tenancy.TenantRequests.Header, id)];

        string app;
        using (var created = await host.SendAsync(
            HttpMethod.Post, $"/api/v1/tenants/{id}/applications", cookie, csrf, Admins.AdminHost.Origin, """{"name":"Canary worker","type":"machine"}""", page))
        {
            var text = await ResponseTextAsync(created);
            run.Capture("application response", text);
            Assert.Equal(HttpStatusCode.Created, created.StatusCode);
            // The captured text leads with the status and headers: the body alone is the JSON.
            using var json = System.Text.Json.JsonDocument.Parse(await created.Content.ReadAsStringAsync(CanaryFlowContext.Cancellation));
            app = json.RootElement.GetProperty("id").GetString()!;
        }

        var secrets = $"/api/v1/tenants/{id}/applications/{app}/secrets";

        async Task ConfirmAsync()
        {
            var (begin, options) = await Tenancy.TenantRequests.BeginAsync(
                host, cookie, csrf, tenant, System.Text.Json.JsonSerializer.Serialize(new { action = "tenant.client_secrets.manage", target = app }));
            using (begin)
            {
                run.Capture("secret begin response", await ResponseTextAsync(begin));
                Assert.Equal(HttpStatusCode.OK, begin.StatusCode);
            }

            using var complete = await host.CompleteAssertionAsync(cookie, csrf, authenticators[0].Assert(options, Admins.AdminHost.Origin));
            run.Capture("secret complete response", await ResponseTextAsync(complete));
            Assert.Equal(HttpStatusCode.NoContent, complete.StatusCode);
        }

        // Creates or rotates: plants the value and its random part, and captures only the items beside it.
        async Task<(string Secret, string Id)> CreateAsync(string name)
        {
            await ConfirmAsync();
            using var response = await host.SendAsync(HttpMethod.Post, secrets, cookie, csrf, Admins.AdminHost.Origin, headers: page);
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            using var json = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync(CanaryFlowContext.Cancellation));
            var secret = json.RootElement.GetProperty("secret").GetString()!;
            run.Plant($"{name}-client-secret", secret);
            run.Plant($"{name}-client-secret-random", secret[(secret.IndexOf('.', StringComparison.Ordinal) + 1)..]);
            var items = json.RootElement.GetProperty("items");
            run.Capture($"{name} secret items", items.GetRawText());
            return (secret, items[0].GetProperty("id").GetString()!);
        }

        async Task<HttpStatusCode> RevokeAsync(string name, string secretId)
        {
            await ConfirmAsync();
            using var response = await host.SendAsync(HttpMethod.Post, $"{secrets}/{secretId}/revoke", cookie, csrf, Admins.AdminHost.Origin, headers: page);
            run.Capture($"{name} revoke response", await ResponseTextAsync(response));
            return response.StatusCode;
        }

        var captured = new CapturedConsole();
        await using (var protocol = await Protocol.ProtocolHost.StartAsync(database.Hosted, context.Bao, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            async Task<string?> TokenAsync(string name, string secret)
            {
                using var token = await Protocol.ClientCredentialsTests.TokenAsync(protocol, tenantHost, app, secret);
                if (token.Status == HttpStatusCode.OK)
                {
                    run.Plant($"{name}-access-token", token.AccessToken);
                    run.Capture($"{name} token response", $"{token.Body.RootElement.GetProperty("token_type").GetString()} {token.Body.RootElement.GetProperty("expires_in").GetInt32()}");
                }
                else
                {
                    run.Capture($"{name} token response", token.Body.RootElement.GetRawText());
                }

                return token.Error;
            }

            if (failing)
            {
                using (var unconfirmed = await host.SendAsync(HttpMethod.Post, secrets, cookie, csrf, Admins.AdminHost.Origin, headers: page))
                {
                    run.Capture("unconfirmed create response", await ResponseTextAsync(unconfirmed));
                    Assert.Equal(HttpStatusCode.Forbidden, unconfirmed.StatusCode);
                }

                var first = await CreateAsync("first");
                await CreateAsync("second");
                await ConfirmAsync();
                using (var over = await host.SendAsync(HttpMethod.Post, secrets, cookie, csrf, Admins.AdminHost.Origin, headers: page))
                {
                    run.Capture("over-limit create response", await ResponseTextAsync(over));
                    Assert.Equal(HttpStatusCode.Conflict, over.StatusCode);
                }

                Assert.Equal(HttpStatusCode.OK, await RevokeAsync("first", first.Id));
                Assert.Equal("invalid_client", await TokenAsync("revoked", first.Secret));
                var wrong = run.Plant("client-secret-wrong", first.Secret[..(first.Secret.IndexOf('.', StringComparison.Ordinal) + 1)] + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24)));
                Assert.Equal("invalid_client", await TokenAsync("wrong", wrong.Value));
                Assert.Equal(HttpStatusCode.NotFound, await RevokeAsync("unknown", "sec_aaaaaaaaaaaaaaaaaaaaaaaaaa"));
            }
            else
            {
                var first = await CreateAsync("first");
                Assert.Null(await TokenAsync("first", first.Secret));
                var second = await CreateAsync("second");
                Assert.Null(await TokenAsync("overlapping", first.Secret));
                Assert.Null(await TokenAsync("second", second.Secret));

                using (var listed = await host.SendAsync(HttpMethod.Get, secrets, cookie))
                {
                    run.Capture("secrets list response", await ResponseTextAsync(listed));
                    Assert.Equal(HttpStatusCode.OK, listed.StatusCode);
                }

                Assert.Equal(HttpStatusCode.OK, await RevokeAsync("end-now", first.Id));
                Assert.Equal(HttpStatusCode.OK, await RevokeAsync("current", second.Id));
                Assert.Equal("invalid_client", await TokenAsync("ended", second.Secret));
            }
        }

        foreach (var authenticator in authenticators)
        {
            authenticator.Dispose();
        }

        run.Capture("Hosted log", captured.Text);
        Assert.Contains("connect/token", captured.Text, StringComparison.Ordinal);
        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 1.29: a Tenant's deletion, logging at Trace. Failing, an unconfirmed start, a
    /// confirmed one with a wrong typed host, an unconfirmed retry and a read of no deletion;
    /// succeeding, a confirmed start, its read and a confirmed retry of a deletion still running.
    /// </summary>
    private static async Task TenantDeletionAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        await using var host = await Admins.AdminHost.StartAsync(context.Postgres, null, DebugArguments);
        run.Database = host.Database;
        run.Plant("role-password", PostgresFixture.Password);
        var tenant = await Tenancy.TenantRequests.InsertAsync(host);
        var (cookie, csrf, _, authenticators) = await host.OwnerWithCredentialsAsync();
        run.Plant("admin-session-id", cookie);
        run.Plant("admin-csrf-token", csrf);
        var id = Tenancy.TenantRequests.Id(tenant);
        var path = $"/api/v1/deployment/tenants/{id}/deletion";
        var body = System.Text.Json.JsonSerializer.Serialize(new { confirmation = TestTenants.Host(tenant) });

        if (failing)
        {
            using (var unconfirmed = await host.SendAsync(HttpMethod.Post, path, cookie, csrf, Admins.AdminHost.Origin, body))
            {
                run.Capture("unconfirmed deletion response", await ResponseTextAsync(unconfirmed));
                Assert.Equal(HttpStatusCode.Forbidden, unconfirmed.StatusCode);
            }

            await host.ConfirmAsync(cookie, csrf, authenticators[0], "deployment.tenants.delete", id);
            using (var mismatch = await host.SendAsync(HttpMethod.Post, path, cookie, csrf, Admins.AdminHost.Origin, """{"confirmation":"wrong"}"""))
            {
                run.Capture("mismatched deletion response", await ResponseTextAsync(mismatch));
                Assert.Equal(HttpStatusCode.BadRequest, mismatch.StatusCode);
            }

            using (var retry = await host.SendAsync(HttpMethod.Post, path + "/retry", cookie, csrf, Admins.AdminHost.Origin))
            {
                run.Capture("unconfirmed retry response", await ResponseTextAsync(retry));
                Assert.Equal(HttpStatusCode.Forbidden, retry.StatusCode);
            }

            using var read = await host.SendAsync(HttpMethod.Get, path, cookie);
            run.Capture("no deletion response", await ResponseTextAsync(read));
            Assert.Equal(HttpStatusCode.NotFound, read.StatusCode);
        }
        else
        {
            await host.ConfirmAsync(cookie, csrf, authenticators[0], "deployment.tenants.delete", id);
            using (var started = await host.SendAsync(HttpMethod.Post, path, cookie, csrf, Admins.AdminHost.Origin, body))
            {
                run.Capture("deletion response", await ResponseTextAsync(started));
                Assert.Equal(HttpStatusCode.Accepted, started.StatusCode);
            }

            using (var read = await host.SendAsync(HttpMethod.Get, path, cookie))
            {
                run.Capture("deletion read response", await ResponseTextAsync(read));
                Assert.Equal(HttpStatusCode.OK, read.StatusCode);
            }

            await host.ConfirmAsync(cookie, csrf, authenticators[0], "deployment.tenants.delete", id);
            using var retry = await host.SendAsync(HttpMethod.Post, path + "/retry", cookie, csrf, Admins.AdminHost.Origin);
            run.Capture("retry response", await ResponseTextAsync(retry));
            Assert.Equal(HttpStatusCode.Conflict, retry.StatusCode);
        }

        foreach (var authenticator in authenticators)
        {
            authenticator.Dispose();
        }

        await host.StopAsync();
        run.Capture("Admin output", host.Output);
        Assert.Matches(@"""LogLevel"":""(?:Trace|Debug)""", host.Output);
    }

    /// <summary>
    /// Story 2.5: Client Credentials on the real Protocol pipeline at Trace, through the hosts' scrubbing
    /// logging, with a real machine client signing through the real Transit. Normally the client gets a
    /// token by both secret methods; failing, a wrong secret is refused at its Tenant and its real one
    /// at another Tenant. The client secret, its random part and every issued token must appear in no
    /// log or table; a token response holds its token by design, so only its other fields are captured.
    /// </summary>
    private static async Task ClientCredentialsAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.tokens.test";
        const string hostB = "canary-b.tokens.test";

        var database = await Protocol.ProtocolDatabase.CreateAsync(context.Postgres);
        run.Database = database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        var a = await database.AddTenantAsync(hostA);
        var b = await database.AddTenantAsync(hostB);
        Assert.True(await database.ProvisionAsync(context.Bao, a.TenantId));
        Assert.True(await database.ProvisionAsync(context.Bao, b.TenantId));

        var client = await database.CreateClientAsync(a.TenantId);
        run.Plant("client-secret", client.Secret);
        run.Plant("client-secret-random", client.Secret[(client.Secret.IndexOf('.', StringComparison.Ordinal) + 1)..]);

        var captured = new CapturedConsole();
        await using (var host = await Protocol.ProtocolHost.StartAsync(database.Hosted, context.Bao, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            if (failing)
            {
                var wrong = run.Plant("client-secret-wrong", client.Secret[..(client.Secret.IndexOf('.', StringComparison.Ordinal) + 1)] + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24)));
                using (var refused = await Protocol.ClientCredentialsTests.TokenAsync(host, hostA, client.ClientId, wrong.Value))
                {
                    run.Capture("wrong secret response", refused.Body.RootElement.GetRawText());
                    Assert.Equal("invalid_client", refused.Error);
                }

                using var cross = await Protocol.ClientCredentialsTests.TokenAsync(host, hostB, client.ClientId, client.Secret, "post");
                run.Capture("cross-Tenant response", cross.Body.RootElement.GetRawText());
                Assert.Equal("invalid_client", cross.Error);
            }
            else
            {
                foreach (var method in new[] { "basic", "post" })
                {
                    using var issued = await Protocol.ClientCredentialsTests.TokenAsync(host, hostA, client.ClientId, client.Secret, method);
                    Assert.Equal(HttpStatusCode.OK, issued.Status);
                    run.Plant($"access-token-{method}", issued.AccessToken);
                    run.Capture($"{method} token response", $"{issued.Body.RootElement.GetProperty("token_type").GetString()} {issued.Body.RootElement.GetProperty("expires_in").GetInt32()}");
                }
            }
        }

        run.Capture("Hosted log", captured.Text);
        Assert.Contains("connect/token", captured.Text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Story 2.9: the authorization code flow with PKCE on the real Protocol pipeline at Trace, through the
    /// hosts' scrubbing logging, with a real web client, the test-only sign-in and the real Transit. Normally
    /// a code is issued and redeemed for an access and an ID token; failing, a wrong verifier is refused,
    /// then the code is redeemed and replayed, which revokes its family. The client secret, the code, its
    /// random part, the verifier and every issued token must appear in no log or table; a response holds
    /// its code or tokens by design, so only its other fields are captured.
    /// </summary>
    private static async Task AuthorizationCodeAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.code.test";
        const string hostB = "canary-b.code.test";

        var flow = await Protocol.CodeFlowSetup.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.ClientA.Secret);
        run.Plant("client-secret-random", flow.ClientA.Secret[(flow.ClientA.Secret.IndexOf('.', StringComparison.Ordinal) + 1)..]);

        var pkce = Protocol.Pkce.New();
        run.Plant("code-verifier", pkce.Verifier);

        var captured = new CapturedConsole();
        await using (var host = await flow.StartHostAsync(logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            var code = await Protocol.CodeFlow.CodeAsync(host, hostA, flow.ClientA.ClientId, Protocol.CodeFlowSetup.Callback, pkce, flow.UserA);
            run.Plant("authorization-code", code);
            run.Plant("authorization-code-random", code[(code.IndexOf('.', StringComparison.Ordinal) + 1)..]);

            if (failing)
            {
                var wrong = Protocol.Pkce.New();
                run.Plant("code-verifier-wrong", wrong.Verifier);
                using (var refused = await Protocol.CodeFlow.ExchangeAsync(
                    host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Protocol.CodeFlowSetup.Callback, wrong.Verifier))
                {
                    run.Capture("wrong verifier response", refused.Body.RootElement.GetRawText());
                    Assert.Equal("invalid_grant", refused.Error);
                }
            }

            using (var issued = await Protocol.CodeFlow.ExchangeAsync(
                host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Protocol.CodeFlowSetup.Callback, pkce.Verifier))
            {
                Assert.Equal(HttpStatusCode.OK, issued.Status);
                run.Plant("access-token", issued.AccessToken);
                run.Plant("id-token", issued.Body.RootElement.GetProperty("id_token").GetString()!);
                run.Capture("token response", $"{issued.Body.RootElement.GetProperty("token_type").GetString()} {issued.Body.RootElement.GetProperty("expires_in").GetInt32()}");
            }

            if (failing)
            {
                using var replay = await Protocol.CodeFlow.ExchangeAsync(
                    host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Protocol.CodeFlowSetup.Callback, pkce.Verifier);
                run.Capture("replay response", replay.Body.RootElement.GetRawText());
                Assert.Equal("invalid_grant", replay.Error);
            }
        }

        run.Capture("Hosted log", captured.Text);
        Assert.Contains("connect/authorize", captured.Text, StringComparison.Ordinal);
        Assert.Contains("connect/token", captured.Text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Story 4.7: a sign-up through Hosted Login, through the real Protocol registration and the hosts' scrubbing logging,
    /// with the real Transit, then its verification link opened in the browser that signed up and the code it resumes to.
    /// The password and the link, and the link's random part, are canaries: the password reaches only the hasher, and the
    /// link travels only as job payload ciphertext and is stored only as its SHA-256, so neither may reach a table, an
    /// event or a log line. Failing, a password the policy refuses is submitted first, and the used link is opened again.
    /// Story 4.8: Tenant A sets a terms URL the sign-up accepts. It is stored by design, on the Tenant and on the User, so
    /// it isn't a canary, but no log line may hold it.
    /// </summary>
    private static async Task SignUpAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.signup.test";
        const string hostB = "canary-b.signup.test";
        const string email = "canary.signup@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        var termsUrl = $"https://terms.example.test/terms-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
        await flow.SetTermsAsync(flow.TenantA, termsUrl);
        run.Plant("role-password", PostgresFixture.Password);
        // Lower case, numbers and hyphens: three classes, at least 12 characters, and nothing of the email.
        var password = run.Plant("signup-password");

        var captured = new CapturedConsole();
        await using (var host = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            var browser = await flow.BeginAsync(host, hostA);
            using var signup = await browser.OpenAsync(email);

            if (failing)
            {
                // Lower case and numbers only: refused for its classes, with nothing written.
                var weak = run.Plant("signup-weak-password", $"cnryweak{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}");
                using var refused = await browser.CreateAsync(signup, email, weak.Value, acceptTerms: true);
                run.Capture("refused sign-up response", refused.RootElement.GetRawText());
                Assert.Equal("signup", refused.RootElement.GetProperty("step").GetString());
            }

            using var verify = await browser.CreateAsync(signup, email, password.Value, acceptTerms: true);
            run.Capture("sign-up response", verify.RootElement.GetRawText());
            Assert.Equal("verify_email", verify.RootElement.GetProperty("step").GetString());

            var link = host.Jobs.LastLink();
            run.Plant("verification-link", link);
            run.Plant("verification-link-random", link[(link.IndexOf('.', StringComparison.Ordinal) + 1)..]);

            using (var verified = await browser.OpenLinkAsync(link))
            {
                run.Capture("verified page step", verified.RootElement.GetRawText());
                Assert.Equal("email_verified", verified.RootElement.GetProperty("step").GetString());
                using var resumed = await browser.FollowAsync(verified.RootElement.GetProperty("data").GetProperty("location").GetString()!);
                Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
            }

            if (failing)
            {
                // The used link's page keeps its own link by design, so only its step name is captured.
                using var again = await browser.OpenLinkAsync(link);
                run.Capture("used link page", again.RootElement.GetProperty("step").GetString()!);
                Assert.Equal("link_expired", again.RootElement.GetProperty("step").GetString());
            }
        }

        run.Capture("Hosted log", captured.Text);
        Assert.Contains("login/api/signup", captured.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(termsUrl, captured.Text, StringComparison.Ordinal);
        Assert.Equal(1L, await flow.RowsAsync("user", $"terms_accepted_url = '{termsUrl}'"));
    }

    /// <summary>
    /// Story 4.9: a password sign-in through Hosted Login, through the real Protocol registration and the hosts' scrubbing
    /// logging, with the real Transit: Continue, the password, the Session cookie, the resumed code and its tokens. The
    /// password, the Session identifier, the code and every token are canaries: the password reaches only the verifier, and
    /// the Session is stored only as its SHA-256, so none may reach a table, an event or a log line. Failing, a wrong
    /// password and an unknown account are submitted first, each answered alike.
    /// </summary>
    private static async Task PasswordSignInAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.signin.test";
        const string hostB = "canary-b.signin.test";
        const string email = "canary.signin@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.Flow.ClientA.Secret);
        var password = run.Plant("signin-password");
        await flow.AddPasswordUserAsync(email, await Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.HashPasswordAsync(
            new Gatekeep.Kernel.Secrets.Secret<string>(password.Value)));

        var captured = new CapturedConsole();
        await using (var host = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            if (failing)
            {
                var wrong = run.Plant("signin-wrong-password");
                foreach (var address in new[] { email, "canary.nobody@example.test" })
                {
                    var refusedBrowser = await flow.BeginAsync(host, hostA);
                    using var refusedStep = await refusedBrowser.IdentifyAsync(address);
                    using var refused = await refusedBrowser.LogInAsync(refusedStep, wrong.Value);
                    run.Capture("refused sign-in response", refused.RootElement.GetProperty("data").GetRawText());
                    Assert.Equal("password", refused.RootElement.GetProperty("step").GetString());
                }
            }

            var browser = await flow.BeginAsync(host, hostA);
            run.Plant("code-verifier", browser.Pkce.Verifier);
            using var step = await browser.IdentifyAsync(email);
            run.Capture("password step", step.RootElement.GetProperty("data").GetRawText());
            using var redirect = await browser.LogInAsync(step, password.Value);
            run.Capture("sign-in response", redirect.RootElement.GetProperty("step").GetString()!);
            Assert.Equal("redirect", redirect.RootElement.GetProperty("step").GetString());
            run.Plant("session-cookie", browser.Http.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);

            using var resumed = await browser.FollowAsync(redirect.RootElement.GetProperty("data").GetProperty("location").GetString()!);
            Assert.Equal(HttpStatusCode.Found, resumed.StatusCode);
            var code = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(resumed.Headers.Location!.Query)["code"].ToString();
            run.Plant("authorization-code", code);
            run.Plant("authorization-code-random", code[(code.IndexOf('.', StringComparison.Ordinal) + 1)..]);

            using var issued = await Protocol.CodeFlow.ExchangeAsync(
                host, hostA, flow.Flow.ClientA.ClientId, flow.Flow.ClientA.Secret, code, Protocol.CodeFlowSetup.Callback, browser.Pkce.Verifier);
            Assert.Equal(HttpStatusCode.OK, issued.Status);
            run.Plant("access-token", issued.AccessToken);
            run.Plant("id-token", issued.Body.RootElement.GetProperty("id_token").GetString()!);
            run.Capture("token response", $"{issued.Body.RootElement.GetProperty("token_type").GetString()} {issued.Body.RootElement.GetProperty("expires_in").GetInt32()}");
        }

        run.Capture("Hosted log", captured.Text);
        Assert.Contains("login/api/password", captured.Text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Story 6.5a: a password sign-in under Always, the emailed code, "Secure your account" and the required Passkey, through
    /// Hosted Login's own routes. Six digits are too short to plant, so the code is checked directly: no log line and no response
    /// holds it as a number of its own, and the database holds only its HMAC.
    /// </summary>
    private static async Task FirstFactorEnrolmentAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.enrolment.test";
        const string hostB = "canary-b.enrolment.test";
        const string email = "canary.enrolment@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.Flow.ClientA.Secret);
        var password = run.Plant("enrolment-password");
        var (user, _) = await flow.AddPasswordUserAsync(email, await Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.HashPasswordAsync(
            new Gatekeep.Kernel.Secrets.Secret<string>(password.Value)));
        await Identity.EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);

        var captured = new CapturedConsole();
        var responses = new StringBuilder();
        string code;
        await using (var host = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            var browser = await flow.BeginAsync(host, hostA);
            using var step = await browser.IdentifyAsync(email);
            using var codeStep = await browser.LogInAsync(step, password.Value);
            responses.AppendLine(codeStep.RootElement.GetRawText());
            Assert.Equal("enrolment_code", codeStep.RootElement.GetProperty("step").GetString());
            code = Identity.EnrolmentFlow.CodeFor(host, user);

            var current = codeStep;
            if (failing)
            {
                var wrong = Identity.EnrolmentFlow.SubmitCodeAsync(browser, codeStep, code == "000000" ? "111111" : "000000");
                current = await wrong;
                responses.AppendLine(current.RootElement.GetRawText());
                Assert.Equal("code_incorrect", current.RootElement.GetProperty("data").GetProperty("error").GetString());
            }

            using var choice = await Identity.EnrolmentFlow.SubmitCodeAsync(browser, current, code);
            responses.AppendLine(choice.RootElement.GetRawText());
            using var offer = await Identity.EnrolmentFlow.ChooseAsync(browser, choice, "passkey");
            using var options = await Identity.EnrolmentFlow.OptionsAsync(browser, offer);
            using var authenticator = new Admins.SoftwareAuthenticator();
            using var created = await Identity.EnrolmentFlow.CreateAsync(
                browser, options, authenticator.Attest(options.RootElement.GetProperty("data").GetProperty("options"), browser.Http.Origin));
            responses.AppendLine(created.RootElement.GetRawText());
            Assert.Equal("recovery_codes", created.RootElement.GetProperty("step").GetString());
            run.Plant("session-cookie", browser.Http.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);
            if (!ReferenceEquals(current, codeStep))
            {
                current.Dispose();
            }
        }

        run.Capture("enrolment responses", responses.ToString());
        run.Capture("Hosted log", captured.Text);
        Assert.Contains("login/api/enrolment/email-code", captured.Text, StringComparison.Ordinal);
        var alone = new Regex($"(?<![0-9]){code}(?![0-9])");
        Assert.False(alone.IsMatch(captured.Text), "The email code reached the Hosted log.");
        Assert.False(alone.IsMatch(responses.ToString()), "The email code reached a Hosted Login response.");
        Assert.Equal(0L, await flow.CountAsync(
            $"SELECT count(*) FROM email_code WHERE tenant_id = '{flow.TenantA}' AND position(convert_to('{code}', 'UTF8') in code_hmac) > 0"));
    }

    /// <summary>
    /// Story 6.5b: a password sign-in under Always, the emailed code, the authenticator app's choice, its setup's reveal and the
    /// confirming code, through Hosted Login's own routes, the clock held mid-step. The seed (as hex) and the setup key are
    /// planted once the reveal returns them: no log line, audit row, job payload or table holds either, the database only the
    /// seed's Transit ciphertext. The reveal's own answer, the one place the setup key belongs, is not captured. The 6-digit
    /// code is checked directly, as the email code is.
    /// </summary>
    private static async Task TotpEnrolmentAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.totp.test";
        const string hostB = "canary-b.totp.test";
        const string email = "canary.totp@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.Flow.ClientA.Secret);
        var password = run.Plant("totp-password");
        var (user, _) = await flow.AddPasswordUserAsync(email, await Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.HashPasswordAsync(
            new Gatekeep.Kernel.Secrets.Secret<string>(password.Value)));
        await Identity.EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);

        var captured = new CapturedConsole();
        var responses = new StringBuilder();
        var time = new Identity.MidStepTime();
        string code;
        await using (var host = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, time: time, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            var browser = await flow.BeginAsync(host, hostA);
            using var step = await browser.IdentifyAsync(email);
            using var codeStep = await browser.LogInAsync(step, password.Value);
            using var choice = await Identity.EnrolmentFlow.SubmitCodeAsync(browser, codeStep, Identity.EnrolmentFlow.CodeFor(host, user));
            using var totp = await Identity.EnrolmentFlow.ChooseAsync(browser, choice, "totp");
            responses.AppendLine(totp.RootElement.GetRawText());
            Assert.Equal("enrolment_totp", totp.RootElement.GetProperty("step").GetString());

            // The reveal: its answer is the one place the setup key belongs, so it is read, never captured.
            var revealed = await Identity.TotpFlow.RevealAsync(browser, totp);
            var seed = await Identity.TotpFlow.SeedAsync(host, flow.TenantA, await Identity.TotpFlow.HeldCiphertextAsync(flow));
            Assert.Equal(Identity.Totp.Base32(seed), revealed.SetupKey);
            run.Plant("totp-setup-key", revealed.SetupKey);
            run.Plant("totp-seed", Convert.ToHexStringLower(seed));
            code = Identity.Totp.Compute(seed, time.Step);

            var current = totp;
            if (failing)
            {
                current = await Identity.TotpFlow.ConfirmAsync(browser, totp, Identity.TotpFlow.Wrong(seed, time.Step));
                responses.AppendLine(current.RootElement.GetRawText());
                Assert.Equal("code_incorrect", current.RootElement.GetProperty("data").GetProperty("error").GetString());
            }

            using var confirmed = await Identity.TotpFlow.ConfirmAsync(browser, current, code);
            responses.AppendLine(confirmed.RootElement.GetRawText());
            Assert.Equal("recovery_codes", confirmed.RootElement.GetProperty("step").GetString());
            run.Plant("session-cookie", browser.Http.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);
            if (!ReferenceEquals(current, totp))
            {
                current.Dispose();
            }
        }

        run.Capture("totp enrolment responses", responses.ToString());
        run.Capture("Hosted log", captured.Text);
        Assert.Contains("login/api/enrolment/totp/confirm", captured.Text, StringComparison.Ordinal);
        var alone = new Regex($"(?<![0-9]){code}(?![0-9])");
        Assert.False(alone.IsMatch(captured.Text), "The TOTP code reached the Hosted log.");
        Assert.False(alone.IsMatch(responses.ToString()), "The TOTP code reached a Hosted Login response.");
        Assert.Equal(1L, await flow.CountAsync($"SELECT count(*) FROM totp_factor WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}'"));
    }

    /// <summary>
    /// Story 6.7a: a password sign-in under Always for a User who holds an authenticator app, and "Enter your code", through
    /// Hosted Login's own routes, the clock held mid-step. The seed (as hex and as its setup key) is planted: no log line, audit
    /// row, job payload or table holds either, the database only the seed's Transit ciphertext. The 6-digit codes are checked
    /// directly. Failing, a wrong code comes first, answered <c>code_incorrect</c> and logged as authentication.mfa.failed.
    /// </summary>
    private static async Task MfaTotpChallengeAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.mfa.test";
        const string hostB = "canary-b.mfa.test";
        const string email = "canary.mfa@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.Flow.ClientA.Secret);
        var password = run.Plant("mfa-password");
        var (user, _) = await flow.AddPasswordUserAsync(email, await Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.HashPasswordAsync(
            new Gatekeep.Kernel.Secrets.Secret<string>(password.Value)));
        await Identity.EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);

        var captured = new CapturedConsole();
        var responses = new StringBuilder();
        var time = new Identity.MidStepTime();
        string code;
        await using (var host = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, time: time, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            var seed = await Identity.MfaFlow.AddFactorAsync(flow, host, user);
            run.Plant("totp-setup-key", Identity.Totp.Base32(seed));
            run.Plant("totp-seed", Convert.ToHexStringLower(seed));
            code = Identity.Totp.Compute(seed, time.Step);

            var browser = await flow.BeginAsync(host, hostA);
            using var step = await browser.IdentifyAsync(email);
            using var challenge = await browser.LogInAsync(step, password.Value);
            responses.AppendLine(challenge.RootElement.GetRawText());
            Assert.Equal("mfa_totp", challenge.RootElement.GetProperty("step").GetString());

            var current = challenge;
            if (failing)
            {
                current = await Identity.MfaFlow.VerifyAsync(browser, challenge, Identity.TotpFlow.Wrong(seed, time.Step));
                responses.AppendLine(current.RootElement.GetRawText());
                Assert.Equal("code_incorrect", current.RootElement.GetProperty("data").GetProperty("error").GetString());
            }

            using var redirect = await Identity.MfaFlow.VerifyAsync(browser, current, code);
            responses.AppendLine(redirect.RootElement.GetRawText());
            Assert.Equal("redirect", redirect.RootElement.GetProperty("step").GetString());
            run.Plant("session-cookie", browser.Http.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);
            if (!ReferenceEquals(current, challenge))
            {
                current.Dispose();
            }
        }

        run.Capture("mfa challenge responses", responses.ToString());
        run.Capture("Hosted log", captured.Text);
        Assert.Contains("login/api/mfa/totp", captured.Text, StringComparison.Ordinal);
        // Only the right code is scanned for: the fixed wrong one is too generic a string to mean a leak.
        var alone = new Regex($"(?<![0-9]){code}(?![0-9])");
        Assert.False(alone.IsMatch(captured.Text), "A TOTP code reached the Hosted log.");
        Assert.False(alone.IsMatch(responses.ToString()), "A TOTP code reached a Hosted Login response.");

        Assert.Equal(failing ? 1L : 0L, await flow.EventsAsync(Identity.MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pwd','mfa']::text[]"));
    }

    /// <summary>
    /// Story 6.7b: a password sign-in under Always for a User holding a Passkey, a security key and an authenticator app, held at
    /// "Use your passkey"; "Try another method", the security key's row, its options and its assertion, through Hosted Login's own
    /// routes. The assertion holds only public material, so the planted values are the password, the client secret and the new
    /// Session's cookie. Failing, a first assertion signed by another key is refused with <c>security_key_failed</c> and logged as
    /// authentication.mfa.failed.
    /// </summary>
    private static async Task MfaSecurityKeyChallengeAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.mfa-key.test";
        const string hostB = "canary-b.mfa-key.test";
        const string email = "canary.mfa-key@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.Flow.ClientA.Secret);
        var password = run.Plant("mfa-key-password");
        var (user, _) = await flow.AddPasswordUserAsync(email, await Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.HashPasswordAsync(
            new Gatekeep.Kernel.Secrets.Secret<string>(password.Value)));
        await Identity.EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        using var passkey = await Identity.MfaWebAuthnFlow.AddAsync(flow, user, "passkey");
        using var key = await Identity.MfaWebAuthnFlow.AddAsync(flow, user, "security_key");

        var captured = new CapturedConsole();
        var responses = new StringBuilder();
        var time = new Identity.MidStepTime();
        await using (var host = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, time: time, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            await Identity.MfaFlow.AddFactorAsync(flow, host, user);
            var browser = await flow.BeginAsync(host, hostA);
            using var step = await browser.IdentifyAsync(email);
            using var challenge = await browser.LogInAsync(step, password.Value);
            responses.AppendLine(challenge.RootElement.GetRawText());
            Assert.Equal("mfa_passkey", challenge.RootElement.GetProperty("step").GetString());

            using var choice = await Identity.MfaWebAuthnFlow.ChooseAsync(browser, challenge, null);
            responses.AppendLine(choice.RootElement.GetRawText());
            Assert.Equal("mfa_choice", choice.RootElement.GetProperty("step").GetString());
            using var security = await Identity.MfaWebAuthnFlow.ChooseAsync(browser, choice, "security_key");
            responses.AppendLine(security.RootElement.GetRawText());
            Assert.Equal("mfa_security_key", security.RootElement.GetProperty("step").GetString());

            if (failing)
            {
                using var options = await Identity.MfaWebAuthnFlow.OptionsAsync(
                    browser, security, Gatekeep.Modules.Protocol.Contracts.ProtocolContract.MfaSecurityKeyOptionsPath);
                responses.AppendLine(options.RootElement.GetRawText());
                using var refused = await Identity.MfaWebAuthnFlow.AssertAsync(
                    browser, options, Gatekeep.Modules.Protocol.Contracts.ProtocolContract.MfaSecurityKeyPath,
                    key.Assert(Identity.MfaWebAuthnFlow.Options(options), browser.Http.Origin, new Admins.AssertionTweaks { OtherKey = true, OmitUserHandle = true }));
                responses.AppendLine(refused.RootElement.GetRawText());
                Assert.Equal("security_key_failed", refused.RootElement.GetProperty("data").GetProperty("error").GetString());
            }

            using var fresh = await Identity.MfaWebAuthnFlow.OptionsAsync(
                browser, security, Gatekeep.Modules.Protocol.Contracts.ProtocolContract.MfaSecurityKeyOptionsPath);
            responses.AppendLine(fresh.RootElement.GetRawText());
            using var redirect = await Identity.MfaWebAuthnFlow.AssertAsync(
                browser, fresh, Gatekeep.Modules.Protocol.Contracts.ProtocolContract.MfaSecurityKeyPath,
                key.Assert(Identity.MfaWebAuthnFlow.Options(fresh), browser.Http.Origin, new Admins.AssertionTweaks { UserVerified = false, OmitUserHandle = true }));
            responses.AppendLine(redirect.RootElement.GetRawText());
            Assert.Equal("redirect", redirect.RootElement.GetProperty("step").GetString());
            run.Plant("session-cookie", browser.Http.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);
        }

        run.Capture("mfa challenge responses", responses.ToString());
        run.Capture("Hosted log", captured.Text);
        Assert.Contains("login/api/mfa/security-key", captured.Text, StringComparison.Ordinal);
        Assert.Equal(failing ? 1L : 0L, await flow.EventsAsync(Identity.MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pwd','mfa']::text[]"));
    }

    /// <summary>
    /// Story 6.8a: a password sign-in under Always for a User holding an authenticator app and two confirmed Recovery Codes, held
    /// at "Enter your code"; "Try another method", the Recovery Code's row and "Use a recovery code", through Hosted Login's own
    /// routes. Both codes are planted as the User saw them and normalized: no log line, audit row, job payload, response or
    /// table holds any, the database only their HMACs. Failing, the other code typed wrong first is answered
    /// <c>recovery_code_invalid</c> and logged as authentication.mfa.failed.
    /// </summary>
    private static async Task MfaRecoveryCodeChallengeAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.mfa-recovery.test";
        const string hostB = "canary-b.mfa-recovery.test";
        const string email = "canary.mfa-recovery@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.Flow.ClientA.Secret);
        var password = run.Plant("mfa-recovery-password");
        var (user, _) = await flow.AddPasswordUserAsync(email, await Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.HashPasswordAsync(
            new Gatekeep.Kernel.Secrets.Secret<string>(password.Value)));
        await Identity.EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);

        var captured = new CapturedConsole();
        var responses = new StringBuilder();
        await using (var host = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            await Identity.MfaFlow.AddFactorAsync(flow, host, user);
            var codes = await Identity.MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
            for (var i = 0; i < codes.Count; i++)
            {
                run.Plant($"recovery-code-{i}", codes[i]);
                run.Plant($"recovery-code-{i}-normalized", codes[i].Replace("-", string.Empty, StringComparison.Ordinal));
            }

            // The exact strings posted, as typed: the right code in lower case without its hyphen, and (failing) the wrong one.
            var typed = run.Plant("recovery-code-typed", codes[0].Replace("-", string.Empty, StringComparison.Ordinal).ToLowerInvariant()).Value;
            var other = codes[1];
            var wrong = run.Plant("recovery-code-wrong", other[..^1] + (other[^1] == '0' ? '1' : '0')).Value;
            run.Plant("recovery-code-wrong-normalized", wrong.Replace("-", string.Empty, StringComparison.Ordinal));

            var browser = await flow.BeginAsync(host, hostA);
            using var step = await browser.IdentifyAsync(email);
            using var challenge = await browser.LogInAsync(step, password.Value);
            responses.AppendLine(challenge.RootElement.GetRawText());
            Assert.Equal("mfa_totp", challenge.RootElement.GetProperty("step").GetString());

            using var choice = await Identity.MfaWebAuthnFlow.ChooseAsync(browser, challenge, null);
            responses.AppendLine(choice.RootElement.GetRawText());
            Assert.Equal("mfa_choice", choice.RootElement.GetProperty("step").GetString());
            using var recovery = await Identity.MfaWebAuthnFlow.ChooseAsync(browser, choice, "recovery_code");
            responses.AppendLine(recovery.RootElement.GetRawText());
            Assert.Equal("mfa_recovery_code", recovery.RootElement.GetProperty("step").GetString());

            if (failing)
            {
                // The other code with its last character changed: a wrong code of the right shape.
                using var refused = await Identity.MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, wrong);
                responses.AppendLine(refused.RootElement.GetRawText());
                Assert.Equal("recovery_code_invalid", refused.RootElement.GetProperty("data").GetProperty("error").GetString());
            }

            // Typed in lower case without its hyphen; the server normalizes it.
            using var redirect = await Identity.MfaRecoveryCodeFlow.VerifyAsync(browser, recovery, typed);
            responses.AppendLine(redirect.RootElement.GetRawText());
            Assert.Equal("redirect", redirect.RootElement.GetProperty("step").GetString());
            run.Plant("session-cookie", browser.Http.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);
            Assert.DoesNotContain(codes[0], host.Jobs.Jobs.Select(j => j.Credential ?? string.Empty), StringComparer.OrdinalIgnoreCase);
        }

        run.Capture("mfa challenge responses", responses.ToString());
        run.Capture("Hosted log", captured.Text);
        Assert.Contains("login/api/mfa/recovery-code", captured.Text, StringComparison.Ordinal);
        Assert.Equal(failing ? 1L : 0L, await flow.EventsAsync(Identity.MfaFlow.FailedEvent));
        Assert.Equal(1L, await flow.EventsAsync("identity.recovery_code.used"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pwd','mfa']::text[]"));
    }

    /// <summary>
    /// Story 6.8b: a Passkey-only User with two confirmed Recovery Codes, at Login's "Use a recovery code", through Hosted Login's
    /// own routes: the email and a code, then the required Passkey's creation, which starts the Session. Both codes are planted as
    /// the User saw them and normalized: no log line, audit row, job payload, response or table holds any, the database only
    /// their HMACs. The address, which the User's own row holds, is checked apart: no log line holds it, nor any audit detail.
    /// Failing, the other code typed wrong first is answered <c>recovery_code_invalid</c> and logged as
    /// authentication.recovery_login.failed.
    /// </summary>
    private static async Task RecoveryLoginAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.recovery-login.test";
        const string hostB = "canary-b.recovery-login.test";
        const string email = "canary.recovery-login@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.Flow.ClientA.Secret);
        var user = await Identity.RecoveryLoginFlow.AddPasskeyOnlyUserAsync(flow, email);

        var captured = new CapturedConsole();
        var responses = new StringBuilder();
        await using (var host = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            var codes = await Identity.MfaRecoveryCodeFlow.AddCodesAsync(flow, host, flow.TenantA, user);
            for (var i = 0; i < codes.Count; i++)
            {
                run.Plant($"recovery-code-{i}", codes[i]);
                run.Plant($"recovery-code-{i}-normalized", codes[i].Replace("-", string.Empty, StringComparison.Ordinal));
            }

            // The exact strings posted, as typed: the right code in lower case without its hyphen, and (failing) the wrong one.
            var typed = run.Plant("recovery-code-typed", codes[0].Replace("-", string.Empty, StringComparison.Ordinal).ToLowerInvariant()).Value;
            var other = codes[1];
            var wrong = run.Plant("recovery-code-wrong", other[..^1] + (other[^1] == '0' ? '1' : '0')).Value;
            run.Plant("recovery-code-wrong-normalized", wrong.Replace("-", string.Empty, StringComparison.Ordinal));

            var browser = await flow.BeginAsync(host, hostA);
            using var step = await Identity.RecoveryLoginFlow.StartAsync(browser);
            responses.AppendLine(step.RootElement.GetRawText());

            if (failing)
            {
                using var refused = await Identity.RecoveryLoginFlow.UseAsync(browser, step, email, wrong);
                responses.AppendLine(refused.RootElement.GetRawText());
                Assert.Equal("recovery_code_invalid", refused.RootElement.GetProperty("data").GetProperty("error").GetString());
            }

            using var offer = await Identity.RecoveryLoginFlow.UseAsync(browser, step, email, typed);
            responses.AppendLine(offer.RootElement.GetRawText());
            Assert.Equal("passkey", offer.RootElement.GetProperty("step").GetString());
            using var options = await Identity.EnrolmentFlow.OptionsAsync(browser, offer);
            using var authenticator = new Admins.SoftwareAuthenticator();
            using var created = await Identity.EnrolmentFlow.CreateAsync(
                browser, options, authenticator.Attest(options.RootElement.GetProperty("data").GetProperty("options"), browser.Http.Origin));
            responses.AppendLine(created.RootElement.GetRawText());

            // The recovery retires the codes left and issues a new set, which the reveal shows next.
            Assert.Equal("recovery_codes", created.RootElement.GetProperty("step").GetString());
            run.Plant("session-cookie", browser.Http.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);
            Assert.DoesNotContain(codes[0], host.Jobs.Jobs.Select(j => j.Credential ?? string.Empty), StringComparer.OrdinalIgnoreCase);
        }

        run.Capture("recovery login responses", responses.ToString());
        run.Capture("Hosted log", captured.Text);
        Assert.Contains("login/api/recovery-login", captured.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(email, captured.Text, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0L, await flow.CountAsync($"SELECT count(*) FROM audit_detail d WHERE d::text ILIKE '%{email}%'"));
        Assert.Equal(failing ? 1L : 0L, await flow.EventsAsync(Identity.RecoveryLoginFlow.FailedEvent));
        Assert.Equal(1L, await flow.EventsAsync("identity.recovery_code.used"));
        Assert.Equal(1L, await flow.RowsAsync("user_session", $"user_id = '{user}' AND amr = ARRAY['pop','user','mfa']::text[]"));
    }

    /// <summary>
    /// Story 6.6: a password sign-in under Always, the emailed code, the security key's choice, its options and its registration,
    /// through Hosted Login's own routes. The registration holds only public material, so the planted values are the password,
    /// the client secret and the new Session's cookie, which must never reach a log line, audit row, job payload or table.
    /// Failing, the first registration answers a different challenge and is refused with <c>security_key_failed</c>.
    /// </summary>
    private static async Task SecurityKeyEnrolmentAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.security-key.test";
        const string hostB = "canary-b.security-key.test";
        const string email = "canary.security-key@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.Flow.ClientA.Secret);
        var password = run.Plant("security-key-password");
        var (user, _) = await flow.AddPasswordUserAsync(email, await Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.HashPasswordAsync(
            new Gatekeep.Kernel.Secrets.Secret<string>(password.Value)));
        await Identity.EnrolmentFlow.SetAlwaysAsync(flow, flow.TenantA);
        await Identity.SecurityKeyFlow.AllowAsync(flow, flow.TenantA);

        var captured = new CapturedConsole();
        var responses = new StringBuilder();
        await using (var host = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            var browser = await flow.BeginAsync(host, hostA);
            using var step = await browser.IdentifyAsync(email);
            using var codeStep = await browser.LogInAsync(step, password.Value);
            using var choice = await Identity.EnrolmentFlow.SubmitCodeAsync(browser, codeStep, Identity.EnrolmentFlow.CodeFor(host, user));
            using var chosen = await Identity.EnrolmentFlow.ChooseAsync(browser, choice, "security_key");
            responses.AppendLine(chosen.RootElement.GetRawText());
            Assert.Equal("enrolment_security_key", chosen.RootElement.GetProperty("step").GetString());

            using var authenticator = new Admins.SoftwareAuthenticator();
            var current = chosen;
            if (failing)
            {
                using var stale = await Identity.SecurityKeyFlow.OptionsAsync(browser, current);
                current = await Identity.SecurityKeyFlow.RegisterAsync(
                    browser,
                    stale,
                    authenticator.Attest(
                        Identity.SecurityKeyFlow.Options(stale),
                        browser.Http.Origin,
                        new Admins.AttestationTweaks { UserVerified = false, Challenge = Convert.ToBase64String(new byte[32]).TrimEnd('=') }));
                responses.AppendLine(current.RootElement.GetRawText());
                Assert.Equal("security_key_failed", current.RootElement.GetProperty("data").GetProperty("error").GetString());
            }

            using var options = await Identity.SecurityKeyFlow.OptionsAsync(browser, current);
            responses.AppendLine(options.RootElement.GetRawText());
            using var registered = await Identity.SecurityKeyFlow.RegisterAsync(
                browser,
                options,
                authenticator.Attest(Identity.SecurityKeyFlow.Options(options), browser.Http.Origin, new Admins.AttestationTweaks { UserVerified = false }));
            responses.AppendLine(registered.RootElement.GetRawText());
            Assert.Equal("recovery_codes", registered.RootElement.GetProperty("step").GetString());
            run.Plant("session-cookie", browser.Http.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);
            if (!ReferenceEquals(current, chosen))
            {
                current.Dispose();
            }
        }

        run.Capture("security key enrolment responses", responses.ToString());
        run.Capture("Hosted log", captured.Text);
        Assert.Contains("login/api/enrolment/security-key", captured.Text, StringComparison.Ordinal);
        Assert.Equal(1L, await flow.CountAsync(
            $"SELECT count(*) FROM webauthn_credential WHERE tenant_id = '{flow.TenantA}' AND user_id = '{user}' AND kind = 'security_key'"));
    }

    /// <summary>
    /// Story 4.11: a password reset through Hosted Login, through the real Protocol registration and the hosts' scrubbing
    /// logging, with the real Transit: Forgot password, the request, the reset link's page and Reset password. The reset
    /// link, its random part and the new password are canaries: the link travels only as job payload ciphertext and is
    /// stored only as its SHA-256, and the password reaches only the hasher, so none may reach a table, an event or a log
    /// line. The link's page sends <c>Referrer-Policy: no-referrer</c>, so the link never leaves in a <c>Referer</c>.
    /// Failing, an unknown address is asked for first, a mismatched confirmation is submitted, and the used link is
    /// opened again.
    /// </summary>
    private static async Task PasswordResetAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.reset.test";
        const string hostB = "canary-b.reset.test";
        const string email = "canary.reset@example.test";

        var flow = await Identity.SignUpFlow.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        var (user, _) = await flow.AddPasswordUserAsync(email);
        // Lower case, numbers and hyphens: three classes, at least 12 characters, and nothing of the email.
        var password = run.Plant("reset-new-password");

        var captured = new CapturedConsole();
        await using (var host = await Protocol.ProtocolHost.StartAsync(flow.Database.Hosted, context.Bao, logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            if (failing)
            {
                var (_, unknown) = await flow.RequestResetAsync(host, hostA, "canary.nobody@example.test");
                using (unknown)
                {
                    run.Capture("unknown reset response", unknown.RootElement.GetProperty("data").GetRawText());
                }
            }

            var (browser, sent) = await flow.RequestResetAsync(host, hostA, email);
            using (sent)
            {
                run.Capture("reset response", sent.RootElement.GetProperty("data").GetRawText());
                Assert.Equal("link_sent", sent.RootElement.GetProperty("step").GetString());
            }

            var link = Assert.Single(host.Jobs.ResetLinksFor(user));
            run.Plant("reset-link", link);
            run.Plant("reset-link-random", link[(link.IndexOf('.', StringComparison.Ordinal) + 1)..]);

            using (var page = await browser.Http.GetAsync(Identity.SignUpFlow.ResetLinkPath(link)))
            {
                Assert.Equal(HttpStatusCode.OK, page.StatusCode);
                Assert.Equal("no-referrer", Assert.Single(page.Headers.GetValues("Referrer-Policy")));
                using var step = Protocol.StepPage.Read(await page.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
                run.Capture("reset page step", step.RootElement.GetRawText());
                Assert.Equal("reset_password", step.RootElement.GetProperty("step").GetString());
            }

            if (failing)
            {
                using var mismatch = await browser.CompleteResetAsync(link, password.Value, password.Value + "-x");
                run.Capture("mismatched reset response", mismatch.RootElement.GetRawText());
                Assert.Equal("reset_password", mismatch.RootElement.GetProperty("step").GetString());
            }

            using (var changed = await browser.CompleteResetAsync(link, password.Value))
            {
                run.Capture("password changed response", changed.RootElement.GetRawText());
                Assert.Equal("password_changed", changed.RootElement.GetProperty("step").GetString());
            }

            if (failing)
            {
                // The used link's page keeps its own link by design, so only its step name is captured.
                using var again = await browser.OpenResetLinkAsync(link);
                run.Capture("used reset link page", again.RootElement.GetProperty("step").GetString()!);
                Assert.Equal("link_expired", again.RootElement.GetProperty("step").GetString());
            }
        }

        run.Capture("Hosted log", captured.Text);
        Assert.Contains("login/api/reset", captured.Text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Story 2.10: the refresh grant on a Tenant's token endpoint, through the real Protocol registration and
    /// the hosts' scrubbing logging, with a real web client, the test-only sign-in and the real Transit. A code
    /// flow with <c>offline_access</c> is exchanged for a refresh token, which is then rotated for a new one;
    /// failing, the rotated-out token is presented again, which is reuse and revokes the family, and the
    /// newest one is then refused. The client secret, the code, the verifier, both refresh tokens and their
    /// random parts and every issued token must appear in no log or table; a response holds its tokens by
    /// design, so only its other fields are captured.
    /// </summary>
    private static async Task RefreshTokenAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.refresh.test";
        const string hostB = "canary-b.refresh.test";

        var flow = await Protocol.CodeFlowSetup.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.ClientA.Secret);
        run.Plant("client-secret-random", flow.ClientA.Secret[(flow.ClientA.Secret.IndexOf('.', StringComparison.Ordinal) + 1)..]);

        var pkce = Protocol.Pkce.New();
        run.Plant("code-verifier", pkce.Verifier);

        var captured = new CapturedConsole();
        await using (var host = await flow.StartHostAsync(logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            var code = await Protocol.CodeFlow.CodeAsync(
                host, hostA, flow.ClientA.ClientId, Protocol.CodeFlowSetup.Callback, pkce, flow.UserA, scope: "openid offline_access");
            run.Plant("authorization-code", code);
            run.Plant("authorization-code-random", code[(code.IndexOf('.', StringComparison.Ordinal) + 1)..]);

            string first;
            using (var issued = await Protocol.CodeFlow.ExchangeAsync(
                host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Protocol.CodeFlowSetup.Callback, pkce.Verifier))
            {
                Assert.Equal(HttpStatusCode.OK, issued.Status);
                first = issued.RefreshToken;
                run.Plant("refresh-token", first);
                run.Plant("refresh-token-random", first[(first.IndexOf('.', StringComparison.Ordinal) + 1)..]);
                run.Plant("access-token", issued.AccessToken);
                run.Plant("id-token", issued.Body.RootElement.GetProperty("id_token").GetString()!);
                run.Capture("token response", $"{issued.Body.RootElement.GetProperty("token_type").GetString()} {issued.Body.RootElement.GetProperty("expires_in").GetInt32()}");
            }

            string second;
            using (var refreshed = await Protocol.CodeFlow.RefreshAsync(host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, first))
            {
                Assert.Equal(HttpStatusCode.OK, refreshed.Status);
                second = refreshed.RefreshToken;
                run.Plant("refresh-token-rotated", second);
                run.Plant("refresh-token-rotated-random", second[(second.IndexOf('.', StringComparison.Ordinal) + 1)..]);
                run.Plant("refreshed-access-token", refreshed.AccessToken);
                run.Plant("refreshed-id-token", refreshed.Body.RootElement.GetProperty("id_token").GetString()!);
                run.Capture("refresh response", $"{refreshed.Body.RootElement.GetProperty("token_type").GetString()} {refreshed.Body.RootElement.GetProperty("expires_in").GetInt32()}");
            }

            if (failing)
            {
                using (var reused = await Protocol.CodeFlow.RefreshAsync(host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, first))
                {
                    run.Capture("reuse response", reused.Body.RootElement.GetRawText());
                    Assert.Equal("invalid_grant", reused.Error);
                }

                using var revoked = await Protocol.CodeFlow.RefreshAsync(host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, second);
                run.Capture("revoked family response", revoked.Body.RootElement.GetRawText());
                Assert.Equal("invalid_grant", revoked.Error);
            }
        }

        run.Capture("Hosted log", captured.Text);
        Assert.Contains("connect/token", captured.Text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Story 2.11: the userinfo and revocation endpoints on the real Protocol registration, through the hosts'
    /// scrubbing logging at Trace, with a real web client, the test-only sign-in and the real Transit. A code flow
    /// with <c>offline_access</c> is exchanged; its access token is sent to userinfo as a bearer, and its refresh
    /// token is revoked by its client. Failing, userinfo is sent the ID token and a garbage bearer, the access
    /// token is presented for revocation, the refresh token is revoked with a wrong secret and at another Tenant,
    /// and then refreshed after its revocation. The client secret, the code, the verifier, the refresh token and its
    /// random part and every issued token must appear in no log or table; userinfo's and revocation's responses
    /// hold none of them, so they are captured whole.
    /// </summary>
    private static async Task UserinfoAndRevocationAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.revoke.test";
        const string hostB = "canary-b.revoke.test";

        var flow = await Protocol.CodeFlowSetup.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.ClientA.Secret);
        run.Plant("client-secret-random", flow.ClientA.Secret[(flow.ClientA.Secret.IndexOf('.', StringComparison.Ordinal) + 1)..]);
        var clientB = await flow.Database.CreateWebClientAsync(flow.B.TenantId, [Protocol.CodeFlowSetup.Callback]);
        run.Plant("client-b-secret", clientB.Secret);

        var pkce = Protocol.Pkce.New();
        run.Plant("code-verifier", pkce.Verifier);

        var captured = new CapturedConsole();
        await using (var host = await flow.StartHostAsync(logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            var code = await Protocol.CodeFlow.CodeAsync(
                host, hostA, flow.ClientA.ClientId, Protocol.CodeFlowSetup.Callback, pkce, flow.UserA, scope: "openid offline_access");
            run.Plant("authorization-code", code);
            run.Plant("authorization-code-random", code[(code.IndexOf('.', StringComparison.Ordinal) + 1)..]);

            string access;
            string id;
            string refresh;
            using (var issued = await Protocol.CodeFlow.ExchangeAsync(
                host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, code, Protocol.CodeFlowSetup.Callback, pkce.Verifier))
            {
                Assert.Equal(HttpStatusCode.OK, issued.Status);
                access = issued.AccessToken;
                id = issued.Body.RootElement.GetProperty("id_token").GetString()!;
                refresh = issued.RefreshToken;
                run.Plant("userinfo-bearer-access-token", access);
                run.Plant("id-token", id);
                run.Plant("revoked-refresh-token", refresh);
                run.Plant("revoked-refresh-token-random", refresh[(refresh.IndexOf('.', StringComparison.Ordinal) + 1)..]);
                run.Capture("token response", $"{issued.Body.RootElement.GetProperty("token_type").GetString()} {issued.Body.RootElement.GetProperty("expires_in").GetInt32()}");
            }

            using (var userinfo = await Protocol.UserinfoAndRevocationTests.UserinfoAsync(host, hostA, access))
            {
                Assert.Equal(HttpStatusCode.OK, userinfo.Status);
                run.Capture("userinfo response", $"{(int)userinfo.Status} {userinfo.Body}");
            }

            if (failing)
            {
                foreach (var (name, bearer) in new[] { ("ID token", id), ("garbage", run.Plant("userinfo-garbage-bearer").Value) })
                {
                    using var refused = await Protocol.UserinfoAndRevocationTests.UserinfoAsync(host, hostA, bearer);
                    Assert.Equal(HttpStatusCode.Unauthorized, refused.Status);
                    run.Capture($"userinfo {name} response", $"{(int)refused.Status} {refused.WwwAuthenticate} {refused.Body}");
                }

                using (var unsupported = await Protocol.UserinfoAndRevocationTests.RevokeAsync(host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, access))
                {
                    Assert.Equal("unsupported_token_type", unsupported.Error);
                    run.Capture("access token revocation response", $"{(int)unsupported.Status} {unsupported.Body}");
                }

                var wrong = run.Plant("client-secret-wrong", flow.ClientA.Secret[..(flow.ClientA.Secret.IndexOf('.', StringComparison.Ordinal) + 1)] + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24)));
                using (var badClient = await Protocol.UserinfoAndRevocationTests.RevokeAsync(host, hostA, flow.ClientA.ClientId, wrong.Value, refresh))
                {
                    Assert.Equal("invalid_client", badClient.Error);
                    run.Capture("wrong secret revocation response", $"{(int)badClient.Status} {badClient.Body}");
                }

                using (var cross = await Protocol.UserinfoAndRevocationTests.RevokeAsync(host, hostB, clientB.ClientId, clientB.Secret, refresh))
                {
                    Assert.Equal(HttpStatusCode.OK, cross.Status);
                    run.Capture("cross-Tenant revocation response", $"{(int)cross.Status} {cross.Body}");
                }
            }

            using (var revoked = await Protocol.UserinfoAndRevocationTests.RevokeAsync(host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, refresh))
            {
                Assert.Equal(HttpStatusCode.OK, revoked.Status);
                run.Capture("revocation response", $"{(int)revoked.Status} {revoked.Body}");
            }

            if (failing)
            {
                using var afterRevocation = await Protocol.CodeFlow.RefreshAsync(host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, refresh);
                Assert.Equal("invalid_grant", afterRevocation.Error);
                run.Capture("refresh after revocation response", afterRevocation.Body.RootElement.GetRawText());
            }
        }

        run.Capture("Hosted log", captured.Text);
        Assert.Contains("connect/userinfo", captured.Text, StringComparison.Ordinal);
        Assert.Contains("connect/revoke", captured.Text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Story 4.13: a logout through the end-session endpoint and Hosted Login's confirmation, through the real Protocol
    /// registration and the hosts' scrubbing logging, with the real Transit. The <c>id_token_hint</c>, the Session cookie and
    /// the Session-bound logout CSRF token are canaries: the hint is only verified and handed back on the page, the Session is
    /// stored only as its SHA-256 and the CSRF token is derived, so none may reach a table, an event or a log line. Every page
    /// sends <c>Referrer-Policy: no-referrer</c>, so neither leaves in a <c>Referer</c> to the Application. Failing, a
    /// tampered hint and a wrong CSRF token are posted first.
    /// </summary>
    private static async Task LogoutAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const string hostA = "canary-a.logout.test";
        const string hostB = "canary-b.logout.test";
        const string logoutUrl = "https://client.code.test/signed-out";

        var flow = await Protocol.CodeFlowSetup.CreateAsync(context.Postgres, context.Bao, hostA, hostB);
        run.Database = flow.Database.Name;
        run.Plant("role-password", PostgresFixture.Password);
        run.Plant("client-secret", flow.ClientA.Secret);
        await flow.Database.ExecuteAsync($"UPDATE application SET post_logout_redirect_uris = ARRAY['{logoutUrl}'] WHERE id = '{flow.ClientA.ApplicationId}'");

        var captured = new CapturedConsole();
        await using (var host = await flow.StartHostAsync(logging: logging =>
        {
            logging.AddGatekeepLogging().SetMinimumLevel(LogLevel.Trace);
            logging.Services.AddSingleton<Microsoft.Extensions.Logging.Console.ConsoleFormatter>(captured);
            logging.Services.Configure<Microsoft.Extensions.Logging.Console.ConsoleLoggerOptions>(options => options.FormatterName = captured.Name);
        }))
        {
            var signedIn = await Protocol.LogoutFlow.SignInAsync(host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, flow.UserA);
            var hint = run.Plant("id-token-hint", signedIn.IdToken);
            run.Plant("session-cookie", signedIn.Browser.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);
            run.Plant("refresh-token", signedIn.Refresh!);

            using var page = await signedIn.Browser.GetAsync(Protocol.LogoutFlow.EndSessionUrl(hint.Value, logoutUrl, "canary-state", flow.ClientA.ClientId));
            run.Capture("logout page headers", string.Join('\n', page.Headers.Select(h => $"{h.Key}: {string.Join(", ", h.Value)}")));
            Assert.Equal(["no-referrer"], page.Headers.GetValues("Referrer-Policy"));
            var confirmation = await Protocol.LogoutFlow.PageStepAsync(page);
            Assert.Equal(Gatekeep.Modules.Protocol.Contracts.StepNames.Logout, confirmation.Step);
            run.Plant("logout-csrf", confirmation.Csrf!);

            if (failing)
            {
                var wrong = run.Plant("logout-wrong-csrf");
                using (var refused = await signedIn.Browser.PostAsync(
                    Gatekeep.Modules.Protocol.Contracts.ProtocolContract.LogoutPath, Protocol.LogoutFlow.Body(confirmation), wrong.Value))
                {
                    Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
                    run.Capture("refused logout response", await ResponseTextAsync(refused));
                }

                var tampered = run.Plant("id-token-hint-tampered", hint.Value[..^8] + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4)));
                using var tamperedPage = await signedIn.Browser.GetAsync(Protocol.LogoutFlow.EndSessionUrl(tampered.Value, logoutUrl, "canary-state", null));
                var tamperedConfirmation = await Protocol.LogoutFlow.PageStepAsync(tamperedPage);
                Assert.Equal(Gatekeep.Modules.Protocol.Contracts.StepNames.Logout, tamperedConfirmation.Step);
                using var tamperedConfirmed = await Protocol.LogoutFlow.ConfirmAsync(signedIn.Browser, tamperedConfirmation);
                Assert.Equal(HttpStatusCode.OK, tamperedConfirmed.StatusCode);
                run.Capture("tampered-hint logout response", await ResponseTextAsync(tamperedConfirmed));

                // That logout ended the Session: sign in again for the one that redirects.
                signedIn = await Protocol.LogoutFlow.SignInAsync(host, hostA, flow.ClientA.ClientId, flow.ClientA.Secret, flow.UserA, signedIn.Browser);
                run.Plant("second-session-cookie", signedIn.Browser.Cookies[Gatekeep.Modules.Protocol.Contracts.ProtocolContract.SessionCookie]);
                run.Plant("second-id-token-hint", signedIn.IdToken);
                using var again = await signedIn.Browser.GetAsync(Protocol.LogoutFlow.EndSessionUrl(signedIn.IdToken, logoutUrl, "canary-state", flow.ClientA.ClientId));
                confirmation = await Protocol.LogoutFlow.PageStepAsync(again);
                run.Plant("second-logout-csrf", confirmation.Csrf!);
            }

            using var confirmed = await Protocol.LogoutFlow.ConfirmAsync(signedIn.Browser, confirmation);
            Assert.Equal(HttpStatusCode.OK, confirmed.StatusCode);
            run.Capture("logout response", await ResponseTextAsync(confirmed));
            using var step = await Protocol.HostedBrowser.StepAsync(confirmed);
            Assert.Equal($"{logoutUrl}?state=canary-state", step.RootElement.GetProperty("data").GetProperty("redirectTo").GetString());
        }

        run.Capture("Hosted log", captured.Text);
        Assert.Contains("connect/endsession", captured.Text, StringComparison.Ordinal);
        Assert.Contains("login/api/logout", captured.Text, StringComparison.Ordinal);
    }

    /// <summary>A response's status, every header and its body, as one text to scan.</summary>
    private static async Task<string> ResponseTextAsync(HttpResponseMessage response)
    {
        var headers = response.Headers.Concat(response.Content.Headers).Select(h => $"{h.Key}: {string.Join(", ", h.Value)}");
        return $"{(int)response.StatusCode}\n{string.Join("\n", headers)}\n{await response.Content.ReadAsStringAsync(CanaryFlowContext.Cancellation)}";
    }

    /// <summary>
    /// Story 1.30: <c>gatekeep alerts test</c> through the webhook adapter to a sink, with a canary
    /// bearer token and a canary in the hook's path, as webhook services put a secret there. What
    /// left the process is scanned: the body and every header but <c>Authorization</c>, which must be
    /// exactly the token, plus the Cli's output. Failing, the sink answers 500 with a body.
    /// </summary>
    private static async Task AlertsChannelAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        var token = run.Plant("alert-token");
        var hook = run.Plant("webhook-path");
        await using var sink = await AlertSinkFixture.StartAsync();
        sink.Status = failing ? 500 : 204;
        var options = new WebhookAlertOptions { Url = new Uri(sink.Url, $"/hooks/{hook.Value}"), TokenFile = context.File(token.Value + "\n") };
        var output = new StringWriter();
        var error = new StringWriter();

        var exit = await AlertsTestCommand.SendAsync(
            options, new AlertDeployment("admin.gatekeep-admin.test"), ObjectLockFixture.Permitted(), TimeProvider.System, output, error, CanaryFlowContext.Cancellation);
        run.Capture("alerts test stdout", output.ToString());
        run.Capture("alerts test stderr", error.ToString());

        var request = Assert.Single(sink.Requests);
        Assert.Equal($"Bearer {token.Value}", request.Headers["Authorization"]);
        run.Capture("webhook body", Encoding.UTF8.GetString(request.Body));
        run.Capture(
            "webhook headers",
            string.Join('\n', request.Headers.Where(h => h.Key != "Authorization").Select(h => $"{h.Key}: {h.Value}")));

        Assert.Equal(failing ? 1 : 0, exit);
        Assert.Equal(failing ? AlertsTestCommand.Rejected : string.Empty, error.ToString().Trim());
    }

    /// <summary>
    /// Story 1.30: <c>gatekeep records test</c> through the record writer and the Object Lock adapter
    /// to the bucket, with the server credential planted as canaries. The objects it wrote are
    /// scanned with their metadata, beside the Cli's output. Failing, the secret key is a wrong
    /// canary value, so the bucket refuses the write.
    /// </summary>
    private static async Task RecordsObjectLockAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        var bucket = context.Bucket;
        run.Plant("bucket-access-key-id", bucket.AccessKeyId);
        var secretKeyFile = failing
            ? context.File(run.Plant("wrong-bucket-secret-key").Value + "\n")
            : bucket.SecretAccessKeyFile;
        if (!failing)
        {
            run.Plant("bucket-secret-key", bucket.SecretAccessKey);
        }

        var output = new StringWriter();
        var error = new StringWriter();
        var exit = await RecordsTestCommand.WriteAsync(
            bucket.Options(secretAccessKeyFile: secretKeyFile), new SigningCustody(), ObjectLockFixture.Permitted(), TimeProvider.System,
            output, error, CanaryFlowContext.Cancellation);
        run.Capture("records test stdout", output.ToString());
        run.Capture("records test stderr", error.ToString());

        Assert.Equal(failing ? 1 : 0, exit);
        if (failing)
        {
            Assert.Equal(RecordsTestCommand.Rejected, error.ToString().Trim());
            return;
        }

        var key = output.ToString().Trim()[(RecordsTestCommand.Written.Length + 1)..];
        var dumped = await bucket.DumpAsync(key);
        Assert.Equal(2, dumped.Count);
        foreach (var (name, text) in dumped)
        {
            run.Capture(name, text);
        }
    }

    /// <summary>
    /// Story 1.30: <c>gatekeep audit-ship --once</c> over an audit file of HMAC'd entries, as OpenBao
    /// writes them, to the bucket, with the server credential planted as canaries. The chunks it wrote
    /// are scanned with their metadata, beside the shipper's output. Failing, the secret key is a
    /// wrong canary value, so the bucket refuses each chunk and nothing ships.
    /// </summary>
    private static async Task AuditShipAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        var bucket = context.Bucket;
        run.Plant("bucket-access-key-id", bucket.AccessKeyId);
        var secretKeyFile = failing
            ? context.File(run.Plant("wrong-bucket-secret-key").Value + "\n")
            : bucket.SecretAccessKeyFile;
        if (!failing)
        {
            run.Plant("bucket-secret-key", bucket.SecretAccessKey);
        }

        static string Hmac() => "hmac-sha256:" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        var auditFile = context.File(string.Concat(Enumerable.Range(0, 3).Select(i =>
            "{\"type\":\"request\",\"auth\":{\"client_token\":\"" + Hmac() + "\"},\"request\":{\"path\":\"transit/encrypt/social-" + i
            + "\",\"data\":{\"plaintext\":\"" + Hmac() + "\"}}}\n")));
        var state = context.NewDirectory();
        var output = new StringWriter();
        var error = new StringWriter();

        var exit = await AuditShipCommand.ShipAsync(
            bucket.Options(secretAccessKeyFile: secretKeyFile), auditFile, state, ObjectLockFixture.Permitted(), TimeProvider.System,
            output, error, once: true, AuditShipCommand.Interval, CanaryFlowContext.Cancellation);
        run.Capture("audit-ship stdout", output.ToString());
        run.Capture("audit-ship stderr", error.ToString());

        Assert.Equal(failing ? 1 : 0, exit);
        var fileId = File.ReadAllLines(Path.Combine(state, "state"))[0];
        var dumped = await bucket.DumpAsync($"openbao-audit/{DateTime.UtcNow:yyyy/MM/dd}/{fileId}-");
        Assert.Equal(failing ? 0 : 2, dumped.Count);
        foreach (var (name, text) in dumped)
        {
            run.Capture(name, text);
        }
    }

    /// <summary>
    /// Story 12.1: <c>gatekeep backup-ship --once</c> over one outbox set, with the <c>backup</c>
    /// AppRole's real OpenBao snapshot and manifest signature, and the bucket credential and the
    /// AppRole's IDs planted as canaries. Its output and the manifest it wrote are scanned. Failing,
    /// the bucket's secret key is a wrong canary value, so the bucket refuses the first object and
    /// nothing more is shipped.
    /// </summary>
    private static async Task BackupShipAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        var bucket = context.Bucket;
        var bao = context.Bao;
        run.Plant("bucket-access-key-id", bucket.AccessKeyId);
        var secretKeyFile = failing
            ? context.File(run.Plant("wrong-bucket-secret-key").Value + "\n")
            : bucket.SecretAccessKeyFile;
        if (!failing)
        {
            run.Plant("bucket-secret-key", bucket.SecretAccessKey);
        }

        var options = bao.Options(Gatekeep.Tests.Isolation.Custody.OpenBaoFixture.Backup);
        run.Plant("backup-role-id", (await File.ReadAllTextAsync(options.RoleIdFile, CanaryFlowContext.Cancellation)).Trim());
        run.Plant("backup-secret-id", (await File.ReadAllTextAsync(options.SecretIdFile, CanaryFlowContext.Cancellation)).Trim());

        var outbox = context.NewDirectory();
        var label = $"{DateTime.UtcNow:yyyyMMdd}-{RandomNumberGenerator.GetInt32(0, 1_000_000):D6}F";
        var set = Directory.CreateDirectory(Path.Combine(outbox, label, "backup", "gatekeep")).Parent!.Parent!.FullName;
        await File.WriteAllBytesAsync(Path.Combine(set, "backup", "gatekeep", "backup.info"), RandomNumberGenerator.GetBytes(256), CanaryFlowContext.Cancellation);
        await File.WriteAllTextAsync(
            Path.Combine(set, BackupShipper.SetFile),
            $"{{\"label\":\"{label}\",\"start\":\"2026-12-06T02:30:01Z\",\"stop\":\"2026-12-06T02:30:09Z\","
            + "\"walStart\":\"000000010000000000000004\",\"walStop\":\"000000010000000000000004\",\"version\":\"2.60.0\"}\n",
            CanaryFlowContext.Cancellation);
        var idFile = context.File("gatekeep-master-1\n");
        var output = new StringWriter();
        var error = new StringWriter();

        int exit;
        using (var custody = bao.Custody(Gatekeep.Tests.Isolation.Custody.OpenBaoFixture.Backup))
        using (var snapshot = new OpenBaoSnapshot(options))
        {
            exit = await BackupShipCommand.ShipAsync(
                bucket.Options(secretAccessKeyFile: secretKeyFile), custody, snapshot, outbox, idFile, "0.1.0-canary",
                ObjectLockFixture.Permitted(), TimeProvider.System, output, error, once: true, BackupShipCommand.Interval,
                CanaryFlowContext.Cancellation);
        }

        run.Capture("backup-ship stdout", output.ToString());
        run.Capture("backup-ship stderr", error.ToString());

        Assert.Equal(failing ? 1 : 0, exit);
        if (failing)
        {
            Assert.Equal(BackupShipCommand.Rejected, error.ToString().Trim());
            Assert.True(Directory.Exists(set));
            return;
        }

        var manifest = Regex.Match(output.ToString(), @"with the manifest (?<key>records/backup_manifest/\S+\.json)\.").Groups["key"].Value;
        var dumped = await bucket.DumpAsync(manifest);
        Assert.Equal(2, dumped.Count);
        foreach (var (name, text) in dumped)
        {
            run.Capture(name, text);
        }
    }

    /// <summary>
    /// Story 12.2: <c>gatekeep restore fetch</c> from a bucket of its own, with the Operator's read-only
    /// restore credential planted as canaries. Its output and the report it saved are scanned. Failing,
    /// the restore credential's secret key is a wrong canary value, so the bucket refuses the listing and
    /// nothing is kept.
    /// </summary>
    private static async Task RestoreFetchAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        var bucket = context.Bucket;
        var name = await bucket.NewBucketAsync();
        run.Plant("restore-access-key-id", bucket.ReaderAccessKeyId);
        var secretKeyFile = failing
            ? context.File(run.Plant("wrong-restore-secret-key").Value + "\n")
            : bucket.ReaderSecretAccessKeyFile;
        if (!failing)
        {
            run.Plant("restore-secret-key", bucket.ReaderSecretAccessKey);
        }

        var label = $"{DateTime.UtcNow:yyyyMMdd}-{RandomNumberGenerator.GetInt32(0, 1_000_000):D6}F";
        var snapshot = RandomNumberGenerator.GetBytes(512);
        var key = BackupShipper.Prefix(label) + BackupShipper.SnapshotObject;
        await bucket.PutAsync(name, key, snapshot);
        var takenAt = DateTimeOffset.UtcNow.AddMinutes(-5);
        var record = await RestoreRecords.WriteAsync(
            new SigningCustody(),
            BackupShipper.ManifestKind,
            new System.Text.Json.Nodes.JsonObject
            {
                ["version"] = "0.1.0-canary",
                ["takenAt"] = takenAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
                ["masterKeyGeneration"] = 1,
                ["label"] = label,
                ["objects"] = new System.Text.Json.Nodes.JsonArray(new System.Text.Json.Nodes.JsonObject
                {
                    ["key"] = key,
                    ["size"] = snapshot.Length,
                    ["sha256"] = Convert.ToHexStringLower(SHA256.HashData(snapshot)),
                }),
            },
            takenAt,
            CanaryFlowContext.Cancellation);
        await bucket.PutAsync(name, record.Key, record.Content);

        var directory = context.NewDirectory();
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = await RestoreFetchCommand.FetchAsync(
            bucket.ReaderOptions(name, secretKeyFile), ObjectLockFixture.Permitted(), directory, label: null, "0.1.0-canary",
            TimeProvider.System, output, error, CanaryFlowContext.Cancellation);
        run.Capture("restore fetch stdout", output.ToString());
        run.Capture("restore fetch stderr", error.ToString());

        Assert.Equal(failing ? 1 : 0, exit);
        if (failing)
        {
            Assert.Equal(RestoreFetchCommand.Rejected, error.ToString().Trim());
            Assert.Empty(Directory.EnumerateFileSystemEntries(directory));
            return;
        }

        run.Capture("restore report", await File.ReadAllTextAsync(Path.Combine(directory, label, RestoreReport.FileName), CanaryFlowContext.Cancellation));
    }

    /// <summary>
    /// Story 12.2: <c>gatekeep restore</c> through the Cli's core as <c>gk_cli</c> on a database whose restore
    /// gate is pending, with the alert token and the database password planted, to the AlertSink. Its
    /// output, the alerts and the database are scanned. Failing, the alert is refused, so nothing is logged
    /// and the gate stays set.
    /// </summary>
    private static async Task RestoreCompleteAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        var database = await context.Postgres.NewMigratedDatabaseAsync();
        run.Database = database;
        run.Plant("role-password", PostgresFixture.Password);
        var label = $"{DateTime.UtcNow:yyyyMMdd}-{RandomNumberGenerator.GetInt32(0, 1_000_000):D6}F";
        await PostgresFixture.ExecuteAsync(
            context.Postgres.SuperuserConnection(database),
            "INSERT INTO bootstrap_state VALUES (1, sha256('x'::bytea), now() - interval '1 hour', now() - interval '45 minutes', now() - interval '50 minutes');"
            + $"UPDATE deployment_restore SET pending = true, label = '{label}', pending_since = now() WHERE id = 1");

        var custody = new SigningCustody();
        var directory = context.NewDirectory();
        var set = Directory.CreateDirectory(Path.Combine(directory, label)).FullName;
        var takenAt = new DateTimeOffset(DateTime.UtcNow.AddHours(-1).Ticks / TimeSpan.TicksPerSecond * TimeSpan.TicksPerSecond, TimeSpan.Zero);
        var record = await RestoreRecords.WriteAsync(
            custody,
            BackupShipper.ManifestKind,
            new System.Text.Json.Nodes.JsonObject
            {
                ["version"] = "0.1.0-canary",
                ["takenAt"] = takenAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
                ["masterKeyGeneration"] = 1,
                ["label"] = label,
                ["objects"] = new System.Text.Json.Nodes.JsonArray(new System.Text.Json.Nodes.JsonObject
                {
                    ["key"] = BackupShipper.Prefix(label) + BackupShipper.SnapshotObject,
                    ["size"] = 1,
                    ["sha256"] = Convert.ToHexStringLower(SHA256.HashData([1])),
                }),
            },
            takenAt.AddMinutes(1),
            CanaryFlowContext.Cancellation);
        await File.WriteAllBytesAsync(Path.Combine(set, RestoreFetcher.ManifestFile), record.Content, CanaryFlowContext.Cancellation);
        await File.WriteAllBytesAsync(
            Path.Combine(set, RestoreReport.FileName),
            new RestoreReport(label, "0.1.0-canary", takenAt, DateTimeOffset.UtcNow.AddMinutes(-2), DateTimeOffset.UtcNow.AddMinutes(-1), 1, 0, []).ToJson(),
            CanaryFlowContext.Cancellation);

        var token = run.Plant("alert-token");
        await using var sink = await AlertSinkFixture.StartAsync();
        sink.Status = failing ? 500 : 204;
        var output = new StringWriter();
        var error = new StringWriter();

        var exit = await RestoreCommand.RunAsync(
            new RestoreOptions
            {
                ConnectionString = context.Postgres.RoleConnection(TableRegistry.Cli, database),
                RestoreDirectory = directory,
                Alerts = new WebhookAlertOptions { Url = sink.Url, TokenFile = context.File(token.Value + "\n") },
                Version = "0.1.0-canary",
            },
            new AlertDeployment("admin.gatekeep-admin.test"),
            ObjectLockFixture.Permitted(),
            custody,
            RestoreSteps.Ordered,
            TimeProvider.System,
            output,
            error,
            CanaryFlowContext.Cancellation);
        run.Capture("restore stdout", output.ToString());
        run.Capture("restore stderr", error.ToString());
        var request = Assert.Single(sink.Requests);
        Assert.Equal($"Bearer {token.Value}", request.Headers["Authorization"]);
        run.Capture("alert body", Encoding.UTF8.GetString(request.Body));
        run.Capture("alert headers", string.Join('\n', request.Headers.Where(h => h.Key != "Authorization").Select(h => $"{h.Key}: {h.Value}")));

        Assert.Equal(failing ? 1 : 0, exit);
        if (failing)
        {
            Assert.Contains(RestoreCommand.AlertRejected, error.ToString(), StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// A credential job through the real enqueuer and runner, logging at Trace through the hosts'
    /// logging. Failing, the handler throws with the decrypted value in its message on every
    /// attempt, until the job goes dead.
    /// </summary>
    private static async Task CredentialJobAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const int MaxAttempts = 2;

        var credential = run.Plant("job-credential");
        var type = new JobType("tests.canary.credential");
        var registry = new JobRegistry(
        [
            new JobDefinition(type, JobScope.Tenant, [JobRole.Worker], JobRole.Worker, MaxAttempts, HandleAsync, mayCarryCredential: true),
        ]);

        var database = await JobDatabase.CreateAsync(context.Postgres, registry);
        run.Database = database.Name;
        var custody = new FakeKeyCustody();
        var payload = new JobPayload(
            new Dictionary<string, Guid> { ["user_id"] = Guid.CreateVersion7() },
            new Secret<byte[]>(Encoding.UTF8.GetBytes(credential.Value)));

        var job = await database.InScopeAsync(
            TableRegistry.Worker,
            JobDatabase.TenantA,
            c => OperationsContract.CreateEnqueuer(registry, custody).EnqueueAsync(c, type, payload, runAfter: null, CanaryFlowContext.Cancellation));

        var captured = new CapturedConsole();
        using (var logging = CapturedLogging.Create(captured, LogLevel.Trace))
        {
            var logger = logging.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Modules.Operations.JobRunner");

            // A job that succeeds logs nothing, so this line shows the Trace capture is live.
            logger.LogDebug("Running canary job {JobId}.", job);
            await using var runner = database.Runner(registry, custody, logger);

            for (var attempt = 1; attempt <= (failing ? MaxAttempts : 1); attempt++)
            {
                await database.MakeDueAsync(job);
                Assert.True(await runner.RunOnceAsync(CanaryFlowContext.Cancellation));
            }
        }

        run.Capture("job runner log", captured.Text);

        Assert.Equal(failing ? "dead" : "done", await database.StatusAsync(job));
        Assert.Equal(failing ? MaxAttempts : 1, custody.Decrypts);

        async Task HandleAsync(JobRun jobRun, CancellationToken cancellationToken)
        {
            var secret = await jobRun.DecryptCredentialAsync(cancellationToken);
            if (failing)
            {
                // A handler bug that puts the value in its exception: the runner keeps a fixed code only.
                secret.Use<int>(bytes => throw new InvalidOperationException($"Delivery failed for {Encoding.UTF8.GetString(bytes)}"));
            }
        }
    }

    /// <summary>
    /// Story 4.5: a verification email through the real send job. Its link token and the provider's secret are canaries: the
    /// token travels only as payload ciphertext, the secret only as the provider's ciphertext, and neither may reach a table,
    /// an event or a log line. Normally the provider accepts it; failing, it answers a transient error on every attempt
    /// until the job goes dead, with no event written.
    /// </summary>
    private static async Task EmailSendAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const int MaxAttempts = 5;

        var token = run.Plant("email-link-token");
        var providerSecret = run.Plant("email-provider-secret");
        var database = await JobDatabase.CreateAsync(context.Postgres, registry: null);
        run.Database = database.Name;
        var custody = new FakeKeyCustody();
        var user = Guid.CreateVersion7();

        var ciphertext = await custody.EncryptAsync(
            KeyName.ForTenant(TenantKeyClass.Email, JobDatabase.TenantA),
            JobDatabase.TenantA,
            new Secret<byte[]>(Encoding.UTF8.GetBytes(providerSecret.Value)),
            CanaryFlowContext.Cancellation);
        await database.SuperuserAsync(
            $"INSERT INTO \"user\" (tenant_id, id, email) VALUES ('{JobDatabase.TenantA}', '{user}', 'canary.user@example.test'); "
            + "INSERT INTO email_provider (tenant_id, kind, settings, from_address, secret_ciphertext) "
            + $"VALUES ('{JobDatabase.TenantA}', 'sendgrid', '{{\"region\":\"global\"}}', 'no-reply@example.test', '{ciphertext.Value}')");

        var job = await database.InScopeAsync(
            TableRegistry.Hosted,
            JobDatabase.TenantA,
            c => OperationsContract.CreateEnqueuer(OperationsContract.ProductionRegistry, custody).EnqueueAsync(
                c,
                OperationsContract.SendEmail,
                Gatekeep.Modules.Notifications.Contracts.NotificationsContract.EmailPayload(
                    user,
                    Gatekeep.Modules.Notifications.Contracts.NotificationsContract.VerificationTemplate,
                    new Secret<byte[]>(Encoding.UTF8.GetBytes(token.Value))),
                runAfter: null,
                CanaryFlowContext.Cancellation));

        var sender = new Gatekeep.Tests.Isolation.Notifications.RecordingEmailSender
        {
            Result = failing ? EmailSendResult.Transient("http_503") : EmailSendResult.Sent,
        };

        var captured = new CapturedConsole();
        using (var logging = CapturedLogging.Create(captured, LogLevel.Trace))
        {
            var logger = logging.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Jobs");
            await using var runner = OperationsContract.CreateRunner(
                OperationsContract.ProductionRegistry, database.Databases, JobDatabase.FastOptions, custody, logger, email: sender);

            for (var attempt = 1; attempt <= (failing ? MaxAttempts : 1); attempt++)
            {
                await database.MakeDueAsync(job);
                Assert.True(await runner.RunOnceAsync(CanaryFlowContext.Cancellation));
            }
        }

        run.Capture("email job log", captured.Text);

        Assert.Equal(failing ? "dead" : "done", await database.StatusAsync(job));
        Assert.Equal(failing ? MaxAttempts : 1, sender.Sends.Count);
        Assert.Equal(failing ? 0L : 1L, await database.ScalarAsync<long>(
            $"SELECT count(*) FROM audit_event WHERE tenant_id = '{JobDatabase.TenantA}' AND type_code = "
            + $"'{(failing ? Gatekeep.Modules.Notifications.Contracts.NotificationsEvents.EmailUndeliverable : Gatekeep.Modules.Notifications.Contracts.NotificationsEvents.EmailSent).Code.Value}'"));

        // The provider got the link: the path really ran. What it received left the Deployment, so it isn't scanned.
        Assert.All(sender.Sends, s => Assert.Contains(Uri.EscapeDataString(token.Value), s.Message.Body, StringComparison.Ordinal));
        Assert.All(sender.Sends, s => Assert.Equal(providerSecret.Value, s.Secret));
    }

    /// <summary>
    /// Story 6.9b: an email recovery's ready job, through the real job. Its enrol link and the provider's secret are canaries:
    /// the link travels only as payload ciphertext, from the start of the recovery to its ready email, and neither may reach a
    /// table, an event or a log line. The job re-reads the recovery, marks it ready and sends the enrol email in one run.
    /// Normally the provider accepts it; failing, it answers a transient error on every attempt, so each run rolls back,
    /// marking nothing, until the job goes dead.
    /// </summary>
    private static async Task EmailRecoveryReadyAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        const int MaxAttempts = 5;

        var token = run.Plant("email-recovery-enrol-link");
        var providerSecret = run.Plant("email-provider-secret");
        var database = await JobDatabase.CreateAsync(context.Postgres, registry: null);
        run.Database = database.Name;
        var custody = new FakeKeyCustody();
        var user = Guid.CreateVersion7();
        var recovery = Guid.CreateVersion7();

        var ciphertext = await custody.EncryptAsync(
            KeyName.ForTenant(TenantKeyClass.Email, JobDatabase.TenantA),
            JobDatabase.TenantA,
            new Secret<byte[]>(Encoding.UTF8.GetBytes(providerSecret.Value)),
            CanaryFlowContext.Cancellation);

        // A Passkey-only User of a Tenant that allows email recovery, whose recovery is due.
        await database.SuperuserAsync(
            $"INSERT INTO \"user\" (tenant_id, id, email, email_verified_at) VALUES ('{JobDatabase.TenantA}', '{user}', 'canary.user@example.test', now()); "
            + "INSERT INTO webauthn_credential (tenant_id, id, user_id, kind, credential_id, public_key, sign_count, aaguid, backup_eligible, backed_up) "
            + $"VALUES ('{JobDatabase.TenantA}', gen_random_uuid(), '{user}', 'passkey', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), "
            + "decode('01', 'hex'), 0, gen_random_uuid(), false, false); "
            + $"INSERT INTO tenant_settings (tenant_id, mfa_policy, email_recovery_allowed) VALUES ('{JobDatabase.TenantA}', 'never', true) "
            + "ON CONFLICT (tenant_id) DO UPDATE SET mfa_policy = 'never', email_recovery_allowed = true; "
            + "INSERT INTO email_recovery (tenant_id, id, user_id, created_at, ready_at, email_sha256) "
            + $"VALUES ('{JobDatabase.TenantA}', '{recovery}', '{user}', now() - interval '2 days', now() - interval '1 minute', "
            + "sha256(convert_to('canary.user@example.test', 'UTF8'))); "
            + "INSERT INTO email_provider (tenant_id, kind, settings, from_address, secret_ciphertext) "
            + $"VALUES ('{JobDatabase.TenantA}', 'sendgrid', '{{\"region\":\"global\"}}', 'no-reply@example.test', '{ciphertext.Value}')");

        var job = await database.InScopeAsync(
            TableRegistry.Hosted,
            JobDatabase.TenantA,
            c => OperationsContract.CreateEnqueuer(OperationsContract.ProductionRegistry, custody).EnqueueAsync(
                c,
                Gatekeep.Modules.Notifications.Contracts.NotificationsContract.EmailRecoveryReadyJob,
                Gatekeep.Modules.Notifications.Contracts.NotificationsContract.EmailRecoveryReadyPayload(
                    recovery, user, new Secret<byte[]>(Encoding.ASCII.GetBytes(token.Value))),
                runAfter: null,
                CanaryFlowContext.Cancellation));

        var sender = new Gatekeep.Tests.Isolation.Notifications.RecordingEmailSender
        {
            Result = failing ? EmailSendResult.Transient("http_503") : EmailSendResult.Sent,
        };

        var captured = new CapturedConsole();
        using (var logging = CapturedLogging.Create(captured, LogLevel.Trace))
        {
            var logger = logging.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Jobs");
            await using var runner = OperationsContract.CreateRunner(
                OperationsContract.ProductionRegistry, database.Databases, JobDatabase.FastOptions, custody, logger, email: sender);

            for (var attempt = 1; attempt <= (failing ? MaxAttempts : 1); attempt++)
            {
                await database.MakeDueAsync(job);
                Assert.True(await runner.RunOnceAsync(CanaryFlowContext.Cancellation));
            }
        }

        run.Capture("email recovery job log", captured.Text);

        Assert.Equal(failing ? "dead" : "done", await database.StatusAsync(job));
        Assert.Equal(failing ? MaxAttempts : 1, sender.Sends.Count);
        Assert.Equal(failing ? 0L : 1L, await database.ScalarAsync<long>(
            $"SELECT count(*) FROM email_recovery WHERE tenant_id = '{JobDatabase.TenantA}' AND id = '{recovery}' AND ready_sent_at IS NOT NULL"));

        // The provider got the enrol link: the path really ran. What it received left the Deployment, so it isn't scanned.
        Assert.All(sender.Sends, s => Assert.Contains(Uri.EscapeDataString(token.Value), s.Message.Body, StringComparison.Ordinal));
        Assert.All(sender.Sends, s => Assert.Equal(providerSecret.Value, s.Secret));
    }

    /// <summary>
    /// The OpenBao adapter over the stand-in socket: an AppRole login with a canary secret ID, then
    /// a Transit encrypt of a canary plaintext, answered with a canary token. Failing, the login succeeds and Transit answers an error echoing the plaintext.
    /// </summary>
    private static async Task CustodyAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        var secretId = run.Plant("approle-secret-id");
        var token = run.Plant("openbao-token");
        var plaintext = run.Plant("payload-plaintext");

        var socket = context.Socket();
        socket.Body = $$$"""{"auth":{"client_token":"{{{token.Value}}}","lease_duration":900},"data":{"ciphertext":"vault:v1:Y2lwaGVydGV4dA=="}}""";
        if (failing)
        {
            // The login succeeds, then Transit fails echoing the plaintext, as an error body may.
            var login = socket.Body;
            socket.Respond = path => path.Contains("/auth/", StringComparison.Ordinal)
                ? (200, login)
                : (500, $$"""{"errors":["encrypt failed for plaintext {{plaintext.Value}}"]}""");
        }

        using var custody = new OpenBaoKeyCustody(
            new OpenBaoOptions
            {
                SocketPath = socket.Path,
                RoleIdFile = context.File(Guid.NewGuid().ToString()),
                SecretIdFile = context.File(secretId.Value + "\n"),
            },
            TimeProvider.System);

        var captured = new CapturedConsole();
        using (var logging = CapturedLogging.Create(captured, LogLevel.Trace))
        {
            var logger = logging.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Adapters.OpenBao");
            try
            {
                var ciphertext = await custody.EncryptAsync(
                    KeyName.ForTenant(TenantKeyClass.Payload, TenantA),
                    TenantA,
                    new Secret<byte[]>(Encoding.UTF8.GetBytes(plaintext.Value)),
                    CanaryFlowContext.Cancellation);

                logger.LogDebug("Encrypted a payload as {Ciphertext}", ciphertext);
                Assert.False(failing, "A failing Transit encrypted a payload.");
            }
            catch (KeyCustodyException e) when (failing)
            {
                logger.LogError(e, "Key custody failed with {Failure}", e.Failure);
                run.Capture("custody exception", e.ToString());
                Assert.Equal(KeyCustodyFailure.Unavailable, e.Failure);
            }
        }

        run.Capture("custody log", captured.Text);
    }

    /// <summary>
    /// The audit appender with canary-shaped User-Agents, on a Tenant and the Deployment chain.
    /// Failing, the role may insert the event but not its detail, so the insert carrying the masked
    /// User-Agent is refused and its error is logged.
    /// </summary>
    private static async Task AppenderAsync(CanaryFlowContext context, FlowRun run, bool failing)
    {
        var bearer = run.Plant("bearer-user-agent");
        var query = run.Plant("query-token-user-agent");
        var database = await context.Postgres.NewMigratedDatabaseAsync();
        run.Database = database;
        await PostgresFixture.ExecuteAsync(context.Postgres.SuperuserConnection(database), TestTenants.InsertSql(TenantA));

        var appender = AuditContract.CreateAppender();
        var auditEvent = new AuditEvent(new AuditTypeCode("tests.canary.appended"), Actor.Anonymous);
        AuditDetail[] details =
        [
            new(IPAddress.Parse("192.0.2.7"), $"Bearer {bearer.Value}", "person@example.test"),
            new(IPAddress.Parse("192.0.2.8"), $"agent/1.0 (+https://example.test/?access_token={query.Value})", null),
        ];

        var captured = new CapturedConsole();
        using (var logging = CapturedLogging.Create(captured, LogLevel.Trace))
        {
            var logger = logging.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Modules.Audit");
            await using var source = NpgsqlDataSource.Create(
                context.Postgres.RoleConnection(failing ? TableRegistry.Retention : TableRegistry.Admin, database));

            foreach (var tenantId in new Guid?[] { TenantA, null })
            {
                foreach (var detail in details)
                {
                    try
                    {
                        await using CommandScope scope = tenantId is { } id
                            ? await TenantScope.BeginAsync(source, id, CanaryFlowContext.Cancellation)
                            : await DeploymentScope.BeginAsync(source, CanaryFlowContext.Cancellation);
                        await appender.AppendAsync(scope.CreateCommandContext(), auditEvent, detail, CanaryFlowContext.Cancellation);
                        await scope.CommitAsync(CanaryFlowContext.Cancellation);
                        logger.LogDebug("Appended {Detail} for {UserAgent}", detail, detail.UserAgent);
                        Assert.False(failing, "A role with no detail grant appended an event.");
                    }
                    catch (NpgsqlException e) when (failing)
                    {
                        logger.LogError(e, "Append failed for {Detail}", detail);
                        run.Capture("append exception", e.ToString());
                    }
                }
            }
        }

        run.Capture("appender log", captured.Text);
    }

    private static IReadOnlyList<(string Name, string Role)> Databases(string host) => host switch
    {
        "Hosted" => [("Hosted", TableRegistry.Hosted)],
        "Admin" => [("Admin", TableRegistry.Admin)],
        "Worker" =>
        [
            ("Dispatch", TableRegistry.Dispatch),
            ("Worker", TableRegistry.Worker),
            ("Sealer", TableRegistry.Sealer),
            ("Retention", TableRegistry.Retention),
        ],
        _ => throw new ArgumentOutOfRangeException(nameof(host)),
    };

    /// <summary>A connection to a loopback port nothing listens on, so it's refused at once.</summary>
    private static string RefusedConnection(string role) =>
        $"Host=127.0.0.1;Port={HostProcess.FreePort()};Database=gatekeep;Username={role};Timeout=5";

    /// <summary>The connection the Compose secrets pattern uses: the password comes from its own file.</summary>
    private static string Passwordless(string connection) =>
        new NpgsqlConnectionStringBuilder(connection) { Password = null }.ConnectionString;
}
