using Gatekeep.Kernel.Audit;
using Gatekeep.Modules.Management.Core;

namespace Gatekeep.Modules.Management.Contracts;

/// <summary>What Host.Admin's composition root uses to wire Management (AD-1).</summary>
public static class ManagementContract
{
    /// <summary>
    /// Creating and listing Tenants (Story 1.27), under <paramref name="addressing"/>. It runs as
    /// <c>gk_admin</c>, in a Deployment scope, and writes its events through <paramref name="appender"/>.
    /// </summary>
    /// <remarks>
    /// With <paramref name="conformanceTenantSet"/> (Story 4.14, AD-25: <c>GATEKEEP_CONFORMANCE_TENANT</c> is set), labelling
    /// a Tenant Prod, at creation or after, is refused.
    /// </remarks>
    public static ITenantManagement CreateTenants(IAuditAppender appender, TenantAddressing addressing, bool conformanceTenantSet = false)
    {
        ArgumentNullException.ThrowIfNull(appender);
        ArgumentNullException.ThrowIfNull(addressing);
        return new TenantManagement(appender, addressing, conformanceTenantSet);
    }

    /// <summary>
    /// Whether any Tenant that isn't deleted is labelled Prod (Story 4.14), read once through
    /// <paramref name="connectionString"/>: Host.Admin refuses to start when one is while <c>GATEKEEP_CONFORMANCE_TENANT</c>
    /// is set. A read that fails throws, so it is never taken for "no Prod".
    /// </summary>
    public static Task<bool> ProdTenantExistsAsync(string connectionString, CancellationToken cancellationToken) =>
        Gatekeep.Modules.Tenancy.Contracts.TenancyContract.ProdTenantExistsAsync(connectionString, cancellationToken);

    /// <summary>Whether <paramref name="subdomain"/> is a usable Tenant Subdomain, the zone aside (Story 4.14's setting).</summary>
    public static bool IsUsableSubdomain(string subdomain) => Gatekeep.Modules.Tenancy.Contracts.TenantSubdomain.IsUsable(subdomain);

    /// <summary>
    /// The Signing keys page (Stories 9.1 to 9.3), as <c>gk_admin</c>, in the path Tenant's own scope. The
    /// reads write nothing; the rotation and the revocation write their events through <paramref name="appender"/>.
    /// </summary>
    public static ISigningKeyManagement CreateSigningKeys(IAuditAppender appender)
    {
        ArgumentNullException.ThrowIfNull(appender);
        return new SigningKeyManagement(appender);
    }

    /// <summary>
    /// A Tenant's email provider (Story 4.4), as <c>gk_admin</c>, in the path Tenant's own scope, over Notifications'
    /// contract. A save or removal writes its event through <paramref name="appender"/>.
    /// </summary>
    public static IEmailProviderManagement CreateEmailProviders(IAuditAppender appender)
    {
        ArgumentNullException.ThrowIfNull(appender);
        return new EmailProviderManagement(appender);
    }

    /// <summary>
    /// A Tenant's database Connection (Story 4.6), as <c>gk_admin</c>, in the path Tenant's own scope, over Directory's
    /// contract. A save writes its event through <paramref name="appender"/>.
    /// </summary>
    public static IDatabaseConnectionManagement CreateDatabaseConnections(IAuditAppender appender)
    {
        ArgumentNullException.ThrowIfNull(appender);
        return new DatabaseConnectionManagement(appender);
    }

    /// <summary>
    /// A Tenant's sign-up settings (Story 4.6), as <c>gk_admin</c>, in the path Tenant's own scope, over Tenancy's contract,
    /// with the default audience checked through Directory's. A save writes its event through <paramref name="appender"/>.
    /// </summary>
    public static ITenantSettingsManagement CreateTenantSettings(IAuditAppender appender)
    {
        ArgumentNullException.ThrowIfNull(appender);
        return new TenantSettingsManagement(appender);
    }

    /// <summary>A database Connection's password strengths (Story 4.6), in a fixed order: <c>good</c>, <c>excellent</c>.</summary>
    public static IReadOnlyList<string> PasswordStrengths => Gatekeep.Modules.Directory.Contracts.PasswordStrengths.All;

    /// <summary>The fields a database Connection or Tenant settings save's errors name (Story 4.6).</summary>
    public static IReadOnlyList<string> ConnectionFields =>
        ["signupEnabled", .. Gatekeep.Modules.Directory.Contracts.PasswordPolicyFields.All, .. Gatekeep.Modules.Tenancy.Contracts.TenantSettingsFields.All];

    /// <summary>The reasons a database Connection or Tenant settings save's errors give (Story 4.6).</summary>
    public static IReadOnlyList<string> ConnectionReasons =>
        [.. Gatekeep.Modules.Directory.Contracts.PasswordPolicyReasons.All.Concat(Gatekeep.Modules.Tenancy.Contracts.TenantSettingsReasons.All).Distinct(StringComparer.Ordinal)];

    /// <summary>The shortest password minimum a policy may set (Story 4.6).</summary>
    public const int PasswordMinimumLengthFloor = Gatekeep.Kernel.Limits.SecurityLimits.PasswordMinimumLengthFloor;

    /// <summary>The longest password minimum a policy may set (Story 4.6).</summary>
    public const int PasswordMinimumLengthCeiling = Gatekeep.Kernel.Limits.SecurityLimits.PasswordMinimumLengthCeiling;

    /// <summary>The most earlier passwords a policy may refuse (Story 4.6).</summary>
    public const int PasswordHistoryMaximum = Gatekeep.Kernel.Limits.SecurityLimits.PasswordHistoryMaximum;

    /// <summary>The longest terms URL (Story 4.6).</summary>
    public const int MaxTermsUrlLength = Gatekeep.Kernel.Limits.SecurityLimits.MaxTermsUrlLength;

    /// <summary>The email provider kinds (Story 4.4), in a fixed order.</summary>
    public static IReadOnlyList<string> EmailProviderKinds => Gatekeep.Modules.Notifications.Contracts.EmailProviderKinds.All;

    /// <summary>The fields an email provider save's errors name (Story 4.4).</summary>
    public static IReadOnlyList<string> EmailProviderFields => Gatekeep.Modules.Notifications.Contracts.EmailProviderFields.All;

    /// <summary>The reasons an email provider save's errors give (Story 4.4).</summary>
    public static IReadOnlyList<string> EmailProviderReasons => Gatekeep.Modules.Notifications.Contracts.EmailProviderReasons.All;

    /// <summary>The Application types an Admin creates (Story 3.1), in a fixed order: <c>spa</c>, <c>web</c>, <c>native</c>, <c>machine</c>.</summary>
    public static IReadOnlyList<string> ApplicationTypes => Gatekeep.Modules.Directory.Contracts.DirectoryContract.CreatableKinds;

    /// <summary>The grant types an Application can hold (Story 3.2), in their stored order.</summary>
    public static IReadOnlyList<string> ApplicationGrantTypes => Gatekeep.Modules.Directory.Contracts.DirectoryContract.GrantTypes;

    /// <summary>The fields a settings save's errors name (Story 3.2).</summary>
    public static IReadOnlyList<string> ApplicationSettingsFields => Gatekeep.Modules.Directory.Contracts.ApplicationSettingsFields.All;

    /// <summary>The reasons a settings save's errors give (Story 3.2).</summary>
    public static IReadOnlyList<string> ApplicationSettingsReasons => Gatekeep.Modules.Directory.Contracts.ApplicationSettingsReasons.All;

    /// <summary>The fields a lifetimes save's errors name (Story 3.4).</summary>
    public static IReadOnlyList<string> ApplicationLifetimeFields => Gatekeep.Modules.Directory.Contracts.ApplicationLifetimeFields.All;

    /// <summary>The reasons a lifetimes save's errors give (Story 3.4).</summary>
    public static IReadOnlyList<string> ApplicationLifetimeReasons => Gatekeep.Modules.Directory.Contracts.ApplicationLifetimeReasons.All;

    /// <summary>The most lines in each of an Application's URL lists (Story 3.2).</summary>
    public const int MaxApplicationUrls = Gatekeep.Modules.Directory.Contracts.DirectoryContract.MaxRedirectUris;

    /// <summary>The longest line in any of an Application's URL lists (Story 3.2).</summary>
    public const int MaxApplicationUrlLength = Gatekeep.Modules.Directory.Contracts.DirectoryContract.MaxRedirectUriLength;

    /// <summary>The longest Application name, after trimming: 200 characters.</summary>
    public const int MaxApplicationNameLength = Gatekeep.Modules.Directory.Contracts.DirectoryContract.MaxNameLength;

    /// <summary>
    /// A Tenant's Applications (Story 3.1), as <c>gk_admin</c>, in the path Tenant's own scope, over
    /// Directory's contract. A create writes its event through <paramref name="appender"/>.
    /// </summary>
    public static IApplicationManagement CreateApplications(IAuditAppender appender)
    {
        ArgumentNullException.ThrowIfNull(appender);
        return new ApplicationManagement(appender);
    }

    /// <summary>
    /// A Tenant's Users (Stories 5.1 to 5.4), as <c>gk_admin</c>, in the path Tenant's own scope, over Identity's contract, with
    /// the database Connection read through Directory's and Sessions ended through Sessions'. Create user, Send verification,
    /// Block, Unblock and the Session revokes write their events through <paramref name="appender"/>.
    /// </summary>
    public static IUserManagement CreateUsers(IAuditAppender appender)
    {
        ArgumentNullException.ThrowIfNull(appender);
        return new UserManagement(appender);
    }

    /// <summary>The Admin API ID of a Tenant's database Connection (Story 4.12): in v1 a Connection's ID is its kind.</summary>
    public const string DatabaseConnectionId = Gatekeep.Modules.Directory.Contracts.DirectoryContract.DatabaseConnectionKind;

    /// <summary>A User whose email isn't verified (Story 5.1).</summary>
    public const string UserStatusUnverified = "unverified";

    /// <summary>A User whose email is verified (Story 5.1).</summary>
    public const string UserStatusActive = "active";

    /// <summary>A User an Admin blocked (Story 5.4): it wins over <c>unverified</c> and <c>active</c>.</summary>
    public const string UserStatusBlocked = "blocked";

    /// <summary>A User's statuses (Stories 5.1 and 5.4), in a fixed order.</summary>
    public static IReadOnlyList<string> UserStatuses { get; } = [UserStatusUnverified, UserStatusActive, UserStatusBlocked];

    /// <summary>The Connection IDs a User can show or be searched by (Story 5.1): in v1 only <c>database</c>.</summary>
    public static IReadOnlyList<string> UserConnections { get; } = [DatabaseConnectionId];

    /// <summary>The field a Create user's errors name (Story 5.3): the request's own member name.</summary>
    public const string UserEmailField = "email";

    /// <summary>A Create user with no email, or one that is empty once trimmed (Story 5.3).</summary>
    public const string UserEmailRequired = "required";

    /// <summary>A Create user's email longer than any address is stored (254 characters, Story 5.3).</summary>
    public const string UserEmailTooLong = "too_long";

    /// <summary>A Create user's email that isn't an address, as the Users search checks one (Story 5.3).</summary>
    public const string UserEmailInvalid = "invalid";

    /// <summary>The fields a Create user's errors name (Story 5.3).</summary>
    public static IReadOnlyList<string> UserFields { get; } = [UserEmailField];

    /// <summary>The reasons a Create user's errors give (Story 5.3), in a fixed order.</summary>
    public static IReadOnlyList<string> UserReasons { get; } = [UserEmailRequired, UserEmailTooLong, UserEmailInvalid];

    /// <summary>
    /// A Tenant's APIs and their Permissions (Story 3.6), as <c>gk_admin</c>, in the path Tenant's own scope, over
    /// Directory's contract. Each write's event goes through <paramref name="appender"/>.
    /// </summary>
    public static IApiManagement CreateApis(IAuditAppender appender)
    {
        ArgumentNullException.ThrowIfNull(appender);
        return new ApiManagement(appender);
    }

    /// <summary>The fields an API or Permission write's errors name (Story 3.6), lifetimes included.</summary>
    public static IReadOnlyList<string> ApiFields =>
        [.. Gatekeep.Modules.Directory.Contracts.ApiFields.All, .. Gatekeep.Modules.Directory.Contracts.ApplicationLifetimeFields.All];

    /// <summary>The reasons an API or Permission write's errors give (Story 3.6), lifetimes' included.</summary>
    public static IReadOnlyList<string> ApiReasons =>
        [.. Gatekeep.Modules.Directory.Contracts.ApiReasons.All, .. Gatekeep.Modules.Directory.Contracts.ApplicationLifetimeReasons.All];

    /// <summary>The longest API name, after trimming (Story 3.6).</summary>
    public const int MaxApiNameLength = Gatekeep.Kernel.Limits.SecurityLimits.MaxApiNameLength;

    /// <summary>The longest API identifier (Story 3.6).</summary>
    public const int MaxApiIdentifierLength = Gatekeep.Kernel.Limits.SecurityLimits.MaxApiIdentifierLength;

    /// <summary>The longest Permission description (Story 3.6).</summary>
    public const int MaxPermissionDescriptionLength = Gatekeep.Kernel.Limits.SecurityLimits.MaxPermissionDescriptionLength;

    /// <summary>The most Permissions one API holds (Story 3.6).</summary>
    public const int MaxPermissionsPerApi = Gatekeep.Kernel.Limits.SecurityLimits.MaxPermissionsPerApi;

    /// <summary>
    /// A Tenant's Roles (Story 5.6), as <c>gk_admin</c>, in the path Tenant's own scope, over Directory's contract. Each
    /// write's event goes through <paramref name="appender"/>.
    /// </summary>
    public static IRoleManagement CreateRoles(IAuditAppender appender)
    {
        ArgumentNullException.ThrowIfNull(appender);
        return new RoleManagement(appender);
    }

    /// <summary>The fields a Role write's errors name (Story 5.6).</summary>
    public static IReadOnlyList<string> RoleFields => Gatekeep.Modules.Directory.Contracts.RoleFields.All;

    /// <summary>The reasons a Role write's errors give (Story 5.6).</summary>
    public static IReadOnlyList<string> RoleReasons => Gatekeep.Modules.Directory.Contracts.RoleReasons.All;

    /// <summary>The field a Role Permission add's API ID is refused under (Story 5.6).</summary>
    public const string RoleApiField = Gatekeep.Modules.Directory.Contracts.RoleFields.Api;

    /// <summary>The reason a malformed Role field is refused with (Story 5.6).</summary>
    public const string RoleInvalidReason = Gatekeep.Modules.Directory.Contracts.RoleReasons.Invalid;

    /// <summary>The longest Role name, after trimming (Story 5.6).</summary>
    public const int MaxRoleNameLength = Gatekeep.Kernel.Limits.SecurityLimits.MaxRoleNameLength;

    /// <summary>The longest Role description, after trimming (Story 5.6).</summary>
    public const int MaxRoleDescriptionLength = Gatekeep.Kernel.Limits.SecurityLimits.MaxRoleDescriptionLength;

    /// <summary>The most Permissions one Role holds (Story 5.6).</summary>
    public const int MaxPermissionsPerRole = Gatekeep.Kernel.Limits.SecurityLimits.MaxPermissionsPerRole;

    /// <summary>The Roles list's opaque cursor (Story 5.6): unpadded base64url, between these lengths.</summary>
    public const int MinRoleCursorLength = Gatekeep.Modules.Directory.Contracts.RoleCursor.MinLength;

    /// <inheritdoc cref="MinRoleCursorLength"/>
    public const int MaxRoleCursorLength = Gatekeep.Modules.Directory.Contracts.RoleCursor.MaxLength;

    /// <summary>Whether a string is a Roles list cursor the API gave (Story 5.6).</summary>
    public static bool IsRoleCursor(string? value) => Gatekeep.Modules.Directory.Contracts.RoleCursor.TryParse(value, out _);

    /// <summary>The most Roles one User holds (Story 5.7).</summary>
    public const int MaxRolesPerUser = Gatekeep.Kernel.Limits.SecurityLimits.MaxRolesPerUser;

    /// <summary>The field a User Role assignment refused at the limit names (Story 5.7): the User's Roles as a whole.</summary>
    public const string UserRolesField = "roles";

    /// <summary>The reason a User Role assignment at the limit gives (Story 5.7).</summary>
    public const string UserRolesTooMany = Gatekeep.Modules.Directory.Contracts.RoleReasons.TooMany;

    /// <summary>The fields a User Role assignment's errors name (Story 5.7).</summary>
    public static IReadOnlyList<string> UserRoleFields { get; } = [UserRolesField];

    /// <summary>A User's data export's format (Story 5.8): the document's <c>format</c> member.</summary>
    public const string UserExportFormat = "gatekeep.user-export.v1";

    /// <summary>How many Sessions, or Log events, one read of a User's data export takes (Story 5.8): the Log's own page size.</summary>
    public const int UserExportPageSize = Gatekeep.Modules.Audit.Contracts.TenantLogQuery.MaxLimit;

    /// <summary>
    /// The <c>tenant</c> tables a User's data export reads (Story 5.8, FR-49, NFR-14). The registry test holds this list and
    /// <see cref="UserExportExcludedTables"/> to the migrated catalogue: every <c>tenant</c> table that reaches <c>"user"</c>
    /// through foreign keys must be in one of them, and <c>audit_event</c> and <c>audit_detail</c>, which name a User by
    /// reference rather than by key, are listed here explicitly.
    /// </summary>
    public static IReadOnlyList<string> UserExportTables { get; } =
    [
        "user",
        "password_credential",
        "password_history",
        // Story 6.1: a User's Passkeys, as their kind, times and backup state only.
        "webauthn_credential",
        "user_session",
        "authorization",
        "user_role",
        "audit_event",
        "audit_detail",
    ];

    /// <summary>
    /// The <c>tenant</c> tables holding a User's rows that its data export leaves out (Story 5.8), each with the reviewed reason.
    /// Leaving a table out is a decision made here, never by omission.
    /// </summary>
    public static IReadOnlyDictionary<string, string> UserExportExcludedTables { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["token"] = "Credential-equivalent: its reference IDs and payloads are tokens. The grants they carry are exported through authorization.",
        ["one_time_token"] = "A credential-equivalent link: a verification, reset or account setup link's hash.",
        ["signin_transaction"] = "Transient: it lives for minutes, and holds a sign-in's request parameters only.",
        // Story 6.5a: never exported, as an email code is a one-time credential.
        ["email_code"] = "Credential-equivalent HMACs: a User's one-time email codes, which live 10 minutes.",
        // Story 6.2: never exported, as a code is never shown again.
        ["recovery_code"] = "Credential-equivalent HMACs: a User's Recovery Codes, which are never shown again.",
        // Story 6.5b: never exported, as a seed is a credential.
        ["totp_factor"] = "Credential-equivalent: an authenticator app's seed, as ciphertext, decrypted only at the moment of use.",
        // Story 6.9b: never exported, as it holds hashes of an address and a pending Passkey challenge, and the state of a recovery's
        // links. An ended recovery isn't deleted: its row lives until the User's purge or the Tenant's deletion removes it.
        ["email_recovery"] = "Recovery state: an email recovery's times, its bound address's hash and a pending Passkey challenge's hash; rows stay until the User or the Tenant is purged.",
    };
}
