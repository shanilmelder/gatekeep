using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Modules.Directory.Contracts;

/// <summary>
/// A machine client just created (Story 2.5): its Application, its OAuth <c>client_id</c> (the
/// Application's <c>app_</c> public ID) and its client secret, shown this once (AD-24). The secret is
/// <c>{tenantPublicId}.{base64url of 32 random bytes}</c> (AD-9); only its SHA-256 is stored, so it can
/// never be read back.
/// </summary>
public sealed class CreatedMachineClient
{
    public required Guid ApplicationId { get; init; }

    public required string ClientId { get; init; }

    public required RevealOnce<string> Secret { get; init; }
}

/// <summary>
/// A web client just created (Story 2.9): a confidential client allowed only the authorization code
/// grant, to its registered redirect URIs. Its <c>client_id</c> and secret have the shape and the
/// once-only reveal of <see cref="CreatedMachineClient"/>'s.
/// </summary>
public sealed class CreatedWebClient
{
    public required Guid ApplicationId { get; init; }

    public required string ClientId { get; init; }

    public required RevealOnce<string> Secret { get; init; }
}

/// <summary>
/// One page of a Tenant's Applications (Story 3.1), newest first, and the ID to pass as the next
/// page's <c>after</c> when another page follows, else null.
/// </summary>
public sealed record DirectoryApplicationPage(IReadOnlyList<DirectoryApplication> Applications, Guid? NextAfter);

/// <summary>
/// One live client secret of an Application (Story 3.3): its row ID, when it was created and, for a
/// rotated-out secret still in its overlap, when it stops working; null for the current secret. Never its
/// value or its hash.
/// </summary>
public sealed record DirectoryClientSecret(Guid Id, DateTimeOffset CreatedAt, DateTimeOffset? ExpiresAt);

/// <summary>How a client secret create, rotation or revocation ended (Story 3.3).</summary>
public enum ClientSecretWriteStatus
{
    /// <summary>Written, with its event: the result holds the live secrets after the write.</summary>
    Done,

    /// <summary>The Tenant has no visible Application by that ID, or no live secret by that ID of it. Nothing was written.</summary>
    NotFound,

    /// <summary>The Application is a <c>spa</c> or <c>native</c> one, which holds no secret. Nothing was written.</summary>
    NotApplicable,

    /// <summary>The Application already holds <see cref="Gatekeep.Kernel.Limits.SecurityLimits.MaxLiveClientSecrets"/> live secrets. Nothing was written.</summary>
    LimitReached,
}

/// <summary>
/// A client secret write's result (Story 3.3): its status, the live secrets after it, newest first, and, for
/// a create or rotation, the new secret, shown this once (AD-24) and stored only as its SHA-256.
/// </summary>
public sealed class ClientSecretWrite
{
    public required ClientSecretWriteStatus Status { get; init; }

    /// <summary>The new secret, <c>{tenantPublicId}.{base64url of 32 random bytes}</c>, on a create or rotation only.</summary>
    public RevealOnce<string>? Secret { get; init; }

    /// <summary>The Application's live secrets after the write, newest first; empty when nothing was written.</summary>
    public IReadOnlyList<DirectoryClientSecret> Secrets { get; init; } = [];
}

/// <summary>Applications and their client secrets (AD-8, AD-27). Directory owns <c>application</c> and <c>client_secret</c>.</summary>
public interface IDirectory
{
    /// <summary>
    /// Writes a <c>machine</c> Application allowed the <c>client_credentials</c> grant, with no audience
    /// (Story 3.7 adds them), its one client secret, and one <c>directory.application.created</c> audit
    /// event by the System, all in the caller's context and only in its Tenant. Directory writes the rows
    /// itself, never through OpenIddict's manager, whose validation wants a secret column.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException"><paramref name="name"/> is empty, longer than 200 characters or holds a NUL character.</exception>
    [StateChanging]
    Task<CreatedMachineClient> CreateMachineClientAsync(CommandContext context, string name, CancellationToken cancellationToken);

    /// <summary>
    /// Writes a <c>web</c> Application allowed the <c>authorization_code</c> grant and, from Story 2.10,
    /// <c>refresh_token</c>, so it may ask for <c>offline_access</c>, with its
    /// <paramref name="redirectUris"/> registered exactly as given and no audience, its one client
    /// secret, and one <c>directory.application.created</c> audit event by the System, all in the
    /// caller's context and only in its Tenant (Story 2.9), as <see cref="CreateMachineClientAsync"/> does.
    /// Every web client is confidential: it authenticates at the token endpoint with its secret, and
    /// must also use PKCE.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="name"/> is empty, longer than 200 characters or holds a NUL character; or there
    /// are no redirect URIs, more than <see cref="DirectoryContract.MaxRedirectUris"/>, or a repeated one;
    /// or one isn't an absolute <c>https</c> URI (or <c>http</c> on a loopback host only), has a fragment,
    /// userinfo or white space, or is longer than <see cref="DirectoryContract.MaxRedirectUriLength"/>
    /// characters. Nothing is written.
    /// </exception>
    [StateChanging]
    Task<CreatedWebClient> CreateWebClientAsync(
        CommandContext context,
        string name,
        IReadOnlyList<string> redirectUris,
        CancellationToken cancellationToken);

    /// <summary>
    /// Writes an Application an Admin registers (Story 3.1, FR-11): <paramref name="name"/> as given and
    /// <paramref name="kind"/>, one of <see cref="DirectoryContract.CreatableKinds"/>, with the kind's
    /// default grants (<c>machine</c> <c>{client_credentials}</c>, <c>web</c> <c>{authorization_code}</c>,
    /// <c>spa</c> and <c>native</c> none), no redirect URI, no audience and no client secret, and one
    /// <c>directory.application.created</c> audit event by <paramref name="actor"/>, all in the caller's
    /// context and only in its Tenant. With no secret, a <c>web</c> or <c>machine</c> Application fails
    /// client authentication until one is created (Story 3.3), and no flow serves the others yet. From Story 4.12 every
    /// Connection the Tenant enables is on for it, in the same command.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="name"/> is empty or white space, longer than <see cref="DirectoryContract.MaxNameLength"/>
    /// characters or holds a control character; or <paramref name="kind"/> isn't creatable. Nothing is written.
    /// </exception>
    [StateChanging]
    Task<DirectoryApplication> CreateApplicationAsync(
        CommandContext context,
        Actor actor,
        string name,
        string kind,
        CancellationToken cancellationToken);

    /// <summary>
    /// One page of the context Tenant's Applications (Story 3.1): at most <paramref name="limit"/>,
    /// newest first by ID (UUIDv7), after <paramref name="after"/> when it is given. The <c>system</c>
    /// Application is never among them (AD-12). It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<DirectoryApplicationPage> ListApplicationsPageAsync(
        CommandContext context,
        Guid? after,
        int limit,
        CancellationToken cancellationToken);

    /// <summary>
    /// The context Tenant's Application <paramref name="id"/>, or null when it has none by that ID, the
    /// <c>system</c> Application's included (AD-12), and from Story 3.5 a deleted one's. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<DirectoryApplication?> FindApplicationAsync(CommandContext context, Guid id, CancellationToken cancellationToken);

    /// <summary>
    /// As <see cref="FindApplicationAsync"/>, under the row's lock (<c>FOR NO KEY UPDATE</c>), held to the end
    /// of the caller's transaction (Story 3.2): a settings save decides on the settings it replaces. The
    /// <c>system</c> Application is never found.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<DirectoryApplication?> LockApplicationAsync(CommandContext context, Guid id, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces the context Tenant's Application <paramref name="id"/>'s settings (Story 3.2, FR-11, FR-13):
    /// its callback, logout and web origin URLs exactly as given and its grants sorted, then writes
    /// <c>directory.application.updated</c> by <paramref name="actor"/> and, when
    /// <paramref name="prodCallbackAdded"/>, <c>directory.application.prod_callback_added</c>, all in the
    /// caller's transaction. The caller has decided that something changes. The <c>system</c> Application is
    /// never updated. Returns the updated Application, or null when the Tenant has no visible one by that ID.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">
    /// The settings break a rule of <see cref="DirectoryContract.CheckSettings"/> for the Application's kind. Nothing is written.
    /// </exception>
    [StateChanging]
    Task<DirectoryApplication?> UpdateApplicationSettingsAsync(
        CommandContext context,
        Actor actor,
        Guid id,
        ApplicationSettings settings,
        bool prodCallbackAdded,
        CancellationToken cancellationToken);

    /// <summary>
    /// Replaces the context Tenant's Application <paramref name="id"/>'s four token lifetimes (Story 3.4, FR-15),
    /// under the row's lock, in the caller's transaction. When they differ from what is stored it writes them and
    /// <c>directory.application.updated</c> by <paramref name="actor"/>; when they don't it writes nothing and
    /// no event. The <c>system</c> Application is never updated. Returns the Application as it now stands and
    /// whether it changed, or null when the Tenant has no visible one by that ID.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">
    /// A lifetime breaks a limit of <see cref="DirectoryContract.CheckLifetimes"/>. Nothing is written.
    /// </exception>
    [StateChanging]
    Task<ApplicationLifetimesWrite?> UpdateApplicationLifetimesAsync(
        CommandContext context,
        Actor actor,
        Guid id,
        ApplicationLifetimes lifetimes,
        CancellationToken cancellationToken);

    /// <summary>
    /// Deletes the context Tenant's Application <paramref name="id"/> (Story 3.5, FR-11, AD-13), under the row's
    /// lock, in the caller's transaction: sets its <c>deleted_at</c>, so every read hides it at once and client
    /// authentication refuses it; revokes its live client secrets; revokes every Token Family and token of it
    /// through <c>ISessions.RevokeAccessAsync</c> with the Application scope and the <c>application_deleted</c>
    /// reason, which writes <c>sessions.access.revoked</c>; then writes <c>directory.application.deleted</c>, all by
    /// <paramref name="actor"/>. Access tokens already issued stay valid until they expire. No row is deleted: the
    /// <c>directory.application.purge</c> Operation does that. The <c>system</c> Application is never deleted.
    /// Returns false, with nothing written, when the Tenant has no visible Application by that ID: an unknown one,
    /// one already deleted and the <c>system</c> one alike.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<bool> DeleteApplicationAsync(CommandContext context, Actor actor, Guid id, CancellationToken cancellationToken);

    /// <summary>
    /// The live client secrets of the context Tenant's Application <paramref name="applicationId"/> (Story 3.3),
    /// newest first: not revoked, and with no <c>expires_at</c> or one still ahead by the database's clock.
    /// Always empty for a <c>spa</c> or <c>native</c> Application. Null when the Tenant has no visible
    /// Application by that ID. It only reads, and never reads a hash.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<DirectoryClientSecret>?> ListClientSecretsAsync(CommandContext context, Guid applicationId, CancellationToken cancellationToken);

    /// <summary>
    /// Creates a client secret for the context Tenant's <c>web</c> or <c>machine</c> Application
    /// <paramref name="applicationId"/> (Story 3.3, FR-12, AD-24), under the Application's row lock, in the
    /// caller's transaction. With no current secret it inserts one and writes
    /// <c>directory.client_secret.created</c>. With one, it rotates: the current secret's <c>expires_at</c>
    /// becomes the database's <c>now()</c> plus <see cref="Gatekeep.Kernel.Limits.SecurityLimits.ClientSecretOverlap"/>,
    /// the new one is inserted, and <c>directory.client_secret.rotated</c> is written. Each event is by
    /// <paramref name="actor"/> and names the Application only. Only the new secret's SHA-256 is stored.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<ClientSecretWrite> CreateClientSecretAsync(CommandContext context, Actor actor, Guid applicationId, CancellationToken cancellationToken);

    /// <summary>
    /// Revokes the live client secret <paramref name="secretId"/> of the context Tenant's <c>web</c> or
    /// <c>machine</c> Application <paramref name="applicationId"/> (Story 3.3, FR-12): its <c>revoked_at</c> becomes
    /// the database's <c>now()</c>, so client authentication refuses it at once, and
    /// <c>directory.client_secret.revoked</c> is written by <paramref name="actor"/>, in the caller's
    /// transaction. It ends a rotated-out secret's overlap early and revokes the current one alike, even when
    /// none is left. A secret that is unknown, another Application's, or already revoked or expired is
    /// <see cref="ClientSecretWriteStatus.NotFound"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<ClientSecretWrite> RevokeClientSecretAsync(CommandContext context, Actor actor, Guid applicationId, Guid secretId, CancellationToken cancellationToken);

    /// <summary>
    /// Whether <paramref name="secret"/> is a live secret of the Application <paramref name="clientId"/>
    /// names, in the context's Tenant: not revoked, and with no <c>expires_at</c> or one still ahead. The
    /// stored hashes are compared in constant time. A malformed or unknown client ID, the <c>system</c> Application's
    /// and from Story 3.5 a deleted Application's, is false, exactly like a wrong secret. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<bool> VerifyClientSecretAsync(CommandContext context, string clientId, Secret<string> secret, CancellationToken cancellationToken);

    /// <summary>
    /// Makes sure the context's Tenant has its one hidden <c>system</c> Application (AD-12, AR-43, Story 2.8),
    /// the one Portal sign-in binds its <c>signin_transaction</c> to: inserts it, named
    /// <see cref="DirectoryContract.SystemApplicationName"/>, with no grant, audience or secret, only if the
    /// Tenant has none, and returns its ID either way. It writes no audit event: the Tenant's
    /// <c>tenancy.tenant.activated</c>, in the same transaction, records the creation, and a Log event naming
    /// the hidden Application would expose it.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<Guid> EnsureSystemApplicationAsync(CommandContext context, CancellationToken cancellationToken);

    /// <summary>
    /// The ID of the context Tenant's <c>system</c> Application, or null when it has none (Story 2.8). It
    /// only reads, and is the only query that selects that row: every other read hides it.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<Guid?> FindSystemApplicationAsync(CommandContext context, CancellationToken cancellationToken);

    /// <summary>
    /// The context Tenant's Applications, ordered by creation time then ID. The <c>system</c> Application is
    /// never among them (AD-12). It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<DirectoryApplication>> ListApplicationsAsync(CommandContext context, CancellationToken cancellationToken);

    /// <summary>
    /// Writes an API an Admin or machine client registers (Story 3.6, FR-16): <paramref name="name"/>, already trimmed,
    /// and <paramref name="identifier"/> exactly as given, with offline access and RBAC off, the default lifetimes and
    /// no Permission, and one <c>directory.api.created</c> by <paramref name="actor"/>, in the caller's context and only
    /// in its Tenant. When another of the Tenant's APIs has that identifier, exactly, it writes nothing and returns
    /// <see cref="ApiCreateStatus.IdentifierTaken"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">The name or identifier breaks a rule of <see cref="DirectoryContract.CheckApi"/>. Nothing is written.</exception>
    [StateChanging]
    Task<ApiCreate> CreateApiAsync(CommandContext context, Actor actor, string name, string identifier, CancellationToken cancellationToken);

    /// <summary>
    /// One page of the context Tenant's APIs (Story 3.6): at most <paramref name="limit"/>, the built-in Management API
    /// first, then the others newest first by ID (UUIDv7), after <paramref name="after"/> when it is given. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<DirectoryApiPage> ListApisPageAsync(CommandContext context, Guid? after, int limit, CancellationToken cancellationToken);

    /// <summary>The context Tenant's API <paramref name="id"/>, or null when it has none by that ID (Story 3.6). It only reads.</summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<DirectoryApi?> FindApiAsync(CommandContext context, Guid id, CancellationToken cancellationToken);

    /// <summary>The Permissions of the context Tenant's API <paramref name="apiId"/>, by value, or null when it has no API by that ID (Story 3.6). It only reads.</summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<DirectoryPermission>?> ListPermissionsAsync(CommandContext context, Guid apiId, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces the context Tenant's API <paramref name="id"/>'s offline access, RBAC and four token lifetimes (Story
    /// 3.6), under the row's lock, in the caller's transaction. When they differ from what is stored it writes them
    /// and <c>directory.api.updated</c> by <paramref name="actor"/>; when they don't it writes nothing and no event. The
    /// built-in Management API's settings may change too. Returns the API as it now stands and whether it changed, or
    /// null when the Tenant has no API by that ID.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">A lifetime breaks a limit of <see cref="DirectoryContract.CheckLifetimes"/>. Nothing is written.</exception>
    [StateChanging]
    Task<ApiSettingsWrite?> UpdateApiSettingsAsync(CommandContext context, Actor actor, Guid id, ApiSettings settings, CancellationToken cancellationToken);

    /// <summary>
    /// Adds the Permission <paramref name="value"/> with <paramref name="description"/> to the context Tenant's API
    /// <paramref name="apiId"/> (Story 3.6), under the API's row lock, in the caller's transaction, and writes
    /// <c>directory.api.permission_added</c> by <paramref name="actor"/>. The built-in Management API's Permissions are
    /// fixed; a value the API already has, or an API already at <see cref="Gatekeep.Kernel.Limits.SecurityLimits.MaxPermissionsPerApi"/>,
    /// writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">The value or description breaks a rule of <see cref="DirectoryContract.CheckPermission"/>. Nothing is written.</exception>
    [StateChanging]
    Task<PermissionWrite> AddPermissionAsync(
        CommandContext context, Actor actor, Guid apiId, string value, string description, CancellationToken cancellationToken);

    /// <summary>
    /// Removes the Permission <paramref name="value"/> from the context Tenant's API <paramref name="apiId"/> (Story 3.6),
    /// under the API's row lock, in the caller's transaction, and writes <c>directory.api.permission_removed</c> by
    /// <paramref name="actor"/>. The built-in Management API's Permissions are fixed. Every grant of it (Story 3.7) and every
    /// Role's hold of it (Story 5.6) go first, in the same command.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<PermissionWrite> RemovePermissionAsync(CommandContext context, Actor actor, Guid apiId, string value, CancellationToken cancellationToken);

    /// <summary>
    /// The context Tenant's API whose identifier is exactly <paramref name="identifier"/> (Story 3.7, RFC 8707), the
    /// built-in Management API included, so a caller can refuse it by name; or null when it has none. It reads only what a
    /// token for the API needs, which is all <c>gk_hosted</c> may read of it.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<DirectoryApiTarget?> FindApiByIdentifierAsync(CommandContext context, string identifier, CancellationToken cancellationToken);

    /// <summary>
    /// The values of the context Tenant's API <paramref name="apiId"/>'s Permissions granted to the Application
    /// <paramref name="applicationId"/> (Story 3.7, FR-16), in ordinal order, as they stand now: empty when it holds no
    /// grant. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<string>> ListGrantedPermissionsAsync(CommandContext context, Guid apiId, Guid applicationId, CancellationToken cancellationToken);

    /// <summary>
    /// Every grant on the context Tenant's API <paramref name="apiId"/> (Story 3.7), one per visible Application holding
    /// any of its Permissions, by Application name then ID, each with its values in ordinal order. A deleted Application's grant,
    /// which its purge removes, isn't among them. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<DirectoryApiGrant>> ListApiGrantsAsync(CommandContext context, Guid apiId, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces the Permissions of the context Tenant's API <paramref name="apiId"/> granted to the Application
    /// <paramref name="applicationId"/> with <paramref name="values"/> (Story 3.7, FR-16), under the API's row lock, in the
    /// caller's transaction. When the set changes it writes the rows and <c>directory.api.grant_updated</c> by
    /// <paramref name="actor"/>; when it doesn't, nothing. Only a <c>machine</c> Application may be granted, and never on
    /// the built-in Management API (Epic 17). Every value must be one of the API's Permissions.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException"><paramref name="values"/> is empty, too long, or holds a duplicate. Nothing is written.</exception>
    [StateChanging]
    Task<ApiGrantWrite> SetApiGrantAsync(
        CommandContext context, Actor actor, Guid apiId, Guid applicationId, IReadOnlyCollection<string> values, CancellationToken cancellationToken);

    /// <summary>
    /// Removes the Application <paramref name="applicationId"/>'s grant on the context Tenant's API <paramref name="apiId"/>
    /// (Story 3.7), under the API's row lock, in the caller's transaction, and writes <c>directory.api.grant_removed</c> by
    /// <paramref name="actor"/>. When it holds no grant, nothing is written and the result is <see cref="ApiGrantWriteStatus.Unchanged"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<ApiGrantWrite> RemoveApiGrantAsync(
        CommandContext context, Actor actor, Guid apiId, Guid applicationId, CancellationToken cancellationToken);

    /// <summary>
    /// One page of the context Tenant's Roles (Story 5.6): at most <paramref name="limit"/>, by name, compared
    /// case-insensitively, then ID, after the place <paramref name="after"/> when it is given, each with how many Permissions
    /// it holds. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<DirectoryRolePage> ListRolesPageAsync(CommandContext context, RoleCursor? after, int limit, CancellationToken cancellationToken);

    /// <summary>The context Tenant's Role <paramref name="id"/>, or null when it has none by that ID (Story 5.6). It only reads.</summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<DirectoryRole?> FindRoleAsync(CommandContext context, Guid id, CancellationToken cancellationToken);

    /// <summary>
    /// The Permissions the context Tenant's Role <paramref name="roleId"/> holds (Story 5.6), by API name, API ID, then
    /// value, each with its API's name and identifier and its description. Empty for an unknown Role. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<DirectoryRolePermission>> ListRolePermissionsAsync(CommandContext context, Guid roleId, CancellationToken cancellationToken);

    /// <summary>
    /// Writes a Role (Story 5.6, FR-32): <paramref name="name"/> and <paramref name="description"/>, already trimmed, with
    /// no Permission, and one <c>directory.role.created</c> by <paramref name="actor"/>, in the caller's context and only in
    /// its Tenant. When another of the Tenant's Roles has that name, compared case-insensitively, it writes nothing and
    /// returns <see cref="RoleWriteStatus.NameTaken"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">The name or description breaks a rule of <see cref="DirectoryContract.CheckRole"/>. Nothing is written.</exception>
    [StateChanging]
    Task<RoleWrite> CreateRoleAsync(CommandContext context, Actor actor, string name, string description, CancellationToken cancellationToken);

    /// <summary>
    /// Changes the context Tenant's Role <paramref name="id"/>'s name and description to <paramref name="name"/> and
    /// <paramref name="description"/>, each already trimmed, or left as it is when null (Story 5.6), under the row's lock,
    /// in the caller's transaction. When something differs it writes the row and <c>directory.role.updated</c> by
    /// <paramref name="actor"/>; when nothing does, nothing and no event. A name another Role has, compared
    /// case-insensitively, writes nothing and returns <see cref="RoleWriteStatus.NameTaken"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">The name or description breaks a rule of <see cref="DirectoryContract.CheckRole"/>. Nothing is written.</exception>
    [StateChanging]
    Task<RoleWrite> UpdateRoleAsync(
        CommandContext context, Actor actor, Guid id, string? name, string? description, CancellationToken cancellationToken);

    /// <summary>
    /// Deletes the context Tenant's Role <paramref name="id"/> (Story 5.6): first every User's hold of it (Story 5.7) and
    /// every Permission it holds, then the Role, never by a cascade, and writes one <c>directory.user.role_removed</c> per
    /// User that held it and <c>directory.role.deleted</c>, all by <paramref name="actor"/>, in the caller's transaction.
    /// Whether the Tenant had the Role.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<bool> DeleteRoleAsync(CommandContext context, Actor actor, Guid id, CancellationToken cancellationToken);

    /// <summary>
    /// Adds the Permission <paramref name="value"/> of the context Tenant's API <paramref name="apiId"/> to its Role
    /// <paramref name="roleId"/> (Story 5.6), under the Role's and the API's row locks, in the caller's transaction, and
    /// writes <c>directory.role.permission_added</c> by <paramref name="actor"/>. The built-in Management API is refused
    /// before the value is looked at; an unknown API or value, a Permission the Role holds, or a Role already at
    /// <see cref="Gatekeep.Kernel.Limits.SecurityLimits.MaxPermissionsPerRole"/> writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<RolePermissionWrite> AddRolePermissionAsync(
        CommandContext context, Actor actor, Guid roleId, Guid apiId, string value, CancellationToken cancellationToken);

    /// <summary>
    /// Removes the Permission <paramref name="value"/> of the API <paramref name="apiId"/> from the context Tenant's Role
    /// <paramref name="roleId"/> (Story 5.6), in the caller's transaction, and writes <c>directory.role.permission_removed</c>
    /// by <paramref name="actor"/>. A Role that doesn't hold it is <see cref="RolePermissionWriteStatus.NotFound"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<RolePermissionWrite> RemoveRolePermissionAsync(
        CommandContext context, Actor actor, Guid roleId, Guid apiId, string value, CancellationToken cancellationToken);

    /// <summary>
    /// The Roles the context Tenant's User <paramref name="userId"/> holds (Story 5.7), by name, compared case-insensitively,
    /// then ID. Empty for an unknown User: the caller decides the User exists. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<DirectoryUserRole>> ListUserRolesAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// The context Tenant's User <paramref name="userId"/>'s effective Permissions across every API (Story 5.7): each
    /// Permission any of its Roles holds, once, with its API's name, identifier and RBAC setting, by API name, API ID, then
    /// value. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<DirectoryUserPermission>> ListUserPermissionsAsync(CommandContext context, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// The values of the context Tenant's API <paramref name="apiId"/>'s Permissions that the Roles of its User
    /// <paramref name="userId"/> hold (Story 5.7, FR-16), each once, in ordinal order, read as they stand now: empty when it
    /// holds none. A token for an API with RBAC on carries them. It reads only <c>user_role</c> and <c>role_permission</c>'s
    /// keys, all <c>gk_hosted</c> may read of them, never a Role's name, and writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<string>> EffectivePermissionsAsync(CommandContext context, Guid userId, Guid apiId, CancellationToken cancellationToken);

    /// <summary>
    /// The context Tenant's Roles that hold at least one of the API <paramref name="apiId"/>'s Permissions (Story 5.7, the
    /// RBAC matrix), by name, compared case-insensitively, then ID, each with the values it holds, in ordinal order. It only
    /// reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<DirectoryApiRole>> ListApiRolesAsync(CommandContext context, Guid apiId, CancellationToken cancellationToken);

    /// <summary>
    /// Assigns the context Tenant's Role <paramref name="roleId"/> to its User <paramref name="userId"/> (Story 5.7, FR-32),
    /// under the Role's key share lock, in the caller's transaction, and writes <c>directory.user.role_assigned</c> by
    /// <paramref name="actor"/>, the User as target. The caller has decided the User is live and holds its row's lock, so
    /// assignments to one User are serialised. An unknown Role, one the User holds, or a User already at
    /// <see cref="Gatekeep.Kernel.Limits.SecurityLimits.MaxRolesPerUser"/> writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<UserRoleWriteStatus> AssignUserRoleAsync(CommandContext context, Actor actor, Guid userId, Guid roleId, CancellationToken cancellationToken);

    /// <summary>
    /// Removes the context Tenant's Role <paramref name="roleId"/> from its User <paramref name="userId"/> (Story 5.7), in the
    /// caller's transaction, and writes <c>directory.user.role_removed</c> by <paramref name="actor"/>, the User as target. A
    /// User that doesn't hold it is <see cref="UserRoleWriteStatus.NotFound"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<UserRoleWriteStatus> RemoveUserRoleAsync(CommandContext context, Actor actor, Guid userId, Guid roleId, CancellationToken cancellationToken);

    /// <summary>
    /// Makes sure the context's Tenant has its built-in Management API (Story 3.6, FR-16), named
    /// <see cref="DirectoryContract.ManagementApiName"/> with the identifier <see cref="DirectoryContract.ManagementApiIdentifier"/>,
    /// offline access and RBAC off and the default lifetimes, and every one of <see cref="DirectoryContract.ManagementPermissions"/>:
    /// it inserts only what is missing and returns whether it inserted anything. Like the <c>system</c> Application it writes no
    /// audit event: the Tenant's activation, or the backfill, is the record.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<bool> EnsureBuiltInApiAsync(CommandContext context, CancellationToken cancellationToken);

    /// <summary>
    /// Makes sure the context's Tenant has its one database Connection (Story 4.6, FR-17), named
    /// <see cref="DirectoryContract.DatabaseConnectionName"/>, enabled, with sign-up open and
    /// <see cref="DirectoryContract.DefaultPasswordPolicy"/>: it inserts it only when the Tenant has none, and attempts no
    /// insert at all when it has one. Whether it inserted. Like the built-in Management API it writes no audit event: the
    /// Tenant's activation, or the backfill, is the record. From Story 4.12, an inserted Connection is on for each of the
    /// Tenant's existing non-system, non-deleted Applications, in the same command.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<bool> EnsureDatabaseConnectionAsync(CommandContext context, CancellationToken cancellationToken);

    /// <summary>
    /// The context Tenant's database Connection with its sign-up switch and password policy (Story 4.6), as sign-up,
    /// sign-in and reset read it (Stories 4.7, 4.9, 4.11); null when it has none. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<DatabaseConnection?> FindDatabaseConnectionAsync(CommandContext context, CancellationToken cancellationToken);

    /// <summary>
    /// Sets whether the context Tenant's database Connection lets Users sign up (Story 4.6, FR-17), under the row's lock, in
    /// the caller's transaction. When it changes it writes it and <c>directory.connection.updated</c> by
    /// <paramref name="actor"/>, the Tenant as target; when it doesn't, nothing and no event.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<ConnectionWrite> UpdateDatabaseConnectionSettingsAsync(CommandContext context, Actor actor, bool signupEnabled, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces the context Tenant's database Connection's password policy (Story 4.6, FR-18), under the row's lock, in the
    /// caller's transaction. When it changes it writes it and <c>directory.connection.password_policy_updated</c> by
    /// <paramref name="actor"/>, the Tenant as target; when it doesn't, nothing and no event.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    /// <exception cref="ArgumentException">The policy breaks a rule of <see cref="DirectoryContract.CheckPasswordPolicy"/>. Nothing is written.</exception>
    [StateChanging]
    Task<ConnectionWrite> UpdatePasswordPolicyAsync(CommandContext context, Actor actor, PasswordPolicy policy, CancellationToken cancellationToken);

    /// <summary>
    /// The context Tenant's database Connection as Application <paramref name="applicationId"/> sees it (Story 4.12, FR-14),
    /// its <see cref="DatabaseConnection.Enabled"/> narrowed by the one effective rule: the Connection is enabled for the
    /// Application when the Tenant enables it and either the Application is the <c>system</c> one, which follows every
    /// Connection its Tenant enables, or its <c>application_connection</c> row is enabled. A missing row means off, and an
    /// unknown or deleted Application enables nothing. A null <paramref name="applicationId"/> is the <c>system</c>
    /// Application's view: the Tenant's own. Null when the Tenant has no database Connection. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<DatabaseConnection?> FindDatabaseConnectionForApplicationAsync(CommandContext context, Guid? applicationId, CancellationToken cancellationToken);

    /// <summary>
    /// Whether the Connection <paramref name="connectionId"/> is enabled for Application <paramref name="applicationId"/>
    /// by the effective rule of <see cref="FindDatabaseConnectionForApplicationAsync"/> (Story 4.12): a reused Session must
    /// come from one. False for an unknown Connection. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<bool> IsConnectionEnabledForApplicationAsync(CommandContext context, Guid applicationId, Guid connectionId, CancellationToken cancellationToken);

    /// <summary>
    /// The context Tenant's Connections as its Application <paramref name="applicationId"/> sees them (Story 4.12): in v1 the
    /// one database Connection, when the Tenant has it. Null when the Tenant has no visible Application by that ID: an
    /// unknown one, a deleted one and the <c>system</c> one alike. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<ApplicationConnection>?> ListApplicationConnectionsAsync(CommandContext context, Guid applicationId, CancellationToken cancellationToken);

    /// <summary>
    /// Turns the Connection of kind <paramref name="connectionKind"/> on or off for the context Tenant's Application
    /// <paramref name="applicationId"/> (Story 4.12, FR-14), under the Application's row lock, in the caller's transaction.
    /// When it changes it writes the row (inserting a missing one) and <c>directory.application_connection.updated</c> by
    /// <paramref name="actor"/>, the Application as target; when it doesn't, nothing and no event. The <c>system</c>
    /// Application is never found here, and no row is ever written for it.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant. Nothing is written.</exception>
    [StateChanging]
    Task<ApplicationConnectionWrite> SetApplicationConnectionAsync(
        CommandContext context, Actor actor, Guid applicationId, string connectionKind, bool enabled, CancellationToken cancellationToken);

    /// <summary>
    /// The context Tenant's visible Applications the Connection of kind <paramref name="connectionKind"/> is enabled for
    /// (Story 4.12), ordered by name: never the <c>system</c> Application or a deleted one. Null when the Tenant has no such
    /// Connection. It only reads.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context has no Tenant.</exception>
    Task<IReadOnlyList<ConnectionApplication>?> ListConnectionApplicationsAsync(CommandContext context, string connectionKind, CancellationToken cancellationToken);
}
