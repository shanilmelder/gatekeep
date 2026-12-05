using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Admins.Contracts;

namespace Gatekeep.Modules.Management.Contracts;

/// <summary>One Role as the Admin API shows it (Story 5.6): its ID, name, description, how many Permissions it holds and when it was created.</summary>
public sealed record ManagedRole(Guid Id, string Name, string Description, int PermissionCount, DateTimeOffset CreatedAt);

/// <summary>One Permission a Role holds as the Admin API shows it (Story 5.6): its API's ID, name and identifier, and its value and description.</summary>
public sealed record ManagedRolePermission(Guid ApiId, string ApiName, string ApiIdentifier, string Value, string Description);

/// <summary>One refused field of a Role write (Story 5.6): the field and the reason.</summary>
public sealed record RoleFieldError(string Field, string Reason);

/// <summary>How a Role call ended (Story 5.6).</summary>
public enum RoleStatus
{
    /// <summary>Done: the result holds the Role or the page; a write's event is written.</summary>
    Done,

    /// <summary>A save that changes nothing: nothing written and no event.</summary>
    Unchanged,

    /// <summary>The capability isn't held in the path Tenant, decided again here (AD-5). Nothing was written.</summary>
    Forbidden,

    /// <summary>The path Tenant has no Role by that ID, or for a Permission removal the Role doesn't hold it. Nothing was written.</summary>
    NotFound,

    /// <summary>Some field breaks a rule, names no Permission of the Tenant, or the Role holds the most: the result names each. Nothing was written.</summary>
    Invalid,

    /// <summary>Another of the Tenant's Roles has that name, compared case-insensitively. Nothing was written.</summary>
    NameTaken,

    /// <summary>The Role already holds that Permission. Nothing was written.</summary>
    PermissionTaken,

    /// <summary>The API is the built-in Management API, whose Permissions no Role holds. Nothing was written.</summary>
    BuiltIn,
}

/// <summary>A Role call's result: the Role and its Permissions when done or unchanged, the errors when invalid.</summary>
public sealed record RoleResult(
    RoleStatus Status,
    ManagedRole? Role = null,
    IReadOnlyList<ManagedRolePermission>? Permissions = null,
    IReadOnlyList<RoleFieldError>? Errors = null);

/// <summary>A page of Roles when <see cref="Status"/> is <see cref="RoleStatus.Done"/>: by name, and the next page's cursor.</summary>
public sealed record RolePageResult(RoleStatus Status, IReadOnlyList<ManagedRole> Roles, string? NextCursor);

/// <summary>
/// A Tenant's Roles (Story 5.6, FR-32): listed and read with <c>tenant.configuration.read</c>, written with
/// <c>tenant.roles.manage</c>, which Editors, Owners and machine principals may hold, with no fresh assertion. Each call
/// runs in the path Tenant's own context and decides the capability again (AD-5) from the grant the request checks read.
/// Directory owns the rows.
/// </summary>
public interface IRoleManagement
{
    /// <summary>One page of the path Tenant's Roles, at most <paramref name="limit"/>, by name, after the opaque <paramref name="cursor"/> a page gave; a cursor it never gave is <see cref="RoleStatus.Invalid"/>.</summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<RolePageResult> ListAsync(
        CommandContext tenantContext, Principal principal, TenantRoleGrant? grant, Guid tenantId, string? cursor, int limit, CancellationToken cancellationToken);

    /// <summary>The path Tenant's Role <paramref name="roleId"/> with its Permissions, or <see cref="RoleStatus.NotFound"/>.</summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<RoleResult> GetAsync(
        CommandContext tenantContext, Principal principal, TenantRoleGrant? grant, Guid tenantId, Guid roleId, CancellationToken cancellationToken);

    /// <summary>
    /// Creates a Role named <paramref name="name"/>, trimmed, 1 to 100 characters, unique in the Tenant compared
    /// case-insensitively, with <paramref name="description"/>, trimmed, 0 to 200 characters (absent is empty). Then
    /// <c>directory.role.created</c> by the caller, in the caller's transaction.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    [StateChanging]
    Task<RoleResult> CreateAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        string name,
        string? description,
        CancellationToken cancellationToken);

    /// <summary>
    /// Changes the Role <paramref name="roleId"/>'s name or description, each trimmed and left as it is when null, with the
    /// create's rules. A save equal to what is stored writes nothing; otherwise the row and <c>directory.role.updated</c> by
    /// the caller.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    [StateChanging]
    Task<RoleResult> UpdateAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid roleId,
        string? name,
        string? description,
        CancellationToken cancellationToken);

    /// <summary>Deletes the Role <paramref name="roleId"/> with every Permission it holds, and writes <c>directory.role.deleted</c> by the caller.</summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    [StateChanging]
    Task<RoleResult> DeleteAsync(
        CommandContext tenantContext, Principal principal, TenantRoleGrant? grant, Guid tenantId, Guid roleId, CancellationToken cancellationToken);

    /// <summary>
    /// Adds the Permission <paramref name="value"/> of the path Tenant's API <paramref name="apiId"/> to the Role
    /// <paramref name="roleId"/>, and writes <c>directory.role.permission_added</c> by the caller. The built-in Management
    /// API is <see cref="RoleStatus.BuiltIn"/>; an unknown API or value, or a Role at its limit, is <see cref="RoleStatus.Invalid"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    [StateChanging]
    Task<RoleResult> AddPermissionAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid roleId,
        Guid apiId,
        string value,
        CancellationToken cancellationToken);

    /// <summary>Removes the Permission <paramref name="value"/> of the API <paramref name="apiId"/> from the Role <paramref name="roleId"/>, and writes <c>directory.role.permission_removed</c> by the caller.</summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    [StateChanging]
    Task<RoleResult> RemovePermissionAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid roleId,
        Guid apiId,
        string value,
        CancellationToken cancellationToken);

    /// <summary>
    /// The path Tenant's API <paramref name="apiId"/>'s RBAC matrix (Story 5.7), with <c>tenant.configuration.read</c>: the
    /// API with its RBAC setting, its Permissions by value, and the Roles that hold at least one of them, by name, each with
    /// the values it holds. An unknown API, another Tenant's and the built-in Management API are
    /// <see cref="RoleStatus.NotFound"/>. It writes nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The context isn't <paramref name="tenantId"/>'s.</exception>
    Task<ApiRoleMatrixResult> GetApiMatrixAsync(
        CommandContext tenantContext, Principal principal, TenantRoleGrant? grant, Guid tenantId, Guid apiId, CancellationToken cancellationToken);
}

/// <summary>One Role in an API's RBAC matrix (Story 5.7): its ID, name and the values of the API's Permissions it holds, in ordinal order.</summary>
public sealed record ManagedApiRole(Guid Id, string Name, IReadOnlyList<string> Values);

/// <summary>
/// An API's RBAC matrix (Story 5.7): the API's ID, name, identifier and RBAC setting, its Permissions by value, and the
/// Roles holding at least one of them, by name.
/// </summary>
public sealed record ApiRoleMatrix(
    Guid ApiId, string Name, string Identifier, bool Rbac, IReadOnlyList<ManagedPermission> Permissions, IReadOnlyList<ManagedApiRole> Roles);

/// <summary>An RBAC matrix read's result: the matrix when <see cref="Status"/> is <see cref="RoleStatus.Done"/>.</summary>
public sealed record ApiRoleMatrixResult(RoleStatus Status, ApiRoleMatrix? Matrix = null);
