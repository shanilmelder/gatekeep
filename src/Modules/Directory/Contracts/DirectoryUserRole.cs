namespace Gatekeep.Modules.Directory.Contracts;

/// <summary>One Role a User holds (Story 5.7): its ID, name and description.</summary>
public sealed record DirectoryUserRole(Guid Id, string Name, string Description);

/// <summary>
/// One of a User's effective Permissions (Story 5.7): a Permission one of its Roles holds, with the API it is of, by ID,
/// name, identifier and whether its RBAC is on, and the Permission's value and description.
/// </summary>
public sealed record DirectoryUserPermission(Guid ApiId, string ApiName, string ApiIdentifier, bool ApiRbac, string Value, string Description);

/// <summary>One Role in an API's RBAC matrix (Story 5.7): its ID, name and the values of the API's Permissions it holds, in ordinal order.</summary>
public sealed record DirectoryApiRole(Guid Id, string Name, IReadOnlyList<string> Values);

/// <summary>How a Role's assignment to a User, or its removal, ended (Story 5.7).</summary>
public enum UserRoleWriteStatus
{
    /// <summary>Written, with its event.</summary>
    Done,

    /// <summary>
    /// The Tenant has no Role by that ID, or for a removal the User doesn't hold it. Nothing was written. The caller decides
    /// the User exists before it calls.
    /// </summary>
    NotFound,

    /// <summary>The User already holds the Role. Nothing was written.</summary>
    Taken,

    /// <summary>The User already holds <see cref="Gatekeep.Kernel.Limits.SecurityLimits.MaxRolesPerUser"/> Roles. Nothing was written.</summary>
    LimitReached,
}
