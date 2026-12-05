using System.Data.Common;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Management.Contracts;

namespace Gatekeep.Host.Admin;

/// <summary>Assign Role's body (Story 5.7): one of the Tenant's Roles, by ID, and nothing else.</summary>
public sealed class AssignUserRoleRequest
{
    /// <summary>The Role's public ID, <c>rol_</c> and 26 base32 characters.</summary>
    public required string Role { get; init; }
}

/// <summary>One Role a User holds (Story 5.7).</summary>
public sealed class UserRoleResponse
{
    /// <summary>Its public ID, <c>rol_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    /// <summary>Unique in the Tenant, compared case-insensitively.</summary>
    public required string Name { get; init; }

    /// <summary>0 to 200 characters; empty when none was given.</summary>
    public required string Description { get; init; }
}

/// <summary>The API a Permission is of, with its RBAC setting (Story 5.7).</summary>
public sealed class PermissionApiResponse
{
    /// <summary>Its public ID, <c>api_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    public required string Name { get; init; }

    /// <summary>The audience its tokens name.</summary>
    public required string Identifier { get; init; }

    /// <summary>Whether a User's access token for it carries the User's effective Permissions in its <c>permissions</c> claim.</summary>
    public required bool Rbac { get; init; }
}

/// <summary>One of a User's effective Permissions (Story 5.7): a Permission one of its Roles holds.</summary>
public sealed class UserPermissionResponse
{
    public required PermissionApiResponse Api { get; init; }

    /// <summary><c>resource:action</c>.</summary>
    public required string Value { get; init; }

    /// <summary>The Permission's description, 0 to 200 characters.</summary>
    public required string Description { get; init; }
}

/// <summary>The Roles a User holds, by name, and its effective Permissions, each once, by API name then value (Story 5.7).</summary>
public sealed class UserRolesResponse
{
    public required IReadOnlyList<UserRoleResponse> Roles { get; init; }

    public required IReadOnlyList<UserPermissionResponse> Permissions { get; init; }
}

/// <summary>One of an API's Permissions in its RBAC matrix (Story 5.7).</summary>
public sealed class ApiRolePermissionResponse
{
    /// <summary><c>resource:action</c>.</summary>
    public required string Value { get; init; }

    /// <summary>0 to 200 characters.</summary>
    public required string Description { get; init; }
}

/// <summary>One Role in an API's RBAC matrix (Story 5.7): the values of the API's Permissions it holds, in ordinal order.</summary>
public sealed class ApiRoleResponse
{
    /// <summary>Its public ID, <c>rol_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    public required string Name { get; init; }

    public required IReadOnlyList<string> Values { get; init; }
}

/// <summary>
/// An API's RBAC matrix (Story 5.7), read only: the API with its RBAC setting, its Permissions by value, and the Roles that
/// hold at least one of them, by name.
/// </summary>
public sealed class ApiRolesResponse
{
    public required PermissionApiResponse Api { get; init; }

    public required IReadOnlyList<ApiRolePermissionResponse> Permissions { get; init; }

    public required IReadOnlyList<ApiRoleResponse> Roles { get; init; }
}

/// <summary>
/// A User's Roles (Story 5.7, FR-32): read with any Tenant Role, assigned and removed by Editors, Owners and machine
/// principals holding <c>tenant.users.manage</c>, all in the path Tenant's own scope; and an API's read-only RBAC matrix, with
/// <c>tenant.configuration.read</c>. The request checks have decided the capability, and Management decides it again.
/// </summary>
internal static class UserRolesApi
{
    /// <summary>The route value naming the Role a User holds: its <c>rol_</c> public ID.</summary>
    public const string RoleRouteValue = "roleId";

    /// <summary>The route value naming an API: its <c>api_</c> public ID.</summary>
    public const string ApiRouteValue = "apiId";

    /// <summary>The largest Assign Role body read: anything bigger is 400 <c>user_role_invalid</c>, unread past it.</summary>
    public const int MaxBody = 4096;

    public static async Task ListAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        // A malformed ID names no User: the same 404 as an unknown one, after the capability, before the database.
        if (!TryUserId(context, out var userId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        UserRolesResult read;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            read = await services.Users.ListRolesAsync(
                scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path.Grant, path.TenantId, userId, cancellationToken);
            await scope.CommitAsync(cancellationToken);
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        switch (read.Status)
        {
            case UserRolesStatus.Done:
                await AdminResponses.JsonAsync(context, new UserRolesResponse
                {
                    Roles = [.. read.Roles!.Select(r => new UserRoleResponse
                    {
                        Id = PublicId.Format(PublicIdType.Role, r.Id),
                        Name = r.Name,
                        Description = r.Description,
                    })],
                    Permissions = [.. read.Permissions!.Select(p => new UserPermissionResponse
                    {
                        Api = new PermissionApiResponse
                        {
                            Id = PublicId.Format(PublicIdType.Api, p.ApiId),
                            Name = p.ApiName,
                            Identifier = p.ApiIdentifier,
                            Rbac = p.ApiRbac,
                        },
                        Value = p.Value,
                        Description = p.Description,
                    })],
                });
                return;

            case UserRolesStatus.NotFound:
                await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
                return;

            default:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;
        }
    }

    public static async Task AssignAsync(HttpContext context, AdminApiServices services)
    {
        if (!TryUserId(context, out var userId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        // Under a deadline and a size cap, as application/json only: anything else is malformed.
        var body = await AdminApi.ReadJsonAsync<AssignUserRoleRequest>(context.Request, MaxBody, context.RequestAborted);
        if (body?.Role is null)
        {
            await RefuseAsync(context, StatusCodes.Status400BadRequest, AdminResponses.UserRoleInvalid);
            return;
        }

        // A malformed Role ID names no Role: the same 404 as an unknown one or another Tenant's.
        if (!PublicId.TryParse(PublicIdType.Role, body.Role, out var roleId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        await WriteAsync(context, services, (c, principal, path, ct) =>
            services.Users.AssignRoleAsync(c, principal, path.Grant, path.TenantId, userId, roleId, ct));
    }

    public static async Task RemoveAsync(HttpContext context, AdminApiServices services)
    {
        // Malformed IDs name nothing: the same 404 as unknown ones, after the capability, before the database.
        if (!TryUserId(context, out var userId)
            || !PublicId.TryParse(PublicIdType.Role, context.GetRouteValue(RoleRouteValue) as string, out var roleId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        await WriteAsync(context, services, (c, principal, path, ct) =>
            services.Users.RemoveRoleAsync(c, principal, path.Grant, path.TenantId, userId, roleId, ct));
    }

    public static async Task MatrixAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        if (!PublicId.TryParse(PublicIdType.Api, context.GetRouteValue(ApiRouteValue) as string, out var apiId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        ApiRoleMatrixResult read;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            read = await services.Roles.GetApiMatrixAsync(
                scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path.Grant, path.TenantId, apiId, cancellationToken);
            await scope.CommitAsync(cancellationToken);
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        switch (read.Status)
        {
            case RoleStatus.Done:
                var matrix = read.Matrix!;
                await AdminResponses.JsonAsync(context, new ApiRolesResponse
                {
                    Api = new PermissionApiResponse
                    {
                        Id = PublicId.Format(PublicIdType.Api, matrix.ApiId),
                        Name = matrix.Name,
                        Identifier = matrix.Identifier,
                        Rbac = matrix.Rbac,
                    },
                    Permissions = [.. matrix.Permissions.Select(p => new ApiRolePermissionResponse { Value = p.Value, Description = p.Description })],
                    Roles = [.. matrix.Roles.Select(r => new ApiRoleResponse
                    {
                        Id = PublicId.Format(PublicIdType.Role, r.Id),
                        Name = r.Name,
                        Values = r.Values,
                    })],
                });
                return;

            case RoleStatus.NotFound:
                await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
                return;

            default:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;
        }
    }

    /// <summary>One write in the path Tenant's own scope, committed only when it wrote: then a client gone mustn't undo it.</summary>
    private static async Task WriteAsync(
        HttpContext context,
        AdminApiServices services,
        Func<CommandContext, Gatekeep.Modules.Admins.Contracts.Principal, PathTenantFeature, CancellationToken, Task<UserRolesStatus>> write)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        UserRolesStatus status;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            status = await write(scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path, cancellationToken);

            if (status == UserRolesStatus.Done)
            {
                // The assignment and its event are written: a client gone now mustn't undo them.
                await scope.CommitAsync(CancellationToken.None);
            }
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        switch (status)
        {
            case UserRolesStatus.Done:
                context.Response.StatusCode = StatusCodes.Status204NoContent;
                context.Response.Headers.CacheControl = "no-store";
                return;

            case UserRolesStatus.NotFound:
                await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
                return;

            case UserRolesStatus.Taken:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.UserRoleTaken);
                return;

            case UserRolesStatus.LimitReached:
                LogRefusal(context, AdminResponses.UserRoleInvalid);
                await AdminResponses.ProblemAsync(
                    context,
                    StatusCodes.Status400BadRequest,
                    AdminResponses.UserRoleInvalid,
                    [new ApiProblemError { Field = ManagementContract.UserRolesField, Index = null, Reason = ManagementContract.UserRolesTooMany }]);
                return;

            case UserRolesStatus.Forbidden:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;

            default:
                throw new System.Diagnostics.UnreachableException($"Unhandled User Role status {status}.");
        }
    }

    private static bool TryUserId(HttpContext context, out Guid userId) =>
        PublicId.TryParse(PublicIdType.User, context.GetRouteValue(UsersApi.UserRouteValue) as string, out userId);

    /// <summary>A refusal, logged under its fixed code only: never a name, value or ID.</summary>
    private static Task RefuseAsync(HttpContext context, int status, string problem)
    {
        LogRefusal(context, problem);
        return AdminResponses.ProblemAsync(context, status, problem);
    }

    private static void LogRefusal(HttpContext context, string problem) =>
        context.RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger("Gatekeep.Host.Admin")
            .LogInformation("A User Roles request was refused with {Problem}, trace {TraceId}.", problem, AdminResponses.TraceId(context));
}
