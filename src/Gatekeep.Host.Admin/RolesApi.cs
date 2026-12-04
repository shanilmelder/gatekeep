using System.Data.Common;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Management.Contracts;

namespace Gatekeep.Host.Admin;

/// <summary>Create Role's body (Story 5.6): a name and an optional description, and nothing else.</summary>
public sealed class CreateRoleRequest
{
    /// <summary>Trimmed, then 1 to 100 characters with no control character, unique in the Tenant compared case-insensitively.</summary>
    public required string Name { get; init; }

    /// <summary>Trimmed, then 0 to 200 characters with no control character. Absent is empty.</summary>
    public string? Description { get; init; }
}

/// <summary>Update Role's body (Story 5.6): a field left out, or null, keeps its value.</summary>
public sealed class UpdateRoleRequest
{
    /// <summary>Trimmed, then 1 to 100 characters with no control character, unique in the Tenant compared case-insensitively.</summary>
    public string? Name { get; init; }

    /// <summary>Trimmed, then 0 to 200 characters with no control character.</summary>
    public string? Description { get; init; }
}

/// <summary>Add Role Permission's body (Story 5.6): one of the Tenant's APIs, by ID, and one of its Permissions, by value.</summary>
public sealed class AddRolePermissionRequest
{
    /// <summary>The API's public ID, <c>api_</c> and 26 base32 characters. Never the built-in Management API.</summary>
    public required string Api { get; init; }

    /// <summary>One of that API's Permissions, such as <c>orders:read</c>.</summary>
    public required string Value { get; init; }
}

/// <summary>One Role (Story 5.6).</summary>
public sealed class RoleResponse
{
    /// <summary>Its public ID, <c>rol_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    /// <summary>Unique in the Tenant, compared case-insensitively.</summary>
    public required string Name { get; init; }

    /// <summary>0 to 200 characters; empty when none was given.</summary>
    public required string Description { get; init; }

    /// <summary>How many Permissions it holds.</summary>
    public required int PermissionCount { get; init; }

    /// <summary>When it was created, ISO 8601 in UTC.</summary>
    public required string CreatedAt { get; init; }
}

/// <summary>The API a Role's Permission is of (Story 5.6).</summary>
public sealed class RolePermissionApiResponse
{
    /// <summary>Its public ID, <c>api_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    public required string Name { get; init; }

    /// <summary>The audience its tokens name.</summary>
    public required string Identifier { get; init; }
}

/// <summary>One Permission a Role holds (Story 5.6).</summary>
public sealed class RolePermissionResponse
{
    public required RolePermissionApiResponse Api { get; init; }

    /// <summary><c>resource:action</c>.</summary>
    public required string Value { get; init; }

    /// <summary>The Permission's description, 0 to 200 characters.</summary>
    public required string Description { get; init; }
}

/// <summary>One Role with the Permissions it holds, by API name then value (Story 5.6).</summary>
public sealed class RoleDetailResponse
{
    public required RoleResponse Role { get; init; }

    public required IReadOnlyList<RolePermissionResponse> Permissions { get; init; }
}

/// <summary>A page of the Tenant's Roles, by name.</summary>
public sealed class RoleListResponse
{
    public required IReadOnlyList<RoleResponse> Roles { get; init; }

    /// <summary>An opaque place after this page's last Role when another page follows, else null: pass it back as <c>cursor</c>, unchanged.</summary>
    public required string? NextCursor { get; init; }
}

/// <summary>
/// A Tenant's Roles (Story 5.6, FR-32): listed and read with any Tenant Role, written by Editors, Owners and machine
/// principals holding <c>tenant.roles.manage</c>, all in the path Tenant's own scope. The request checks have decided the
/// capability, and Management decides it again from the same grant.
/// </summary>
internal static class RolesApi
{
    /// <summary>The route value naming a Role: its <c>rol_</c> public ID.</summary>
    public const string RoleRouteValue = "roleId";

    /// <summary>The route value naming the API of a Permission a Role holds: its <c>api_</c> public ID.</summary>
    public const string ApiRouteValue = "apiId";

    /// <summary>The route value naming a Permission a Role holds: its value.</summary>
    public const string PermissionRouteValue = "value";

    /// <summary>The list's query parameter: the previous page's <c>nextCursor</c>.</summary>
    public const string CursorQuery = "cursor";

    /// <summary>Roles per page (Conventions).</summary>
    public const int PageSize = 50;

    /// <summary>The largest body any Role route reads: anything bigger is 400 <c>role_invalid</c>, unread past it.</summary>
    public const int MaxBody = 4096;

    public static async Task ListAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        string? after = null;
        if (context.Request.Query.TryGetValue(CursorQuery, out var cursors))
        {
            // One cursor exactly as a page gave it, or nothing: anything else names no page.
            if (cursors.Count != 1 || !ManagementContract.IsRoleCursor(cursors[0]))
            {
                await RefuseAsync(context, StatusCodes.Status400BadRequest, AdminResponses.InvalidRequest);
                return;
            }

            after = cursors[0];
        }

        RolePageResult read;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            read = await services.Roles.ListAsync(
                scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path.Grant, path.TenantId, after, PageSize, cancellationToken);
            await scope.CommitAsync(cancellationToken);
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        if (read.Status != RoleStatus.Done)
        {
            await RefuseAsync(
                context,
                read.Status == RoleStatus.Invalid ? StatusCodes.Status400BadRequest : StatusCodes.Status403Forbidden,
                read.Status == RoleStatus.Invalid ? AdminResponses.InvalidRequest : AdminResponses.AccessDenied);
            return;
        }

        await AdminResponses.JsonAsync(context, new RoleListResponse
        {
            Roles = [.. read.Roles.Select(Response)],
            NextCursor = read.NextCursor,
        });
    }

    public static async Task GetAsync(HttpContext context, AdminApiServices services)
    {
        if (!TryRoleId(context, out var roleId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        await RunAsync(context, services, write: false, (c, principal, path, ct) =>
            services.Roles.GetAsync(c, principal, path.Grant, path.TenantId, roleId, ct));
    }

    public static async Task CreateAsync(HttpContext context, AdminApiServices services)
    {
        // Under a deadline and a size cap, as application/json only: anything else is malformed.
        var body = await AdminApi.ReadJsonAsync<CreateRoleRequest>(context.Request, MaxBody, context.RequestAborted);
        if (body?.Name is null)
        {
            await RefuseAsync(context, StatusCodes.Status400BadRequest, AdminResponses.RoleInvalid);
            return;
        }

        await RunAsync(
            context,
            services,
            write: true,
            (c, principal, path, ct) => services.Roles.CreateAsync(c, principal, path.Grant, path.TenantId, body.Name, body.Description, ct),
            created: (path, result) => $"/api/v1/tenants/{PublicId.Format(PublicIdType.Tenant, path.TenantId)}/roles/{PublicId.Format(PublicIdType.Role, result.Role!.Id)}");
    }

    public static async Task UpdateAsync(HttpContext context, AdminApiServices services)
    {
        if (!TryRoleId(context, out var roleId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        var body = await AdminApi.ReadJsonAsync<UpdateRoleRequest>(context.Request, MaxBody, context.RequestAborted);
        if (body is null)
        {
            await RefuseAsync(context, StatusCodes.Status400BadRequest, AdminResponses.RoleInvalid);
            return;
        }

        await RunAsync(context, services, write: true, (c, principal, path, ct) =>
            services.Roles.UpdateAsync(c, principal, path.Grant, path.TenantId, roleId, body.Name, body.Description, ct));
    }

    public static async Task DeleteAsync(HttpContext context, AdminApiServices services)
    {
        if (!TryRoleId(context, out var roleId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        await RunAsync(
            context,
            services,
            write: true,
            (c, principal, path, ct) => services.Roles.DeleteAsync(c, principal, path.Grant, path.TenantId, roleId, ct),
            noContent: true);
    }

    public static async Task AddPermissionAsync(HttpContext context, AdminApiServices services)
    {
        if (!TryRoleId(context, out var roleId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        var body = await AdminApi.ReadJsonAsync<AddRolePermissionRequest>(context.Request, MaxBody, context.RequestAborted);
        if (body?.Api is null || body.Value is null)
        {
            await RefuseAsync(context, StatusCodes.Status400BadRequest, AdminResponses.RoleInvalid);
            return;
        }

        // A body API ID that isn't an api_ ID is a field refused, not a missing object: the path names the Role.
        if (!PublicId.TryParse(PublicIdType.Api, body.Api, out var apiId))
        {
            LogRefusal(context, AdminResponses.RoleInvalid);
            await AdminResponses.ProblemAsync(
                context,
                StatusCodes.Status400BadRequest,
                AdminResponses.RoleInvalid,
                [new ApiProblemError { Field = ManagementContract.RoleApiField, Index = null, Reason = ManagementContract.RoleInvalidReason }]);
            return;
        }

        await RunAsync(
            context,
            services,
            write: true,
            (c, principal, path, ct) => services.Roles.AddPermissionAsync(c, principal, path.Grant, path.TenantId, roleId, apiId, body.Value, ct),
            noContent: true);
    }

    public static async Task RemovePermissionAsync(HttpContext context, AdminApiServices services)
    {
        // A malformed Role or API ID, or no value, names nothing: the same 404 as an unknown one, after the capability.
        if (!TryRoleId(context, out var roleId)
            || !PublicId.TryParse(PublicIdType.Api, context.GetRouteValue(ApiRouteValue) as string, out var apiId)
            || context.GetRouteValue(PermissionRouteValue) is not string value)
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        await RunAsync(
            context,
            services,
            write: true,
            (c, principal, path, ct) => services.Roles.RemovePermissionAsync(c, principal, path.Grant, path.TenantId, roleId, apiId, value, ct),
            noContent: true);
    }

    /// <summary>
    /// One call in the path Tenant's own scope, and its answer: a write commits only when it wrote, past which a client gone
    /// mustn't undo it; 201 with <paramref name="created"/>'s Location for a create, 204 for <paramref name="noContent"/>.
    /// </summary>
    private static async Task RunAsync(
        HttpContext context,
        AdminApiServices services,
        bool write,
        Func<CommandContext, Gatekeep.Modules.Admins.Contracts.Principal, PathTenantFeature, CancellationToken, Task<RoleResult>> call,
        Func<PathTenantFeature, RoleResult, string>? created = null,
        bool noContent = false)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        RoleResult result;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            result = await call(scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path, cancellationToken);

            if (!write)
            {
                await scope.CommitAsync(cancellationToken);
            }
            else if (result.Status == RoleStatus.Done)
            {
                // The rows and their event are written: a client gone now mustn't undo them.
                await scope.CommitAsync(CancellationToken.None);
            }
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        switch (result.Status)
        {
            case RoleStatus.Done or RoleStatus.Unchanged when noContent:
                context.Response.StatusCode = StatusCodes.Status204NoContent;
                context.Response.Headers.CacheControl = "no-store";
                return;

            case RoleStatus.Done when created is not null:
                context.Response.StatusCode = StatusCodes.Status201Created;
                context.Response.Headers.Location = created(path, result);
                await AdminResponses.JsonAsync(context, Detail(result), cancellationToken: CancellationToken.None);
                return;

            case RoleStatus.Done:
            case RoleStatus.Unchanged:
                await AdminResponses.JsonAsync(context, Detail(result), cancellationToken: CancellationToken.None);
                return;

            case RoleStatus.Invalid:
                LogRefusal(context, AdminResponses.RoleInvalid);
                await AdminResponses.ProblemAsync(
                    context,
                    StatusCodes.Status400BadRequest,
                    AdminResponses.RoleInvalid,
                    [.. (result.Errors ?? []).Select(e => new ApiProblemError { Field = e.Field, Index = null, Reason = e.Reason })]);
                return;

            case RoleStatus.NotFound:
                await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
                return;

            case RoleStatus.NameTaken:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.RoleNameTaken);
                return;

            case RoleStatus.PermissionTaken:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.RolePermissionTaken);
                return;

            case RoleStatus.BuiltIn:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.ApiBuiltIn);
                return;

            case RoleStatus.Forbidden:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;

            default:
                throw new System.Diagnostics.UnreachableException($"Unhandled Role status {result.Status}.");
        }
    }

    /// <summary>The route's Role ID: a malformed one names no Role, the same 404 as an unknown one, after the capability.</summary>
    private static bool TryRoleId(HttpContext context, out Guid roleId) =>
        PublicId.TryParse(PublicIdType.Role, context.GetRouteValue(RoleRouteValue) as string, out roleId);

    private static RoleDetailResponse Detail(RoleResult result) => new()
    {
        Role = Response(result.Role!),
        Permissions = [.. (result.Permissions ?? []).Select(p => new RolePermissionResponse
        {
            Api = new RolePermissionApiResponse { Id = PublicId.Format(PublicIdType.Api, p.ApiId), Name = p.ApiName, Identifier = p.ApiIdentifier },
            Value = p.Value,
            Description = p.Description,
        })],
    };

    private static RoleResponse Response(ManagedRole role) => new()
    {
        Id = PublicId.Format(PublicIdType.Role, role.Id),
        Name = role.Name,
        Description = role.Description,
        PermissionCount = role.PermissionCount,
        CreatedAt = ApplicationsApi.Timestamp(role.CreatedAt),
    };

    /// <summary>A refusal, logged under its fixed code only: never a name, description, value or ID.</summary>
    private static Task RefuseAsync(HttpContext context, int status, string problem)
    {
        LogRefusal(context, problem);
        return AdminResponses.ProblemAsync(context, status, problem);
    }

    private static void LogRefusal(HttpContext context, string problem) =>
        context.RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger("Gatekeep.Host.Admin")
            .LogInformation("A Roles request was refused with {Problem}, trace {TraceId}.", problem, AdminResponses.TraceId(context));
}
