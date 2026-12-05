using System.Data.Common;
using System.Text.RegularExpressions;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Management.Contracts;

namespace Gatekeep.Host.Admin;

/// <summary>Create user's body (Story 5.3): an email, and nothing else. Never a password: the User sets its own.</summary>
public sealed class CreateUserRequest
{
    /// <summary>Trimmed, then an address of at most 254 characters with no space or control character, kept as entered.</summary>
    public required string Email { get; init; }
}

/// <summary>Send verification's answer (Story 5.3): an empty object. The link is never in it.</summary>
public sealed class UserVerificationSentResponse;

/// <summary>One User as the Users list shows it (Story 5.1). It never carries a credential, hash, Session, token or internal UUID.</summary>
public sealed class UserResponse
{
    /// <summary>Its public ID, <c>usr_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    /// <summary>Its email address as it signed up with it, or null when it has none.</summary>
    public required string? Email { get; init; }

    /// <summary><c>database</c> when it holds a password on the Tenant's database Connection, else null.</summary>
    public required string? Connection { get; init; }

    /// <summary><c>blocked</c> (an Admin blocked it, Story 5.4), else <c>unverified</c> (its email isn't verified) or <c>active</c>.</summary>
    public required string Status { get; init; }

    /// <summary>When it was created, ISO 8601 in UTC.</summary>
    public required string CreatedAt { get; init; }
}

/// <summary>A page of the Tenant's Users, newest first.</summary>
public sealed class UserListResponse
{
    public required IReadOnlyList<UserResponse> Users { get; init; }

    /// <summary>The last User's ID when an older page follows, else null: pass it back as <c>cursor</c>.</summary>
    public required string? NextCursor { get; init; }
}

/// <summary>
/// One of a User's live Sessions as the User detail shows it (Story 5.2). Never its identifier (the session cookie's value),
/// its hash or its end reason.
/// </summary>
public sealed class UserSessionResponse
{
    /// <summary>
    /// Its public ID, <c>ses_</c> and 26 base32 characters (Story 5.4): the <c>sid</c> its ID tokens carry, never the session
    /// cookie's value. Revoke one Session by it.
    /// </summary>
    public required string Id { get; init; }

    /// <summary>When the Session started, ISO 8601 in UTC.</summary>
    public required string StartedAt { get; init; }

    /// <summary>When the User last authenticated in it, ISO 8601 in UTC: a re-authentication moves it.</summary>
    public required string AuthenticatedAt { get; init; }

    /// <summary>How the User authenticated, as stored (RFC 8176 values, such as <c>pwd</c>).</summary>
    public required IReadOnlyList<string> Methods { get; init; }

    /// <summary><c>database</c> when it was started through the Tenant's database Connection, else null.</summary>
    public required string? Connection { get; init; }

    /// <summary>When it expires unless used again, the earlier of its idle and absolute expiry, ISO 8601 in UTC.</summary>
    public required string ExpiresAt { get; init; }
}

/// <summary>
/// One User as the User detail shows it (Story 5.2): the list's fields, whether its email is verified, its last login and
/// its live Sessions. It never carries a credential, hash, Session identifier, token, terms field or internal UUID.
/// </summary>
public sealed class UserDetailResponse
{
    /// <summary>Its public ID, <c>usr_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    /// <summary>Its email address as it signed up with it, or null when it has none.</summary>
    public required string? Email { get; init; }

    /// <summary>Whether its email address is verified.</summary>
    public required bool EmailVerified { get; init; }

    /// <summary><c>database</c> when it holds a password on the Tenant's database Connection, else null.</summary>
    public required string? Connection { get; init; }

    /// <summary><c>blocked</c> (an Admin blocked it, Story 5.4), else <c>unverified</c> (its email isn't verified) or <c>active</c>.</summary>
    public required string Status { get; init; }

    /// <summary>When it was created, ISO 8601 in UTC.</summary>
    public required string CreatedAt { get; init; }

    /// <summary>When it last authenticated, ISO 8601 in UTC, or null when no Session of it is kept.</summary>
    public required string? LastLoginAt { get; init; }

    /// <summary>Its live Sessions, newest first, at most 50.</summary>
    public required IReadOnlyList<UserSessionResponse> Sessions { get; init; }

    /// <summary>Whether it has more live Sessions than are listed.</summary>
    public required bool MoreSessions { get; init; }
}

/// <summary>
/// A Tenant's Users (Story 5.1, FR-30): listed and searched by one field with <c>tenant.users.read</c>, any Tenant Role,
/// read only, in the path Tenant's own scope. The request checks have decided the capability, and Management decides it
/// again from the same grant.
/// </summary>
internal static partial class UsersApi
{
    /// <summary>The field a search filters by: <c>email</c>, <c>user</c>, <c>connection</c> or <c>status</c>.</summary>
    public const string FieldQuery = "field";

    /// <summary>The value the field must have.</summary>
    public const string ValueQuery = "value";

    /// <summary>The previous page's <c>nextCursor</c>.</summary>
    public const string CursorQuery = "cursor";

    /// <summary>Users per page (Conventions).</summary>
    public const int PageSize = 50;

    /// <summary>The route value naming one User: its <c>usr_</c> ID.</summary>
    public const string UserRouteValue = "userId";

    /// <summary>The route value naming one of a User's Sessions: its <c>ses_</c> ID (Story 5.4).</summary>
    public const string SessionRouteValue = "sessionId";

    /// <summary>The most live Sessions a User detail lists (Story 5.2).</summary>
    public const int SessionLimit = 50;

    /// <summary>The largest Create user body read (Story 5.3).</summary>
    public const int MaxCreateBody = 4096;

    public static async Task ListAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        if (!TryParse(context.Request.Query, out var search, out var after))
        {
            await RefuseAsync(context, StatusCodes.Status400BadRequest, AdminResponses.InvalidRequest);
            return;
        }

        UserPageResult read;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            read = await services.Users.ListAsync(
                scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path.Grant, path.TenantId, search, after, PageSize, cancellationToken);
            await scope.CommitAsync(cancellationToken);
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        if (read.Status != UserListStatus.Done)
        {
            await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
            return;
        }

        await AdminResponses.JsonAsync(context, new UserListResponse
        {
            Users = [.. read.Users.Select(Response)],
            NextCursor = read.NextAfter is { } next ? PublicId.Format(PublicIdType.User, next) : null,
        });
    }

    /// <summary>
    /// One User with its live Sessions and last login (Story 5.2, FR-30), read only, in the path Tenant's own scope. A
    /// malformed ID is the same 404 as an unknown one, or another Tenant's, and reads nothing.
    /// </summary>
    public static async Task GetAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        // A malformed ID names no User: the same 404 as an unknown one, after the capability, before the database.
        if (!PublicId.TryParse(PublicIdType.User, context.GetRouteValue(UserRouteValue) as string, out var userId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        UserDetailResult read;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            read = await services.Users.GetAsync(
                scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path.Grant, path.TenantId, userId, SessionLimit, cancellationToken);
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
            case UserDetailStatus.Done:
                await AdminResponses.JsonAsync(context, Detail(read.Detail!));
                return;

            case UserDetailStatus.NotFound:
                await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
                return;

            default:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;
        }
    }

    /// <summary>
    /// Create user (Story 5.3, FR-31): one User with an email, unverified and with no password, and its event, in one
    /// transaction in the path Tenant's own scope. A malformed body or email is 400 <c>user_invalid</c> naming the email
    /// field; an address the Tenant has already, ignoring case, 409 <c>user_email_taken</c>.
    /// </summary>
    public static async Task CreateAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        // Under a deadline and a size cap, as application/json only: anything else is malformed, and so is a missing email.
        var body = await AdminApi.ReadJsonAsync<CreateUserRequest>(context.Request, MaxCreateBody, cancellationToken);

        UserCreateResult result;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            result = await services.Users.CreateAsync(
                scope.CreateCommandContext(), AdminRequestChecks.Principal(context), path.Grant, path.TenantId, body?.Email, cancellationToken);

            if (result.Status == UserCreateStatus.Done)
            {
                // The row and its event are written: a client gone now mustn't undo them.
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
            case UserCreateStatus.Done:
                var user = Response(result.User!);
                context.Response.StatusCode = StatusCodes.Status201Created;
                context.Response.Headers.Location =
                    $"/api/v1/tenants/{PublicId.Format(PublicIdType.Tenant, path.TenantId)}/users/{user.Id}";
                await AdminResponses.JsonAsync(context, user, cancellationToken: CancellationToken.None);
                return;

            case UserCreateStatus.Invalid:
                LogRefusal(context, AdminResponses.UserInvalid);
                await AdminResponses.ProblemAsync(
                    context,
                    StatusCodes.Status400BadRequest,
                    AdminResponses.UserInvalid,
                    [new ApiProblemError { Field = ManagementContract.UserEmailField, Index = null, Reason = result.Reason! }]);
                return;

            case UserCreateStatus.EmailTaken:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.UserEmailTaken);
                return;

            default:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;
        }
    }

    /// <summary>
    /// Send verification (Story 5.3): a new account setup link for the User and the verification email carrying it, with the
    /// event, in one transaction in the path Tenant's own scope; 202 with an empty object, never the link. A malformed ID is
    /// the same 404 as an unknown one, or another Tenant's, and reads nothing.
    /// </summary>
    public static async Task SendVerificationAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;
        var custody = context.RequestServices.GetService<IKeyCustody>();

        // A malformed ID names no User: the same 404 as an unknown one, after the capability, before the database.
        if (!PublicId.TryParse(PublicIdType.User, context.GetRouteValue(UserRouteValue) as string, out var userId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        UserVerificationStatus status;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            status = await services.Users.SendVerificationAsync(
                scope.CreateCommandContext(), custody, AdminRequestChecks.Principal(context), path.Grant, path.TenantId, userId, cancellationToken);

            if (status == UserVerificationStatus.Sent)
            {
                // The link, its email job and the event are written: a client gone now mustn't undo them.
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
            case UserVerificationStatus.Sent:
                context.Response.StatusCode = StatusCodes.Status202Accepted;
                context.Response.Headers.CacheControl = "no-store";
                await AdminResponses.JsonAsync(context, new UserVerificationSentResponse(), cancellationToken: CancellationToken.None);
                return;

            case UserVerificationStatus.NotFound:
                await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
                return;

            case UserVerificationStatus.AlreadyVerified:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.UserAlreadyVerified);
                return;

            case UserVerificationStatus.HasPassword:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.UserHasPassword);
                return;

            case UserVerificationStatus.Unavailable:
                // The failure's kind only: never a key name or what custody answered.
                context.RequestServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger("Gatekeep.Host.Admin")
                    .LogWarning("Key custody couldn't encrypt a verification link, trace {TraceId}.", AdminResponses.TraceId(context));
                await AdminResponses.UnavailableAsync(context);
                return;

            default:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;
        }
    }

    /// <summary>
    /// Block (Story 5.4, FR-31, FR-48): the User's block mark, its event, and the end of every Session and Token Family of the
    /// User through the one revocation path, in one transaction in the path Tenant's own scope; 204. A User blocked already
    /// is 409 <c>user_already_blocked</c>. A malformed ID is the same 404 as an unknown one, or another Tenant's.
    /// </summary>
    public static Task BlockAsync(HttpContext context, AdminApiServices services) =>
        BlockOrUnblockAsync(context, services, block: true);

    /// <summary>
    /// Unblock (Story 5.4): the User's block mark cleared and its event, in one transaction; 204. Nothing is revoked. A User
    /// not blocked is 409 <c>user_not_blocked</c>.
    /// </summary>
    public static Task UnblockAsync(HttpContext context, AdminApiServices services) =>
        BlockOrUnblockAsync(context, services, block: false);

    /// <summary>
    /// Revoke one Session (Story 5.4, FR-48): the Session named by its <c>ses_</c> ID ends and its Token Families are revoked
    /// through the one revocation path, in one transaction; 204. A malformed ID, or one that isn't a Session of this User
    /// that hasn't ended, in this Tenant, is 404.
    /// </summary>
    public static async Task RevokeSessionAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        // Malformed IDs name nothing: the same 404 as unknown ones, after the capability, before the database.
        if (!PublicId.TryParse(PublicIdType.User, context.GetRouteValue(UserRouteValue) as string, out var userId)
            || !PublicId.TryParse(PublicIdType.Session, context.GetRouteValue(SessionRouteValue) as string, out var sessionId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        await RevokeAsync(
            context,
            (scope, ct) => services.Users.RevokeSessionAsync(
                scope, AdminRequestChecks.Principal(context), path.Grant, path.TenantId, userId, sessionId, ct),
            services,
            cancellationToken);
    }

    /// <summary>
    /// Revoke all Sessions (Story 5.4, FR-48): every Session of the User ends and every Token Family anchored to them is
    /// revoked through the one revocation path, in one transaction; 204, even with no live Session.
    /// </summary>
    public static async Task RevokeSessionsAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        if (!PublicId.TryParse(PublicIdType.User, context.GetRouteValue(UserRouteValue) as string, out var userId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        await RevokeAsync(
            context,
            (scope, ct) => services.Users.RevokeSessionsAsync(
                scope, AdminRequestChecks.Principal(context), path.Grant, path.TenantId, userId, ct),
            services,
            cancellationToken);
    }

    /// <summary>
    /// Delete (Story 5.5, FR-31, FR-48): in the Tenant's own scope the User is marked deleted, so it is unknown everywhere at
    /// once, every Session and Token Family of it ends through the one revocation path, and its event is written; in a
    /// Deployment scope the Tenant's <c>identity.user.purge</c> Operation is started, found, or retried when it failed. The
    /// Tenant scope commits first, then the Deployment one, so the purge never runs before the deletion is visible. 202 with
    /// that Operation, and its Tenant-path Location. A malformed ID is the same 404 as an unknown one, a deleted one, or
    /// another Tenant's.
    /// </summary>
    public static async Task DeleteAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        // A malformed ID names no User: the same 404 as an unknown one, after the capability, before the database.
        if (!PublicId.TryParse(PublicIdType.User, context.GetRouteValue(UserRouteValue) as string, out var userId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        UserDeleteResult result;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            await using var deployment = await services.BeginAsync(cancellationToken);
            result = await services.Users.DeleteAsync(
                scope.CreateCommandContext(),
                deployment.CreateCommandContext(),
                AdminRequestChecks.Principal(context),
                path.Grant,
                path.TenantId,
                userId,
                cancellationToken);

            if (result.Status is UserDeleteStatus.Started or UserDeleteStatus.PurgeNotStarted)
            {
                // The deletion first, then its purge: a client gone now mustn't undo either. A purge that didn't start
                // still keeps the deletion, hidden and revoked, for the hourly sweep's purge.
                await scope.CommitAsync(CancellationToken.None);
                if (result.Status == UserDeleteStatus.Started)
                {
                    await deployment.CommitAsync(CancellationToken.None);
                }
            }
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            // Nothing is kept, or, once the deletion has committed, its purge didn't start: the User stays hidden and
            // revoked, and the hourly sweep, or the next deletion, starts the purge that removes it.
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        switch (result.Status)
        {
            case UserDeleteStatus.Started:
                var operation = result.Operation!;
                context.Response.StatusCode = StatusCodes.Status202Accepted;
                context.Response.Headers.Location =
                    $"/api/v1/tenants/{PublicId.Format(PublicIdType.Tenant, path.TenantId)}/operations/{PublicId.Format(PublicIdType.Operation, operation.Id)}";
                await AdminResponses.JsonAsync(context, TenantsApi.Operation(operation), cancellationToken: CancellationToken.None);
                return;

            case UserDeleteStatus.NotFound:
                await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
                return;

            case UserDeleteStatus.PurgeNotStarted:
                LogRefusal(context, "purge_not_started");
                await AdminResponses.UnavailableAsync(context);
                return;

            case UserDeleteStatus.Forbidden:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;

            default:
                throw new System.Diagnostics.UnreachableException($"Unhandled deletion status {result.Status}.");
        }
    }

    /// <summary>
    /// Erase (Story 5.9, FR-49, FR-48, NFR-14): in the Tenant's own scope the User is marked deleted and for erasure, so it is
    /// unknown everywhere at once, every Session and Token Family of it ends through the one revocation path, and its event
    /// is written; in a Deployment scope the Tenant's <c>identity.user.purge</c> Operation is started, found, or retried when
    /// it failed, as Delete does. That purge removes the User's rows and the Log detail about it, never an event. The Tenant
    /// scope commits first, then the Deployment one. 202 with that Operation, and its Tenant-path Location. A malformed ID is
    /// the same 404 as an unknown one, a deleted one, or another Tenant's.
    /// </summary>
    public static async Task EraseAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        // A malformed ID names no User: the same 404 as an unknown one, after the capability, before the database.
        if (!PublicId.TryParse(PublicIdType.User, context.GetRouteValue(UserRouteValue) as string, out var userId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        UserEraseResult result;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            await using var deployment = await services.BeginAsync(cancellationToken);
            result = await services.Users.EraseAsync(
                scope.CreateCommandContext(),
                deployment.CreateCommandContext(),
                AdminRequestChecks.Principal(context),
                path.Grant,
                path.TenantId,
                userId,
                cancellationToken);

            if (result.Status is UserEraseStatus.Started or UserEraseStatus.PurgeNotStarted)
            {
                // The erasure first, then its purge: a client gone now mustn't undo either. A purge that didn't start still
                // keeps the erasure, hidden, revoked and marked, for the hourly sweep's purge.
                await scope.CommitAsync(CancellationToken.None);
                if (result.Status == UserEraseStatus.Started)
                {
                    await deployment.CommitAsync(CancellationToken.None);
                }
            }
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            // Nothing is kept, or, once the erasure has committed, its purge didn't start: the hourly sweep starts it.
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        switch (result.Status)
        {
            case UserEraseStatus.Started:
                var operation = result.Operation!;
                context.Response.StatusCode = StatusCodes.Status202Accepted;
                context.Response.Headers.Location =
                    $"/api/v1/tenants/{PublicId.Format(PublicIdType.Tenant, path.TenantId)}/operations/{PublicId.Format(PublicIdType.Operation, operation.Id)}";
                await AdminResponses.JsonAsync(context, TenantsApi.Operation(operation), cancellationToken: CancellationToken.None);
                return;

            case UserEraseStatus.NotFound:
                await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
                return;

            case UserEraseStatus.PurgeNotStarted:
                LogRefusal(context, "purge_not_started");
                await AdminResponses.UnavailableAsync(context);
                return;

            case UserEraseStatus.Forbidden:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;

            default:
                throw new System.Diagnostics.UnreachableException($"Unhandled erasure status {result.Status}.");
        }
    }

    private static async Task BlockOrUnblockAsync(HttpContext context, AdminApiServices services, bool block)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var cancellationToken = context.RequestAborted;

        // A malformed ID names no User: the same 404 as an unknown one, after the capability, before the database.
        if (!PublicId.TryParse(PublicIdType.User, context.GetRouteValue(UserRouteValue) as string, out var userId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        UserBlockActionStatus status;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            var principal = AdminRequestChecks.Principal(context);
            status = block
                ? await services.Users.BlockAsync(scope.CreateCommandContext(), principal, path.Grant, path.TenantId, userId, cancellationToken)
                : await services.Users.UnblockAsync(scope.CreateCommandContext(), principal, path.Grant, path.TenantId, userId, cancellationToken);

            if (status == UserBlockActionStatus.Done)
            {
                // The mark, its event and (for a Block) the revocation are written: a client gone now mustn't undo them.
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
            case UserBlockActionStatus.Done:
                context.Response.StatusCode = StatusCodes.Status204NoContent;
                return;

            case UserBlockActionStatus.NotFound:
                await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
                return;

            case UserBlockActionStatus.AlreadyBlocked:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.UserAlreadyBlocked);
                return;

            case UserBlockActionStatus.NotBlocked:
                await RefuseAsync(context, StatusCodes.Status409Conflict, AdminResponses.UserNotBlocked);
                return;

            default:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;
        }
    }

    private static async Task RevokeAsync(
        HttpContext context,
        Func<CommandContext, CancellationToken, Task<UserSessionRevokeStatus>> revoke,
        AdminApiServices services,
        CancellationToken cancellationToken)
    {
        UserSessionRevokeStatus status;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            status = await revoke(scope.CreateCommandContext(), cancellationToken);

            if (status == UserSessionRevokeStatus.Done)
            {
                // The Sessions' ends, the revoked families and the event are written: a client gone now mustn't undo them.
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
            case UserSessionRevokeStatus.Done:
                context.Response.StatusCode = StatusCodes.Status204NoContent;
                return;

            case UserSessionRevokeStatus.NotFound:
                await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
                return;

            default:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied);
                return;
        }
    }

    /// <summary>
    /// The search a query string names: <c>field</c> and <c>value</c> both or neither, each at most once and non-empty, and
    /// a <c>usr_</c> cursor at most once. False when any of it is malformed.
    /// </summary>
    internal static bool TryParse(IQueryCollection parameters, out UserSearch search, out Guid? after)
    {
        search = UserSearch.All;
        after = null;
        if (!TenantLogsApi.Single(parameters, FieldQuery, out var field)
            || !TenantLogsApi.Single(parameters, ValueQuery, out var value)
            || !TenantLogsApi.Single(parameters, CursorQuery, out var cursor))
        {
            return false;
        }

        if (cursor is not null)
        {
            if (!PublicId.TryParse(PublicIdType.User, cursor, out var last))
            {
                return false;
            }

            after = last;
        }

        if (field is null || value is null)
        {
            // Both absent lists every User; one without the other names no search.
            return field is null && value is null;
        }

        UserSearch? parsed = field switch
        {
            // An address as one is stored: no space or control character, and no longer than any stored one.
            "email" => value.Length <= SecurityLimits.MaxEmailLength && Email().IsMatch(value) ? new UserSearch(Email: value) : null,
            "user" => PublicId.TryParse(PublicIdType.User, value, out var userId) ? new UserSearch(UserId: userId) : null,
            "connection" => string.Equals(value, ManagementContract.DatabaseConnectionId, StringComparison.Ordinal)
                ? new UserSearch(DatabaseConnection: true)
                : null,
            "status" => value switch
            {
                ManagementContract.UserStatusUnverified => new UserSearch(Verified: false),
                ManagementContract.UserStatusActive => new UserSearch(Verified: true),
                ManagementContract.UserStatusBlocked => new UserSearch(Blocked: true),
                _ => null,
            },
            _ => null,
        };

        if (parsed is null)
        {
            return false;
        }

        search = parsed;
        return true;
    }

    private static UserResponse Response(ManagedUser user) => new()
    {
        Id = PublicId.Format(PublicIdType.User, user.Id),
        Email = user.Email,
        Connection = user.Connection,
        Status = user.Status,
        CreatedAt = ApplicationsApi.Timestamp(user.CreatedAt),
    };

    private static UserDetailResponse Detail(ManagedUserDetail detail) => new()
    {
        Id = PublicId.Format(PublicIdType.User, detail.User.Id),
        Email = detail.User.Email,
        EmailVerified = detail.EmailVerified,
        Connection = detail.User.Connection,
        Status = detail.User.Status,
        CreatedAt = ApplicationsApi.Timestamp(detail.User.CreatedAt),
        LastLoginAt = detail.LastLoginAt is { } last ? ApplicationsApi.Timestamp(last) : null,
        Sessions = [.. detail.Sessions.Select(s => new UserSessionResponse
        {
            Id = PublicId.Format(PublicIdType.Session, s.Id),
            StartedAt = ApplicationsApi.Timestamp(s.StartedAt),
            AuthenticatedAt = ApplicationsApi.Timestamp(s.AuthenticatedAt),
            Methods = s.Methods,
            Connection = s.Connection,
            ExpiresAt = ApplicationsApi.Timestamp(s.ExpiresAt),
        })],
        MoreSessions = detail.MoreSessions,
    };

    [GeneratedRegex(@"\A[^@\s\p{C}]+@[^@\s\p{C}]+\z")]
    private static partial Regex Email();

    /// <summary>A refusal, logged under its fixed code only: never a filter value, an email or an ID.</summary>
    private static Task RefuseAsync(HttpContext context, int status, string problem)
    {
        LogRefusal(context, problem);
        return AdminResponses.ProblemAsync(context, status, problem);
    }

    private static void LogRefusal(HttpContext context, string problem) =>
        context.RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger("Gatekeep.Host.Admin")
            .LogInformation("A Users request was refused with {Problem}, trace {TraceId}.", problem, AdminResponses.TraceId(context));
}
