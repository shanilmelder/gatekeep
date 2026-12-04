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

    /// <summary><c>unverified</c> (its email isn't verified) or <c>active</c>.</summary>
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
/// One of a User's live Sessions as the User detail shows it (Story 5.2). Never its <c>ses_</c> ID, row ID, identifier,
/// hash or end reason.
/// </summary>
public sealed class UserSessionResponse
{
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

    /// <summary><c>unverified</c> (its email isn't verified) or <c>active</c>.</summary>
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
