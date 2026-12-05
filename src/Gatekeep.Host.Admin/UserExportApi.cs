using System.Data.Common;
using System.Globalization;
using System.Text.Json;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Identifiers;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Management.Contracts;

namespace Gatekeep.Host.Admin;

/// <summary>The exported User's Tenant (Story 5.8).</summary>
public sealed class UserExportTenantResponse
{
    /// <summary>Its public ID, <c>ten_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }
}

/// <summary>The terms a User accepted at sign-up (Story 5.8): the URL exactly as accepted, and when.</summary>
public sealed class UserExportTermsResponse
{
    public required string Url { get; init; }

    /// <summary>RFC 3339, UTC.</summary>
    public required string At { get; init; }
}

/// <summary>The exported User's profile (Story 5.8): what Identity holds about it, never a credential.</summary>
public sealed class UserExportUserResponse
{
    /// <summary>Its public ID, <c>usr_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    /// <summary>Its email, or null with none.</summary>
    public required string? Email { get; init; }

    public required bool EmailVerified { get; init; }

    /// <summary>When its email was verified, RFC 3339 UTC, or null while it isn't.</summary>
    public required string? EmailVerifiedAt { get; init; }

    /// <summary><c>unverified</c>, <c>active</c> or <c>blocked</c>, as the User detail shows it.</summary>
    public required string Status { get; init; }

    /// <summary>RFC 3339, UTC.</summary>
    public required string CreatedAt { get; init; }

    /// <summary>When an Admin created it, RFC 3339 UTC, or null for a User who signed up.</summary>
    public required string? CreatedByAdminAt { get; init; }

    /// <summary>When an Admin blocked it, RFC 3339 UTC, or null while it isn't blocked.</summary>
    public required string? BlockedAt { get; init; }

    /// <summary>The terms it accepted at sign-up, or null with none recorded.</summary>
    public required UserExportTermsResponse? TermsAccepted { get; init; }
}

/// <summary>A User's active password's metadata (Story 5.8): never the password or its hash.</summary>
public sealed class UserExportPasswordResponse
{
    /// <summary>The Connection it was made under: in v1 always <c>database</c>.</summary>
    public required string Connection { get; init; }

    /// <summary>RFC 3339, UTC.</summary>
    public required string CreatedAt { get; init; }

    /// <summary>RFC 3339, UTC.</summary>
    public required string UpdatedAt { get; init; }
}

/// <summary>A User's credentials as its export shows them (Story 5.8): metadata only.</summary>
public sealed class UserExportCredentialsResponse
{
    /// <summary>The active password, or null with none.</summary>
    public required UserExportPasswordResponse? Password { get; init; }

    /// <summary>How many earlier passwords are kept to refuse their reuse, never the passwords or their hashes.</summary>
    public required long PasswordHistoryCount { get; init; }

    /// <summary>The User's Passkeys (Story 6.1), oldest first: metadata only, never a credential ID or public key.</summary>
    public required IReadOnlyList<UserExportPasskeyResponse> Passkeys { get; init; }
}

/// <summary>One of a User's Passkeys (Story 6.1): its kind, times and backup state, never a credential byte.</summary>
public sealed class UserExportPasskeyResponse
{
    /// <summary>In this release always <c>passkey</c>.</summary>
    public required string Kind { get; init; }

    /// <summary>RFC 3339, UTC.</summary>
    public required string CreatedAt { get; init; }

    /// <summary>RFC 3339 UTC, or null while it has never been used to sign in.</summary>
    public required string? LastUsedAt { get; init; }

    /// <summary>Whether its authenticator reported it backed up, as by a synced passkey provider.</summary>
    public required bool BackedUp { get; init; }
}

/// <summary>An Application a Token Family was granted to (Story 5.8).</summary>
public sealed class UserExportApplicationResponse
{
    /// <summary>Its public ID, <c>app_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    public required string Name { get; init; }
}

/// <summary>A Token Family of a Session (Story 5.8): never its tokens.</summary>
public sealed class UserExportAuthorizationResponse
{
    /// <summary>The Application it was granted to, or null when it names none or the Application is gone.</summary>
    public required UserExportApplicationResponse? Application { get; init; }

    public required IReadOnlyList<string> Scopes { get; init; }

    /// <summary>Its status as stored: <c>valid</c> or <c>revoked</c>.</summary>
    public required string Status { get; init; }

    /// <summary>RFC 3339 UTC, or null when unrecorded.</summary>
    public required string? CreatedAt { get; init; }
}

/// <summary>One Session row of the User, live or ended (Story 5.8): never its identifier or a hash.</summary>
public sealed class UserExportSessionResponse
{
    /// <summary>Its public ID, <c>ses_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    /// <summary>RFC 3339, UTC.</summary>
    public required string StartedAt { get; init; }

    /// <summary>RFC 3339, UTC.</summary>
    public required string AuthenticatedAt { get; init; }

    /// <summary>Its authentication methods as stored, such as <c>pwd</c>.</summary>
    public required IReadOnlyList<string> Methods { get; init; }

    /// <summary><c>database</c> when started through the Tenant's database Connection, else null.</summary>
    public required string? Connection { get; init; }

    /// <summary>RFC 3339, UTC.</summary>
    public required string IdleExpiresAt { get; init; }

    /// <summary>RFC 3339, UTC.</summary>
    public required string AbsoluteExpiresAt { get; init; }

    /// <summary>When it ended, RFC 3339 UTC, or null while it hasn't.</summary>
    public required string? EndedAt { get; init; }

    /// <summary>Why it ended, such as <c>logout</c> or <c>user_blocked</c>, or null while it hasn't.</summary>
    public required string? EndReason { get; init; }

    /// <summary>Its Token Families, newest first.</summary>
    public required IReadOnlyList<UserExportAuthorizationResponse> Authorizations { get; init; }
}

/// <summary>Who caused a Log event, or what it acted on, in an export (Story 5.8): a kind and a public ID, never a name or detail.</summary>
public sealed class UserExportReferenceResponse
{
    /// <summary><c>system</c>, <c>anonymous</c>, <c>admin</c>, <c>user</c>, <c>client</c>, <c>tenant</c>, <c>api</c> or <c>role</c>.</summary>
    public required string Kind { get; init; }

    /// <summary>Its public ID (<c>adm_</c>, <c>usr_</c>, <c>app_</c>, <c>ten_</c>, <c>api_</c> or <c>rol_</c>), or null for <c>system</c> and <c>anonymous</c>.</summary>
    public required string? Id { get; init; }
}

/// <summary>A Log event's detail row (Story 5.8): the personal data kept outside the hash.</summary>
public sealed class UserExportLogDetailResponse
{
    public required string? IpAddress { get; init; }

    public required string? UserAgent { get; init; }

    public required string? Email { get; init; }
}

/// <summary>One retained Log event whose Actor or target is the User (Story 5.8).</summary>
public sealed class UserExportLogEventResponse
{
    /// <summary>Its public ID, <c>evt_</c> and 26 base32 characters.</summary>
    public required string Id { get; init; }

    /// <summary>RFC 3339, UTC.</summary>
    public required string OccurredAt { get; init; }

    /// <summary>Its type code, as <c>docs/audit-events.md</c> publishes it.</summary>
    public required string Type { get; init; }

    public required UserExportReferenceResponse Actor { get; init; }

    /// <summary>What it acted on, or null when it names nothing.</summary>
    public required UserExportReferenceResponse? Target { get; init; }

    /// <summary>Its detail row, for an event the User itself caused and only with <c>tenant.log_detail.read</c>; otherwise null.</summary>
    public required UserExportLogDetailResponse? Detail { get; init; }
}

/// <summary>
/// A User's data export (Story 5.8, FR-49, NFR-14), format <c>gatekeep.user-export.v1</c>: what Gatekeep holds about one User,
/// built from current state during the request and streamed, never stored. It holds no password, hash, token, Session
/// identifier, link, code or secret.
/// </summary>
public sealed class UserExportResponse
{
    /// <summary>Always <c>gatekeep.user-export.v1</c>.</summary>
    public required string Format { get; init; }

    /// <summary>When the export was made, RFC 3339 UTC.</summary>
    public required string ExportedAt { get; init; }

    public required UserExportTenantResponse Tenant { get; init; }

    public required UserExportUserResponse User { get; init; }

    public required UserExportCredentialsResponse Credentials { get; init; }

    /// <summary>The Roles it holds, as <c>GET /users/{userId}/roles</c> lists them.</summary>
    public required IReadOnlyList<UserRoleResponse> Roles { get; init; }

    /// <summary>Its effective Permissions, as <c>GET /users/{userId}/roles</c> lists them.</summary>
    public required IReadOnlyList<UserPermissionResponse> Permissions { get; init; }

    /// <summary>Every Session row it has, live and ended, newest first.</summary>
    public required IReadOnlyList<UserExportSessionResponse> Sessions { get; init; }

    /// <summary>Every retained Log event whose Actor or target it is, newest first, this export's own event included.</summary>
    public required IReadOnlyList<UserExportLogEventResponse> Log { get; init; }
}

/// <summary>
/// A User's data export (Story 5.8, FR-49): Tenant Owners only (<c>tenant.user_data.export</c>), in the path Tenant's own
/// scope. The event is committed first, in its own command; then the document is read from current state and streamed with
/// <see cref="Utf8JsonWriter"/>, page by page, straight to the response body. Nothing of it is stored, cached or logged.
/// </summary>
internal static class UserExportApi
{
    /// <summary>The file name's timestamp: UTC, to the second.</summary>
    private const string FileTime = "yyyyMMdd'T'HHmmss'Z'";

    private static readonly JsonSerializerOptions Json = JsonSerializerOptions.Web;

    public static async Task ExportAsync(HttpContext context, AdminApiServices services)
    {
        var path = AdminRequestChecks.PathTenantGrant(context);
        var principal = AdminRequestChecks.Principal(context);
        var cancellationToken = context.RequestAborted;

        // A malformed ID names no User: the same 404 as an unknown one, after the capability, before the database.
        if (!PublicId.TryParse(PublicIdType.User, context.GetRouteValue(UsersApi.UserRouteValue) as string, out var userId))
        {
            await RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound);
            return;
        }

        // 1. The event, committed on its own before anything is read: a disclosure is never unlogged.
        UserExportStatus status;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            status = await services.Users.ExportAsync(scope.CreateCommandContext(), principal, path.Grant, path.TenantId, userId, cancellationToken);
            if (status == UserExportStatus.Done)
            {
                await scope.CommitAsync(CancellationToken.None);
            }
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        if (status != UserExportStatus.Done)
        {
            await RefuseAsync(context, status);
            return;
        }

        // 2. The document, read now and streamed. A User gone since the event is a 404 before any byte is written.
        var exportedAt = DateTimeOffset.UtcNow;
        try
        {
            await using var scope = await TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), cancellationToken);
            var tenantContext = scope.CreateCommandContext();
            var read = await services.Users.ReadExportProfileAsync(tenantContext, principal, path.Grant, path.TenantId, userId, cancellationToken);
            if (read.Status != UserExportStatus.Done)
            {
                await RefuseAsync(context, read.Status);
                return;
            }

            var profile = read.Profile!;
            var response = context.Response;
            response.StatusCode = StatusCodes.Status200OK;
            response.ContentType = "application/json; charset=utf-8";
            response.Headers.CacheControl = "no-store";
            response.Headers.ContentDisposition =
                $"attachment; filename=\"gatekeep-user-{PublicId.Format(PublicIdType.User, profile.Id)}-{exportedAt.UtcDateTime.ToString(FileTime, CultureInfo.InvariantCulture)}.json\"";

            // A pipe, not the stream: the serializer's own flushes only commit to it, and the body is sent by the async flushes below.
            await using var writer = new Utf8JsonWriter(response.BodyWriter);
            writer.WriteStartObject();
            writer.WriteString("format", ManagementContract.UserExportFormat);
            writer.WriteString("exportedAt", ApplicationsApi.Timestamp(exportedAt));
            Write(writer, "tenant", new UserExportTenantResponse { Id = PublicId.Format(PublicIdType.Tenant, path.TenantId) });
            Write(writer, "user", User(profile));
            Write(writer, "credentials", new UserExportCredentialsResponse
            {
                Password = profile.Password is { } password
                    ? new UserExportPasswordResponse
                    {
                        Connection = password.Connection,
                        CreatedAt = ApplicationsApi.Timestamp(password.CreatedAt),
                        UpdatedAt = ApplicationsApi.Timestamp(password.UpdatedAt),
                    }
                    : null,
                PasswordHistoryCount = profile.PasswordHistoryCount,
                Passkeys =
                [
                    .. (profile.Passkeys ?? []).Select(k => new UserExportPasskeyResponse
                    {
                        Kind = k.Kind,
                        CreatedAt = ApplicationsApi.Timestamp(k.CreatedAt),
                        LastUsedAt = k.LastUsedAt is { } used ? ApplicationsApi.Timestamp(used) : null,
                        BackedUp = k.BackedUp,
                    }),
                ],
            });
            Write(writer, "roles", profile.Roles.Select(r => new UserRoleResponse
            {
                Id = PublicId.Format(PublicIdType.Role, r.Id),
                Name = r.Name,
                Description = r.Description,
            }).ToList());
            Write(writer, "permissions", profile.Permissions.Select(p => new UserPermissionResponse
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
            }).ToList());
            await FlushAsync(writer, response, cancellationToken);

            // Sessions, a page at a time, each written and flushed before the next is read.
            writer.WriteStartArray("sessions");
            ManagedExportSessionCursor? after = null;
            do
            {
                var page = await services.Users.ReadExportSessionsAsync(tenantContext, principal, path.Grant, path.TenantId, userId, after, cancellationToken);
                if (page.Status != UserExportStatus.Done)
                {
                    throw new InvalidOperationException("A User's export lost its capability mid-read.");
                }

                foreach (var session in page.Sessions)
                {
                    JsonSerializer.Serialize(writer, Session(session), Json);
                }

                await FlushAsync(writer, response, cancellationToken);
                after = page.Next;
            }
            while (after is not null);

            writer.WriteEndArray();

            // The Log, a page at a time, this export's own event included.
            writer.WriteStartArray("log");
            Guid? older = null;
            do
            {
                var page = await services.Users.ReadExportLogAsync(tenantContext, principal, path.Grant, path.TenantId, userId, older, cancellationToken);
                if (page.Status != UserExportStatus.Done)
                {
                    throw new InvalidOperationException("A User's export lost its capability mid-read.");
                }

                foreach (var logged in page.Events)
                {
                    JsonSerializer.Serialize(writer, LogEvent(logged), Json);
                }

                await FlushAsync(writer, response, cancellationToken);
                older = page.Next;
            }
            while (older is not null);

            writer.WriteEndArray();
            writer.WriteEndObject();
            await FlushAsync(writer, response, cancellationToken);
            await scope.CommitAsync(cancellationToken);
        }
        catch (DbException e) when (!context.Response.HasStarted)
        {
            AdminRequestChecks.Log(context, e);
            context.Response.Headers.Remove("Content-Disposition");
            await AdminResponses.UnavailableAsync(context);
        }
        catch (Exception e) when (context.Response.HasStarted)
        {
            // Part of the document is sent: end the connection, so the client never takes a cut-off file for a whole one.
            if (!cancellationToken.IsCancellationRequested)
            {
                Logger(context).LogWarning(
                    "A User's data export failed after it began on {ErrorType}, trace {TraceId}.", e.GetType().Name, AdminResponses.TraceId(context));
            }

            context.Abort();
        }
    }

    private static UserExportUserResponse User(ManagedUserExportProfile profile) => new()
    {
        Id = PublicId.Format(PublicIdType.User, profile.Id),
        Email = profile.Email,
        EmailVerified = profile.EmailVerified,
        EmailVerifiedAt = Timestamp(profile.EmailVerifiedAt),
        Status = profile.Status,
        CreatedAt = ApplicationsApi.Timestamp(profile.CreatedAt),
        CreatedByAdminAt = Timestamp(profile.CreatedByAdminAt),
        BlockedAt = Timestamp(profile.BlockedAt),
        TermsAccepted = profile.TermsAcceptedUrl is { } url && profile.TermsAcceptedAt is { } at
            ? new UserExportTermsResponse { Url = url, At = ApplicationsApi.Timestamp(at) }
            : null,
    };

    private static UserExportSessionResponse Session(ManagedExportSession session) => new()
    {
        Id = PublicId.Format(PublicIdType.Session, session.Id),
        StartedAt = ApplicationsApi.Timestamp(session.StartedAt),
        AuthenticatedAt = ApplicationsApi.Timestamp(session.AuthenticatedAt),
        Methods = session.Methods,
        Connection = session.Connection,
        IdleExpiresAt = ApplicationsApi.Timestamp(session.IdleExpiresAt),
        AbsoluteExpiresAt = ApplicationsApi.Timestamp(session.AbsoluteExpiresAt),
        EndedAt = Timestamp(session.EndedAt),
        EndReason = session.EndReason,
        Authorizations = [.. session.Authorizations.Select(a => new UserExportAuthorizationResponse
        {
            Application = a.Application is { } application
                ? new UserExportApplicationResponse { Id = PublicId.Format(PublicIdType.Application, application.Id), Name = application.Name }
                : null,
            Scopes = a.Scopes,
            Status = a.Status,
            CreatedAt = Timestamp(a.CreatedAt),
        })],
    };

    private static UserExportLogEventResponse LogEvent(ManagedExportLogEvent logged)
    {
        var entry = logged.Entry;
        return new UserExportLogEventResponse
        {
            Id = PublicId.Format(PublicIdType.AuditEvent, entry.Id),
            OccurredAt = ApplicationsApi.Timestamp(entry.OccurredAt),
            Type = entry.Type.Value,
            Actor = new UserExportReferenceResponse
            {
                Kind = entry.ActorKind.ToString().ToLowerInvariant(),
                Id = entry.ActorId is { } actor ? Reference(entry.ActorKind, actor) : null,
            },
            Target = entry.TargetKind is { } kind && entry.TargetId is { } target
                ? new UserExportReferenceResponse { Kind = kind.ToString().ToLowerInvariant(), Id = Reference(kind, target) }
                : null,
            Detail = logged.Detail is { } detail
                ? new UserExportLogDetailResponse { IpAddress = detail.IpAddress, UserAgent = detail.UserAgent, Email = detail.Email }
                : null,
        };
    }

    /// <summary>An Actor's public ID by its kind: never a name or detail of another Actor.</summary>
    private static string? Reference(ActorKind kind, Guid id) => kind switch
    {
        ActorKind.Admin => PublicId.Format(PublicIdType.Admin, id),
        ActorKind.User => PublicId.Format(PublicIdType.User, id),
        ActorKind.Client => PublicId.Format(PublicIdType.Application, id),
        _ => null,
    };

    /// <summary>A target's public ID by its kind.</summary>
    private static string Reference(AuditTargetKind kind, Guid id) => kind switch
    {
        AuditTargetKind.Tenant => PublicId.Format(PublicIdType.Tenant, id),
        AuditTargetKind.Admin => PublicId.Format(PublicIdType.Admin, id),
        AuditTargetKind.User => PublicId.Format(PublicIdType.User, id),
        AuditTargetKind.Client => PublicId.Format(PublicIdType.Application, id),
        AuditTargetKind.Api => PublicId.Format(PublicIdType.Api, id),
        AuditTargetKind.Role => PublicId.Format(PublicIdType.Role, id),
        _ => throw new System.Diagnostics.UnreachableException($"Unhandled target kind {kind}."),
    };

    /// <summary>Commits the writer's bytes to the response pipe and sends them, never with synchronous I/O.</summary>
    private static async Task FlushAsync(Utf8JsonWriter writer, HttpResponse response, CancellationToken cancellationToken)
    {
        writer.Flush();
        await response.BodyWriter.FlushAsync(cancellationToken);
    }

    private static string? Timestamp(DateTimeOffset? instant) => instant is { } value ? ApplicationsApi.Timestamp(value) : null;

    private static void Write<T>(Utf8JsonWriter writer, string name, T value)
    {
        writer.WritePropertyName(name);
        JsonSerializer.Serialize(writer, value, Json);
    }

    private static Task RefuseAsync(HttpContext context, UserExportStatus status) => status switch
    {
        UserExportStatus.NotFound => RefuseAsync(context, StatusCodes.Status404NotFound, AdminResponses.NotFound),
        UserExportStatus.Forbidden => RefuseAsync(context, StatusCodes.Status403Forbidden, AdminResponses.AccessDenied),
        _ => throw new System.Diagnostics.UnreachableException($"Unhandled User export status {status}."),
    };

    /// <summary>A refusal, logged under its fixed code only: never an ID, email or any of the document.</summary>
    private static Task RefuseAsync(HttpContext context, int status, string problem)
    {
        Logger(context).LogInformation("A User export request was refused with {Problem}, trace {TraceId}.", problem, AdminResponses.TraceId(context));
        return AdminResponses.ProblemAsync(context, status, problem);
    }

    private static ILogger Logger(HttpContext context) =>
        context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Host.Admin");
}
