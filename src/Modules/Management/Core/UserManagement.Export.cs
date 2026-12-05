using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Management.Core;

/// <summary>
/// A User's data export (Story 5.8, FR-49, NFR-14), with <c>tenant.user_data.export</c>, decided again on every call (AD-5).
/// The event is one command, which the caller commits first; then each part is read now, through its owner's contract:
/// Identity's profile and credential metadata, Directory's Roles and Applications, Sessions' Session rows and families, and
/// the Log through its search and its detail read, under the Log's own detail rule and only for events the User itself
/// caused. Nothing is stored or cached.
/// </summary>
internal sealed partial class UserManagement
{
    private readonly ITenantLogSearch _logSearch = AuditContract.CreateLogSearch();

    private readonly ITenantLogEventReader _logEvents = AuditContract.CreateLogEventReader();

    public async Task<UserExportStatus> ExportAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUserDataExport, principal, grant, tenantId))
        {
            return UserExportStatus.Forbidden;
        }

        return userId != Guid.Empty && await _identity.RecordExportAsync(tenantContext, ActorOf(principal), userId, cancellationToken)
            ? UserExportStatus.Done
            : UserExportStatus.NotFound;
    }

    public async Task<UserExportProfileResult> ReadExportProfileAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUserDataExport, principal, grant, tenantId))
        {
            return new UserExportProfileResult(UserExportStatus.Forbidden);
        }

        if (userId == Guid.Empty || await IdentityContract.ReadUserExportAsync(tenantContext, userId, cancellationToken) is not { } user)
        {
            return new UserExportProfileResult(UserExportStatus.NotFound);
        }

        var roles = await _directory.ListUserRolesAsync(tenantContext, userId, cancellationToken);
        var permissions = await _directory.ListUserPermissionsAsync(tenantContext, userId, cancellationToken);
        var verified = user.EmailVerifiedAt is not null;
        return new UserExportProfileResult(
            UserExportStatus.Done,
            new ManagedUserExportProfile(
                user.Id,
                user.Email,
                verified,
                user.EmailVerifiedAt,
                // As the User detail shows it: blocked wins over the verification.
                user.BlockedAt is not null ? ManagementContract.UserStatusBlocked
                    : verified ? ManagementContract.UserStatusActive
                    : ManagementContract.UserStatusUnverified,
                user.CreatedAt,
                user.CreatedByAdminAt,
                user.BlockedAt,
                user.TermsAcceptedUrl,
                user.TermsAcceptedAt,
                // v1's one Connection kind: every password is made under the Tenant's database Connection.
                user.Password is { } password
                    ? new ManagedExportPassword(ManagementContract.DatabaseConnectionId, password.CreatedAt, password.UpdatedAt)
                    : null,
                user.PasswordHistoryCount,
                [.. roles.Select(r => new ManagedUserRole(r.Id, r.Name, r.Description))],
                [.. permissions.Select(p => new ManagedUserPermission(p.ApiId, p.ApiName, p.ApiIdentifier, p.ApiRbac, p.Value, p.Description))],
                // Story 6.1: each Passkey's kind, times and backup state only.
                [.. (user.Passkeys ?? []).Select(k => new ManagedExportPasskey(k.Kind, k.CreatedAt, k.LastUsedAt, k.BackedUp))]));
    }

    public async Task<UserExportSessionPage> ReadExportSessionsAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        ManagedExportSessionCursor? after,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUserDataExport, principal, grant, tenantId))
        {
            return new UserExportSessionPage(UserExportStatus.Forbidden, [], null);
        }

        var database = (await _directory.FindDatabaseConnectionAsync(tenantContext, cancellationToken))?.Id;
        var page = await SessionsContract.ExportUserSessionsAsync(
            tenantContext,
            userId,
            after is null ? null : new UserSessionExportCursor(after.StartedAt, after.Id),
            ManagementContract.UserExportPageSize,
            cancellationToken);

        // Each Application the page's families name, read once: a deleted one is still found, a purged one is null.
        var applications = new Dictionary<Guid, ManagedExportApplication?>();
        foreach (var id in page.Sessions.SelectMany(s => s.Authorizations).Select(a => a.ApplicationId).OfType<Guid>().Distinct())
        {
            applications[id] = await _directory.FindApplicationAsync(tenantContext, id, cancellationToken) is { } application
                ? new ManagedExportApplication(application.Id, application.Name)
                : null;
        }

        return new UserExportSessionPage(
            UserExportStatus.Done,
            [.. page.Sessions.Select(s => new ManagedExportSession(
                s.Id,
                s.StartedAt,
                s.AuthenticatedAt,
                s.Methods,
                ConnectionOf(s.ConnectionId, database),
                s.IdleExpiresAt,
                s.AbsoluteExpiresAt,
                s.EndedAt,
                s.EndReason,
                [.. s.Authorizations.Select(a => new ManagedExportAuthorization(
                    a.ApplicationId is { } id ? applications[id] : null, a.Scopes, a.Status, a.CreatedAt))]))],
            page.Next is { } next ? new ManagedExportSessionCursor(next.StartedAt, next.Id) : null);
    }

    public async Task<UserExportLogPage> ReadExportLogAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        Guid? after,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUserDataExport, principal, grant, tenantId))
        {
            return new UserExportLogPage(UserExportStatus.Forbidden, [], null);
        }

        var page = await _logSearch.SearchAsync(
            tenantContext,
            new TenantLogQuery { UserId = userId, After = after, Limit = ManagementContract.UserExportPageSize },
            cancellationToken);

        // The Log's own rule (Story 7.5): detail only with tenant.log_detail.read, and without it audit_detail isn't read.
        // And only the User's own: an event another Actor caused (an Admin, a Client) names that Actor by ID, never its detail.
        Guid[] own = [.. page.Events.Where(e => e.ActorKind == Kernel.Audit.ActorKind.User && e.ActorId == userId).Select(e => e.Id)];
        IReadOnlyDictionary<Guid, TenantLogDetail> details =
            own.Length > 0 && AdminCapabilities.Allows(AdminCapabilities.TenantLogDetailRead, principal, grant, tenantId)
                ? await _logEvents.DetailsAsync(tenantContext, own, cancellationToken)
                : new Dictionary<Guid, TenantLogDetail>();

        return new UserExportLogPage(
            UserExportStatus.Done,
            [.. page.Events.Select(e => new ManagedExportLogEvent(e, details.TryGetValue(e.Id, out var detail) ? detail : null))],
            page.NextAfter);
    }
}
