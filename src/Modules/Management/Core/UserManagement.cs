using System.Text;
using System.Text.RegularExpressions;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Modules.Notifications.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Management.Core;

/// <summary>
/// The Users page's list and search (Story 5.1), the User detail (Story 5.2), Create user and Send verification (Story
/// 5.3), Block, Unblock and the Session revokes (Story 5.4, through the one revocation path), Delete (Story 5.5, with its
/// purge Operation) and Erase (Story 5.9, through the same purge), over Identity's contract
/// and, for a User's Sessions, Sessions', with the database Connection read through
/// Directory's and the verification email queued through Operations': Host.Admin never reaches any of them itself. The
/// capability is decided again here (AD-5).
/// </summary>
internal sealed partial class UserManagement(IAuditAppender appender) : IUserManagement
{
    /// <summary>How many times a deletion tries to start its purge, or read the one that beat it, before giving up.</summary>
    private const int MaxPurgeStartAttempts = 3;

    private readonly IOperations _operations = OperationsContract.CreateOperations(OperationsContract.ProductionOperationRegistry);

    private readonly IDirectory _directory = DirectoryContract.CreateDirectory(appender, TimeProvider.System);

    private readonly IIdentity _identity = IdentityContract.CreateIdentity(appender, TimeProvider.System);

    private readonly ISessions _sessions = SessionsContract.CreateSessions(appender, TimeProvider.System);

    private readonly TimeProvider _time = TimeProvider.System;

    public async Task<UserPageResult> ListAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        UserSearch search,
        Guid? after,
        int limit,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(search);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersRead, principal, grant, tenantId))
        {
            return new UserPageResult(UserListStatus.Forbidden, [], null);
        }

        // v1's one Connection: a User holding a password made under it shows it, and the filter matches it.
        var database = (await _directory.FindDatabaseConnectionAsync(tenantContext, cancellationToken))?.Id;
        if (search.DatabaseConnection && database is null)
        {
            return new UserPageResult(UserListStatus.Done, [], null);
        }

        var filter = new UserDirectoryFilter(
            search.Email,
            search.UserId,
            search.DatabaseConnection ? database : null,
            search.Verified,
            search.Blocked);
        var page = await IdentityContract.ListUsersAsync(tenantContext, filter, database, after, limit, cancellationToken);
        return new UserPageResult(
            UserListStatus.Done,
            [.. page.Users.Select(u => Managed(u, database))],
            page.NextAfter);
    }

    public async Task<UserDetailResult> GetAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        int sessionLimit,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersRead, principal, grant, tenantId))
        {
            return new UserDetailResult(UserDetailStatus.Forbidden);
        }

        var database = (await _directory.FindDatabaseConnectionAsync(tenantContext, cancellationToken))?.Id;
        if (await IdentityContract.GetUserAsync(tenantContext, userId, database, cancellationToken) is not { } user)
        {
            return new UserDetailResult(UserDetailStatus.NotFound);
        }

        var sessions = await SessionsContract.ListUserSessionsAsync(tenantContext, userId, _time.GetUtcNow(), sessionLimit, cancellationToken);
        return new UserDetailResult(
            UserDetailStatus.Done,
            new ManagedUserDetail(
                Managed(user, database),
                user.Verified,
                sessions.LastLoginAt,
                [.. sessions.Sessions.Select(s => new ManagedUserSession(
                    s.Id, s.StartedAt, s.AuthenticatedAt, s.Methods, ConnectionOf(s.ConnectionId, database), s.ExpiresAt))],
                sessions.MoreSessions));
    }

    public async Task<UserCreateResult> CreateAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        string? email,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersManage, principal, grant, tenantId))
        {
            return new UserCreateResult(UserCreateStatus.Forbidden);
        }

        // Trimmed, then an address as the Users search checks one: no space or control character, and no longer than any
        // stored address. It is kept as entered otherwise; the Tenant's uniqueness ignores case.
        var trimmed = email?.Trim();
        var refusal = string.IsNullOrEmpty(trimmed) ? ManagementContract.UserEmailRequired
            : trimmed.Length > SecurityLimits.MaxEmailLength ? ManagementContract.UserEmailTooLong
            // An address the email worker would refuse as no single mailbox gets no email, so it's refused here too.
            : !Address().IsMatch(trimmed) || !NotificationsContract.IsSingleMailbox(trimmed) ? ManagementContract.UserEmailInvalid
            : null;
        if (refusal is not null)
        {
            return new UserCreateResult(UserCreateStatus.Invalid, Reason: refusal);
        }

        var created = await _identity.CreateUserAsync(tenantContext, ActorOf(principal), trimmed!, cancellationToken);
        return created is null
            ? new UserCreateResult(UserCreateStatus.EmailTaken)
            : new UserCreateResult(
                UserCreateStatus.Done,
                new ManagedUser(created.Id, created.Email, null, ManagementContract.UserStatusUnverified, created.CreatedAt));
    }

    public async Task<UserVerificationStatus> SendVerificationAsync(
        CommandContext tenantContext,
        IKeyCustody? custody,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersManage, principal, grant, tenantId))
        {
            return UserVerificationStatus.Forbidden;
        }

        var issue = await _identity.IssueAccountSetupLinkAsync(tenantContext, ActorOf(principal), userId, cancellationToken);
        switch (issue.Status)
        {
            case AccountSetupIssueStatus.NotFound:
                return UserVerificationStatus.NotFound;
            case AccountSetupIssueStatus.AlreadyVerified:
                return UserVerificationStatus.AlreadyVerified;
            case AccountSetupIssueStatus.HasPassword:
                return UserVerificationStatus.HasPassword;
        }

        if (custody is null)
        {
            return UserVerificationStatus.Unavailable;
        }

        // The verification template's copy fits a set-password link, and its fixed path is the page that opens one. The link
        // goes only into the job's credential, which the enqueuer encrypts under the Tenant's payload key: as gk_admin, the
        // job guard allows it.
        var link = issue.Token!;
        var credential = new Secret<byte[]>(link.Use(static value => Encoding.ASCII.GetBytes(value)));
        try
        {
            await OperationsContract.CreateEnqueuer(OperationsContract.ProductionRegistry, custody).EnqueueAsync(
                tenantContext,
                NotificationsContract.SendEmailJob,
                NotificationsContract.EmailPayload(userId, NotificationsContract.VerificationTemplate, credential),
                runAfter: null,
                cancellationToken);
        }
        catch (KeyCustodyException)
        {
            // The link's row is written but not committed: the caller rolls it back with everything else.
            return UserVerificationStatus.Unavailable;
        }

        return UserVerificationStatus.Sent;
    }

    public async Task<UserBlockActionStatus> BlockAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersManage, principal, grant, tenantId))
        {
            return UserBlockActionStatus.Forbidden;
        }

        var actor = ActorOf(principal);
        switch (await _identity.BlockUserAsync(tenantContext, actor, userId, cancellationToken))
        {
            case UserBlockStatus.NotFound:
                return UserBlockActionStatus.NotFound;
            case UserBlockStatus.Unchanged:
                return UserBlockActionStatus.AlreadyBlocked;
        }

        // FR-48: the one revocation path (AD-13), in the same command. It writes sessions.access.revoked by the same actor.
        await _sessions.RevokeAccessAsync(
            tenantContext, new RevocationScope.User(userId), exceptSessionId: null, RevocationReason.UserBlocked, actor, cancellationToken);
        return UserBlockActionStatus.Done;
    }

    public async Task<UserBlockActionStatus> UnblockAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersManage, principal, grant, tenantId))
        {
            return UserBlockActionStatus.Forbidden;
        }

        return await _identity.UnblockUserAsync(tenantContext, ActorOf(principal), userId, cancellationToken) switch
        {
            UserBlockStatus.NotFound => UserBlockActionStatus.NotFound,
            UserBlockStatus.Unchanged => UserBlockActionStatus.NotBlocked,
            _ => UserBlockActionStatus.Done,
        };
    }

    public async Task<UserSessionRevokeStatus> RevokeSessionAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        Guid sessionId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersManage, principal, grant, tenantId))
        {
            return UserSessionRevokeStatus.Forbidden;
        }

        // Only a Session of this User, in this Tenant, that hasn't ended: any other ID is the same 404.
        if (sessionId == Guid.Empty
            || !await SessionsContract.IsOpenSessionOfUserAsync(tenantContext, sessionId, userId, cancellationToken))
        {
            return UserSessionRevokeStatus.NotFound;
        }

        await _sessions.RevokeAccessAsync(
            tenantContext,
            new RevocationScope.Session(sessionId),
            exceptSessionId: null,
            RevocationReason.AdminRevoke,
            ActorOf(principal),
            cancellationToken);
        return UserSessionRevokeStatus.Done;
    }

    public async Task<UserSessionRevokeStatus> RevokeSessionsAsync(
        CommandContext tenantContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(principal);

        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersManage, principal, grant, tenantId))
        {
            return UserSessionRevokeStatus.Forbidden;
        }

        if (userId == Guid.Empty || await IdentityContract.GetUserAsync(tenantContext, userId, null, cancellationToken) is null)
        {
            return UserSessionRevokeStatus.NotFound;
        }

        // Even with no live Session: the families of ended ones are revoked too, and the Log records the Admin's revoke.
        await _sessions.RevokeAccessAsync(
            tenantContext,
            new RevocationScope.User(userId),
            exceptSessionId: null,
            RevocationReason.AdminRevoke,
            ActorOf(principal),
            cancellationToken);
        return UserSessionRevokeStatus.Done;
    }

    public async Task<UserDeleteResult> DeleteAsync(
        CommandContext tenantContext,
        CommandContext deploymentContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(deploymentContext);
        if (deploymentContext.TenantId is not null)
        {
            throw new InvalidOperationException("A User's purge starts in a Deployment context.");
        }

        ArgumentNullException.ThrowIfNull(principal);

        // 1. Authorization runs in the module too (AD-5), from the grant the checks read.
        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUsersManage, principal, grant, tenantId))
        {
            return new UserDeleteResult(UserDeleteStatus.Forbidden);
        }

        // 2. The mark, its event and the revocation, in the Tenant's own context, to be committed together.
        var actor = ActorOf(principal);
        if (userId == Guid.Empty || !await _identity.DeleteUserAsync(tenantContext, actor, userId, cancellationToken))
        {
            return new UserDeleteResult(UserDeleteStatus.NotFound);
        }

        // FR-48: the one revocation path (AD-13), in the same command. It writes sessions.access.revoked by the same actor.
        await _sessions.RevokeAccessAsync(
            tenantContext, new RevocationScope.User(userId), exceptSessionId: null, RevocationReason.UserDeleted, actor, cancellationToken);

        // 3. The purge, in the Deployment context, which the caller commits only after the Tenant one: one Operation per
        // Tenant serves every deletion.
        return await StartPurgeAsync(deploymentContext, tenantId, cancellationToken) is { } operation
            ? new UserDeleteResult(UserDeleteStatus.Started, TenantManagement.Managed(operation))
            : new UserDeleteResult(UserDeleteStatus.PurgeNotStarted);
    }

    public async Task<UserEraseResult> EraseAsync(
        CommandContext tenantContext,
        CommandContext deploymentContext,
        Principal principal,
        TenantRoleGrant? grant,
        Guid tenantId,
        Guid userId,
        CancellationToken cancellationToken)
    {
        Scope.RequireOwnContext(tenantContext, tenantId);
        ArgumentNullException.ThrowIfNull(deploymentContext);
        if (deploymentContext.TenantId is not null)
        {
            throw new InvalidOperationException("A User's purge starts in a Deployment context.");
        }

        ArgumentNullException.ThrowIfNull(principal);

        // 1. Authorization runs in the module too (AD-5), from the grant the checks read: Owners only.
        if (!AdminCapabilities.Allows(AdminCapabilities.TenantUserDataErase, principal, grant, tenantId))
        {
            return new UserEraseResult(UserEraseStatus.Forbidden);
        }

        // 2. Both marks, the event and the revocation, in the Tenant's own context, to be committed together.
        var actor = ActorOf(principal);
        if (userId == Guid.Empty || !await _identity.EraseUserAsync(tenantContext, actor, userId, cancellationToken))
        {
            return new UserEraseResult(UserEraseStatus.NotFound);
        }

        // FR-48: erasure deletes the User, so the one revocation path (AD-13) runs in the same command, by the same actor.
        await _sessions.RevokeAccessAsync(
            tenantContext, new RevocationScope.User(userId), exceptSessionId: null, RevocationReason.UserDeleted, actor, cancellationToken);

        // 3. The Tenant's one purge, which reads the erase mark and erases the Log detail too.
        return await StartPurgeAsync(deploymentContext, tenantId, cancellationToken) is { } operation
            ? new UserEraseResult(UserEraseStatus.Started, TenantManagement.Managed(operation))
            : new UserEraseResult(UserEraseStatus.PurgeNotStarted);
    }

    /// <summary>
    /// Starts the Tenant's <c>identity.user.purge</c>, or finds the one already active for it, whose stage purges this
    /// deletion too. A failed one is retried, reopening only its failed steps, so the next deletion is the retry path. A start
    /// that loses the race to another is tried again a few times, as the other may finish before it is read; null when every
    /// try lost.
    /// </summary>
    private async Task<OperationResource?> StartPurgeAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < MaxPurgeStartAttempts; attempt++)
        {
            try
            {
                return await _operations.StartAsync(
                    context,
                    OperationsContract.UserPurgeOperation,
                    tenantId,
                    [.. OperationsContract.UserPurgeStages.Select(stage => new OperationStepPlan(stage, tenantId))],
                    cancellationToken);
            }
            catch (OperationAlreadyActiveException)
            {
                // The caller's transaction stays usable: read the active one, which may have finished meanwhile.
                if (await _operations.FindActiveAsync(context, OperationsContract.UserPurgeOperation, tenantId, cancellationToken) is not { } active)
                {
                    continue;
                }

                if (active.Status != OperationStatus.Failed)
                {
                    return active;
                }

                try
                {
                    return await _operations.RetryAsync(context, active.Id, cancellationToken);
                }
                catch (OperationNotFailedException)
                {
                    // Another deletion retried it first: read it again on the next try.
                }
            }
        }

        return null;
    }

    private static ManagedUser Managed(UserDirectoryEntry user, Guid? database) => new(
        user.Id,
        user.Email,
        ConnectionOf(user.ConnectionId, database),
        user.Blocked ? ManagementContract.UserStatusBlocked
            : user.Verified ? ManagementContract.UserStatusActive
            : ManagementContract.UserStatusUnverified,
        user.CreatedAt);

    // v1's one Connection: database when it is the Tenant's database Connection, else none shown.
    private static string? ConnectionOf(Guid? connectionId, Guid? database) =>
        database is { } id && connectionId == id ? ManagementContract.DatabaseConnectionId : null;

    /// <summary>Who a write is by: the Admin, or the machine client a Management API token names.</summary>
    private static Actor ActorOf(Principal principal) => principal switch
    {
        AdminPrincipal admin => Actor.Admin(admin.AdminId),
        MachinePrincipal machine => Actor.Client(machine.ClientId),
        _ => throw new ArgumentOutOfRangeException(nameof(principal)),
    };

    // The Users search's address check (Story 5.1): one @, no space or control character on either side.
    [GeneratedRegex(@"\A[^@\s\p{C}]+@[^@\s\p{C}]+\z")]
    private static partial Regex Address();
}
