using System.Data.Common;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Operations.Core;

/// <summary>
/// <c>identity.user.purge</c> (Story 5.5, AD-1, AD-30): removes the rows of a Tenant's deleted Users, which their deletion
/// has already hidden and revoked, from each owning module. Host.Admin starts it once a deletion commits, scoped to the
/// Tenant, with its one Tenant stage; the hourly expired-state sweep starts it for any Tenant that still has a deleted User
/// and none active, and retries it when it failed, so every deleted User is purged even if no other deletion follows.
/// <para>
/// The stage reads at most <see cref="UsersPerPass"/> deleted Users and purges each under its own savepoint, in owning-module
/// order: Sessions' tokens, Token Families and Sessions (their Session IDs read first), Authentication's sign-in transactions
/// (by sign-up User, authenticated Session or identifier), Directory's Role assignments (Story 5.7), then Identity's links, password credentials, password history and
/// the User itself, children before parents. It then reads again, up to <see cref="Passes"/> times, so a User deleted while it
/// ran is usually purged in the same run; one deleted after its last read is left, hidden and revoked, for the sweep. It is
/// idempotent: a rerun re-reads the marked set and deletes only what is left.
/// </para>
/// <para>
/// A row that still references what it deletes (<c>23503</c>, or <c>23001</c> for <c>ON DELETE RESTRICT</c>), such as a
/// Session started while it ran, a serialization failure (<c>40001</c>), a deadlock (<c>40P01</c>) or a lock timeout
/// (<c>55P03</c>) keeps nothing of that one User's purge, and the stage goes on with the others: every other User's purge is
/// kept, and the step fails <c>purge_conflict</c>, for a retry. It has no completion.
/// </para>
/// <para>
/// The Log's <c>audit_event</c> rows are never touched, so the envelope and the hash chain stay as they were. A deleted
/// User's <c>audit_detail</c> rows are kept too, unless an Owner erased it (Story 5.9): then, first and under the same
/// savepoint, the detail of every event whose Actor or target is the User, and every detail row holding its email
/// (case-insensitively), is deleted through Audit's erasure, so a conflict keeps none of it either.
/// </para>
/// </summary>
internal static class UserPurge
{
    public static readonly OperationType Type = new("identity.user.purge");

    public static readonly OperationCode PurgeStage = new("identity.user.purge");

    /// <summary>The one stage: every module's purge, in order, User by User.</summary>
    public static readonly IReadOnlyList<OperationCode> Stages = [PurgeStage];

    /// <summary>
    /// The modules the stage purges, in this order: Sessions, Authentication and Directory before Identity, because
    /// <c>user_session</c>, <c>signin_transaction</c> and (Story 5.7) <c>user_role</c> reference <c>"user"</c> with
    /// <c>ON DELETE RESTRICT</c>.
    /// </summary>
    public static readonly IReadOnlyList<string> PurgeModules = ["Sessions", "Authentication", "Directory", "Identity"];

    /// <summary>
    /// Every <c>tenant</c> table the stage deletes a deleted User's rows from, in the order it deletes them. The registry test
    /// holds it to the migrated catalogue: every <c>tenant</c> table that references <c>"user"</c>, directly or through a
    /// chain of foreign keys, must be here.
    /// </summary>
    public static readonly IReadOnlyList<string> Tables =
    [
        "token",
        "authorization",
        "user_session",
        // Story 6.5a: a User's email codes, before the transactions they were sent for.
        "email_code",
        "signin_transaction",
        "user_role",
        "one_time_token",
        "password_credential",
        // Story 6.9b: a User's email recoveries, after the links that name them.
        "email_recovery",
        "password_history",
        // Story 6.1: a User's Passkeys.
        "webauthn_credential",
        // Story 6.2: a User's Recovery Codes.
        "recovery_code",
        // Story 6.5b: a User's authenticator app.
        "totp_factor",
        "user",
    ];

    /// <summary>
    /// Every <c>tenant</c> table an erasure (Story 5.9) deletes a User's rows from: <see cref="Tables"/>, plus
    /// <c>audit_detail</c>, whose rows about the User go first.
    /// </summary>
    public static readonly IReadOnlyList<string> EraseTables = ["audit_detail", .. Tables];

    /// <summary>
    /// Every <c>tenant</c> table holding a User's data that an erasure leaves, each with its reason. The registry test holds
    /// <see cref="EraseTables"/> and this together to the migrated catalogue.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string> EraseExcludedTables = new Dictionary<string, string>
    {
        ["audit_event"] =
            "An immutable, hash-chained envelope of type codes and internal references only (AD-30): it names the User by " +
            "ID, never personal data, and deleting or changing a row would break the chain.",
    };

    /// <summary>The most deleted Users one read of the stage purges.</summary>
    public const int UsersPerPass = 100;

    /// <summary>How many times the stage reads the deleted Users, purging each read, before it ends.</summary>
    public const int Passes = 3;

    private const string ForeignKeyViolation = "23503";

    // ON DELETE RESTRICT, which every reference to a User has, raises this rather than 23503.
    private const string RestrictViolation = "23001";

    private const string SerializationFailure = "40001";

    private const string DeadlockDetected = "40P01";

    private const string LockNotAvailable = "55P03";

    private const string Savepoint = "user_purge";

    private static readonly IAuditErasure Erasure = AuditContract.CreateErasure();

    public static readonly OperationDefinition Definition = new(
        Type,
        [new OperationStage(PurgeStage, OperationStageKind.Tenant, PurgeAsync)]);

    /// <summary>
    /// Starts the Tenant's purge when none is active, or retries the active one when it failed, in the Deployment scope of
    /// <paramref name="context"/>. One running or pending already is left as it is: it reads the marked set itself.
    /// </summary>
    /// <returns>The Operation, started, retried or found.</returns>
    public static async Task<OperationResource> EnsureAsync(IOperations operations, CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(operations);
        ArgumentNullException.ThrowIfNull(context);

        for (var attempt = 0; ; attempt++)
        {
            try
            {
                return await operations.StartAsync(context, Type, tenantId, [.. Stages.Select(stage => new OperationStepPlan(stage, tenantId))], cancellationToken);
            }
            catch (OperationAlreadyActiveException) when (attempt < 2)
            {
            }

            // The active one: retried when it failed. One that finished meanwhile lets the next attempt start another.
            if (await operations.FindActiveAsync(context, Type, tenantId, cancellationToken) is not { } active)
            {
                continue;
            }

            if (active.Status != OperationStatus.Failed)
            {
                return active;
            }

            try
            {
                return await operations.RetryAsync(context, active.Id, cancellationToken);
            }
            catch (OperationNotFailedException) when (attempt < 2)
            {
            }
        }
    }

    /// <summary>Every deleted User's purge, User by User, each under its own savepoint, in up to <see cref="Passes"/> reads.</summary>
    private static async Task<OperationStepResult> PurgeAsync(OperationStepRun run, CancellationToken cancellationToken)
    {
        _ = run.TenantId ?? throw new InvalidOperationException("The User purge stage runs for one Tenant.");
        var context = run.Context;
        var conflicted = new HashSet<Guid>();

        for (var pass = 0; pass < Passes; pass++)
        {
            var deleted = await IdentityContract.DeletedUsersAsync(context, conflicted, UsersPerPass, cancellationToken);
            if (deleted.Count == 0)
            {
                break;
            }

            foreach (var user in deleted)
            {
                if (!await PurgeOneAsync(context, user, cancellationToken))
                {
                    conflicted.Add(user.Id);
                }
            }
        }

        return conflicted.Count == 0 ? OperationStepResult.Success() : OperationStepResult.Failure(TenantDeletion.PurgeConflict);
    }

    /// <summary>
    /// One User's rows, module by module, under a savepoint: a conflict keeps nothing of this User's purge. Story 5.9: for a
    /// User whose erasure was asked for, the Log detail about it goes first, under the same savepoint.
    /// </summary>
    /// <returns>False on a conflict.</returns>
    private static async Task<bool> PurgeOneAsync(CommandContext context, DeletedUser user, CancellationToken cancellationToken)
    {
        Guid[] ids = [user.Id];
        string[] emails = user.Email is { } email ? [email] : [];

        await OperationStore.ExecuteAsync(context, $"SAVEPOINT {Savepoint}", cancellationToken);
        try
        {
            if (user.EraseRequested)
            {
                // Detail only: every audit_event row, and so the chain, stays as it was.
                await Erasure.EraseUserDetailAsync(context, user.Id, user.Email, cancellationToken);
            }

            var sessions = await SessionsContract.UserSessionIdsAsync(context, ids, cancellationToken);
            await SessionsContract.PurgeUsersAsync(context, ids, cancellationToken);
            await AuthenticationContract.PurgeUsersAsync(context, ids, sessions, emails, cancellationToken);
            await DirectoryContract.PurgeUsersAsync(context, ids, cancellationToken);
            await IdentityContract.PurgeDeletedUsersAsync(context, ids, cancellationToken);
        }
        catch (DbException e) when (e.SqlState is ForeignKeyViolation or RestrictViolation or SerializationFailure or DeadlockDetected or LockNotAvailable)
        {
            await OperationStore.ExecuteAsync(context, $"ROLLBACK TO SAVEPOINT {Savepoint}", cancellationToken);
            await OperationStore.ExecuteAsync(context, $"RELEASE SAVEPOINT {Savepoint}", cancellationToken);
            return false;
        }

        await OperationStore.ExecuteAsync(context, $"RELEASE SAVEPOINT {Savepoint}", cancellationToken);
        return true;
    }
}
