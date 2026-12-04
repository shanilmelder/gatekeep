using System.Data.Common;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Operations.Core;

/// <summary>
/// <c>identity.user.purge</c> (Story 5.5, AD-1, AD-30): removes the rows of a Tenant's deleted Users, which their deletion
/// has already hidden and revoked, from each owning module. Host.Admin starts it once a deletion commits, scoped to the
/// Tenant, with its one Tenant stage. That stage, in one transaction under one savepoint, reads the IDs of the Tenant's Users
/// whose <c>deleted_at</c> is set once, then calls each owning module's purge with that same list, in owning-module order:
/// Sessions' tokens, Token Families and Sessions, Authentication's sign-in transactions, then Identity's links, password
/// credentials, password history and the Users themselves, children before parents. So it purges every deleted User of the
/// Tenant the read found, not only the one whose deletion started it. A User marked deleted after that read is untouched in
/// every module and left, hidden and revoked, for the next purge Operation. The stage is idempotent: a rerun re-reads the
/// marked set and deletes only what is left. A row that still references what it deletes (<c>23503</c>, or <c>23001</c>
/// for <c>ON DELETE RESTRICT</c>), such as a Session started while it ran, or a serialization failure (<c>40001</c>), keeps
/// nothing of the purge and fails the step <c>purge_conflict</c>, for a Retry. The Log's <c>audit_event</c> and
/// <c>audit_detail</c> rows are never touched. It has no completion.
/// </summary>
internal static class UserPurge
{
    public static readonly OperationType Type = new("identity.user.purge");

    public static readonly OperationCode PurgeStage = new("identity.user.purge");

    /// <summary>The one stage: every module's purge, in order, in one transaction.</summary>
    public static readonly IReadOnlyList<OperationCode> Stages = [PurgeStage];

    /// <summary>
    /// The modules the stage purges, in this order: Sessions and Authentication before Identity, because
    /// <c>user_session</c> and <c>signin_transaction</c> reference <c>"user"</c> with <c>ON DELETE RESTRICT</c>.
    /// </summary>
    public static readonly IReadOnlyList<string> PurgeModules = ["Sessions", "Authentication", "Identity"];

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
        "signin_transaction",
        "one_time_token",
        "password_credential",
        "password_history",
        "user",
    ];

    private const string ForeignKeyViolation = "23503";

    // ON DELETE RESTRICT, which every reference to a User has, raises this rather than 23503.
    private const string RestrictViolation = "23001";

    private const string SerializationFailure = "40001";

    private const string Savepoint = "user_purge";

    public static readonly OperationDefinition Definition = new(
        Type,
        [new OperationStage(PurgeStage, OperationStageKind.Tenant, PurgeAsync)]);

    /// <summary>Every module's purge of one list of deleted Users, in order, under a savepoint: a conflict leaves nothing half purged.</summary>
    private static async Task<OperationStepResult> PurgeAsync(OperationStepRun run, CancellationToken cancellationToken)
    {
        _ = run.TenantId ?? throw new InvalidOperationException("The User purge stage runs for one Tenant.");
        var context = run.Context;

        await OperationStore.ExecuteAsync(context, $"SAVEPOINT {Savepoint}", cancellationToken);
        try
        {
            // Read once: every module purges exactly these, so none deletes a User another hasn't purged.
            var deleted = await IdentityContract.DeletedUserIdsAsync(context, cancellationToken);
            if (deleted.Count > 0)
            {
                await SessionsContract.PurgeUsersAsync(context, deleted, cancellationToken);
                await AuthenticationContract.PurgeUsersAsync(context, deleted, cancellationToken);
                await IdentityContract.PurgeDeletedUsersAsync(context, deleted, cancellationToken);
            }
        }
        catch (DbException e) when (e.SqlState is ForeignKeyViolation or RestrictViolation or SerializationFailure)
        {
            await OperationStore.ExecuteAsync(context, $"ROLLBACK TO SAVEPOINT {Savepoint}", cancellationToken);
            return OperationStepResult.Failure(TenantDeletion.PurgeConflict);
        }

        await OperationStore.ExecuteAsync(context, $"RELEASE SAVEPOINT {Savepoint}", cancellationToken);
        return OperationStepResult.Success();
    }
}
