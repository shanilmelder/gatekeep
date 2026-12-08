using Gatekeep.Kernel.Email;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Records;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Operations.Core;
using Microsoft.Extensions.Logging;

namespace Gatekeep.Modules.Operations.Contracts;

/// <summary>What a composition root uses to wire jobs (AD-15).</summary>
public static class OperationsContract
{
    /// <summary>Deletes <c>done</c> jobs finished more than 30 days ago.</summary>
    public static JobType PurgeJobs => ProductionJobs.Purge;

    /// <summary>The code-owned production registry. No type exists in it only for tests.</summary>
    public static JobRegistry ProductionRegistry => ProductionJobs.Registry;

    /// <summary>Runs an Operation: fans out its Tenant steps and runs its Deployment steps (AD-30).</summary>
    public static JobType RunOperation => ProductionJobs.RunOperation;

    /// <summary>Runs one Tenant step of an Operation in that Tenant's own scope.</summary>
    public static JobType RunOperationStep => ProductionJobs.RunOperationStep;

    /// <summary>Fans out one <c>audit.retention.apply</c> job per Tenant (AD-16). Scheduled daily.</summary>
    public static JobType SweepRetention => ProductionJobs.SweepRetention;

    /// <summary>Applies retention to one Tenant's chain, as <c>gk_retention</c>.</summary>
    public static JobType ApplyRetention => ProductionJobs.ApplyRetention;

    /// <summary>Applies retention to the Deployment chain, as <c>gk_retention</c>. Scheduled daily.</summary>
    public static JobType DeploymentRetention => ProductionJobs.DeploymentRetention;

    /// <summary>Deletes one Tenant's whole chain once its retention has ended, as <c>gk_retention</c>.</summary>
    public static JobType PurgeChain => ProductionJobs.PurgeChain;

    /// <summary>
    /// The Operation that purges a deleted Tenant's audit chain once its retention ends, with one
    /// <see cref="PurgeChainStage"/> step for the Tenant. It has no production caller yet: a deletion's
    /// completion enqueues the purge job itself (Story 1.29).
    /// </summary>
    public static OperationType PurgeChainOperation => AuditRetentionJobs.PurgeOperation;

    /// <summary>The purge Operation's one Tenant stage, which enqueues <see cref="PurgeChain"/>.</summary>
    public static OperationCode PurgeChainStage => AuditRetentionJobs.PurgeStage;

    /// <summary>
    /// Creates a new Tenant's secret class keys (Story 1.27) and its Signing Keys (Story 2.3), then,
    /// once every stage has succeeded, its settings, and makes it active. Tenant creation starts it
    /// scoped to the new Tenant, with one step for it per <see cref="TenantCreationStages"/>.
    /// </summary>
    public static OperationType TenantCreationOperation => TenantCreation.Type;

    /// <summary>The creation Operation's first stage: the six secret class keys (AD-10).</summary>
    public static OperationCode TenantCreationStage => TenantCreation.SecretClassKeysStage;

    /// <summary>
    /// The creation Operation's second stage (Story 2.3): the Tenant's current and next Signing and
    /// Management keys and its wrapped token protection key, through <c>KeysContract.EnsureTenantKeysAsync</c>.
    /// </summary>
    public static OperationCode TenantSigningKeysStage => TenantCreation.SigningKeysStage;

    /// <summary>Every stage Tenant creation plans, one step each for the new Tenant.</summary>
    public static IReadOnlyList<OperationCode> TenantCreationStages => TenantCreation.Stages;

    /// <summary>
    /// Gives every active Tenant the keys it lacks, as Tenant creation does (Story 2.3). Scheduled hourly.
    /// </summary>
    public static JobType BackfillTenantKeys => ProductionJobs.BackfillTenantKeys;

    /// <summary>
    /// Rotates and retires every active Tenant's Signing and Management keys (Story 2.4, AD-11). Scheduled daily.
    /// </summary>
    public static JobType RotateSigningKeys => ProductionJobs.RotateSigningKeys;

    /// <summary>Destroys one retired key's Transit key, in its Tenant's scope. Enqueued by the rotation, never scheduled.</summary>
    public static JobType DestroySigningKey => ProductionJobs.DestroySigningKey;

    /// <summary>
    /// Deletes <c>sig-</c> and <c>mgmt-</c> Transit keys at least 24 hours old that no row names when checked (Story 2.4). Scheduled daily.
    /// </summary>
    public static JobType SweepTransitKeys => ProductionJobs.SweepTransitKeys;

    /// <summary>
    /// Fans out one <see cref="PurgeExpiredState"/> job per active Tenant, in that Tenant's own scope, unless one is
    /// already waiting there (Story 4.3). It deletes nothing. Scheduled hourly.
    /// </summary>
    public static JobType SweepExpiredState => ProductionJobs.SweepExpiredState;

    /// <summary>
    /// Deletes one Tenant's expired tokens, Token Families with no token, Sessions that are over and anchor no family, and
    /// sign-in transactions more than an hour past expiry, through Sessions' and Authentication's own purges (Story 4.3).
    /// </summary>
    public static JobType PurgeExpiredState => ProductionJobs.PurgeExpiredState;

    /// <summary>
    /// Purges a deleting Tenant's data in every module but Audit, and destroys its secret class, Signing and Management keys,
    /// then, once both stages have succeeded, marks it deleted and schedules its chain's purge (Story
    /// 1.29). Tenant deletion starts it scoped to the Tenant, with one <see cref="TenantPurgeStage"/>
    /// and one <see cref="SecretClassKeysDestroyStage"/> step for it.
    /// </summary>
    public static OperationType TenantDeletionOperation => TenantDeletion.Type;

    /// <summary>The deletion's stage calling each module's Tenant purge, in <see cref="TenantPurgeModules"/> order.</summary>
    public static OperationCode TenantPurgeStage => TenantDeletion.PurgeStage;

    /// <summary>The deletion's stage destroying the six secret class keys and every Signing and Management key (AD-10).</summary>
    public static OperationCode SecretClassKeysDestroyStage => TenantDeletion.DestroyKeysStage;

    /// <summary>
    /// The modules whose Tenant data a deletion purges, in order: every owner of a <c>tenant</c>
    /// table but Audit, whose chain is kept until its retention ends. Operations' own is last, in
    /// the completion. The architecture tests hold it to the table registry.
    /// </summary>
    public static IReadOnlyList<string> TenantPurgeModules => TenantDeletion.PurgeModules;

    /// <summary>
    /// Removes the rows of a Tenant's deleted Applications from each owning module (Story 3.5, AD-30): Sessions' tokens and
    /// Token Families, Authentication's sign-in transactions, then Directory's client secrets and the Applications, all in
    /// its one Tenant stage's transaction, for the deleted Applications that stage reads once. An Application's deletion
    /// starts it scoped to the Tenant, with one step for <see cref="ApplicationPurgeStages"/>. It purges every deleted
    /// Application of the Tenant, so one active Operation serves every deletion; one deleted after its read is left for the next.
    /// </summary>
    public static OperationType ApplicationPurgeOperation => ApplicationPurge.Type;

    /// <summary>The Application purge's stages: its one Tenant stage, <c>directory.application.purge</c>.</summary>
    public static IReadOnlyList<OperationCode> ApplicationPurgeStages => ApplicationPurge.Stages;

    /// <summary>The modules the Application purge's stage purges, in order: Sessions, Authentication, then Directory.</summary>
    public static IReadOnlyList<string> ApplicationPurgeModules => ApplicationPurge.PurgeModules;

    /// <summary>
    /// Removes the rows of a Tenant's deleted Users from each owning module (Story 5.5, AD-30): Sessions' tokens, Token
    /// Families and Sessions, Authentication's sign-in transactions, Directory's Role assignments (Story 5.7), then Identity's links, password credentials, password
    /// history, WebAuthn credentials (Story 6.1) and the Users, all in its one Tenant stage's transaction, for the deleted Users that stage reads once. A User's
    /// deletion starts it scoped to the Tenant, with one step for <see cref="UserPurgeStages"/>. It purges every deleted User of
    /// the Tenant, so one active Operation serves every deletion; one deleted after its read is left for the next.
    /// </summary>
    public static OperationType UserPurgeOperation => UserPurge.Type;

    /// <summary>The User purge's stages: its one Tenant stage, <c>identity.user.purge</c>.</summary>
    public static IReadOnlyList<OperationCode> UserPurgeStages => UserPurge.Stages;

    /// <summary>The modules the User purge's stage purges, in order: Sessions, Authentication, Directory, then Identity.</summary>
    public static IReadOnlyList<string> UserPurgeModules => UserPurge.PurgeModules;

    /// <summary>
    /// Every <c>tenant</c> table the User purge deletes a deleted User's rows from, in order. Every <c>tenant</c> table that
    /// references <c>"user"</c>, directly or through a chain of foreign keys, must be listed (the registry test holds it).
    /// </summary>
    public static IReadOnlyList<string> UserPurgeTables => UserPurge.Tables;

    /// <summary>
    /// Every <c>tenant</c> table a User's erasure (Story 5.9) deletes its rows from: <see cref="UserPurgeTables"/>, plus
    /// <c>audit_detail</c>, whose rows about an erased User the same purge deletes first. Every <c>tenant</c> table holding a
    /// User's data, by foreign key to <c>"user"</c> or as the export's data, must be here or in
    /// <see cref="UserEraseExcludedTables"/> (the registry test holds it).
    /// </summary>
    public static IReadOnlyList<string> UserEraseTables => UserPurge.EraseTables;

    /// <summary>The <c>tenant</c> tables holding a User's data that its erasure leaves, each with its reason (Story 5.9).</summary>
    public static IReadOnlyDictionary<string, string> UserEraseExcludedTables => UserPurge.EraseExcludedTables;

    /// <summary>
    /// The code-owned production Operation types: <see cref="PurgeChainOperation"/>,
    /// <see cref="TenantCreationOperation"/>, <see cref="TenantDeletionOperation"/>, <see cref="ApplicationPurgeOperation"/>
    /// and <see cref="UserPurgeOperation"/>.
    /// </summary>
    public static OperationRegistry ProductionOperationRegistry => ProductionOperations.Registry;

    /// <summary>Starts, retries and reads Operations of the types in <paramref name="registry"/>.</summary>
    public static IOperations CreateOperations(OperationRegistry registry) => new OperationService(registry);

    /// <summary>
    /// The enqueuer for a registry. <paramref name="custody"/> encrypts credentials under the
    /// Tenant's <c>payload</c> key. Without it, a credential is refused.
    /// </summary>
    public static IJobEnqueuer CreateEnqueuer(JobRegistry registry, IKeyCustody? custody) =>
        new JobEnqueuer(registry, custody);

    /// <summary>
    /// A runner over a registry. <paramref name="custody"/> decrypts credentials. Without it,
    /// a job carrying one fails with a fixed reason code. The Operation jobs look up stage
    /// handlers in <paramref name="operations"/>, by default <see cref="ProductionOperationRegistry"/>. The email job
    /// sends through <paramref name="email"/> (Story 4.5); without it, such a job fails with a fixed reason code and is retried.
    /// </summary>
    public static IJobRunner CreateRunner(
        JobRegistry registry,
        JobDatabases databases,
        JobRunnerOptions? options,
        IKeyCustody? custody,
        ILogger? logger,
        OperationRegistry? operations = null,
        IEmailSender? email = null,
        RestorePending? restorePending = null) =>
        new JobRunner(registry, databases, options ?? new JobRunnerOptions(), custody, operations ?? ProductionOperations.Registry, logger, email, restorePending);

    /// <summary>
    /// Sends one email to a User through the Tenant's provider (Story 4.5): <c>notifications.email.send</c>,
    /// enqueued by Host.Hosted or Host.Worker, run as <c>gk_worker</c>.
    /// </summary>
    public static JobType SendEmail => ProductionJobs.SendEmail;

    /// <summary>
    /// A schedule runner. It enqueues as the role of <paramref name="workerDatabase"/>, and skips its ticks while
    /// <paramref name="restorePending"/> says a restore is pending (Story 12.2).
    /// </summary>
    public static IJobScheduleRunner CreateScheduleRunner(
        JobRegistry registry,
        IReadOnlyList<ScheduleEntry> entries,
        string workerDatabase,
        ILogger? logger,
        RestorePending? restorePending = null) =>
        new JobScheduleRunner(registry, entries, workerDatabase, logger, restorePending);

    /// <summary>
    /// The audit seal loop (AD-16). <paramref name="sealerDatabase"/> must connect as
    /// <c>gk_sealer</c>: the first pass checks it, and a wrong role stops the loop.
    /// </summary>
    public static IAuditSealLoop CreateSealLoop(string sealerDatabase, TimeSpan interval, ILogger? logger, RestorePending? restorePending = null) =>
        new AuditSealLoop(sealerDatabase, interval, logger, restorePending);

    /// <summary>
    /// The audit ship loop (AD-17, Story 7.2): every chain's sealed events, as signed <c>audit_segment</c> records written
    /// through <paramref name="writer"/>. <paramref name="sealerDatabase"/> must connect as <c>gk_sealer</c>: the first pass
    /// checks it, and a wrong role stops the loop.
    /// </summary>
    public static IAuditShipLoop CreateShipLoop(
        string sealerDatabase,
        OffServerRecordWriter writer,
        TimeSpan interval,
        ILogger? logger,
        RestorePending? restorePending = null) =>
        new AuditShipLoop(sealerDatabase, writer, interval, logger, restorePending);

    /// <summary>
    /// The SQL that replaces <c>job_guard_insert()</c> with one checking <paramref name="registry"/>.
    /// The migration holds the render of <see cref="ProductionRegistry"/>, and a test compares them.
    /// </summary>
    public static string RenderGuard(JobRegistry registry) => JobGuardRenderer.Render(registry);
}
