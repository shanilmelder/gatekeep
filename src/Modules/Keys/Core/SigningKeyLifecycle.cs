using System.Globalization;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Keys.Contracts;

namespace Gatekeep.Modules.Keys.Core;

/// <summary>
/// Story 2.4 (FR-37, AD-11): a Tenant's Signing and Management keys move
/// <c>next → current → previous → retired</c>, and a retired key's Transit key is destroyed.
/// <para>
/// A key's age is <c>now() - created_at</c>, by database time, never its time since promotion: a
/// <c>next</c> key ages while it waits, so measuring from promotion would let a key that waited
/// 150 days then sign for 150 more. Counted from creation, no key outlives
/// <see cref="SecurityLimits.SigningKeyMaxAge"/>. The cost is a double rotation that recurs every
/// cycle, because keys are made in pairs a day apart: C0 and N0 on day 0; on day 150 N0 is promoted
/// and N150 made, but N0 is as old as C0, so on day 151 N0 is due too, N150 is promoted and N151
/// made; on day 300 N150 is due, N151 is promoted and N300 made; on day 301 N151 is due and N300
/// promoted, and so on (creation days 0/0, 150/151, 300/301...). Alternate keys therefore sign for
/// about a day and about 149 days. That is still safe: every promoted key was published well before
/// its promotion (about a day for the one made on a cycle's first day, about 149 days for the one
/// made on its second, and never less than <see cref="SecurityLimits.SigningKeyPublicationBeforePromotion"/>),
/// and every key is rotated out at 150 or 151 days and retired 75 minutes later, so none exists past
/// 180 days.
/// </para>
/// </summary>
internal static class SigningKeyLifecycle
{
    /// <summary>The payload ID a destruction job carries: the <c>signing_key</c> row's.</summary>
    public const string DestroyPayloadId = "signing_key_id";

    /// <summary>The channel Host.Hosted listens on, with the Tenant ID as payload.</summary>
    public const string Channel = "gatekeep_signing_keys";

    private const string SelectOpen =
        """
        SELECT id, purpose, state,
               created_at <= now() - make_interval(secs => @due_seconds) AS due,
               published_at IS NOT NULL AND published_at <= now() - make_interval(secs => @published_seconds) AS aged,
               rotated_at IS NOT NULL AND rotated_at <= now() - make_interval(secs => @retire_seconds) AS retire,
               transit_version
        FROM signing_key
        WHERE tenant_id = @tenant_id AND state IN ('current', 'next', 'previous')
        ORDER BY created_at, id
        """;

    private const string Rotate =
        "UPDATE signing_key SET state = 'previous', rotated_at = now() WHERE tenant_id = @tenant_id AND id = @id AND state = 'current'";

    private const string Promote =
        "UPDATE signing_key SET state = 'current', promoted_at = now() WHERE tenant_id = @tenant_id AND id = @id AND state = 'next'";

    private const string Retire =
        "UPDATE signing_key SET state = 'retired', retired_at = now() WHERE tenant_id = @tenant_id AND id = @id AND state = 'previous'";

    // Story 9.3: a revoked key's private material is destroyed as a retired one's is.
    private const string SelectUndestroyed =
        """
        SELECT s.id FROM signing_key s
        WHERE s.tenant_id = @tenant_id AND s.state IN ('retired', 'revoked') AND s.destroyed_at IS NULL
          AND NOT EXISTS (
            SELECT 1 FROM job j JOIN job_payload p ON p.tenant_id = j.tenant_id AND p.job_id = j.id
            WHERE j.tenant_id = @tenant_id AND j.type = @type AND j.status IN ('pending', 'running')
              AND p.ids ->> @id_name = s.id::text)
        ORDER BY s.id
        """;

    private const string Notify ="SELECT pg_notify(@channel, @tenant_id::text)";

    // Story 9.2: how long until a next key has been published for the promotion wait, by database time.
    private const string SelectPublicationRemaining =
        """
        SELECT extract(epoch FROM published_at + make_interval(secs => @published_seconds) - now())::float8
        FROM signing_key
        WHERE tenant_id = @tenant_id AND id = @id
        """;

    private const string SelectForDestroy =
        """
        SELECT purpose, state, transit_name, destroyed_at IS NOT NULL FROM signing_key
        WHERE tenant_id = @tenant_id AND id = @id
        FOR UPDATE
        """;

    private const string MarkDestroyed =
        "UPDATE signing_key SET destroyed_at = now() WHERE tenant_id = @tenant_id AND id = @id AND state IN ('retired', 'revoked') AND destroyed_at IS NULL";

    // Story 9.3: a published key leaves JWKS at once.
    private const string Revoke =
        "UPDATE signing_key SET state = 'revoked' WHERE tenant_id = @tenant_id AND id = @id AND state IN ('next', 'current', 'previous')";

    // Story 12.3: the purposes a restore rotation already rotated, whose previous rows carry a later rotated_at.
    private const string SelectRotatedSince =
        "SELECT DISTINCT purpose FROM signing_key WHERE tenant_id = @tenant_id AND rotated_at >= @since";

    private const string SelectNamed = "SELECT EXISTS (SELECT 1 FROM signing_key WHERE tenant_id = @tenant_id AND transit_name = @transit_name)";

    private static readonly SigningKeyPurpose[] Purposes = [SigningKeyPurpose.Signing, SigningKeyPurpose.Management];

    public static async Task<bool> RotateAsync(
        CommandContext context,
        IKeyCustody custody,
        IAuditAppender appender,
        IJobEnqueuer enqueuer,
        JobType destroyJob,
        Guid tenantId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(custody);
        ArgumentNullException.ThrowIfNull(appender);
        ArgumentNullException.ThrowIfNull(enqueuer);
        ArgumentNullException.ThrowIfNull(destroyJob);
        TenantKeys.RequireTenant(context, tenantId);

        // The provisioning lock: rotation and the backfill never both see a Tenant half-changed.
        await LockAsync(context, tenantId, cancellationToken);

        var rows = await ReadOpenAsync(context, tenantId, cancellationToken);

        var changed = false;

        foreach (var purpose in Purposes)
        {
            var current = rows.SingleOrDefault(r => r.Purpose == purpose && r.State == "current");
            var next = rows.SingleOrDefault(r => r.Purpose == purpose && r.State == "next");

            // A Tenant missing either is the backfill's to complete, not rotation's.
            if (current is null || next is null || !current.Due)
            {
                continue;
            }

            // A routine promotion waits until relying parties have had the next key for 15 minutes.
            // A Management key is never published, so it has nothing to wait for.
            if (purpose == SigningKeyPurpose.Signing && !next.Aged)
            {
                continue;
            }

            await ReplaceAsync(context, custody, appender, Actor.System, tenantId, purpose, current.Id, next.Id, KeysEvents.SigningKeyPromoted, cancellationToken);
            changed = true;
        }

        // A key made previous above has rotated_at = now(), so it never retires in the same run.
        foreach (var previous in rows.Where(r => r.State == "previous" && r.Retire))
        {
            await ChangeAsync(context, Retire, tenantId, previous.Id, cancellationToken);

            // In the same command: a retired row always has its destruction queued.
            await enqueuer.EnqueueAsync(
                context,
                destroyJob,
                new JobPayload(new Dictionary<string, Guid> { [DestroyPayloadId] = previous.Id }),
                runAfter: null,
                cancellationToken);

            await AppendAsync(context, appender, Actor.System, KeysEvents.SigningKeyRetired, cancellationToken);
            changed = true;
        }

        // A destroy job that went dead leaves its row naming the key, so the sweep never takes it:
        // every retired, undestroyed row with no destroy job waiting or running gets a fresh one.
        // The rows retired above already have theirs, in this same transaction.
        var undestroyed = new List<Guid>();
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectUndestroyed;
            TenantKeys.Add(command, "tenant_id", tenantId);
            TenantKeys.Add(command, "type", destroyJob.Value);
            TenantKeys.Add(command, "id_name", DestroyPayloadId);

            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                undestroyed.Add(reader.GetGuid(0));
            }
        }

        foreach (var id in undestroyed)
        {
            await enqueuer.EnqueueAsync(
                context,
                destroyJob,
                new JobPayload(new Dictionary<string, Guid> { [DestroyPayloadId] = id }),
                runAfter: null,
                cancellationToken);
        }

        if (changed)
        {
            await NotifyAsync(context, tenantId, cancellationToken);
        }

        // A re-queued destruction changes no key row, but it still has to commit.
        return changed || undestroyed.Count > 0;
    }

    /// <summary>
    /// Story 9.2 (FR-37): the Tenant Owner's rotation, now, of the <c>signing</c> purpose only. Its one
    /// gate is <c>next</c>'s publication, never <c>current</c>'s age (the daily rule), and it retires,
    /// destroys and enqueues nothing.
    /// </summary>
    public static async Task<SigningKeyRotation> RotateNowAsync(
        CommandContext context,
        IKeyCustody custody,
        IAuditAppender appender,
        Actor actor,
        Guid tenantId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(custody);
        ArgumentNullException.ThrowIfNull(appender);
        ArgumentNullException.ThrowIfNull(actor);
        TenantKeys.RequireTenant(context, tenantId);

        // The same lock as the daily rotation and the backfill: none of them sees this Tenant half-changed.
        await LockAsync(context, tenantId, cancellationToken);

        var rows = await ReadOpenAsync(context, tenantId, cancellationToken);
        var current = rows.SingleOrDefault(r => r.Purpose == SigningKeyPurpose.Signing && r.State == "current");
        var next = rows.SingleOrDefault(r => r.Purpose == SigningKeyPurpose.Signing && r.State == "next");

        // AD-11: at every commit a Tenant has one of each, so a gap is a broken invariant, not a refusal.
        if (current is null || next is null)
        {
            throw new InvalidOperationException("A Tenant's signing keys have no current or no next key.");
        }

        // Relying parties cache JWKS for 15 minutes, so a younger next isn't promoted. The time left is
        // the database's, the clock the gate reads, so the answer and the gate never disagree.
        if (!next.Aged)
        {
            await using var command = context.CreateCommand();
            command.CommandText = SelectPublicationRemaining;
            TenantKeys.Add(command, "tenant_id", tenantId);
            TenantKeys.Add(command, "id", next.Id);
            TenantKeys.Add(command, "published_seconds", SecurityLimits.SigningKeyPublicationBeforePromotion.TotalSeconds);
            var remaining = await command.ExecuteScalarAsync(cancellationToken) is double seconds ? seconds : 0;
            return new SigningKeyRotation(SigningKeyRotationStatus.NotReady, TimeSpan.FromSeconds(Math.Max(1, remaining)));
        }

        await ReplaceAsync(context, custody, appender, actor, tenantId, SigningKeyPurpose.Signing, current.Id, next.Id, KeysEvents.SigningKeyPromoted, cancellationToken);
        await NotifyAsync(context, tenantId, cancellationToken);
        return new SigningKeyRotation(SigningKeyRotationStatus.Rotated, RetryAfter: null);
    }

    /// <summary>
    /// Story 9.3 (FR-38): the Tenant Owner's revocation of one published Signing Key. It leaves JWKS at
    /// once, and its destruction is queued in the same command. A revoked <c>current</c> or <c>next</c> is
    /// replaced so AD-11's one of each holds at commit: for <c>current</c>, <c>next</c> is promoted whatever its age.
    /// </summary>
    public static async Task<SigningKeyRevocation> RevokeAsync(
        CommandContext context,
        IKeyCustody custody,
        IAuditAppender appender,
        IJobEnqueuer enqueuer,
        JobType destroyJob,
        Actor actor,
        Guid tenantId,
        string keyId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(custody);
        ArgumentNullException.ThrowIfNull(appender);
        ArgumentNullException.ThrowIfNull(enqueuer);
        ArgumentNullException.ThrowIfNull(destroyJob);
        ArgumentNullException.ThrowIfNull(actor);
        TenantKeys.RequireTenant(context, tenantId);

        // The same lock as both rotations and the backfill: none of them sees this Tenant half-changed.
        await LockAsync(context, tenantId, cancellationToken);

        var notFound = new SigningKeyRevocation(SigningKeyRevocationStatus.NotFound);
        if (!TryParseKeyId(keyId, tenantId, out var rowId, out var version))
        {
            return notFound;
        }

        var rows = await ReadOpenAsync(context, tenantId, cancellationToken);
        var target = rows.SingleOrDefault(r => r.Id == rowId && r.Purpose == SigningKeyPurpose.Signing && r.Version == version);
        if (target is null)
        {
            // Retired, revoked, another version, a management row or none at all: nothing is written.
            return notFound;
        }

        var next = rows.SingleOrDefault(r => r.Purpose == SigningKeyPurpose.Signing && r.State == "next");
        if (target.State == "current" && next is null)
        {
            // AD-11: at every commit a Tenant has one of each, so a gap is a broken invariant, not a refusal.
            throw new InvalidOperationException("A Tenant's signing keys have no next key.");
        }

        // Transit first (AD-10): a custody failure throws before any row moves, and the caller rolls back.
        var replacement = target.State is "current" or "next"
            ? await CreateReplacementAsync(custody, tenantId, SigningKeyPurpose.Signing, cancellationToken)
            : null;

        // In this order, so neither one-current nor one-next index ever sees two.
        await ChangeAsync(context, Revoke, tenantId, target.Id, cancellationToken);
        if (target.State == "current")
        {
            await ChangeAsync(context, Promote, tenantId, next!.Id, cancellationToken);
        }

        if (replacement is not null)
        {
            await InsertNextAsync(context, tenantId, SigningKeyPurpose.Signing, replacement, cancellationToken);
        }

        // In the same command, as retirement does: a revoked row always has its destruction queued.
        await enqueuer.EnqueueAsync(
            context,
            destroyJob,
            new JobPayload(new Dictionary<string, Guid> { [DestroyPayloadId] = target.Id }),
            runAfter: null,
            cancellationToken);

        await AppendAsync(context, appender, actor, KeysEvents.SigningKeyRevoked, cancellationToken);
        if (target.State == "current")
        {
            // Aged by database time, as both rotations read it: published for the JWKS cache limit.
            var promoted = next!.Aged ? KeysEvents.SigningKeyPromoted : KeysEvents.SigningKeyPromotedUnaged;
            await AppendAsync(context, appender, actor, promoted, cancellationToken);
        }

        if (replacement is not null)
        {
            await AppendAsync(context, appender, actor, KeysEvents.SigningKeyCreated, cancellationToken);
        }

        await NotifyAsync(context, tenantId, cancellationToken);
        return new SigningKeyRevocation(SigningKeyRevocationStatus.Revoked);
    }

    /// <summary>
    /// Story 12.3 (AD-18 step 1): after a restore, every <c>next</c>, <c>current</c> or <c>previous</c> row of
    /// either purpose whose Transit key key custody doesn't hold becomes <c>revoked</c>, and the Tenant is given a
    /// <c>current</c> and a <c>next</c> with Transit keys again: a missing <c>current</c> is replaced by promoting a
    /// present <c>next</c> whatever its age (or, with none, by a new key made <c>current</c> at once), and any missing
    /// <c>next</c> is created. Nothing is enqueued: the daily rotation queues a revoked row's destruction.
    /// </summary>
    public static async Task<SigningKeyReconciliation> ReconcileAsync(
        CommandContext context,
        IKeyCustody custody,
        IAuditAppender appender,
        Guid tenantId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(custody);
        ArgumentNullException.ThrowIfNull(appender);
        TenantKeys.RequireTenant(context, tenantId);

        await LockAsync(context, tenantId, cancellationToken);
        var rows = await ReadOpenAsync(context, tenantId, cancellationToken);

        // Only Rejected means "no such key"; any other custody failure throws and nothing moves.
        var missing = new List<OpenRow>();
        foreach (var row in rows)
        {
            if (!await ExistsAsync(custody, KeyOf(tenantId, row.Purpose, row.Id), cancellationToken))
            {
                missing.Add(row);
            }
        }

        // The plan per purpose: whether next is promoted, and which states new keys take.
        var plans = new List<(SigningKeyPurpose Purpose, OpenRow? Promote, List<string> NewStates)>();
        foreach (var purpose in Purposes)
        {
            var current = rows.SingleOrDefault(r => r.Purpose == purpose && r.State == "current" && !missing.Contains(r));
            var next = rows.SingleOrDefault(r => r.Purpose == purpose && r.State == "next" && !missing.Contains(r));
            OpenRow? promote = null;
            var newStates = new List<string>();

            if (current is null)
            {
                if (next is not null)
                {
                    promote = next;
                    next = null;
                }
                else
                {
                    newStates.Add("current");
                }
            }

            if (next is null)
            {
                newStates.Add("next");
            }

            if (promote is not null || newStates.Count > 0)
            {
                plans.Add((purpose, promote, newStates));
            }
        }

        if (missing.Count == 0 && plans.Count == 0)
        {
            return new SigningKeyReconciliation(0, 0);
        }

        // Transit first (AD-10): every replacement exists before any row moves.
        var created = new List<(SigningKeyPurpose Purpose, string State, Replacement Key)>();
        foreach (var (purpose, _, newStates) in plans)
        {
            foreach (var state in newStates)
            {
                created.Add((purpose, state, await CreateReplacementAsync(custody, tenantId, purpose, cancellationToken)));
            }
        }

        // In this order, so neither one-current nor one-next index ever sees two.
        foreach (var row in missing)
        {
            await ChangeAsync(context, Revoke, tenantId, row.Id, cancellationToken);
        }

        foreach (var (_, promote, _) in plans)
        {
            if (promote is not null)
            {
                await ChangeAsync(context, Promote, tenantId, promote.Id, cancellationToken);
            }
        }

        foreach (var (purpose, state, key) in created)
        {
            await InsertAsync(context, tenantId, purpose, state, key, cancellationToken);
        }

        foreach (var _ in missing)
        {
            await AppendAsync(context, appender, Actor.System, KeysEvents.SigningKeyReconciled, cancellationToken);
        }

        foreach (var (purpose, promote, _) in plans)
        {
            if (promote is not null)
            {
                await AppendAsync(context, appender, Actor.System, PromotedEvent(purpose, promote.Aged), cancellationToken);
            }
        }

        foreach (var (purpose, state, _) in created)
        {
            await AppendAsync(context, appender, Actor.System, KeysEvents.SigningKeyCreated, cancellationToken);
            if (state == "current")
            {
                // Made current at once: nobody has had it published for the JWKS cache limit.
                await AppendAsync(context, appender, Actor.System, PromotedEvent(purpose, aged: false), cancellationToken);
            }
        }

        await NotifyAsync(context, tenantId, cancellationToken);
        return new SigningKeyReconciliation(missing.Count, created.Count);
    }

    /// <summary>
    /// Story 12.3 (AD-18 step 3): the restore's rotation of both purposes. For each purpose with no row
    /// rotated at or after <paramref name="rotatedSince"/> (the restore gate's <c>pending_since</c>, so a rerun
    /// rotates nothing more), <c>current</c> becomes <c>previous</c>, <c>next</c> becomes <c>current</c> whatever
    /// its age, and a new <c>next</c> is created. <c>previous</c> stays in JWKS until normal retirement.
    /// </summary>
    /// <returns>How many purposes were rotated: 0, 1 or 2.</returns>
    public static async Task<int> RotateForRestoreAsync(
        CommandContext context,
        IKeyCustody custody,
        IAuditAppender appender,
        Guid tenantId,
        DateTimeOffset rotatedSince,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(custody);
        ArgumentNullException.ThrowIfNull(appender);
        TenantKeys.RequireTenant(context, tenantId);

        await LockAsync(context, tenantId, cancellationToken);
        var rows = await ReadOpenAsync(context, tenantId, cancellationToken);

        var rotatedAlready = new HashSet<SigningKeyPurpose>();
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectRotatedSince;
            TenantKeys.Add(command, "tenant_id", tenantId);
            TenantKeys.Add(command, "since", rotatedSince.ToUniversalTime());

            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                rotatedAlready.Add(TenantKeys.ParsePurpose(reader.GetString(0)));
            }
        }

        var rotated = 0;
        foreach (var purpose in Purposes.Where(p => !rotatedAlready.Contains(p)))
        {
            var current = rows.SingleOrDefault(r => r.Purpose == purpose && r.State == "current");
            var next = rows.SingleOrDefault(r => r.Purpose == purpose && r.State == "next");

            // The reconcile before it left one of each, so a gap is a broken invariant, not a refusal.
            if (current is null || next is null)
            {
                throw new InvalidOperationException("A Tenant's keys have no current or no next key.");
            }

            await ReplaceAsync(
                context, custody, appender, Actor.System, tenantId, purpose, current.Id, next.Id, PromotedEvent(purpose, next.Aged), cancellationToken);
            rotated++;
        }

        if (rotated > 0)
        {
            await NotifyAsync(context, tenantId, cancellationToken);
        }

        return rotated;
    }

    public static async Task<bool> DestroyAsync(
        CommandContext context,
        IKeyCustody custody,
        IAuditAppender appender,
        Guid tenantId,
        Guid signingKeyId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(custody);
        ArgumentNullException.ThrowIfNull(appender);
        TenantKeys.RequireTenant(context, tenantId);

        if (signingKeyId == Guid.Empty)
        {
            throw new ArgumentException("A destruction names its signing_key row.", nameof(signingKeyId));
        }

        // The row is authoritative (AD-15): the payload's ID is only where to look.
        KeyName key;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = SelectForDestroy;
            TenantKeys.Add(command, "tenant_id", tenantId);
            TenantKeys.Add(command, "id", signingKeyId);

            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken) || reader.GetString(1) is not ("retired" or "revoked") || reader.GetBoolean(3))
            {
                return false;
            }

            key = TenantKeys.ParsePurpose(reader.GetString(0)) == SigningKeyPurpose.Signing
                ? KeyName.Signing(tenantId, signingKeyId)
                : KeyName.Management(tenantId, signingKeyId);

            // Rebuilt from the row's own IDs, so no other key can be named here.
            if (key.Value != reader.GetString(2))
            {
                throw new InvalidOperationException("A signing_key row names a Transit key that isn't its own.");
            }
        }

        try
        {
            await custody.DeleteAsync(key, cancellationToken);
        }
        catch (KeyCustodyException e) when (e.Failure == KeyCustodyFailure.Rejected)
        {
            // Transit rejects deleting a key that isn't there: an earlier attempt deleted it and then
            // failed to commit. Only then is it already destroyed; otherwise the failure stands.
            if (await ExistsAsync(custody, key, cancellationToken))
            {
                throw;
            }
        }

        await ChangeAsync(context, MarkDestroyed, tenantId, signingKeyId, cancellationToken);
        await AppendAsync(context, appender, Actor.System, KeysEvents.SigningKeyDestroyed, cancellationToken);
        return true;
    }

    public static Task RecordDestructionFailedAsync(CommandContext context, IAuditAppender appender, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(appender);

        if (context.TenantId is null)
        {
            throw new InvalidOperationException("A destruction failure is written on its Tenant's own chain.");
        }

        return AppendAsync(context, appender, Actor.System, KeysEvents.SigningKeyDestructionFailed, cancellationToken);
    }

    /// <summary>Whether <paramref name="listed"/> is a row key old enough for the sweep to consider.</summary>
    public static bool IsSweepCandidate(ListedKey listed, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(listed);

        return KeyName.TryParseRowKey(listed.Key.Value, out _)
            && listed.CreatedAt <= now - SecurityLimits.OrphanKeyGrace;
    }

    public static async Task<bool> IsNamedAsync(CommandContext context, KeyName key, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(key);
        var tenantId = RowKeyTenant(key);
        TenantKeys.RequireTenant(context, tenantId);

        await using var command = context.CreateCommand();
        command.CommandText = SelectNamed;
        TenantKeys.Add(command, "tenant_id", tenantId);
        TenantKeys.Add(command, "transit_name", key.Value);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    public static async Task RemoveOrphanAsync(
        CommandContext context,
        IKeyCustody custody,
        IAuditAppender appender,
        KeyName key,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(custody);
        ArgumentNullException.ThrowIfNull(appender);
        ArgumentNullException.ThrowIfNull(key);
        RowKeyTenant(key);

        if (context.TenantId is not null)
        {
            throw new InvalidOperationException("An orphan's removal is written on the Deployment's chain.");
        }

        await custody.DeleteAsync(key, cancellationToken);
        await AppendAsync(context, appender, Actor.System, KeysEvents.OrphanKeySwept, cancellationToken);
    }

    /// <summary>The owning Tenant of a <c>sig-</c> or <c>mgmt-</c> key; any other name is refused.</summary>
    private static Guid RowKeyTenant(KeyName key) =>
        KeyName.TryParseRowKey(key.Value, out var parsed) && parsed.TenantId is { } tenantId
            ? tenantId
            : throw new ArgumentException("Only a Signing or Management key can be an orphan.", nameof(key));

    private static async Task<bool> ExistsAsync(IKeyCustody custody, KeyName key, CancellationToken cancellationToken)
    {
        try
        {
            await custody.GetPublicKeysAsync(key, cancellationToken);
            return true;
        }
        catch (KeyCustodyException e) when (e.Failure == KeyCustodyFailure.Rejected)
        {
            return false;
        }
    }

    private static async Task LockAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = TenantKeys.Lock;
        TenantKeys.Add(command, "namespace", TenantKeys.LockNamespace);
        TenantKeys.Add(command, "tenant_id", tenantId);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<List<OpenRow>> ReadOpenAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        var rows = new List<OpenRow>();
        await using var command = context.CreateCommand();
        command.CommandText = SelectOpen;
        TenantKeys.Add(command, "tenant_id", tenantId);
        TenantKeys.Add(command, "due_seconds", (SecurityLimits.SigningKeyMaxAge - SecurityLimits.SigningKeyRotationMargin).TotalSeconds);
        TenantKeys.Add(command, "published_seconds", SecurityLimits.SigningKeyPublicationBeforePromotion.TotalSeconds);
        TenantKeys.Add(command, "retire_seconds", SecurityLimits.SigningKeyRetirementDelay.TotalSeconds);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            rows.Add(new OpenRow(
                reader.GetGuid(0),
                TenantKeys.ParsePurpose(reader.GetString(1)),
                reader.GetString(2),
                reader.GetBoolean(3),
                reader.GetBoolean(4),
                reader.GetBoolean(5),
                reader.GetInt32(6)));
        }

        return rows;
    }

    /// <summary>
    /// One purpose's rotation: <paramref name="currentId"/> becomes <c>previous</c>, <paramref name="nextId"/>
    /// becomes <c>current</c>, and a new <c>next</c> is created, with its three events written as <paramref name="actor"/>.
    /// </summary>
    private static async Task ReplaceAsync(
        CommandContext context,
        IKeyCustody custody,
        IAuditAppender appender,
        Actor actor,
        Guid tenantId,
        SigningKeyPurpose purpose,
        Guid currentId,
        Guid nextId,
        AuditEventDefinition promoted,
        CancellationToken cancellationToken)
    {
        // Transit first (AD-10): the replacement exists before any row moves, and a custody failure
        // throws before anything is written. The caller's whole command then rolls back.
        var replacement = await CreateReplacementAsync(custody, tenantId, purpose, cancellationToken);

        // In this order, so neither one-current nor one-next index ever sees two.
        await ChangeAsync(context, Rotate, tenantId, currentId, cancellationToken);
        await ChangeAsync(context, Promote, tenantId, nextId, cancellationToken);
        await InsertNextAsync(context, tenantId, purpose, replacement, cancellationToken);

        await AppendAsync(context, appender, actor, KeysEvents.SigningKeyRotated, cancellationToken);
        await AppendAsync(context, appender, actor, promoted, cancellationToken);
        await AppendAsync(context, appender, actor, KeysEvents.SigningKeyCreated, cancellationToken);
    }

    /// <summary>
    /// The promotion event for a <paramref name="purpose"/> key: a Signing Key published for less than the JWKS
    /// cache limit is <see cref="KeysEvents.SigningKeyPromotedUnaged"/>; a Management key is never published, so
    /// it has nothing to wait for.
    /// </summary>
    private static AuditEventDefinition PromotedEvent(SigningKeyPurpose purpose, bool aged) =>
        purpose == SigningKeyPurpose.Signing && !aged ? KeysEvents.SigningKeyPromotedUnaged : KeysEvents.SigningKeyPromoted;

    private static KeyName KeyOf(Guid tenantId, SigningKeyPurpose purpose, Guid id) =>
        purpose == SigningKeyPurpose.Signing ? KeyName.Signing(tenantId, id) : KeyName.Management(tenantId, id);

    /// <summary>A new <c>next</c> key's Transit key, named from its pre-generated row ID (AD-10). Its row isn't written yet.</summary>
    private static async Task<Replacement> CreateReplacementAsync(
        IKeyCustody custody,
        Guid tenantId,
        SigningKeyPurpose purpose,
        CancellationToken cancellationToken)
    {
        var id = Guid.CreateVersion7();
        var key = purpose == SigningKeyPurpose.Signing ? KeyName.Signing(tenantId, id) : KeyName.Management(tenantId, id);
        var versions = await custody.CreateKeyAsync(key, cancellationToken);
        var version = versions.Count == 0
            ? throw new InvalidOperationException("Key custody returned no version for a new Signing Key.")
            : versions.Max(v => v.KeyVersion);
        return new Replacement(id, key, version);
    }

    /// <summary>The row of a key <see cref="CreateReplacementAsync"/> made, as its purpose's new <c>next</c>.</summary>
    private static Task InsertNextAsync(
        CommandContext context,
        Guid tenantId,
        SigningKeyPurpose purpose,
        Replacement replacement,
        CancellationToken cancellationToken) =>
        InsertAsync(context, tenantId, purpose, "next", replacement, cancellationToken);

    /// <summary>
    /// The row of a key <see cref="CreateReplacementAsync"/> made, in <paramref name="state"/>: <c>next</c>, or
    /// <c>current</c>, promoted as it is inserted, only when a restore's reconcile finds no key to promote.
    /// </summary>
    private static async Task InsertAsync(
        CommandContext context,
        Guid tenantId,
        SigningKeyPurpose purpose,
        string state,
        Replacement replacement,
        CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = TenantKeys.InsertKey;
        TenantKeys.Add(command, "id", replacement.Id);
        TenantKeys.Add(command, "tenant_id", tenantId);
        TenantKeys.Add(command, "purpose", TenantKeys.Stored(purpose));
        TenantKeys.Add(command, "state", state);
        TenantKeys.Add(command, "transit_name", replacement.Key.Value);
        TenantKeys.Add(command, "transit_version", replacement.Version);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    /// <summary>
    /// The <c>signing</c> row a <c>kid</c> names, <c>sig-{tenantId}-{rowId}.v{version}</c>: only this
    /// Tenant's, in Gatekeep's own canonical form. Any other ID, a <c>mgmt-</c> key's included, names no row.
    /// </summary>
    private static bool TryParseKeyId(string? keyId, Guid tenantId, out Guid rowId, out int version)
    {
        const string Prefix = "sig-";
        rowId = Guid.Empty;
        version = 0;

        var dot = keyId?.LastIndexOf(".v", StringComparison.Ordinal) ?? -1;
        if (keyId is null || dot < 0)
        {
            return false;
        }

        var versionText = keyId[(dot + 2)..];
        if (!int.TryParse(versionText, NumberStyles.None, CultureInfo.InvariantCulture, out version)
            || version < 1
            || version.ToString(CultureInfo.InvariantCulture) != versionText)
        {
            return false;
        }

        var name = keyId[..dot];
        if (!name.StartsWith(Prefix, StringComparison.Ordinal)
            || !KeyName.TryParseRowKey(name, out var key)
            || key.TenantId != tenantId)
        {
            return false;
        }

        // sig-{tenantId}-{rowId}: TryParseRowKey checked the shape and both IDs.
        rowId = Guid.ParseExact(name[(Prefix.Length + 37)..], "D");
        return true;
    }

    /// <summary>Delivered only at commit: a rolled-back change evicts nothing in Host.Hosted.</summary>
    private static async Task NotifyAsync(CommandContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = Notify;
        TenantKeys.Add(command, "channel", Channel);
        TenantKeys.Add(command, "tenant_id", tenantId);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task ChangeAsync(CommandContext context, string sql, Guid tenantId, Guid id, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = sql;
        TenantKeys.Add(command, "tenant_id", tenantId);
        TenantKeys.Add(command, "id", id);

        // Under the lock or the row lock, the row is in the state that was read.
        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            throw new InvalidOperationException("A signing_key row wasn't in the state it was read in.");
        }
    }

    private static Task AppendAsync(CommandContext context, IAuditAppender appender, Actor actor, AuditEventDefinition definition, CancellationToken cancellationToken) =>
        appender.AppendAsync(context, new AuditEvent(definition.Code, actor), detail: null, cancellationToken);

    private sealed record OpenRow(Guid Id, SigningKeyPurpose Purpose, string State, bool Due, bool Aged, bool Retire, int Version);

    private sealed record Replacement(Guid Id, KeyName Key, int Version);
}
