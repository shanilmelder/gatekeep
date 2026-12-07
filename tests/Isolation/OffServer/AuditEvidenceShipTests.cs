using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Gatekeep.Adapters.Egress;
using Gatekeep.Adapters.ObjectLock;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Records;
using Gatekeep.Kernel.Retention;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Modules.Sessions.Contracts;
using Gatekeep.Tests.Isolation.Audit;
using Gatekeep.Tests.Isolation.Jobs;
using Xunit;

namespace Gatekeep.Tests.Isolation.OffServer;

/// <summary>
/// Story 7.2 (FR-40, AD-17): the audit ship loop copies every chain's sealed events off the server as
/// signed <c>audit_segment</c> records. Each record's signature verifies, every shipped hash recomputes
/// from the record alone, records link to one another, the position moves only after the bucket accepted
/// a record, and no record holds detail. Against a real Object Lock bucket, a sealed event arrives within
/// 60 seconds in compliance mode, and the server's credential can't remove or shorten it.
/// </summary>
public sealed class AuditEvidenceShipTests(PostgresFixture postgres, ObjectLockFixture bucket)
{
    private static readonly Guid TenantA = AuditChains.TenantA;
    private static readonly Guid TenantB = AuditChains.TenantB;
    private static readonly Guid AdminId = Guid.Parse("01900000-0000-7000-8000-0000000072a1");
    private static readonly Guid UserId = Guid.Parse("01900000-0000-7000-8000-0000000072b1");

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task First_ship_writes_one_signed_record_of_seq_1_to_3_and_moves_the_position()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await chains.SealedChainAsync(TenantA, 3);
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = Loop(chains, store, custody);

        Assert.Equal(3, await loop.PassAsync(Cancellation));

        var put = Assert.Single(store.Puts);
        Assert.Matches(@"^records/audit_segment/\d{4}/\d{2}/\d{2}/[0-9a-f-]{36}\.json$", put.Key);
        Assert.Equal(OffServerRecords.ContentType, put.ContentType);
        var payload = Assert.Single(await ShippedRecords.ReadAsync(store, custody));
        var rows = await ChainCheck.ReadAsync(chains.Superuser, TenantA);

        Assert.Equal(TenantA.ToString("D"), (string?)payload["chain"]);
        Assert.Equal((1L, 1L, 3L), ((long)payload["epoch"]!, (long)payload["first_seq"]!, (long)payload["last_seq"]!));
        ShippedRecords.AssertHead(payload, 1, 3, rows[2].Hash);
        Assert.Equal(rows.Select(r => r.Envelope.Id.ToString("D")), ShippedRecords.EventIds(payload));
        Assert.Null((string?)ShippedRecords.Events(payload)[0]!["prev_hash"]);
        Assert.Equal((1L, 3L), await PositionAsync(chains, TenantA.ToString("D")));
    }

    [Fact]
    public async Task Later_ship_holds_only_the_new_events_and_links_to_the_last_record()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await chains.SealedChainAsync(TenantA, 3);
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = Loop(chains, store, custody);
        await loop.PassAsync(Cancellation);

        await chains.SealedChainAsync(TenantA, 2);
        Assert.Equal(2, await loop.PassAsync(Cancellation));

        var records = await ShippedRecords.ReadAsync(store, custody);
        Assert.Equal(2, records.Count);
        Assert.Equal((4L, 5L), ((long)records[1]["first_seq"]!, (long)records[1]["last_seq"]!));
        Assert.Equal(2, ShippedRecords.Events(records[1]).Count);
        ShippedRecords.AssertLinkedAcross(records);
        Assert.Equal((1L, 5L), await PositionAsync(chains, TenantA.ToString("D")));
    }

    [Fact]
    public async Task Nothing_new_writes_nothing_and_leaves_the_position()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = Loop(chains, store, custody);

        // An empty Deployment and an empty Tenant chain: nothing to write, no position.
        Assert.Equal(0, await loop.PassAsync(Cancellation));
        Assert.Empty(store.Puts);
        Assert.Equal(0L, await chains.ScalarAsync<long>("SELECT count(*) FROM audit_shipment"));

        await chains.SealedChainAsync(TenantA, 2);
        await loop.PassAsync(Cancellation);
        var shippedAt = await chains.ScalarAsync<DateTime>("SELECT shipped_at FROM audit_shipment");

        Assert.Equal(0, await loop.PassAsync(Cancellation));
        Assert.Single(store.Puts);
        Assert.Equal(shippedAt, await chains.ScalarAsync<DateTime>("SELECT shipped_at FROM audit_shipment"));
        Assert.Equal((1L, 2L), await PositionAsync(chains, TenantA.ToString("D")));
    }

    [Fact]
    public async Task Unsealed_rows_are_never_shipped()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await chains.SealedChainAsync(TenantA, 2);
        await chains.AppendAsync(TenantA, 1);
        var unsealed = await chains.ScalarAsync<Guid>($"SELECT id FROM audit_event WHERE tenant_id = '{TenantA}' AND seq IS NULL");
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = Loop(chains, store, custody);

        Assert.Equal(2, await loop.PassAsync(Cancellation));

        var payload = Assert.Single(await ShippedRecords.ReadAsync(store, custody));
        Assert.Equal(2, ShippedRecords.Events(payload).Count);
        Assert.DoesNotContain(unsealed.ToString("D"), Encoding.UTF8.GetString(store.Puts[0].Content));
        Assert.Equal((1L, 2L), await PositionAsync(chains, TenantA.ToString("D")));
    }

    [Fact]
    public async Task Large_backlog_ships_as_records_of_500_500_and_200_in_one_pass()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await AppendManyAsync(chains, TenantA, 1200);
        Assert.Equal(1200, await chains.InScopeAsync(TableRegistry.Sealer, TenantA, context =>
            AuditContract.CreateSealer().SealAsync(context, 1200, Cancellation)));
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = Loop(chains, store, custody);

        Assert.Equal(1200, await loop.PassAsync(Cancellation));

        var records = await ShippedRecords.ReadAsync(store, custody);
        Assert.Equal([500, 500, 200], records.Select(r => ShippedRecords.Events(r).Count));
        Assert.Equal([(1L, 500L), (501L, 1000L), (1001L, 1200L)], records.Select(r => ((long)r["first_seq"]!, (long)r["last_seq"]!)));
        ShippedRecords.AssertLinkedAcross(records);
        Assert.Equal((1L, 1200L), await PositionAsync(chains, TenantA.ToString("D")));
    }

    [Fact]
    public async Task Epoch_change_ends_a_record()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await chains.SealedChainAsync(TenantA, 3);
        await MoveToEpochTwoAsync(chains, TenantA, seq: 3);
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = Loop(chains, store, custody);

        Assert.Equal(3, await loop.PassAsync(Cancellation));

        var records = await ShippedRecords.ReadAsync(store, custody);
        Assert.Equal(2, records.Count);
        Assert.Equal((1L, 1L, 2L), ((long)records[0]["epoch"]!, (long)records[0]["first_seq"]!, (long)records[0]["last_seq"]!));
        Assert.Equal((2L, 3L, 3L), ((long)records[1]["epoch"]!, (long)records[1]["first_seq"]!, (long)records[1]["last_seq"]!));
        ShippedRecords.AssertLinkedAcross(records);
        Assert.Equal((2L, 3L), await PositionAsync(chains, TenantA.ToString("D")));
    }

    [Fact]
    public async Task Deployment_and_two_Tenants_ship_one_record_per_chain_deleted_Tenant_included()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA, TenantB);
        await chains.SealedChainAsync(null, 1);
        await chains.SealedChainAsync(TenantA, 2);
        await chains.SealedChainAsync(TenantB, 3);

        // A deleted Tenant's chain stays until its retention ends, and it ships like any other.
        await chains.SuperuserAsync($"SET session_replication_role = replica; UPDATE tenant SET status = 'deleted' WHERE id = '{TenantB}'");
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = Loop(chains, store, custody);

        Assert.Equal(6, await loop.PassAsync(Cancellation));

        var records = await ShippedRecords.ReadAsync(store, custody);
        Assert.Equal(
            new[] { "deployment", TenantA.ToString("D"), TenantB.ToString("D") }.Order(StringComparer.Ordinal),
            records.Select(r => (string)r["chain"]!).Order(StringComparer.Ordinal));
        var deployment = records.Single(r => (string?)r["chain"] == "deployment");
        Assert.All(ShippedRecords.Events(deployment), e => Assert.Null((string?)e!["tenant_id"]));
        Assert.All(ShippedRecords.Events(records.Single(r => (string?)r["chain"] == TenantB.ToString("D"))),
            e => Assert.Equal(TenantB.ToString("D"), (string?)e!["tenant_id"]));
        Assert.Equal((1L, 1L), await PositionAsync(chains, "deployment"));
        Assert.Equal((1L, 2L), await PositionAsync(chains, TenantA.ToString("D")));
        Assert.Equal((1L, 3L), await PositionAsync(chains, TenantB.ToString("D")));
    }

    [Theory]
    [InlineData(OffServerStoreFailure.Rejected)]
    [InlineData(OffServerStoreFailure.Unavailable)]
    public async Task Store_failure_stops_the_pass_logs_once_and_the_next_pass_ships_the_same_range(OffServerStoreFailure failure)
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA, TenantB);
        await chains.SealedChainAsync(null, 1);
        await chains.SealedChainAsync(TenantA, 2);
        await chains.SealedChainAsync(TenantB, 2);
        var (store, custody) = (new MemoryStore { Fails = failure }, new SigningCustody());
        var logger = new RecordingLogger();
        await using var loop = Loop(chains, store, custody, logger);

        Assert.Equal(0, await loop.PassAsync(Cancellation));
        Assert.Equal(0, await loop.PassAsync(Cancellation));

        // Only the first chain was tried in each pass: the rest were skipped.
        Assert.Equal(2, custody.Signed.Count);
        Assert.Empty(store.Puts);
        Assert.Equal(0L, await chains.ScalarAsync<long>("SELECT count(*) FROM audit_shipment"));
        var line = Assert.Single(logger.Lines);
        Assert.Contains("deployment", line, StringComparison.Ordinal);
        Assert.Contains(failure.ToString(), line, StringComparison.Ordinal);
        Assert.Contains(nameof(OffServerStoreException), line, StringComparison.Ordinal);

        store.Fails = null;
        Assert.Equal(5, await loop.PassAsync(Cancellation));

        var records = await ShippedRecords.ReadAsync(store, custody);
        Assert.Equal(3, records.Count);
        Assert.All(records, r => Assert.Equal(1L, (long)r["first_seq"]!));
        Assert.Single(logger.Lines);

        // A pass ran clean, so a later failure is logged again.
        store.Fails = failure;
        await chains.SealedChainAsync(TenantA, 1);
        await loop.PassAsync(Cancellation);
        Assert.Equal(2, logger.Lines.Count);
    }

    [Fact]
    public async Task Custody_failure_writes_and_advances_nothing()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await chains.SealedChainAsync(TenantA, 2);
        var (store, custody) = (new MemoryStore(), new SigningCustody { Fails = KeyCustodyFailure.Unavailable });
        var logger = new RecordingLogger();
        await using var loop = Loop(chains, store, custody, logger);

        Assert.Equal(0, await loop.PassAsync(Cancellation));

        Assert.Empty(store.Puts);
        Assert.Equal(0L, await chains.ScalarAsync<long>("SELECT count(*) FROM audit_shipment"));
        var line = Assert.Single(logger.Lines);
        Assert.Contains(TenantA.ToString("D"), line, StringComparison.Ordinal);
        Assert.Contains(nameof(KeyCustodyFailure.Unavailable), line, StringComparison.Ordinal);
        Assert.Contains(nameof(KeyCustodyException), line, StringComparison.Ordinal);

        custody.Fails = null;
        Assert.Equal(2, await loop.PassAsync(Cancellation));
        Assert.Equal((1L, 2L), await PositionAsync(chains, TenantA.ToString("D")));
    }

    [Fact]
    public async Task Database_failure_on_one_chain_is_logged_with_the_chain_and_the_rest_ship()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA, TenantB);
        await chains.SealedChainAsync(TenantA, 1);
        await chains.SealedChainAsync(TenantB, 1);

        // Recording Tenant A's position fails, after its record was written.
        await chains.SuperuserAsync(
            $"""
            CREATE FUNCTION refuse_tenant_a() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              IF NEW.chain = '{TenantA:D}' THEN RAISE EXCEPTION 'refused'; END IF;
              RETURN NEW;
            END
            $$;
            CREATE TRIGGER refuse_tenant_a BEFORE INSERT ON audit_shipment FOR EACH ROW EXECUTE FUNCTION refuse_tenant_a();
            """);
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        var logger = new RecordingLogger();
        await using var loop = Loop(chains, store, custody, logger);

        Assert.Equal(1, await loop.PassAsync(Cancellation));

        var line = Assert.Single(logger.Lines);
        Assert.Contains(TenantA.ToString("D"), line, StringComparison.Ordinal);
        Assert.Contains("PostgresException", line, StringComparison.Ordinal);
        Assert.DoesNotContain("refused", line, StringComparison.Ordinal);
        Assert.Equal((1L, 1L), await PositionAsync(chains, TenantB.ToString("D")));
        Assert.Equal(0L, await chains.ScalarAsync<long>($"SELECT count(*) FROM audit_shipment WHERE chain = '{TenantA:D}'"));
    }

    [Fact]
    public async Task Chain_cut_by_retention_ships_its_checkpoint_with_a_recomputable_hash()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await chains.SealedChainAsync(TenantA, 5, 1, 2, 3);
        var third = (await ChainCheck.ReadAsync(chains.Superuser, TenantA))[2];
        Assert.Equal(3, await chains.ApplyRetentionAsync(TenantA));
        Assert.Equal(1, await chains.SealAsync(TenantA));
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = Loop(chains, store, custody);

        Assert.Equal(3, await loop.PassAsync(Cancellation));

        // ReadAsync recomputes every shipped hash, the checkpoint's included.
        var payload = Assert.Single(await ShippedRecords.ReadAsync(store, custody));
        Assert.Equal((4L, 6L), ((long)payload["first_seq"]!, (long)payload["last_seq"]!));
        var checkpoint = Assert.Single(
            ShippedRecords.Events(payload),
            e => (string?)e!["type_code"] == AuditEvents.RetentionCheckpoint.Code.Value)!.AsObject();
        Assert.Equal(
            (1L, 3L, Convert.ToHexStringLower(third.Hash)),
            ((long)checkpoint["checkpoint_epoch"]!, (long)checkpoint["checkpoint_seq"]!, (string)checkpoint["checkpoint_hash"]!));
        Assert.Equal(6L, (long)checkpoint["seq"]!);
        Assert.All(
            ShippedRecords.Events(payload).Where(e => (string?)e!["type_code"] != AuditEvents.RetentionCheckpoint.Code.Value),
            e => Assert.False(e!.AsObject().ContainsKey("checkpoint_seq")));
    }

    [Fact]
    public async Task Revocation_entry_lists_the_7_members_with_the_envelopes_IDs()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await AppendAsync(chains, TenantA, new AuditEvent(SessionsEvents.AccessRevoked.Code, Actor.Admin(AdminId), AuditTargetKind.User, UserId), detail: null);
        await chains.AppendAsync(TenantA, 1);
        Assert.Equal(2, await chains.SealAsync(TenantA));
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = Loop(chains, store, custody);

        await loop.PassAsync(Cancellation);

        var payload = Assert.Single(await ShippedRecords.ReadAsync(store, custody));
        var revoked = (await ChainCheck.ReadAsync(chains.Superuser, TenantA)).Single(r => r.Envelope.TypeCode == SessionsEvents.AccessRevoked.Code.Value);
        var entry = Assert.Single(ShippedRecords.Revocations(payload))!.AsObject();
        Assert.Equal(
            ["epoch", "event_id", "seq", "target_id", "target_kind", "tenant_id", "type_code"],
            entry.Select(m => m.Key).Order(StringComparer.Ordinal));
        Assert.Equal(revoked.Envelope.Id.ToString("D"), (string?)entry["event_id"]);
        Assert.Equal(TenantA.ToString("D"), (string?)entry["tenant_id"]);
        Assert.Equal(SessionsEvents.AccessRevoked.Code.Value, (string?)entry["type_code"]);
        Assert.Equal("user", (string?)entry["target_kind"]);
        Assert.Equal(UserId.ToString("D"), (string?)entry["target_id"]);
        Assert.Equal((revoked.Envelope.Epoch, revoked.Envelope.Seq), ((long)entry["epoch"]!, (long)entry["seq"]!));
    }

    [Fact]
    public async Task No_record_byte_holds_the_personal_data_in_the_events_detail()
    {
        var suffix = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6));
        var email = $"cnry-ship-{suffix}@example.test";
        var agent = $"cnry-agent-{suffix}";
        var address = IPAddress.Parse("198.51.100.173");
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        var detail = new AuditDetail(address, agent, email);
        await AppendAsync(chains, TenantA, new AuditEvent(SessionsEvents.AccessRevoked.Code, Actor.Admin(AdminId), AuditTargetKind.User, UserId), detail);
        await AppendAsync(chains, TenantA, new AuditEvent(new AuditTypeCode("tenancy.settings.updated"), Actor.Admin(AdminId), AuditTargetKind.Tenant, TenantA), detail);
        await AppendAsync(chains, null, new AuditEvent(new AuditTypeCode("tenancy.settings.updated"), Actor.Admin(AdminId), AuditTargetKind.Tenant, TenantA), detail);
        Assert.Equal(2, await chains.SealAsync(TenantA));
        Assert.Equal(1, await chains.SealAsync(null));
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = Loop(chains, store, custody);

        Assert.Equal(3, await loop.PassAsync(Cancellation));

        Assert.Equal(2, store.Puts.Count);
        Assert.Single(ShippedRecords.Revocations((await ShippedRecords.ReadAsync(store, custody)).Single(r => (string?)r["chain"] != "deployment")));
        foreach (var (_, content, _) in store.Puts)
        {
            var text = Encoding.UTF8.GetString(content);
            Assert.DoesNotContain(email, text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(agent, text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(address.ToString(), text, StringComparison.Ordinal);
            Assert.DoesNotContain(suffix, text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Two_loops_on_one_chain_ship_each_event_once()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await chains.SealedChainAsync(TenantA, 30);
        var (store, custody) = (new SlowStore(new MemoryStore(), TimeSpan.FromMilliseconds(300)), new SigningCustody());
        await using var first = Loop(chains, store, custody);
        await using var second = Loop(chains, store, custody);

        var shipped = await Task.WhenAll(first.PassAsync(Cancellation), second.PassAsync(Cancellation));

        Assert.Equal(30, shipped.Sum());
        var records = await ShippedRecords.ReadAsync(store.Inner, custody);
        var ids = records.SelectMany(ShippedRecords.EventIds).ToList();
        Assert.Equal(30, ids.Count);
        Assert.Equal(ids.Count, ids.Distinct(StringComparer.Ordinal).Count());
        Assert.Equal((1L, 30L), await PositionAsync(chains, TenantA.ToString("D")));
    }

    [Fact]
    public async Task Loop_on_a_connection_for_another_role_refuses_and_ships_nothing()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await chains.SealedChainAsync(TenantA, 1);
        var store = new MemoryStore();
        await using var loop = OperationsContract.CreateShipLoop(
            chains.Connection(TableRegistry.Worker), new OffServerRecordWriter(new SigningCustody(), store, TimeProvider.System), TimeSpan.FromMilliseconds(50), logger: null);

        var pass = await Assert.ThrowsAnyAsync<InvalidOperationException>(() => loop.PassAsync(Cancellation));
        var run = await Assert.ThrowsAnyAsync<InvalidOperationException>(() => loop.RunAsync(Cancellation));

        Assert.Equal("WrongJobRoleException", pass.GetType().Name);
        Assert.Equal("WrongJobRoleException", run.GetType().Name);
        Assert.Empty(store.Puts);
    }

    [Fact]
    public async Task Sealed_event_reaches_the_Object_Lock_bucket_within_60_seconds_and_the_server_cant_remove_it()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        var custody = new SigningCustody();
        using var store = bucket.Store();
        var logger = new RecordingLogger();
        await using var seal = OperationsContract.CreateSealLoop(chains.Connection(TableRegistry.Sealer), TimeSpan.FromSeconds(1), logger);
        await using var ship = OperationsContract.CreateShipLoop(
            chains.Connection(TableRegistry.Sealer), new OffServerRecordWriter(custody, store, TimeProvider.System), TimeSpan.FromSeconds(5), logger);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);
        var sealing = Task.Run(() => seal.RunAsync(stop.Token), Cancellation);
        var shipping = Task.Run(() => ship.RunAsync(stop.Token), Cancellation);

        await WaitForLineAsync(logger, "Audit ship loop started.");
        await AppendAsync(chains, TenantA, new AuditEvent(new AuditTypeCode("tenancy.settings.updated"), Actor.Admin(AdminId), AuditTargetKind.Tenant, TenantA), detail: null);
        var eventId = await chains.ScalarAsync<Guid>($"SELECT id FROM audit_event WHERE tenant_id = '{TenantA}'");
        var appended = DateTimeOffset.UtcNow;

        ObjectVersion? found = null;
        string? content = null;
        while (found is null && DateTimeOffset.UtcNow - appended < TimeSpan.FromSeconds(60))
        {
            await Task.Delay(TimeSpan.FromMilliseconds(500), Cancellation);
            foreach (var version in await bucket.VersionsAsync("records/audit_segment/"))
            {
                var text = await bucket.ReadAsync(version);
                if (text.Contains(eventId.ToString("D"), StringComparison.Ordinal))
                {
                    (found, content) = (version, text);
                    break;
                }
            }
        }

        await stop.CancelAsync();
        await Task.WhenAll(sealing, shipping).WaitAsync(TimeSpan.FromSeconds(30), Cancellation);

        Assert.True(found is not null, $"No audit_segment record held the event within 60 seconds. Log: {string.Join(" | ", logger.Lines)}");
        Assert.True(await OffServerRecords.VerifyAsync(custody, Encoding.UTF8.GetBytes(content!), Cancellation));
        var payload = ShippedRecords.Payload(Encoding.UTF8.GetBytes(content!));
        Assert.Equal(TenantA.ToString("D"), (string?)payload["chain"]);
        ShippedRecords.AssertHashes(payload);

        var locked = await bucket.LockAsync(found);
        Assert.Equal(S3ObjectLockStore.ComplianceMode, locked.Mode);
        Assert.True(locked.RetainUntil >= DateTimeOffset.UtcNow.AddDays(RetentionPeriods.LogDays - 1), $"Retained until {locked.RetainUntil:O}.");

        var path = $"/{ObjectLockFixture.Bucket}/{SigV4.UriEncode(found.Key, path: true)}";
        var attempts = new (string Name, HttpMethod Method, string PathAndQuery, byte[]? Body)[]
        {
            ("delete", HttpMethod.Delete, path, null),
            ("delete version", HttpMethod.Delete, ObjectLockFixture.VersionPath(found), null),
            ("shorter retention", HttpMethod.Put, ObjectLockFixture.VersionPath(found) + "&retention", ShorterRetention()),
        };

        foreach (var (name, method, pathAndQuery, body) in attempts)
        {
            var (status, _, response) = await bucket.SendAsync(method, pathAndQuery, asRoot: false, body);
            response.Dispose();
            Assert.True((int)status >= 400, $"The server credential's {name} was answered {(int)status}.");
        }

        Assert.Equal([found], await bucket.VersionsAsync(found.Key));
        var after = await bucket.LockAsync(found);
        Assert.Equal(S3ObjectLockStore.ComplianceMode, after.Mode);
        Assert.True(after.RetainUntil >= DateTimeOffset.UtcNow.AddDays(RetentionPeriods.LogDays - 1));
        Assert.Equal(content, await bucket.ReadAsync(found));
    }

    private static IAuditShipLoop Loop(AuditChains chains, IOffServerStore store, IKeyCustody custody, RecordingLogger? logger = null) =>
        OperationsContract.CreateShipLoop(
            chains.Connection(TableRegistry.Sealer),
            new OffServerRecordWriter(custody, store, TimeProvider.System),
            TimeSpan.FromMilliseconds(50),
            logger);

    private static async Task<(long Epoch, long Seq)> PositionAsync(AuditChains chains, string chain) =>
        (await chains.ScalarAsync<long>($"SELECT epoch FROM audit_shipment WHERE chain = '{chain}'"),
         await chains.ScalarAsync<long>($"SELECT seq FROM audit_shipment WHERE chain = '{chain}'"));

    /// <summary>Appends one event through the real writer path, as <c>gk_admin</c>.</summary>
    private static Task AppendAsync(AuditChains chains, Guid? tenantId, AuditEvent auditEvent, AuditDetail? detail) =>
        chains.InScopeAsync(TableRegistry.Admin, tenantId, async context =>
        {
            await AuditContract.CreateAppender().AppendAsync(context, auditEvent, detail, Cancellation);
            return 0;
        });

    /// <summary>Appends <paramref name="count"/> events in one transaction, as <c>gk_admin</c>.</summary>
    private static Task AppendManyAsync(AuditChains chains, Guid tenantId, int count) =>
        chains.InScopeAsync(TableRegistry.Admin, tenantId, async context =>
        {
            var appender = AuditContract.CreateAppender();
            for (var i = 0; i < count; i++)
            {
                await appender.AppendAsync(
                    context,
                    new AuditEvent(new AuditTypeCode("tenancy.settings.updated"), Actor.Admin(AdminId), AuditTargetKind.Tenant, tenantId),
                    null,
                    Cancellation);
            }

            return 0;
        });

    /// <summary>
    /// Moves the sealed row at <paramref name="seq"/> into epoch 2 with its hash recomputed, as a
    /// restore would start one (Epic 12). Only a superuser with the triggers off can.
    /// </summary>
    private static async Task MoveToEpochTwoAsync(AuditChains chains, Guid tenantId, long seq)
    {
        var row = (await ChainCheck.ReadAsync(chains.Superuser, tenantId)).Single(r => r.Envelope.Seq == seq);
        var hash = AuditContract.ChainHashOf(row.PreviousHash, row.Envelope with { Epoch = 2 });

        await chains.SuperuserAsync(
            $"""
            SET session_replication_role = replica;
            UPDATE audit_event SET epoch = 2, hash = '\x{Convert.ToHexStringLower(hash)}'
            WHERE tenant_id = '{tenantId}' AND seq = {seq};
            """);
    }

    private static byte[] ShorterRetention() => Encoding.UTF8.GetBytes(
        "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>COMPLIANCE</Mode>"
        + $"<RetainUntilDate>{DateTimeOffset.UtcNow.AddDays(1).UtcDateTime:yyyy-MM-dd'T'HH:mm:ss'Z'}</RetainUntilDate></Retention>");

    private static async Task WaitForLineAsync(RecordingLogger logger, string text)
    {
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(30);
        while (!logger.Lines.ToList().Any(l => l.Contains(text, StringComparison.Ordinal)))
        {
            Assert.True(DateTimeOffset.UtcNow < deadline, $"No log line \"{text}\".");
            await Task.Delay(TimeSpan.FromMilliseconds(50), Cancellation);
        }
    }

    /// <summary>Holds each write for a while before passing it on, so two loops overlap.</summary>
    private sealed class SlowStore(MemoryStore inner, TimeSpan delay) : IOffServerStore
    {
        public MemoryStore Inner => inner;

        public async Task PutAsync(string key, ReadOnlyMemory<byte> content, string contentType, CancellationToken cancellationToken)
        {
            await Task.Delay(delay, cancellationToken);
            await inner.PutAsync(key, content, contentType, cancellationToken);
        }

        public async Task PutAsync(string key, Stream content, OffServerDigest digest, string contentType, CancellationToken cancellationToken)
        {
            await Task.Delay(delay, cancellationToken);
            await inner.PutAsync(key, content, digest, contentType, cancellationToken);
        }
    }
}

/// <summary>Reads shipped <c>audit_segment</c> records back and checks them from their bytes alone.</summary>
internal static class ShippedRecords
{
    /// <summary>Every record written to <paramref name="store"/>, in order, each checked: signed, of its kind, its hashes recomputed.</summary>
    public static async Task<List<JsonObject>> ReadAsync(MemoryStore store, IKeyCustody custody)
    {
        var payloads = new List<JsonObject>();
        foreach (var (key, content, _) in store.Puts)
        {
            Assert.True(await OffServerRecords.VerifyAsync(custody, content, CancellationToken.None), $"{key} doesn't verify.");
            var payload = Payload(content);
            AssertHashes(payload);
            payloads.Add(payload);
        }

        return payloads;
    }

    public static JsonObject Payload(byte[] content)
    {
        var record = JsonNode.Parse(content)!.AsObject();
        Assert.Equal("audit_segment", (string?)record["kind"]);
        return record["payload"]!.AsObject();
    }

    public static JsonArray Events(JsonObject payload) => payload["events"]!.AsArray();

    public static JsonArray Revocations(JsonObject payload) => payload["revocations"]!.AsArray();

    public static IEnumerable<string> EventIds(JsonObject payload) => Events(payload).Select(e => (string)e!["id"]!);

    public static void AssertHead(JsonObject payload, long epoch, long seq, byte[] hash)
    {
        var head = payload["head"]!.AsObject();
        Assert.Equal((epoch, seq, Convert.ToHexStringLower(hash)), ((long)head["epoch"]!, (long)head["seq"]!, (string)head["hash"]!));
    }

    /// <summary>
    /// Recomputes every event's hash in C# from the record alone: the event without <c>prev_hash</c> and
    /// <c>hash</c> is the canonical envelope. Each event links to the one before, every event is in the
    /// record's epoch and range, and the head is the last event.
    /// </summary>
    public static void AssertHashes(JsonObject payload)
    {
        var events = Events(payload);
        Assert.NotEmpty(events);
        Assert.InRange(events.Count, 1, IAuditShipLoop.MaxEventsPerRecord);
        var epoch = (long)payload["epoch"]!;
        string? previous = null;

        for (var i = 0; i < events.Count; i++)
        {
            var shipped = events[i]!.AsObject();
            var envelope = shipped.DeepClone().AsObject();
            var prevHash = (string?)envelope["prev_hash"];
            var hash = (string)envelope["hash"]!;
            envelope.Remove("prev_hash");
            envelope.Remove("hash");

            byte[] body = [.. (prevHash is null ? Array.Empty<byte>() : Convert.FromHexString(prevHash)), .. CanonicalJson.Utf8(envelope)];
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(body)), hash);
            Assert.Equal(epoch, (long)shipped["epoch"]!);
            Assert.Equal((long)payload["first_seq"]! + i, (long)shipped["seq"]!);

            if (i > 0)
            {
                Assert.Equal(previous, prevHash);
            }

            previous = hash;
        }

        Assert.Equal((long)payload["last_seq"]!, (long)events[^1]!["seq"]!);
        var head = payload["head"]!.AsObject();
        Assert.Equal(((long)events[^1]!["epoch"]!, (long)events[^1]!["seq"]!, previous), ((long)head["epoch"]!, (long)head["seq"]!, (string?)head["hash"]));
    }

    /// <summary>Each record's first event links to the record before's head.</summary>
    public static void AssertLinkedAcross(IReadOnlyList<JsonObject> records)
    {
        for (var i = 1; i < records.Count; i++)
        {
            Assert.Equal((string?)records[i - 1]["head"]!["hash"], (string?)Events(records[i])[0]!["prev_hash"]);
            Assert.Equal((long)records[i - 1]["last_seq"]! + 1, (long)records[i]["first_seq"]!);
        }
    }
}
