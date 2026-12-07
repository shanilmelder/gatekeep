using System.Text.Json;
using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Records;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Modules.Sessions.Contracts;
using Gatekeep.Tests.Architecture;
using Gatekeep.Tests.Isolation.Audit;
using Xunit;

namespace Gatekeep.Tests.Isolation.OffServer;

/// <summary>
/// Story 7.2 (AD-17): the code-owned table of replayable revocations holds only published audit
/// definitions, each once, and exactly the pinned set. A shipped entry carries the 7 members of internal
/// references only: no personal data, detail value or free text.
/// </summary>
public sealed class ReplayableRevocationTests(PostgresFixture postgres)
{
    private const string Project = "tests/Isolation";

    private static readonly Guid TenantA = AuditChains.TenantA;
    private static readonly Guid AdminId = Guid.Parse("01900000-0000-7000-8000-0000000072c1");
    private static readonly Guid UserId = Guid.Parse("01900000-0000-7000-8000-0000000072c2");

    /// <summary>The pinned set: a change here is a change to what a restore re-applies.</summary>
    private static readonly string[] Pinned =
    [
        "admin.credential.removed",
        "admin.enrolment.used",
        "admin.recovery_code.used",
        "admin.session.revoked",
        "directory.client_secret.revoked",
        "directory.client_secret.rotated",
        "identity.password.reset",
        "identity.user.blocked",
        "identity.user.deleted",
        "identity.user.erased",
        "identity.user.password_set",
        "keys.signing_key.revoked",
        "sessions.access.revoked",
    ];

    private static readonly string[] Members = ["epoch", "event_id", "seq", "target_id", "target_kind", "tenant_id", "type_code"];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public void Every_entry_is_a_published_definition()
    {
        var catalogue = AuditCatalogue.Load(BuildOutput.RepositoryRoot(), Project).ToDictionary(e => e.Code, StringComparer.Ordinal);

        Assert.All(ReplayableRevocations.All, entry =>
        {
            Assert.True(catalogue.TryGetValue(entry.Definition.Code.Value, out var published), $"{entry.Definition.Code} isn't catalogued.");
            Assert.Equal(published.Summary, entry.Definition.Summary);
        });
    }

    [Fact]
    public void No_entry_is_listed_twice_and_the_set_is_the_pinned_list()
    {
        var codes = ReplayableRevocations.All.Select(e => e.Definition.Code.Value).ToList();

        Assert.Equal(codes.Count, codes.Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(Pinned.Order(StringComparer.Ordinal), codes.Order(StringComparer.Ordinal));
        Assert.All(Pinned, code => Assert.True(ReplayableRevocations.Contains(new AuditTypeCode(code))));
        Assert.False(ReplayableRevocations.Contains(new AuditTypeCode("tenancy.settings.updated")));
    }

    [Fact]
    public void Every_entry_says_what_a_replay_re_applies_in_one_line()
    {
        Assert.All(ReplayableRevocations.All, entry =>
        {
            Assert.False(string.IsNullOrWhiteSpace(entry.Replay));
            Assert.DoesNotContain('\n', entry.Replay);
        });
    }

    [Fact]
    public async Task Shipped_revocation_entry_holds_exactly_the_7_members_of_internal_references()
    {
        var chains = await AuditChains.CreateAsync(postgres, TenantA);
        await AppendAsync(chains, TenantA, new AuditEvent(SessionsEvents.AccessRevoked.Code, Actor.Admin(AdminId), AuditTargetKind.User, UserId));
        await AppendAsync(chains, null, new AuditEvent(AdminsEvents.SessionRevoked.Code, Actor.Admin(AdminId), AuditTargetKind.Admin, AdminId));
        Assert.Equal(1, await chains.SealAsync(TenantA));
        Assert.Equal(1, await chains.SealAsync(null));
        var (store, custody) = (new MemoryStore(), new SigningCustody());
        await using var loop = OperationsContract.CreateShipLoop(
            chains.Connection(TableRegistry.Sealer), new OffServerRecordWriter(custody, store, TimeProvider.System), TimeSpan.FromMilliseconds(50), logger: null);

        Assert.Equal(2, await loop.PassAsync(Cancellation));

        var entries = (await ShippedRecords.ReadAsync(store, custody)).SelectMany(r => ShippedRecords.Revocations(r)).Select(e => e!.AsObject()).ToList();
        Assert.Equal(2, entries.Count);
        Assert.All(entries, entry =>
        {
            Assert.Equal(Members, entry.Select(m => m.Key).Order(StringComparer.Ordinal));
            Assert.True(Guid.TryParseExact((string?)entry["event_id"], "D", out _));
            Assert.True(entry["tenant_id"] is null || Guid.TryParseExact((string?)entry["tenant_id"], "D", out _));
            Assert.True(ReplayableRevocations.Contains(new AuditTypeCode((string)entry["type_code"]!)));
            Assert.True(entry["target_kind"] is null || Enum.GetNames<AuditTargetKind>().Any(k => string.Equals(k, (string?)entry["target_kind"], StringComparison.OrdinalIgnoreCase)));
            Assert.True(entry["target_id"] is null || Guid.TryParseExact((string?)entry["target_id"], "D", out _));
            Assert.Equal(JsonValueKind.Number, entry["epoch"]!.GetValueKind());
            Assert.Equal(JsonValueKind.Number, entry["seq"]!.GetValueKind());
        });
        Assert.Contains(entries, e => e["tenant_id"] is null && (string?)e["target_id"] == AdminId.ToString("D"));
        Assert.Contains(entries, e => (string?)e["tenant_id"] == TenantA.ToString("D") && (string?)e["target_id"] == UserId.ToString("D"));
    }

    private static Task AppendAsync(AuditChains chains, Guid? tenantId, AuditEvent auditEvent) =>
        chains.InScopeAsync(TableRegistry.Admin, tenantId, async context =>
        {
            await AuditContract.CreateAppender().AppendAsync(context, auditEvent, null, Cancellation);
            return 0;
        });
}
