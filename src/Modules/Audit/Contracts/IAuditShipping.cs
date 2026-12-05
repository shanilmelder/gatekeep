using Gatekeep.Kernel.Persistence;

namespace Gatekeep.Modules.Audit.Contracts;

/// <summary>
/// One sealed event as it ships (AD-17): its envelope, its <c>prev_hash</c> (null at genesis) and
/// its <c>hash</c>, so anyone holding it can recompute the hash.
/// </summary>
public sealed record ShippedRow(ChainEnvelope Envelope, byte[]? PreviousHash, byte[] Hash);

/// <summary>
/// The sealed events of one chain past its shipped position, in <c>seq</c> order, all in one epoch.
/// <paramref name="Chain"/> is <c>deployment</c> or the Tenant ID in its lower-case <c>D</c> form.
/// <paramref name="Events"/> is empty when the chain has nothing new.
/// </summary>
public sealed record ShipBatch(string Chain, IReadOnlyList<ShippedRow> Events)
{
    /// <summary>The last event, which is the head a record names, or null when the batch is empty.</summary>
    public ShippedRow? Head => Events.Count == 0 ? null : Events[^1];
}

/// <summary>
/// What the off-server ship loop reads and records for one chain (AD-17, FR-40): the context's
/// Tenant chain, or the Deployment chain when the context has no Tenant. It runs as
/// <c>gk_sealer</c>, the only role holding anything on <c>audit_shipment</c>, in the caller's
/// transaction, so the position moves with the work the caller did there.
/// </summary>
public interface IAuditShipping
{
    /// <summary>
    /// Takes the chain's ship lock, a transaction-level advisory lock apart from the seal lock, so
    /// two ship loops never ship one chain at once and the seal loop never waits on shipping. Then it
    /// reads the chain's shipped position and returns up to <paramref name="maxEvents"/> sealed
    /// events past it, cut where the epoch changes. Unsealed rows and detail rows are never read.
    /// The caller's transaction must be READ COMMITTED, so a loop that waited on the lock reads the
    /// position the other one left.
    /// </summary>
    Task<ShipBatch> ReadUnshippedAsync(CommandContext context, int maxEvents, CancellationToken cancellationToken);

    /// <summary>
    /// Records that the chain is shipped up to <paramref name="epoch"/> and <paramref name="seq"/>,
    /// called only once the bucket has accepted the record. A position never moves backwards: one
    /// at or below the recorded <c>seq</c> changes nothing.
    /// </summary>
    [StateChanging]
    Task MarkShippedAsync(CommandContext context, long epoch, long seq, CancellationToken cancellationToken);
}
