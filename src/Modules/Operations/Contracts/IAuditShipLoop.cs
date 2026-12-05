namespace Gatekeep.Modules.Operations.Contracts;

/// <summary>
/// Copies every chain's sealed events off the server as <c>gk_sealer</c> (AD-17, FR-40): the
/// Deployment chain, then each Tenant's, deleted ones included. Each batch is one signed
/// <c>audit_segment</c> record and one transaction, and the chain's position moves only once the
/// bucket has accepted the record. A store or key custody failure ends the pass, logged once until
/// a pass succeeds; a database failure on one chain is logged with the chain and the rest go on.
/// </summary>
public interface IAuditShipLoop : IAsyncDisposable
{
    /// <summary>The most events one record holds.</summary>
    const int MaxEventsPerRecord = 500;

    /// <summary>The most records one pass writes for one chain, so a backlog drains over several passes.</summary>
    const int MaxRecordsPerChain = 20;

    /// <summary>The record kind every shipped segment is written as.</summary>
    const string RecordKind = "audit_segment";

    /// <summary>One pass over every chain.</summary>
    /// <returns>How many events were shipped, across all chains.</returns>
    Task<int> PassAsync(CancellationToken cancellationToken);

    /// <summary>Runs a pass every interval until cancelled.</summary>
    Task RunAsync(CancellationToken cancellationToken);
}
