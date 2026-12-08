namespace Gatekeep.Modules.Operations.Contracts;

/// <summary>
/// Whether the database says a restore is pending (Story 12.2), read as the role the loop that asks
/// already connects as. While it is, the job runner, the job schedule and the audit seal and ship loops
/// skip their passes and wait for the next. It never throws but for <paramref name="cancellationToken"/>:
/// a gate that can't read the database answers as it last did, or pending.
/// </summary>
public delegate ValueTask<bool> RestorePending(CancellationToken cancellationToken);
