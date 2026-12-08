using System.Text.Json.Nodes;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Records;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Gatekeep.Modules.Operations.Core;

/// <summary>
/// Copies every chain's sealed events off the server (AD-17, FR-40). The Deployment chain ships in a
/// Deployment scope and each Tenant chain in that Tenant's own scope, so row-level security limits each
/// batch to its one chain. Each batch reads, writes one signed <c>audit_segment</c> record and moves the
/// position in one transaction: the position moves only after the bucket answered 2xx, and a failure
/// after that ships the same range again next pass, under a new record ID.
/// </summary>
internal sealed class AuditShipLoop : IAuditShipLoop
{
    private const string ListTenants = "SELECT id FROM tenant ORDER BY id";

    private readonly IAuditShipping _shipping = AuditContract.CreateShipping();
    private readonly OffServerRecordWriter _writer;
    private readonly TimeSpan _interval;
    private readonly ILogger? _logger;
    private readonly NpgsqlDataSource _sealerSource;
    private readonly RestorePending? _restorePending;
    private bool _roleChecked;

    /// <summary>Whether a store or custody failure has been logged since the last pass that wasn't stopped by one.</summary>
    private bool _stopReported;

    public AuditShipLoop(string sealerDatabase, OffServerRecordWriter writer, TimeSpan interval, ILogger? logger, RestorePending? restorePending = null)
    {
        if (string.IsNullOrWhiteSpace(sealerDatabase))
        {
            throw new ArgumentException("The Sealer database has no connection string.", nameof(sealerDatabase));
        }

        ArgumentNullException.ThrowIfNull(writer);

        if (interval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(interval));
        }

        _writer = writer;
        _interval = interval;
        _logger = logger;
        _restorePending = restorePending;
        _sealerSource = NpgsqlDataSource.Create(sealerDatabase);
    }

    public async Task<int> PassAsync(CancellationToken cancellationToken)
    {
        await EnsureRoleAsync(cancellationToken);

        var (shipped, stopped) = await ShipChainAsync(tenantId: null, cancellationToken);
        if (!stopped)
        {
            foreach (var tenantId in await ListTenantsAsync(cancellationToken))
            {
                var (count, stop) = await ShipChainAsync(tenantId, cancellationToken);
                shipped += count;
                if (stop)
                {
                    stopped = true;
                    break;
                }
            }
        }

        if (!stopped)
        {
            _stopReported = false;
        }

        return shipped;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        var announced = false;

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                if (!announced)
                {
                    // Said once the role is confirmed, so a reader knows shipping has begun.
                    await EnsureRoleAsync(cancellationToken);
                    _logger?.LogInformation("Audit ship loop started.");
                    announced = true;
                }

                // Story 12.2: no pass while a restore is pending.
                if (_restorePending is null || !await _restorePending(cancellationToken))
                {
                    await PassAsync(cancellationToken);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (WrongJobRoleException)
            {
                // Misconfiguration never heals: stop, so the host stops too.
                throw;
            }
            catch (Exception e)
            {
                _logger?.LogError("Audit ship pass failed on {ErrorType}.", e.GetType().Name);
            }

            try
            {
                await Task.Delay(_interval, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    public ValueTask DisposeAsync() => _sealerSource.DisposeAsync();

    /// <summary>
    /// Ships up to <see cref="IAuditShipLoop.MaxRecordsPerChain"/> batches of one chain, one transaction each.
    /// </summary>
    /// <returns>The events shipped, and whether a store or custody failure stopped the pass.</returns>
    private async Task<(int Shipped, bool Stopped)> ShipChainAsync(Guid? tenantId, CancellationToken cancellationToken)
    {
        var chain = tenantId?.ToString("D") ?? "deployment";
        var shipped = 0;

        try
        {
            for (var record = 0; record < IAuditShipLoop.MaxRecordsPerChain; record++)
            {
                await using CommandScope scope = tenantId is { } id
                    ? await TenantScope.BeginAsync(_sealerSource, id, cancellationToken)
                    : await DeploymentScope.BeginAsync(_sealerSource, cancellationToken);
                var context = scope.CreateCommandContext();

                var batch = await _shipping.ReadUnshippedAsync(context, IAuditShipLoop.MaxEventsPerRecord, cancellationToken);
                if (batch.Head is not { } head)
                {
                    await scope.CommitAsync(cancellationToken);
                    break;
                }

                await _writer.WriteAsync(IAuditShipLoop.RecordKind, Payload(batch, head), cancellationToken);

                // The bucket has the record: a shutdown now mustn't discard the position, or the range ships twice.
                await _shipping.MarkShippedAsync(context, head.Envelope.Epoch, head.Envelope.Seq, CancellationToken.None);
                await scope.CommitAsync(CancellationToken.None);
                shipped += batch.Events.Count;
            }
        }
        catch (OffServerStoreException e)
        {
            ReportStop(chain, e.Failure.ToString(), e);
            return (shipped, true);
        }
        catch (KeyCustodyException e)
        {
            ReportStop(chain, e.Failure.ToString(), e);
            return (shipped, true);
        }
        catch (Exception e) when (!(e is OperationCanceledException && cancellationToken.IsCancellationRequested))
        {
            // The chain and the error type only: a message can quote a value.
            _logger?.LogError("Audit ship of chain {Chain} failed on {ErrorType}.", chain, e.GetType().Name);
        }

        return (shipped, false);
    }

    /// <summary>Logs a store or custody failure once, until a pass runs without one.</summary>
    private void ReportStop(string chain, string failureKind, Exception failure)
    {
        if (_stopReported)
        {
            return;
        }

        _stopReported = true;
        _logger?.LogError(
            "Audit ship stopped at chain {Chain} on {FailureKind} with {ErrorType}; the pass resumes next time.",
            chain,
            failureKind,
            failure.GetType().Name);
    }

    /// <summary>
    /// The <c>audit_segment</c> payload: the chain, its epoch, the range, the head, every event and an
    /// entry for each replayable revocation, holding only what its envelope holds.
    /// </summary>
    private static JsonObject Payload(ShipBatch batch, ShippedRow head)
    {
        var events = new JsonArray();
        var revocations = new JsonArray();

        foreach (var row in batch.Events)
        {
            events.Add(AuditContract.ShippedEvent(row));

            var envelope = row.Envelope;
            if (ReplayableRevocations.Contains(new AuditTypeCode(envelope.TypeCode)))
            {
                revocations.Add(new JsonObject
                {
                    ["event_id"] = envelope.Id.ToString("D"),
                    ["tenant_id"] = envelope.TenantId?.ToString("D"),
                    ["type_code"] = envelope.TypeCode,
                    ["target_kind"] = envelope.TargetKind,
                    ["target_id"] = envelope.TargetId?.ToString("D"),
                    ["epoch"] = envelope.Epoch,
                    ["seq"] = envelope.Seq,
                });
            }
        }

        return new JsonObject
        {
            ["chain"] = batch.Chain,
            ["epoch"] = head.Envelope.Epoch,
            ["first_seq"] = batch.Events[0].Envelope.Seq,
            ["last_seq"] = head.Envelope.Seq,
            ["head"] = new JsonObject
            {
                ["epoch"] = head.Envelope.Epoch,
                ["seq"] = head.Envelope.Seq,
                ["hash"] = Convert.ToHexStringLower(head.Hash),
            },
            ["events"] = events,
            ["revocations"] = revocations,
        };
    }

    /// <summary>A wrong role would be refused by the grants anyway, but it would fail every pass quietly instead of stopping the host.</summary>
    private async Task EnsureRoleAsync(CancellationToken cancellationToken)
    {
        if (!_roleChecked)
        {
            await RoleCheck.EnsureAsync(_sealerSource, JobRole.Sealer, cancellationToken);
            _roleChecked = true;
        }
    }

    private async Task<List<Guid>> ListTenantsAsync(CancellationToken cancellationToken)
    {
        await using var scope = await DeploymentScope.BeginAsync(_sealerSource, cancellationToken);
        await using var command = scope.CreateCommandContext().CreateCommand();
        command.CommandText = ListTenants;

        var tenants = new List<Guid>();
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                tenants.Add(reader.GetGuid(0));
            }
        }

        await scope.CommitAsync(cancellationToken);
        return tenants;
    }
}
