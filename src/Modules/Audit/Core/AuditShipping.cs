using System.Text.Json.Nodes;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Audit.Contracts;

namespace Gatekeep.Modules.Audit.Core;

/// <summary>
/// Reads a chain's sealed rows past its shipped position and moves the position (AD-17). It reads
/// the envelope, <c>prev_hash</c> and <c>hash</c> only, never a detail table. The ship lock is its
/// own, so shipping never holds up sealing or retention; retention can still delete rows past the
/// position before they ship, which the threat model records.
/// </summary>
internal sealed class AuditShipping : IAuditShipping
{
    /// <summary>The first key of every ship lock, apart from the chain lock's, so the two never collide.</summary>
    private const int ShipLockNamespace = 0x53484950;

    private const string TakeShipLock = "SELECT pg_advisory_xact_lock(@namespace, hashtext(@chain))";

    private const string Columns =
        """
        id, occurred_at, type_code, actor_kind, actor_id, target_kind, target_id, epoch, seq, prev_hash, hash,
          checkpoint_epoch, checkpoint_seq, checkpoint_hash
        """;

    private static readonly string TenantRows =
        $"SELECT {Columns} FROM audit_event WHERE tenant_id = @tenant_id AND seq IS NOT NULL AND seq > @after ORDER BY seq LIMIT @max";

    private static readonly string DeploymentRows =
        $"SELECT {Columns} FROM deployment_audit_event WHERE seq IS NOT NULL AND seq > @after ORDER BY seq LIMIT @max";

    private const string ReadPosition = "SELECT seq FROM audit_shipment WHERE chain = @chain";

    private const string WritePosition =
        """
        INSERT INTO audit_shipment (chain, epoch, seq, shipped_at) VALUES (@chain, @epoch, @seq, now())
        ON CONFLICT (chain) DO UPDATE SET epoch = EXCLUDED.epoch, seq = EXCLUDED.seq, shipped_at = EXCLUDED.shipped_at
        WHERE audit_shipment.seq < EXCLUDED.seq
        """;

    public async Task<ShipBatch> ReadUnshippedAsync(CommandContext context, int maxEvents, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxEvents, 1);

        var tenantId = context.TenantId;
        var chain = ChainName(context);

        await using (var command = context.CreateCommand())
        {
            command.CommandText = TakeShipLock;
            ChainLock.Add(command, "namespace", ShipLockNamespace);
            ChainLock.Add(command, "chain", chain);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        long after;
        await using (var command = context.CreateCommand())
        {
            command.CommandText = ReadPosition;
            ChainLock.Add(command, "chain", chain);
            after = await command.ExecuteScalarAsync(cancellationToken) is long seq ? seq : 0;
        }

        var rows = new List<ShippedRow>();
        await using (var command = context.CreateCommand())
        {
            command.CommandText = tenantId is null ? DeploymentRows : TenantRows;
            if (tenantId is not null)
            {
                ChainLock.Add(command, "tenant_id", tenantId);
            }

            ChainLock.Add(command, "after", after);
            ChainLock.Add(command, "max", maxEvents);

            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                var row = new ShippedRow(
                    new ChainEnvelope(
                        tenantId,
                        reader.GetGuid(0),
                        reader.GetFieldValue<DateTimeOffset>(1),
                        reader.GetString(2),
                        reader.GetString(3),
                        reader.IsDBNull(4) ? null : reader.GetGuid(4),
                        reader.IsDBNull(5) ? null : reader.GetString(5),
                        reader.IsDBNull(6) ? null : reader.GetGuid(6),
                        reader.GetInt64(7),
                        reader.GetInt64(8),
                        reader.IsDBNull(11) ? null : reader.GetInt64(11),
                        reader.IsDBNull(12) ? null : reader.GetInt64(12),
                        reader.IsDBNull(13) ? null : reader.GetFieldValue<byte[]>(13)),
                    reader.IsDBNull(9) ? null : reader.GetFieldValue<byte[]>(9),
                    reader.GetFieldValue<byte[]>(10));

                // One record covers one epoch: the rest of the rows ship in the next batch.
                if (rows.Count > 0 && row.Envelope.Epoch != rows[0].Envelope.Epoch)
                {
                    break;
                }

                rows.Add(row);
            }
        }

        return new ShipBatch(chain, rows);
    }

    public async Task MarkShippedAsync(CommandContext context, long epoch, long seq, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfLessThan(epoch, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(seq, 1);

        await using var command = context.CreateCommand();
        command.CommandText = WritePosition;
        ChainLock.Add(command, "chain", ChainName(context));
        ChainLock.Add(command, "epoch", epoch);
        ChainLock.Add(command, "seq", seq);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    /// <summary>
    /// One shipped event: exactly the canonical envelope's members, checkpoint members included when
    /// set, plus <c>prev_hash</c> and <c>hash</c> as lower-case hex. Parsed from the canonical
    /// envelope itself, so its members can't drift from what the hash covers.
    /// </summary>
    public static JsonObject ShippedEvent(ShippedRow row)
    {
        ArgumentNullException.ThrowIfNull(row);

        var shipped = JsonNode.Parse(ChainHash.CanonicalEnvelope(row.Envelope))!.AsObject();
        shipped["prev_hash"] = row.PreviousHash is null ? null : Convert.ToHexStringLower(row.PreviousHash);
        shipped["hash"] = Convert.ToHexStringLower(row.Hash);
        return shipped;
    }

    private static string ChainName(CommandContext context) =>
        context.TenantId?.ToString("D") ?? ChainLock.DeploymentChain;
}
