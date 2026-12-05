using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 7.2 (FR-40, AD-17): sealed audit chains are copied off the server. Audit's
/// <c>audit_shipment</c> is a <c>control</c> table, with no row-level security, holding one row per
/// chain: the <c>(epoch, seq)</c> of the last sealed event the ship loop wrote to the bucket. The
/// chain is <c>deployment</c> or a Tenant ID in its lower-case <c>D</c> form. It is operational
/// bookkeeping keyed by chain name, not Tenant data, so it holds no <c>tenant_id</c> and no Tenant
/// purge touches it. Only <c>gk_sealer</c>, which runs the ship loop, holds anything on it: it reads,
/// inserts and updates only the position and its time, never the chain. It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261212000000_ShipAuditEvidence")]
public sealed class Migration20261212000000ShipAuditEvidence : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            CREATE TABLE audit_shipment (
              chain text PRIMARY KEY
                CONSTRAINT audit_shipment_chain_name
                  CHECK (chain = 'deployment' OR chain ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
              epoch bigint NOT NULL CONSTRAINT audit_shipment_epoch_positive CHECK (epoch >= 1),
              seq bigint NOT NULL CONSTRAINT audit_shipment_seq_positive CHECK (seq >= 1),
              shipped_at timestamptz NOT NULL
            );

            GRANT SELECT, INSERT ON audit_shipment TO gk_sealer;
            GRANT UPDATE (epoch, seq, shipped_at) ON audit_shipment TO gk_sealer;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
