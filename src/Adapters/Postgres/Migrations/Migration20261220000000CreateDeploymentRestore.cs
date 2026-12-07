using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 12.2 (AD-18): the restore gate. Operations' <c>deployment_restore</c> is a <c>control</c>
/// table, with no row-level security, holding one row, <c>id = 1</c>, inserted here as not pending:
/// whether a restore is pending, the backup label it restores, when it was marked pending and when it
/// finished. Only the superuser, as the <c>postgres-restore</c> tool, over PostgreSQL's trusted
/// socket, marks it pending, so a restored database refuses traffic until <c>gatekeep restore</c>
/// ends. Every role a host or a Host.Worker loop reads it as may read it: <c>gk_hosted</c> and
/// <c>gk_admin</c> (each host's public port), <c>gk_dispatch</c> (the job runner), <c>gk_worker</c>
/// (the job schedule), <c>gk_sealer</c> (the audit seal and ship loops) and <c>gk_cli</c>. Only
/// <c>gk_cli</c> may update it, and only whether it is pending and when it finished: <c>gatekeep
/// restore</c> clears it. No role may insert or delete a row. It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261220000000_CreateDeploymentRestore")]
public sealed class Migration20261220000000CreateDeploymentRestore : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            CREATE TABLE deployment_restore (
              id smallint PRIMARY KEY CONSTRAINT deployment_restore_single_row CHECK (id = 1),
              pending boolean NOT NULL,
              label text NULL
                CONSTRAINT deployment_restore_label_shape CHECK (label ~ '^[0-9]{8}-[0-9]{6}F$'),
              pending_since timestamptz NULL,
              finished_at timestamptz NULL,
              CONSTRAINT deployment_restore_pending_has_label CHECK (NOT pending OR (label IS NOT NULL AND pending_since IS NOT NULL))
            );

            INSERT INTO deployment_restore (id, pending) VALUES (1, false);

            GRANT SELECT ON deployment_restore TO gk_hosted, gk_admin, gk_dispatch, gk_worker, gk_sealer, gk_cli;
            GRANT UPDATE (pending, finished_at) ON deployment_restore TO gk_cli;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
