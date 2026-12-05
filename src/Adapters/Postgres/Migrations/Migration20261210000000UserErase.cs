using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 5.9 (FR-49, NFR-14, AD-30): a Tenant Owner erases a User's data.
/// <list type="bullet">
/// <item><c>"user"</c> gains <c>erase_requested_at</c>, null for every existing row. Erasure sets it together with
/// <c>deleted_at</c>, to the same instant, so <c>user_erase_requested</c> holds it null unless the User is deleted. The
/// <c>identity.user.purge</c> Operation, which removes a deleted User's rows, also deletes the Log detail about a User so
/// marked.</item>
/// <item>Only <c>gk_admin</c> sets it; <c>gk_worker</c> reads it. <c>gk_hosted</c> gets no write on it.</item>
/// <item><c>audit_detail_erase_email</c> indexes a detail row's lower-cased email, which the erasure matches.</item>
/// </list>
/// No table, capability or Operation type is added. It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261210000000_UserErase")]
public sealed class Migration20261210000000UserErase : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            -- Story 5.9: when an Owner asked for the User's erasure; NULL unless they did. Set only with deleted_at.
            ALTER TABLE "user" ADD COLUMN erase_requested_at timestamptz NULL;
            ALTER TABLE "user" ADD CONSTRAINT user_erase_requested CHECK (erase_requested_at IS NULL OR deleted_at IS NOT NULL);

            -- Host.Admin: Erase reads and sets only when a User's erasure was asked for.
            GRANT SELECT (erase_requested_at) ON "user" TO gk_admin;
            GRANT UPDATE (erase_requested_at) ON "user" TO gk_admin;

            -- Host.Worker's identity.user.purge: whether a deleted User's Log detail goes too.
            GRANT SELECT (erase_requested_at) ON "user" TO gk_worker;

            -- The erasure's case-insensitive email match, so it never reads a Tenant's whole Log detail.
            CREATE INDEX audit_detail_erase_email ON audit_detail (tenant_id, lower(email)) WHERE email IS NOT NULL;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
