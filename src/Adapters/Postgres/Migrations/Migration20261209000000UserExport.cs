using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 5.8 (FR-49, NFR-14): a Tenant Owner exports what Gatekeep holds about one User. Host.Admin builds the document
/// during the request, as <c>gk_admin</c>, so its SELECT widens to the personal data the export holds, and never to a
/// credential-equivalent value:
/// <list type="bullet">
/// <item><c>"user"</c>: <c>created_by_admin_at</c>, <c>terms_accepted_url</c> and <c>terms_accepted_at</c>.</item>
/// <item><c>password_credential</c>: <c>created_at</c> and <c>updated_at</c>. Never <c>id</c> or <c>password_hash</c>.</item>
/// <item><c>password_history</c>: <c>tenant_id</c> and <c>user_id</c>, so the export counts a User's earlier passwords.
/// Never <c>password_hash</c>.</item>
/// <item><c>user_session</c>: <c>end_reason</c>. Never <c>id_hash</c>.</item>
/// <item><c>"authorization"</c>: <c>scopes</c> and <c>creation_date</c>. Never <c>subject</c> or <c>properties</c>.</item>
/// </list>
/// No table, capability or write is added. It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261209000000_UserExport")]
public sealed class Migration20261209000000UserExport : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            -- Host.Admin: a User's data export reads its personal data and credential metadata, never a hash, token or link.
            GRANT SELECT (created_by_admin_at, terms_accepted_url, terms_accepted_at) ON "user" TO gk_admin;
            GRANT SELECT (created_at, updated_at) ON password_credential TO gk_admin;
            GRANT SELECT (tenant_id, user_id) ON password_history TO gk_admin;
            GRANT SELECT (end_reason) ON user_session TO gk_admin;
            GRANT SELECT (scopes, creation_date) ON "authorization" TO gk_admin;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
