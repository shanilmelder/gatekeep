using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 5.2 (FR-30): Admins view a User's profile and live Sessions.
/// <list type="bullet">
/// <item><c>gk_admin</c>'s SELECT on <c>user_session</c> widens from <c>tenant_id</c> and <c>ended_at</c> (Story 9.3) to the
/// Session metadata the User detail shows: <c>user_id</c>, <c>amr</c>, <c>auth_time</c>, <c>connection_id</c>,
/// <c>idle_expires_at</c>, <c>absolute_expires_at</c> and <c>created_at</c>. Never <c>id</c>, <c>id_hash</c> or
/// <c>end_reason</c>. Its UPDATE of <c>ended_at</c> and <c>end_reason</c> doesn't change.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261203000000_UserSessionView")]
public sealed class Migration20261203000000UserSessionView : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql(
            """
            -- Host.Admin: the User detail reads Session metadata only, never the row ID or the identifier's hash.
            GRANT SELECT (user_id, amr, auth_time, connection_id, idle_expires_at, absolute_expires_at, created_at) ON user_session TO gk_admin;
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
