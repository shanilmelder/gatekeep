using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 5.1 (FR-30): Admins list and search a Tenant's Users.
/// <list type="bullet">
/// <item><c>gk_admin</c> reads only <c>"user"</c>'s <c>tenant_id</c>, <c>id</c>, <c>email</c>, <c>email_verified_at</c> and
/// <c>created_at</c>, and only <c>password_credential</c>'s <c>tenant_id</c>, <c>user_id</c> and <c>connection_id</c>: never a
/// hash, a credential's status, or a terms field. It writes neither.</item>
/// <item><c>password_credential_connection</c> serves the Connection search: the Users holding a password made under a
/// Connection.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261202000000_UserSearch")]
public sealed class Migration20261202000000UserSearch : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql(
            """
            -- Host.Admin: the Users list reads credential-free columns only.
            GRANT SELECT (tenant_id, id, email, email_verified_at, created_at) ON "user" TO gk_admin;
            GRANT SELECT (tenant_id, user_id, connection_id) ON password_credential TO gk_admin;

            -- The Users list's Connection search.
            CREATE INDEX password_credential_connection ON password_credential (tenant_id, connection_id, user_id);
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
