using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 5.5 (FR-31, FR-48, AD-30): an Admin deletes a User.
/// <list type="bullet">
/// <item><c>"user"</c> gains <c>deleted_at</c>, null for every existing row. A set one hides the User from every read at
/// once; nothing ever clears it. Only <c>gk_admin</c> sets it; <c>gk_hosted</c> and <c>gk_worker</c> get no write on it.</item>
/// <item><c>gk_worker</c>, which runs the <c>identity.user.purge</c> Operation, reads <c>deleted_at</c> and the User
/// references its deletes name: a Session's User, a family's and a token's subject, and a password history row's User. It
/// already deletes from every one of these tables, and already reads the other references the purge names.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261206000000_UserDelete")]
public sealed class Migration20261206000000UserDelete : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql(
            """
            -- Story 5.5: when an Admin deleted the User; NULL while it isn't deleted. Never cleared.
            ALTER TABLE "user" ADD COLUMN deleted_at timestamptz NULL;

            -- Host.Admin: Delete reads and sets only when a User was deleted.
            GRANT SELECT (deleted_at) ON "user" TO gk_admin;
            GRANT UPDATE (deleted_at) ON "user" TO gk_admin;

            -- Host.Worker's identity.user.purge, and every job that reads a User: only what their WHERE clauses name.
            GRANT SELECT (deleted_at) ON "user" TO gk_worker;
            GRANT SELECT (user_id) ON user_session TO gk_worker;
            GRANT SELECT (subject) ON "authorization" TO gk_worker;
            GRANT SELECT (subject) ON token TO gk_worker;
            GRANT SELECT (user_id) ON password_history TO gk_worker;
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
