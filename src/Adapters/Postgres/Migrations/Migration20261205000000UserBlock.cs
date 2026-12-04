using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 5.4 (FR-31, FR-48): an Admin blocks and unblocks a User, and revokes one or all of its Sessions.
/// <list type="bullet">
/// <item><c>"user"</c> gains <c>blocked_at</c>. Only <c>gk_admin</c> sets it; <c>gk_hosted</c> and <c>gk_worker</c> get
/// no write on it, so a Hosted request can't unblock a User. <c>gk_worker</c> reads it, so the expired-state purge keeps a
/// blocked User; <c>gk_hosted</c> reads it through its table-level read.</item>
/// <item><c>gk_admin</c> reads a Session's row <c>id</c>, the public <c>ses_</c> ID every Application already receives as
/// <c>sid</c>, so the Admin can name one Session. Never its <c>id_hash</c>.</item>
/// <item><c>gk_admin</c> reads a Token Family's <c>user_session_id</c>, the one column the one revocation path's Session and
/// User scopes read that it lacked.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261205000000_UserBlock")]
public sealed class Migration20261205000000UserBlock : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql(
            """
            -- Story 5.4: when an Admin blocked the User; NULL while it isn't blocked.
            ALTER TABLE "user" ADD COLUMN blocked_at timestamptz NULL;

            -- Host.Admin: Block and Unblock read and set only when a User was blocked.
            GRANT SELECT (blocked_at) ON "user" TO gk_admin;
            GRANT UPDATE (blocked_at) ON "user" TO gk_admin;

            -- Worker: the expired-state purge never deletes a blocked User, so its address can't sign up again unblocked.
            GRANT SELECT (blocked_at) ON "user" TO gk_worker;

            -- Host.Admin: a Session's public ID, so the Admin can revoke that one. Never its identifier's hash.
            GRANT SELECT (id) ON user_session TO gk_admin;

            -- Host.Admin: the one revocation path's Session and User scopes find a Session's Token Families by it.
            GRANT SELECT (user_session_id) ON "authorization" TO gk_admin;
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
