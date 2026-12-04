using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 5.5 (FR-31, FR-48, AD-30): an Admin deletes a User.
/// <list type="bullet">
/// <item><c>"user"</c> gains <c>deleted_at</c>, null for every existing row. A set one hides the User from every read at
/// once; nothing ever clears it. Only <c>gk_admin</c> sets it; <c>gk_hosted</c> and <c>gk_worker</c> get no write on it.</item>
/// <item><c>gk_worker</c>, which runs the <c>identity.user.purge</c> Operation, reads <c>deleted_at</c> and the User
/// references its deletes name: a Session's User, a family's and a token's subject, a password history row's User, and a
/// sign-in transaction's identifier and authenticated Session. It already deletes from every one of these tables, and
/// already reads the other references the purge names.</item>
/// <item><c>user_guard_update</c>, owned by <c>gk_migrator</c> and run as invoker, refuses any change to a set
/// <c>deleted_at</c>: a deleted User is never undeleted, by any role.</item>
/// <item>Indexes for the purge's lookups: a token's and a family's subject, a sign-in transaction's authenticated Session and
/// lower-cased identifier, and a Tenant's deleted Users.</item>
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
            GRANT SELECT (identifier, authenticated_session_id) ON signin_transaction TO gk_worker;

            -- A deleted User stays deleted: no role clears or moves deleted_at once it is set.
            CREATE OR REPLACE FUNCTION user_guard_update() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              IF OLD.deleted_at IS NOT NULL AND NEW.deleted_at IS DISTINCT FROM OLD.deleted_at THEN
                RAISE EXCEPTION 'a user''s deleted_at is set once';
              END IF;

              RETURN NEW;
            END
            $$;

            REVOKE EXECUTE ON FUNCTION user_guard_update() FROM PUBLIC;

            CREATE TRIGGER user_guard_update BEFORE UPDATE ON "user"
              FOR EACH ROW EXECUTE FUNCTION user_guard_update();

            -- The purge's lookups, so none reads a whole table.
            CREATE INDEX token_subject ON token (tenant_id, subject) WHERE subject IS NOT NULL;
            CREATE INDEX authorization_subject ON "authorization" (tenant_id, subject) WHERE subject IS NOT NULL;
            CREATE INDEX signin_transaction_authenticated_session ON signin_transaction (tenant_id, authenticated_session_id)
              WHERE authenticated_session_id IS NOT NULL;
            CREATE INDEX signin_transaction_identifier ON signin_transaction (tenant_id, lower(identifier)) WHERE identifier IS NOT NULL;
            CREATE INDEX user_deleted ON "user" (tenant_id, id) WHERE deleted_at IS NOT NULL;
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
