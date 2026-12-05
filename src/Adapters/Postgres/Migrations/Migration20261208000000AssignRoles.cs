using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 5.7 (FR-32, FR-16): the Roles a User holds, and the token-time read of a User's effective Permissions.
/// <list type="bullet">
/// <item>Directory's <c>user_role</c>: one row per Role a User holds, <c>(tenant_id, user_id, role_id)</c>. It references
/// the User and the Role, both <c>ON DELETE RESTRICT</c>: Directory deletes a Role's rows in the same command as the Role,
/// the <c>identity.user.purge</c> Operation deletes a deleted User's before the User, and the Tenant purge deletes them
/// before either.</item>
/// <item><c>gk_admin</c> reads, assigns and removes them. <c>gk_worker</c> deletes them in a User's or a Tenant's purge,
/// reading only <c>tenant_id</c> and <c>user_id</c>.</item>
/// <item><c>gk_hosted</c> reads only what a token's <c>permissions</c> claim needs: <c>user_role</c>, the
/// <c>role_permission</c> keys and <c>api.rbac</c>. It writes none of them and never reads a Role's name or description.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261208000000_AssignRoles")]
public sealed class Migration20261208000000AssignRoles : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            CREATE TABLE user_role (
              tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
              user_id uuid NOT NULL,
              role_id uuid NOT NULL,
              PRIMARY KEY (tenant_id, user_id, role_id),
              FOREIGN KEY (tenant_id, user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT,
              FOREIGN KEY (tenant_id, role_id) REFERENCES role (tenant_id, id) ON DELETE RESTRICT
            );

            -- A Role's deletion finds the Users holding it by the Role.
            CREATE INDEX user_role_role ON user_role (tenant_id, role_id);

            ALTER TABLE user_role ENABLE ROW LEVEL SECURITY;
            ALTER TABLE user_role FORCE ROW LEVEL SECURITY;

            CREATE POLICY user_role_permissive ON user_role
              AS PERMISSIVE FOR ALL
              USING (true)
              WITH CHECK (true);

            CREATE POLICY user_role_tenant ON user_role
              AS RESTRICTIVE FOR ALL
              USING (tenant_id = current_setting('gatekeep.tenant_id')::uuid)
              WITH CHECK (tenant_id = current_setting('gatekeep.tenant_id')::uuid);

            -- No row reaches a Tenant once its deletion has started (Story 1.29).
            CREATE TRIGGER tenant_row_guard BEFORE INSERT ON user_role
              FOR EACH ROW EXECUTE FUNCTION tenant_row_guard('creating', 'active');

            -- Host.Admin: a Role is assigned to a User and removed, never edited.
            GRANT SELECT, INSERT, DELETE ON user_role TO gk_admin;

            -- Host.Worker: a deleted User's purge and a Tenant's purge, reading only the columns their WHERE names.
            GRANT DELETE ON user_role TO gk_worker;
            GRANT SELECT (tenant_id, user_id) ON user_role TO gk_worker;

            -- Host.Hosted: a User's effective Permissions for an API with RBAC on, read at every code exchange and refresh.
            GRANT SELECT (tenant_id, user_id, role_id) ON user_role TO gk_hosted;
            GRANT SELECT (tenant_id, role_id, api_id, value) ON role_permission TO gk_hosted;
            GRANT SELECT (rbac) ON api TO gk_hosted;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
