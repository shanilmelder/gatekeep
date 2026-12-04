using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 5.6 (FR-32): a Tenant's Roles, bundles of its APIs' Permissions that Story 5.7 assigns to Users.
/// <list type="bullet">
/// <item>Directory's <c>role</c>: a name of 1 to 100 characters, unique in the Tenant compared case-insensitively
/// (<c>role_name_unique</c> on <c>lower(name)</c>), and a description of 0 to 200 characters.</item>
/// <item>Directory's <c>role_permission</c>: one row per Permission a Role holds, <c>(tenant_id, role_id, api_id, value)</c>.
/// It references the Role and the Permission, both <c>ON DELETE RESTRICT</c>: Directory deletes a Role's rows in the same
/// command as the Role, and a Permission's rows in the same command as the Permission, and the Tenant purge deletes them
/// before either. Directory never lets a Role hold one of the built-in Management API's Permissions.</item>
/// <item><c>audit_event</c> and <c>deployment_audit_event</c> accept the <c>role</c> target kind.</item>
/// <item><c>gk_admin</c> reads, creates and deletes both, and updates only a Role's name and description.
/// <c>gk_worker</c> deletes both in a Tenant's purge, reading only <c>tenant_id</c>. <c>gk_hosted</c> gets nothing yet.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261207000000_DefineRoles")]
public sealed class Migration20261207000000DefineRoles : Migration
{
    private static readonly string[] Tables = ["role", "role_permission"];

    protected override void Up(MigrationBuilder migrationBuilder)
    {
        var sql =
            """
            CREATE TABLE role (
              tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
              id uuid NOT NULL,
              name text NOT NULL CONSTRAINT role_name CHECK (char_length(name) BETWEEN 1 AND 100),
              description text NOT NULL DEFAULT ''
                CONSTRAINT role_description CHECK (char_length(description) <= 200),
              created_at timestamptz NOT NULL,
              PRIMARY KEY (tenant_id, id)
            );

            -- Unique in the Tenant, case-insensitively: "Support" and "support" are one name.
            CREATE UNIQUE INDEX role_name_unique ON role (tenant_id, lower(name));

            CREATE TABLE role_permission (
              tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
              role_id uuid NOT NULL,
              api_id uuid NOT NULL,
              value text NOT NULL,
              PRIMARY KEY (tenant_id, role_id, api_id, value),
              FOREIGN KEY (tenant_id, role_id) REFERENCES role (tenant_id, id) ON DELETE RESTRICT,
              FOREIGN KEY (tenant_id, api_id, value) REFERENCES permission (tenant_id, api_id, value) ON DELETE RESTRICT
            );

            -- A Permission's removal finds the Roles holding it by the Permission.
            CREATE INDEX role_permission_permission ON role_permission (tenant_id, api_id, value);

            -- A Role is a target the Log names (Story 5.6).
            ALTER TABLE audit_event DROP CONSTRAINT audit_event_target_kind_check;
            ALTER TABLE audit_event ADD CONSTRAINT audit_event_target_kind_check
              CHECK (target_kind IN ('tenant', 'admin', 'user', 'client', 'api', 'role'));
            ALTER TABLE deployment_audit_event DROP CONSTRAINT deployment_audit_event_target_kind_check;
            ALTER TABLE deployment_audit_event ADD CONSTRAINT deployment_audit_event_target_kind_check
              CHECK (target_kind IN ('tenant', 'admin', 'user', 'client', 'api', 'role'));


            """;

        foreach (var table in Tables)
        {
            sql += $"""
                ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
                ALTER TABLE {table} FORCE ROW LEVEL SECURITY;

                CREATE POLICY {table}_permissive ON {table}
                  AS PERMISSIVE FOR ALL
                  USING (true)
                  WITH CHECK (true);

                CREATE POLICY {table}_tenant ON {table}
                  AS RESTRICTIVE FOR ALL
                  USING (tenant_id = current_setting('gatekeep.tenant_id')::uuid)
                  WITH CHECK (tenant_id = current_setting('gatekeep.tenant_id')::uuid);

                -- No row reaches a Tenant once its deletion has started (Story 1.29).
                CREATE TRIGGER tenant_row_guard BEFORE INSERT ON {table}
                  FOR EACH ROW EXECUTE FUNCTION tenant_row_guard('creating', 'active');


                """;
        }

        sql +=
            """
            -- Host.Admin: Roles are created, renamed, described and deleted; a Role's Permissions are added and removed,
            -- never edited.
            GRANT SELECT, INSERT, DELETE ON role TO gk_admin;
            GRANT UPDATE (name, description) ON role TO gk_admin;
            GRANT SELECT, INSERT, DELETE ON role_permission TO gk_admin;

            -- Host.Worker: a Tenant's purge, reading only the column its WHERE names.
            GRANT DELETE ON role TO gk_worker;
            GRANT SELECT (tenant_id) ON role TO gk_worker;
            GRANT DELETE ON role_permission TO gk_worker;
            GRANT SELECT (tenant_id) ON role_permission TO gk_worker;
            """;

        migrationBuilder.Sql(sql);
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
