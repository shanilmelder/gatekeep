using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 6.2 (FR-27, AD-24): a User's first Passkey brings 8 Recovery Codes, shown once.
/// <list type="bullet">
/// <item>Identity's <c>recovery_code</c>: one of a User's Recovery Codes, held only as
/// <c>HMAC(hmac-{tenantId}, "gatekeep-recovery-code\0" + code)</c> with its key version, never the code or a ciphertext.
/// A code counts only once confirmed (<c>confirmed_at</c>), and is used once (<c>used_at</c>, Story 6.8). Its HMAC is unique
/// per Tenant. <c>gk_hosted</c> reads, inserts and deletes codes and sets only their confirmation and use; <c>gk_worker</c>
/// deletes them for the purges, reading only the references their WHEREs name. <c>gk_admin</c> gets nothing.</item>
/// <item><c>signin_transaction</c> gains <c>recovery_codes_ciphertext</c>: the pending set, as Transit ciphertext under the
/// Tenant's <c>totp</c> key, until the User confirms they saved it. <c>gk_hosted</c> already holds SELECT and UPDATE on the
/// whole table, and the expired-state purge deletes it with its transaction.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261212000000_CreateRecoveryCodes")]
public sealed class Migration20261212000000CreateRecoveryCodes : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            CREATE TABLE recovery_code (
              tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
              id uuid NOT NULL,
              user_id uuid NOT NULL,
              code_hmac bytea NOT NULL CONSTRAINT recovery_code_hmac_length CHECK (octet_length(code_hmac) = 32),
              hmac_key_version integer NOT NULL CONSTRAINT recovery_code_key_version CHECK (hmac_key_version >= 1),
              created_at timestamptz NOT NULL DEFAULT now(),
              confirmed_at timestamptz NULL,
              used_at timestamptz NULL,
              PRIMARY KEY (tenant_id, id),
              CONSTRAINT recovery_code_hmac_unique UNIQUE (tenant_id, code_hmac),
              CONSTRAINT recovery_code_used_after_confirmed CHECK (used_at IS NULL OR confirmed_at IS NOT NULL),
              CONSTRAINT recovery_code_confirmed_after_creation CHECK (confirmed_at IS NULL OR confirmed_at >= created_at),
              CONSTRAINT recovery_code_used_after_confirmation CHECK (used_at IS NULL OR used_at >= confirmed_at),
              FOREIGN KEY (tenant_id, user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT
            );

            CREATE INDEX recovery_code_user ON recovery_code (tenant_id, user_id);

            ALTER TABLE recovery_code ENABLE ROW LEVEL SECURITY;
            ALTER TABLE recovery_code FORCE ROW LEVEL SECURITY;

            CREATE POLICY recovery_code_permissive ON recovery_code
              AS PERMISSIVE FOR ALL
              USING (true)
              WITH CHECK (true);

            CREATE POLICY recovery_code_tenant ON recovery_code
              AS RESTRICTIVE FOR ALL
              USING (tenant_id = current_setting('gatekeep.tenant_id')::uuid)
              WITH CHECK (tenant_id = current_setting('gatekeep.tenant_id')::uuid);

            -- No row reaches a Tenant once its deletion has started (Story 1.29).
            CREATE TRIGGER tenant_row_guard BEFORE INSERT ON recovery_code
              FOR EACH ROW EXECUTE FUNCTION tenant_row_guard('creating', 'active');

            -- Host.Hosted issues a User's codes, replacing unconfirmed ones, and sets only their confirmation and (Story 6.8) use.
            GRANT SELECT, INSERT, DELETE ON recovery_code TO gk_hosted;
            GRANT UPDATE (confirmed_at, used_at) ON recovery_code TO gk_hosted;

            -- Host.Worker's purges, a Tenant's deletion and a deleted User's identity.user.purge: only the references their
            -- WHEREs name, never an HMAC.
            GRANT SELECT (tenant_id, user_id), DELETE ON recovery_code TO gk_worker;

            -- The pending Recovery Codes, as Transit ciphertext under the Tenant's totp key, until the User confirms them.
            -- gk_hosted's table grants cover it.
            ALTER TABLE signin_transaction
              ADD COLUMN recovery_codes_ciphertext text NULL
                CONSTRAINT signin_transaction_recovery_codes_ciphertext
                  CHECK (recovery_codes_ciphertext ~ '^vault:v[0-9]+:[A-Za-z0-9+/=]+$' AND char_length(recovery_codes_ciphertext) <= 1024);
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
