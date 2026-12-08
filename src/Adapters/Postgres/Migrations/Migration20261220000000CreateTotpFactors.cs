using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 6.5b (FR-26, AD-24): a User with no Passkey or Factor can enrol an authenticator app at a first-Factor enrolment.
/// <list type="bullet">
/// <item>Identity's <c>totp_factor</c>: a User's authenticator app, at most one per User. Its 160-bit seed is held only as Transit
/// ciphertext under the Tenant's <c>totp</c> key, with the Tenant's ID as associated data, and the key version that made it;
/// it is decrypted only at the moment of use. <c>last_used_step</c> is the RFC 6238 time step of the last code it accepted, so
/// no code at or below it is accepted again; it and <c>last_used_at</c> are an operational write, exempt from audit.
/// <c>gk_hosted</c> inserts and reads a User's factor and updates only its last use; <c>gk_worker</c> deletes it for the
/// purges, reading only the references their WHEREs name. <c>gk_admin</c> gets nothing.</item>
/// <item><c>signin_transaction</c> gains <c>totp_seed_ciphertext</c>: the seed an enrolment shows, as Transit ciphertext under
/// the same key, until a correct code stores the factor or the transaction is gone. <c>gk_hosted</c>'s table grants cover it,
/// and the expired-state purge deletes it with its transaction.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261220000000_CreateTotpFactors")]
public sealed class Migration20261220000000CreateTotpFactors : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            CREATE TABLE totp_factor (
              tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
              id uuid NOT NULL,
              user_id uuid NOT NULL,
              seed_ciphertext text NOT NULL
                CONSTRAINT totp_factor_seed_ciphertext
                  CHECK (seed_ciphertext ~ '^vault:v[0-9]+:[A-Za-z0-9+/=]+$' AND char_length(seed_ciphertext) <= 1024),
              key_version integer NOT NULL CONSTRAINT totp_factor_key_version CHECK (key_version >= 1),
              created_at timestamptz NOT NULL DEFAULT now(),
              last_used_step bigint NULL CONSTRAINT totp_factor_last_used_step CHECK (last_used_step >= 0),
              last_used_at timestamptz NULL,
              PRIMARY KEY (tenant_id, id),
              -- At most one authenticator app per User.
              CONSTRAINT totp_factor_one_per_user UNIQUE (tenant_id, user_id),
              FOREIGN KEY (tenant_id, user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT
            );

            ALTER TABLE totp_factor ENABLE ROW LEVEL SECURITY;
            ALTER TABLE totp_factor FORCE ROW LEVEL SECURITY;

            CREATE POLICY totp_factor_permissive ON totp_factor
              AS PERMISSIVE FOR ALL
              USING (true)
              WITH CHECK (true);

            CREATE POLICY totp_factor_tenant ON totp_factor
              AS RESTRICTIVE FOR ALL
              USING (tenant_id = current_setting('gatekeep.tenant_id')::uuid)
              WITH CHECK (tenant_id = current_setting('gatekeep.tenant_id')::uuid);

            -- No row reaches a Tenant once its deletion has started (Story 1.29).
            CREATE TRIGGER tenant_row_guard BEFORE INSERT ON totp_factor
              FOR EACH ROW EXECUTE FUNCTION tenant_row_guard('creating', 'active');

            -- Host.Hosted stores a User's factor at enrolment, reads it, and records only its last use (Story 6.7).
            GRANT SELECT, INSERT ON totp_factor TO gk_hosted;
            GRANT UPDATE (last_used_step, last_used_at) ON totp_factor TO gk_hosted;

            -- Host.Worker's purges, a Tenant's deletion and a deleted User's identity.user.purge: only the references their
            -- WHEREs name, never a ciphertext.
            GRANT SELECT (tenant_id, user_id), DELETE ON totp_factor TO gk_worker;

            -- The seed an enrolment shows, as Transit ciphertext under the Tenant's totp key, until a correct code stores the
            -- factor. gk_hosted's table grants cover it.
            ALTER TABLE signin_transaction
              ADD COLUMN totp_seed_ciphertext text NULL
                CONSTRAINT signin_transaction_totp_seed_ciphertext
                  CHECK (totp_seed_ciphertext ~ '^vault:v[0-9]+:[A-Za-z0-9+/=]+$' AND char_length(totp_seed_ciphertext) <= 1024);
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
