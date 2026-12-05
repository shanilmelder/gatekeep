using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 6.1 (FR-21, AD-24): a User creates a Passkey after email verification.
/// <list type="bullet">
/// <item><c>"user"</c> gains <c>webauthn_handle</c>: 16 bytes of a random (v4) UUID, 122 random bits, per User, the opaque WebAuthn user handle, never an
/// internal ID. Its volatile default fills every existing row. It is unique per Tenant, and <c>user_guard_update</c> refuses
/// any change to it, by any role. <c>gk_hosted</c> reads it through its table-level SELECT.</item>
/// <item>Identity's <c>webauthn_credential</c>: a User's WebAuthn credential, a Passkey or (later) a security key, holding
/// only public material: its ID (unique per Tenant), its COSE public key, signature counter, AAGUID, transports and backup
/// flags. <c>gk_hosted</c> reads and inserts credentials and updates only their counter and last use; <c>gk_worker</c>
/// deletes them for the purges, reading only the references their WHEREs name; <c>gk_admin</c> reads only what a User's data export shows (kind, times and
/// whether it is backed up), never a credential ID or key.</item>
/// <item><c>signin_transaction</c> gains a pending Passkey registration's challenge, only as its SHA-256, with its expiry.
/// <c>gk_hosted</c> already holds SELECT and UPDATE on the whole table.</item>
/// <item><c>tenant_settings</c> gains <c>passkey_prompt_off</c>: whether Hosted Login stops offering a Passkey after email
/// verification. <c>gk_hosted</c> reads it and <c>gk_admin</c> writes it through their table-level grants.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261211000000_CreatePasskeys")]
public sealed class Migration20261211000000CreatePasskeys : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            -- The User's WebAuthn user handle: 16 bytes of a random (v4) UUID, 122 random bits, filled for every existing row by the volatile default.
            ALTER TABLE "user"
              ADD COLUMN webauthn_handle bytea NOT NULL DEFAULT uuid_send(gen_random_uuid())
                CONSTRAINT user_webauthn_handle_length CHECK (octet_length(webauthn_handle) = 16);
            ALTER TABLE "user" ADD CONSTRAINT user_webauthn_handle_unique UNIQUE (tenant_id, webauthn_handle);

            -- A deleted User stays deleted, and a User's WebAuthn user handle never changes.
            CREATE OR REPLACE FUNCTION user_guard_update() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              IF OLD.deleted_at IS NOT NULL AND NEW.deleted_at IS DISTINCT FROM OLD.deleted_at THEN
                RAISE EXCEPTION 'a user''s deleted_at is set once';
              END IF;

              IF NEW.webauthn_handle IS DISTINCT FROM OLD.webauthn_handle THEN
                RAISE EXCEPTION 'a user''s webauthn_handle never changes';
              END IF;

              RETURN NEW;
            END
            $$;

            REVOKE EXECUTE ON FUNCTION user_guard_update() FROM PUBLIC;

            CREATE TABLE webauthn_credential (
              tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
              id uuid NOT NULL,
              user_id uuid NOT NULL,
              kind text NOT NULL CONSTRAINT webauthn_credential_kind CHECK (kind IN ('passkey', 'security_key')),
              credential_id bytea NOT NULL
                CONSTRAINT webauthn_credential_credential_id_length CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
              public_key bytea NOT NULL
                CONSTRAINT webauthn_credential_public_key_length CHECK (octet_length(public_key) BETWEEN 1 AND 2048),
              sign_count bigint NOT NULL
                CONSTRAINT webauthn_credential_sign_count_range CHECK (sign_count BETWEEN 0 AND 4294967295),
              aaguid uuid NOT NULL,
              transports text[] NOT NULL DEFAULT '{}'
                CONSTRAINT webauthn_credential_transports_known
                  CHECK (transports <@ ARRAY['usb', 'nfc', 'ble', 'smart-card', 'hybrid', 'internal']::text[]),
              backup_eligible boolean NOT NULL,
              backed_up boolean NOT NULL,
              created_at timestamptz NOT NULL DEFAULT now(),
              last_used_at timestamptz NULL,
              PRIMARY KEY (tenant_id, id),
              CONSTRAINT webauthn_credential_credential_id_unique UNIQUE (tenant_id, credential_id),
              CONSTRAINT webauthn_credential_backed_up_eligible CHECK (NOT backed_up OR backup_eligible),
              CONSTRAINT webauthn_credential_used_after_creation CHECK (last_used_at IS NULL OR last_used_at >= created_at),
              FOREIGN KEY (tenant_id, user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT
            );

            CREATE INDEX webauthn_credential_user ON webauthn_credential (tenant_id, user_id);

            ALTER TABLE webauthn_credential ENABLE ROW LEVEL SECURITY;
            ALTER TABLE webauthn_credential FORCE ROW LEVEL SECURITY;

            CREATE POLICY webauthn_credential_permissive ON webauthn_credential
              AS PERMISSIVE FOR ALL
              USING (true)
              WITH CHECK (true);

            CREATE POLICY webauthn_credential_tenant ON webauthn_credential
              AS RESTRICTIVE FOR ALL
              USING (tenant_id = current_setting('gatekeep.tenant_id')::uuid)
              WITH CHECK (tenant_id = current_setting('gatekeep.tenant_id')::uuid);

            -- No row reaches a Tenant once its deletion has started (Story 1.29).
            CREATE TRIGGER tenant_row_guard BEFORE INSERT ON webauthn_credential
              FOR EACH ROW EXECUTE FUNCTION tenant_row_guard('creating', 'active');

            -- Host.Hosted creates a User's Passkeys, and (Story 6.3) updates only their counter and last use.
            GRANT SELECT, INSERT ON webauthn_credential TO gk_hosted;
            GRANT UPDATE (sign_count, last_used_at) ON webauthn_credential TO gk_hosted;

            -- Host.Worker's purges, a Tenant's deletion and a deleted User's identity.user.purge: only the references their
            -- WHEREs name, never a credential ID or key.
            GRANT SELECT (tenant_id, user_id), DELETE ON webauthn_credential TO gk_worker;

            -- Host.Admin's User data export: a Passkey's kind, times and whether it is backed up. Never its ID or key.
            GRANT SELECT (tenant_id, user_id, kind, created_at, last_used_at, backed_up) ON webauthn_credential TO gk_admin;

            -- A pending Passkey registration's challenge: only its SHA-256, with its expiry. gk_hosted's table grants cover it.
            ALTER TABLE signin_transaction
              ADD COLUMN passkey_challenge_sha256 bytea NULL
                CONSTRAINT signin_transaction_passkey_challenge_length CHECK (octet_length(passkey_challenge_sha256) = 32),
              ADD COLUMN passkey_challenge_expires_at timestamptz NULL,
              ADD CONSTRAINT signin_transaction_passkey_challenge_with_expiry
                CHECK ((passkey_challenge_sha256 IS NULL) = (passkey_challenge_expires_at IS NULL));

            -- Whether Hosted Login stops offering a Passkey after email verification. Off by default: the offer shows.
            ALTER TABLE tenant_settings ADD COLUMN passkey_prompt_off boolean NOT NULL DEFAULT false;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
