using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 6.5a (FR-25, AD-29): under an MFA policy of Always, a User with no Passkey or Factor enrols one before any Session.
/// <list type="bullet">
/// <item>Authentication's <c>email_code</c>: a one-time email code, held only as
/// <c>HMAC(hmac-{tenantId}, "gatekeep-email-code\0" + purpose + "\0" + user + "\0" + code)</c> with its key version, never the
/// code. It is for one purpose (<c>enrolment</c> for now; Story 14.6 adds its own), one User and one sign-in transaction,
/// lives 10 minutes and takes 5 attempts; a success or the fifth wrong code spends it (<c>consumed_at</c>), and a new one for
/// the same purpose and transaction spends the earlier one. Only one unspent code stands per purpose and transaction. The
/// transaction is named, not referenced, so a transaction's purges never wait on its codes; codes past their expiry are
/// purged with expired state. <c>gk_hosted</c> reads, inserts and spends codes and counts their attempts; <c>gk_worker</c>
/// deletes them for the purges, reading only the references their WHEREs name. <c>gk_admin</c> gets nothing.</item>
/// <item><c>signin_transaction</c> gains <c>enrolling_user_id</c>: the User whose first-Factor enrolment the transaction holds
/// in place of a Session, a reference to the same Tenant's User. <c>gk_hosted</c>'s table grants cover it; <c>gk_worker</c>
/// reads it, so a deleted User's purge deletes the transactions that name them.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261218000000_CreateEmailCodes")]
public sealed class Migration20261218000000CreateEmailCodes : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            CREATE TABLE email_code (
              tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
              id uuid NOT NULL,
              user_id uuid NOT NULL,
              purpose text NOT NULL CONSTRAINT email_code_purpose CHECK (purpose IN ('enrolment')),
              transaction_id uuid NOT NULL,
              code_hmac bytea NOT NULL CONSTRAINT email_code_hmac_length CHECK (octet_length(code_hmac) = 32),
              key_version integer NOT NULL CONSTRAINT email_code_key_version CHECK (key_version >= 1),
              created_at timestamptz NOT NULL DEFAULT now(),
              expires_at timestamptz NOT NULL,
              attempts integer NOT NULL DEFAULT 0 CONSTRAINT email_code_attempts CHECK (attempts BETWEEN 0 AND 5),
              consumed_at timestamptz NULL,
              PRIMARY KEY (tenant_id, id),
              CONSTRAINT email_code_expires_after_creation CHECK (expires_at > created_at),
              FOREIGN KEY (tenant_id, user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT
            );

            -- One unspent code per purpose and transaction: a new issue spends the earlier one first.
            CREATE UNIQUE INDEX email_code_live ON email_code (tenant_id, transaction_id, purpose) WHERE consumed_at IS NULL;
            CREATE INDEX email_code_user ON email_code (tenant_id, user_id);

            ALTER TABLE email_code ENABLE ROW LEVEL SECURITY;
            ALTER TABLE email_code FORCE ROW LEVEL SECURITY;

            CREATE POLICY email_code_permissive ON email_code
              AS PERMISSIVE FOR ALL
              USING (true)
              WITH CHECK (true);

            CREATE POLICY email_code_tenant ON email_code
              AS RESTRICTIVE FOR ALL
              USING (tenant_id = current_setting('gatekeep.tenant_id')::uuid)
              WITH CHECK (tenant_id = current_setting('gatekeep.tenant_id')::uuid);

            -- No row reaches a Tenant once its deletion has started (Story 1.29).
            CREATE TRIGGER tenant_row_guard BEFORE INSERT ON email_code
              FOR EACH ROW EXECUTE FUNCTION tenant_row_guard('creating', 'active');

            -- Host.Hosted issues, checks and spends codes, and counts their attempts.
            GRANT SELECT, INSERT ON email_code TO gk_hosted;
            GRANT UPDATE (attempts, consumed_at) ON email_code TO gk_hosted;

            -- Host.Worker's purges, a Tenant's deletion, a deleted User's identity.user.purge and expired state: only the
            -- references their WHEREs name, never an HMAC.
            GRANT SELECT (tenant_id, user_id, expires_at), DELETE ON email_code TO gk_worker;

            -- The User whose first-Factor enrolment the transaction holds in place of a Session. gk_hosted's table grants cover it.
            -- Validating the new reference reads every Tenant's rows, which forced row-level security would refuse the
            -- owner, so it is lifted for the check only, inside this one transaction, and put back at once.
            ALTER TABLE signin_transaction NO FORCE ROW LEVEL SECURITY;
            ALTER TABLE "user" NO FORCE ROW LEVEL SECURITY;

            ALTER TABLE signin_transaction
              ADD COLUMN enrolling_user_id uuid NULL,
              ADD CONSTRAINT signin_transaction_enrolling_user_fkey
                FOREIGN KEY (tenant_id, enrolling_user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT;

            ALTER TABLE signin_transaction FORCE ROW LEVEL SECURITY;
            ALTER TABLE "user" FORCE ROW LEVEL SECURITY;

            -- A deleted User's purge deletes the transactions that name them.
            GRANT SELECT (enrolling_user_id) ON signin_transaction TO gk_worker;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
