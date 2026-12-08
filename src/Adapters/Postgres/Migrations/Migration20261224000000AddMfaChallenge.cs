using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 6.7a (FR-25): under an MFA policy of Always, a User who holds an authenticator app the Tenant allows passes its code
/// after the password, before any Session. <c>signin_transaction</c> gains <c>mfa_user_id</c>: the User whose second-factor
/// challenge the transaction holds in place of a Session, a reference to the same Tenant's User, apart from
/// <c>enrolling_user_id</c> so a challenged User never reaches an enrolment step. <c>gk_hosted</c>'s table grants cover it;
/// <c>gk_worker</c> reads it, so a deleted User's purge deletes the transactions that name them. It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261224000000_AddMfaChallenge")]
public sealed class Migration20261224000000AddMfaChallenge : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            -- Validating the new reference reads every Tenant's rows, which forced row-level security would refuse the owner, so
            -- it is lifted for the check only, inside this one transaction, and put back at once.
            ALTER TABLE signin_transaction NO FORCE ROW LEVEL SECURITY;
            ALTER TABLE "user" NO FORCE ROW LEVEL SECURITY;

            ALTER TABLE signin_transaction
              ADD COLUMN mfa_user_id uuid NULL,
              ADD CONSTRAINT signin_transaction_mfa_user_fkey
                FOREIGN KEY (tenant_id, mfa_user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT;

            ALTER TABLE signin_transaction FORCE ROW LEVEL SECURITY;
            ALTER TABLE "user" FORCE ROW LEVEL SECURITY;

            -- A deleted User's purge deletes the transactions that name them.
            GRANT SELECT (mfa_user_id) ON signin_transaction TO gk_worker;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
