using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 6.4 (FR-25): a Tenant's MFA policy. <c>tenant_settings</c> gains <c>mfa_policy</c>, <c>never</c> or
/// <c>always</c>, and whether each Factor may be used: <c>mfa_totp_allowed</c> (an authenticator app) and
/// <c>mfa_security_key_allowed</c> (a roaming WebAuthn security key). Existing Tenants read Never with both Factors
/// allowed. As with <c>passkey_prompt_off</c> (Story 6.1), <c>gk_admin</c> reads and writes them through its
/// table-level SELECT and UPDATE on <c>tenant_settings</c>, and <c>gk_hosted</c> reads them through its SELECT: no grant
/// is added, so no role gains anything else. <c>tenant_settings_guard_update</c> still keeps every write to an active
/// Tenant. It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261216000000_AddMfaPolicy")]
public sealed class Migration20261216000000AddMfaPolicy : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            -- Whether sign-in needs a second factor: Never until a Tenant Owner says Always.
            ALTER TABLE tenant_settings ADD COLUMN mfa_policy text NOT NULL DEFAULT 'never'
              CONSTRAINT tenant_settings_mfa_policy CHECK (mfa_policy IN ('never', 'always'));

            -- The Factors Users may enrol and use: both until a Tenant Owner disallows one.
            ALTER TABLE tenant_settings ADD COLUMN mfa_totp_allowed boolean NOT NULL DEFAULT true;
            ALTER TABLE tenant_settings ADD COLUMN mfa_security_key_allowed boolean NOT NULL DEFAULT true;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
