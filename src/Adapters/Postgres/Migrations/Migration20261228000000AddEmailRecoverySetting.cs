using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 6.9a (FR-27): whether a Tenant allows delayed email recovery for Passkey-only Users. <c>tenant_settings</c> gains
/// <c>email_recovery_allowed</c>, false until a Tenant Owner allows it. It counts only under MFA policy Never: under Always
/// it is kept but has no effect. As with <c>mfa_policy</c> (Story 6.4), <c>gk_admin</c> reads and writes it through its
/// table-level SELECT and UPDATE on <c>tenant_settings</c>, and <c>gk_hosted</c> and <c>gk_worker</c> read it through
/// their SELECT: no grant is added, so no role gains anything else. <c>tenant_settings_guard_update</c> still keeps every
/// write to an active Tenant. It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261228000000_AddEmailRecoverySetting")]
public sealed class Migration20261228000000AddEmailRecoverySetting : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            -- Whether a Passkey-only User may recover by email after a delay: off until a Tenant Owner allows it, and
            -- effective only under MFA policy Never.
            ALTER TABLE tenant_settings ADD COLUMN email_recovery_allowed boolean NOT NULL DEFAULT false;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
