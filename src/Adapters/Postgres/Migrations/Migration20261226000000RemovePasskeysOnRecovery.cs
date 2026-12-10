using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 6.8b (FR-27, FR-48): a Passkey-only User who signs in with a Recovery Code from Login creates a new Passkey, and in
/// the same command every other WebAuthn credential of theirs is deleted, so the lost device no longer signs in.
/// <c>gk_hosted</c> gains <c>DELETE</c> on <c>webauthn_credential</c>; row-level security keeps it to the Tenant in context.
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261226000000_RemovePasskeysOnRecovery")]
public sealed class Migration20261226000000RemovePasskeysOnRecovery : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            GRANT DELETE ON webauthn_credential TO gk_hosted;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
