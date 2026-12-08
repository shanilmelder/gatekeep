using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 12.3 (AD-18 steps 1 and 3): what <c>gatekeep restore</c>, as <c>gk_cli</c>, needs to reconcile Signing
/// Keys against the restored key custody and to end the access a backup brought back.
/// <list type="bullet">
/// <item><c>signing_key</c>: read the columns the lifecycle reads (state, age, publication, rotation and version),
/// insert a replacement row, and move only <c>state</c>, <c>promoted_at</c> and <c>rotated_at</c>, as Host.Admin's
/// rotation and revocation do. Never retire, destroy or delete a row.</item>
/// <item><c>user_session</c>, <c>"authorization"</c> and <c>token</c>: for the one revocation path with the Tenant
/// scope (<c>ISessions.RevokeAccessAsync</c>), read the columns its <c>WHERE</c> names and set only a Session's end,
/// or a family's or token's status and concurrency token. Never an identifier hash, a subject or a payload.</item>
/// <item><c>admin_session</c>: read what finds a live Session and its Admin, and set only its end.</item>
/// <item>The <c>user_session_end_reason</c> CHECK is redefined under the same name with <c>restore</c> added, so the
/// codes still match <c>RevocationReason</c> exactly.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261224000000_RestoreStaleAccess")]
public sealed class Migration20261224000000RestoreStaleAccess : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql(
            """
            ALTER TABLE user_session DROP CONSTRAINT user_session_end_reason;

            ALTER TABLE user_session
              ADD CONSTRAINT user_session_end_reason CHECK (end_reason IN (
                'logout',
                'credential_change',
                'admin_revoke',
                'user_blocked',
                'user_deleted',
                'token_reuse',
                'code_replay',
                'application_deleted',
                'tenant_deleted',
                'client_revoke',
                'restore'
              ));

            -- gatekeep restore's Signing Key reconcile and rotation (Story 12.3).
            GRANT SELECT (tenant_id, id, purpose, state, transit_version, created_at, published_at, rotated_at) ON signing_key TO gk_cli;
            GRANT INSERT (id, tenant_id, purpose, state, transit_name, transit_version, created_at, published_at, promoted_at) ON signing_key TO gk_cli;
            GRANT UPDATE (state, promoted_at, rotated_at) ON signing_key TO gk_cli;

            -- gatekeep restore's end of stale access, through the one revocation path with the Tenant scope.
            GRANT SELECT (tenant_id, ended_at) ON user_session TO gk_cli;
            GRANT UPDATE (ended_at, end_reason) ON user_session TO gk_cli;
            GRANT SELECT (tenant_id, status) ON "authorization" TO gk_cli;
            GRANT UPDATE (status, concurrency_token) ON "authorization" TO gk_cli;
            GRANT SELECT (tenant_id, status) ON token TO gk_cli;
            GRANT UPDATE (status, concurrency_token) ON token TO gk_cli;

            -- and of every live Admin Session.
            GRANT SELECT (admin_id, ended_at, idle_expires_at, absolute_expires_at) ON admin_session TO gk_cli;
            GRANT UPDATE (ended_at, end_reason) ON admin_session TO gk_cli;
            """);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
