using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Gatekeep.Adapters.Postgres.Migrations;

/// <summary>
/// Story 6.9b (FR-27): a Passkey-only User recovers by email, after a 24-hour delay, where the Tenant allows it (Story 6.9a).
/// <list type="bullet">
/// <item>Identity's <c>email_recovery</c>: one recovery of one User, from its start to its end. It waits until
/// <c>ready_at</c>, then (<c>ready_sent_at</c>) its enrol link is out, and it ends cancelled, completed, or ended with a
/// reason. At most one live recovery stands per User, bound to the address it started under (<c>email_sha256</c>, the SHA-256
/// of the lower-cased email), so a changed address ends or refuses it. It holds a pending Passkey registration's challenge only as its
/// SHA-256, with its expiry. <c>gk_hosted</c> starts, cancels and completes recoveries; <c>gk_worker</c>'s ready job marks
/// one ready or ended, and its purges delete them, so it also deletes.</item>
/// <item><c>one_time_token</c> gains three purposes, each naming no credential: <c>email_recovery_offer</c> (Forgot password's
/// offer to a Passkey-only User), <c>email_recovery_cancel</c> and <c>email_recovery_enrol</c>, the last two naming their
/// recovery in the new <c>email_recovery_id</c>. Host.Hosted inserts all three; <c>gk_worker</c>'s ready job reads a
/// credential's kind to decide whether the User still holds a Passkey.</item>
/// <item><c>email_template</c> may override the three new templates.</item>
/// <item>The job guard is re-rendered with <c>notifications.email_recovery.ready</c>, for one Tenant, enqueued by
/// <c>gk_hosted</c> when a recovery starts and run by <c>gk_worker</c> once it is due.</item>
/// </list>
/// It changes no earlier migration.
/// </summary>
[DbContext(typeof(MigrationsContext))]
[Migration("20261230000000_AddEmailRecovery")]
public sealed class Migration20261230000000AddEmailRecovery : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql(
            """
            CREATE TABLE email_recovery (
              tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
              id uuid NOT NULL,
              user_id uuid NOT NULL,
              application_id uuid NULL,
              created_at timestamptz NOT NULL DEFAULT now(),
              ready_at timestamptz NOT NULL,
              ready_sent_at timestamptz NULL,
              cancelled_at timestamptz NULL,
              completed_at timestamptz NULL,
              ended_at timestamptz NULL,
              ended_reason text NULL CONSTRAINT email_recovery_ended_reason CHECK (
                ended_reason IN ('ineligible', 'expired', 'undelivered', 'address_changed')),
              -- The address the recovery is bound to: SHA-256 of the User's email, lower-cased, when it started.
              email_sha256 bytea NOT NULL CONSTRAINT email_recovery_email_length CHECK (octet_length(email_sha256) = 32),
              passkey_challenge_sha256 bytea NULL CONSTRAINT email_recovery_challenge_length CHECK (octet_length(passkey_challenge_sha256) = 32),
              passkey_challenge_expires_at timestamptz NULL,
              PRIMARY KEY (tenant_id, id),
              CONSTRAINT email_recovery_ready_after_creation CHECK (ready_at > created_at),
              CONSTRAINT email_recovery_ended_with_reason CHECK ((ended_at IS NULL) = (ended_reason IS NULL)),
              CONSTRAINT email_recovery_challenge_with_expiry CHECK ((passkey_challenge_sha256 IS NULL) = (passkey_challenge_expires_at IS NULL)),
              FOREIGN KEY (tenant_id, user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT
            );

            -- One live recovery per User: a second start finds the first.
            CREATE UNIQUE INDEX email_recovery_live ON email_recovery (tenant_id, user_id)
              WHERE ended_at IS NULL AND cancelled_at IS NULL AND completed_at IS NULL;
            CREATE INDEX email_recovery_user ON email_recovery (tenant_id, user_id);

            ALTER TABLE email_recovery ENABLE ROW LEVEL SECURITY;
            ALTER TABLE email_recovery FORCE ROW LEVEL SECURITY;

            CREATE POLICY email_recovery_permissive ON email_recovery
              AS PERMISSIVE FOR ALL
              USING (true)
              WITH CHECK (true);

            CREATE POLICY email_recovery_tenant ON email_recovery
              AS RESTRICTIVE FOR ALL
              USING (tenant_id = current_setting('gatekeep.tenant_id')::uuid)
              WITH CHECK (tenant_id = current_setting('gatekeep.tenant_id')::uuid);

            -- No row reaches a Tenant once its deletion has started (Story 1.29).
            CREATE TRIGGER tenant_row_guard BEFORE INSERT ON email_recovery
              FOR EACH ROW EXECUTE FUNCTION tenant_row_guard('creating', 'active');

            -- Host.Hosted starts a recovery, cancels it, holds its Passkey challenge and completes it.
            GRANT SELECT, INSERT ON email_recovery TO gk_hosted;
            GRANT UPDATE (cancelled_at, completed_at, ended_at, ended_reason, passkey_challenge_sha256, passkey_challenge_expires_at)
              ON email_recovery TO gk_hosted;

            -- Host.Worker: the ready job marks a recovery ready or ended; a Tenant's deletion and a deleted User's purge delete it.
            GRANT SELECT, DELETE ON email_recovery TO gk_worker;
            GRANT UPDATE (ready_sent_at, ended_at, ended_reason) ON email_recovery TO gk_worker;

            -- Three purposes, none naming a credential; a cancel or enrol link names its recovery, and only those do.
            ALTER TABLE one_time_token
              DROP CONSTRAINT one_time_token_purpose,
              ADD CONSTRAINT one_time_token_purpose CHECK (purpose IN (
                'email_verification', 'password_reset', 'account_setup',
                'email_recovery_offer', 'email_recovery_cancel', 'email_recovery_enrol')),
              DROP CONSTRAINT one_time_token_credential_required,
              ADD CONSTRAINT one_time_token_credential_required CHECK (
                purpose IN ('account_setup', 'email_recovery_offer', 'email_recovery_cancel', 'email_recovery_enrol') OR credential_id IS NOT NULL),
              DROP CONSTRAINT one_time_token_setup_credential,
              ADD CONSTRAINT one_time_token_setup_credential CHECK (
                purpose IN ('email_verification', 'password_reset') OR credential_id IS NULL);

            -- Validating the new reference reads every Tenant's rows, which forced row-level security would refuse the
            -- owner, so it is lifted for the check only, inside this one transaction, and put back at once.
            ALTER TABLE one_time_token NO FORCE ROW LEVEL SECURITY;
            ALTER TABLE email_recovery NO FORCE ROW LEVEL SECURITY;

            ALTER TABLE one_time_token
              ADD COLUMN email_recovery_id uuid NULL,
              ADD CONSTRAINT one_time_token_email_recovery CHECK (
                (purpose IN ('email_recovery_cancel', 'email_recovery_enrol')) = (email_recovery_id IS NOT NULL)),
              ADD CONSTRAINT one_time_token_email_recovery_fkey
                FOREIGN KEY (tenant_id, email_recovery_id) REFERENCES email_recovery (tenant_id, id) ON DELETE RESTRICT;

            ALTER TABLE one_time_token FORCE ROW LEVEL SECURITY;
            ALTER TABLE email_recovery FORCE ROW LEVEL SECURITY;

            CREATE INDEX one_time_token_email_recovery ON one_time_token (tenant_id, email_recovery_id) WHERE email_recovery_id IS NOT NULL;

            -- Host.Worker: the ready job reads whether the User still holds a Passkey by its credentials' kind, never a credential
            -- ID or public key.
            GRANT SELECT (kind) ON webauthn_credential TO gk_worker;

            -- A Tenant may override the three recovery emails as it does the others.
            ALTER TABLE email_template
              DROP CONSTRAINT email_template_id,
              ADD CONSTRAINT email_template_id CHECK (template_id IN (
                '01930000-0000-7000-8000-0000000045e1',
                '01930000-0000-7000-8000-0000000045e2',
                '01930000-0000-7000-8000-0000000045e3',
                '01930000-0000-7000-8000-0000000045e4',
                '01930000-0000-7000-8000-0000000045e5',
                '01930000-0000-7000-8000-0000000045e6',
                '01930000-0000-7000-8000-0000000045e7',
                '01930000-0000-7000-8000-0000000045e8'));

            -- BEGIN rendered guard
            CREATE OR REPLACE FUNCTION job_guard_insert() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              -- The CHECK constraint refuses neither or both, so such a row isn't judged here.
              IF (NEW.tenant_id IS NULL) IS DISTINCT FROM NEW.deployment_wide THEN
                RETURN NEW;
              END IF;

              -- An unset Tenant raises, as the row-level security policies do.
              IF NEW.tenant_id IS NOT NULL AND NEW.tenant_id <> current_setting('gatekeep.tenant_id')::uuid THEN
                RAISE EXCEPTION 'a job can''t be enqueued for another Tenant';
              END IF;

              IF NEW.deployment_wide AND coalesce(current_setting('gatekeep.tenant_id', true), '') <> '' THEN
                RAISE EXCEPTION 'a Deployment-wide job can''t be enqueued in a Tenant scope';
              END IF;

              CASE NEW.type
                WHEN 'audit.chain.purge' THEN
                  IF NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is for one Tenant', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'audit.retention.apply' THEN
                  IF NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is for one Tenant', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'audit.retention.deployment' THEN
                  IF NOT NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is Deployment-wide', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'audit.retention.sweep' THEN
                  IF NOT NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is Deployment-wide', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'keys.signing_key.destroy' THEN
                  IF NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is for one Tenant', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_admin', 'gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'keys.signing_keys.rotate' THEN
                  IF NOT NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is Deployment-wide', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'keys.tenant_keys.backfill' THEN
                  IF NOT NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is Deployment-wide', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'keys.transit_keys.sweep' THEN
                  IF NOT NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is Deployment-wide', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'notifications.email.send' THEN
                  IF NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is for one Tenant', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_admin', 'gk_hosted', 'gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'notifications.email_recovery.ready' THEN
                  IF NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is for one Tenant', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_hosted'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'operations.job.purge' THEN
                  IF NOT NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is Deployment-wide', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'operations.operation.run' THEN
                  IF NOT NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is Deployment-wide', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_admin', 'gk_cli', 'gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'operations.operation.step' THEN
                  IF NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is for one Tenant', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'sessions.expired_state.purge' THEN
                  IF NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is for one Tenant', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                WHEN 'sessions.expired_state.sweep' THEN
                  IF NOT NEW.deployment_wide THEN
                    RAISE EXCEPTION 'job type % is Deployment-wide', NEW.type;
                  END IF;
                  IF NOT (current_user::text = ANY (ARRAY['gk_worker'])) THEN
                    RAISE EXCEPTION 'job type % can''t be enqueued by %', NEW.type, current_user;
                  END IF;
                ELSE
                  RAISE EXCEPTION 'job type % isn''t in the registry', NEW.type;
              END CASE;

              -- A job always starts unclaimed, whatever the enqueuer sent.
              NEW.status := 'pending';
              NEW.attempts := 0;
              NEW.locked_until := NULL;
              NEW.failure_code := NULL;
              NEW.finished_at := NULL;
              NEW.created_at := now();
              NEW.run_after := coalesce(NEW.run_after, now());

              RETURN NEW;
            END
            $$;
            -- END rendered guard
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException("Migrations are forward-only.");
}
