import type { AdminTenant } from '@gatekeep/api-client';
import {
  Banner,
  Button,
  ConfirmModal,
  ErrorReference,
  SectionPage,
  Segmented,
  SettingsRow,
  SkeletonRows,
  Toggle,
  useMessages,
  useToast,
} from '@gatekeep/ui/admin';
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { api } from '../session';
import { useCapabilities } from './capabilities';
import { fillNodes } from './DeleteTenantModal';
import type { ShellRequest } from './CredentialsPage';
import { ForbiddenPage } from './ForbiddenPage';
import { needsFreshAssertion, type FreshAssertion } from './freshAssertion';
import { lowersPolicy, mfaChanged, mfaSettingsOf, outgoingSettings, type MfaPolicy, type MfaSettings } from './mfa';
import styles from './MfaPolicyPage.module.css';
import { confirmationText } from './TenantSettingsPage';
import { useUnsavedChanges } from './unsavedChanges';

type Failure = { code: string; traceId: string };

type Load =
  | { kind: 'loading' }
  | { kind: 'ready'; settings: MfaSettings }
  | { kind: 'forbidden'; failure: Failure }
  | { kind: 'failed'; failure: Failure };

/** Why the last save didn't happen, shown above the cards. */
type Refusal = { kind: 'saveFailed'; failure: Failure } | { kind: 'forbidden' } | { kind: 'notActive' } | null;

/** What the lowering modal's re-authentication slot shows (UX-DR17): nothing, the sheet's prompt, or a failure. */
type Slot = { kind: 'none' } | { kind: 'prompt' } | { kind: 'failed'; text: string };

/** A refusal's code and trace ID, as far as the answer carries them: a bodiless 503 has neither. */
function failureOf(result: { ok: boolean; problem?: { code?: string; traceId?: string } | null } | null): Failure {
  const problem = result && !result.ok ? result.problem : null;
  return { code: problem?.code ?? 'unavailable', traceId: problem?.traceId ?? '' };
}

export interface MfaPolicyPageProps {
  request: ShellRequest;
  fresh: FreshAssertion;
  /** The path Tenant this page was mounted with: every request it sends names this one. */
  tenantId: string;
  /** The path Tenant as the switcher lists it, for its name, or null when unlisted. */
  tenant: AdminTenant | null;
}

/**
 * Multi-factor auth (Story 6.4; the design's Multi-factor authentication as its Delta changes it): Require MFA, Never or
 * Always only, and the Factors Users may use, an authenticator app and security keys, each a toggle row. Only a Tenant
 * Owner (tenant.mfa_policy.manage) saves, from the header, with a toast; an Editor sees it read-only, "Tenant Owner only",
 * and a Viewer gets the view-only banner. Under Never only, the Require MFA card also holds the email recovery switch
 * for Passkey-only Users (Story 6.9a); under Always it is hidden and its stored value kept. A lowering, Always to Never or
 * allowing email recovery under Never, first opens a modal naming the action and the Tenant; its confirm sends the change and, on the server's 403 fresh_assertion_required, confirms it's the Admin inside the same
 * modal and sends it once more (UX-DR17). Nothing here enforces the policy at sign-in. The server decides every request:
 * the page follows the capability lists, never a role (AD-20).
 */
export function MfaPolicyPage({ request, fresh, tenantId, tenant }: MfaPolicyPageProps) {
  const messages = useMessages();
  const toast = useToast();
  const { has, tenantCapabilities } = useCapabilities();
  const [load, setLoad] = useState<Load>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  const [draft, setDraft] = useState<MfaSettings>({ policy: 'never', totp: true, securityKey: true, emailRecovery: false });
  const [refusal, setRefusal] = useState<Refusal>(null);
  const [saving, setSaving] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [slot, setSlot] = useState<Slot>({ kind: 'none' });
  // Set at once, before React re-renders, so a second press sends nothing.
  const inFlight = useRef(false);

  const canManage = has('tenant.mfa_policy.manage');
  const viewOnly = ![...tenantCapabilities].some((capability) => capability.startsWith('tenant.') && capability.endsWith('.manage'));
  const stored = load.kind === 'ready' ? load.settings : null;
  // Under Always the email recovery switch is hidden: its stored value is what is sent, so the hidden switch never counts.
  const outgoing = stored !== null ? outgoingSettings(stored, draft) : draft;
  const dirty = canManage && stored !== null && mfaChanged(outgoing, stored);
  useUnsavedChanges(dirty && !saving);

  /** The settings as the server holds them now, or why they couldn't be read. */
  const read = useCallback(
    async (signal?: AbortSignal): Promise<Load> => {
      let result;
      try {
        result = await request('get', () => api.getTenantMfaSettings(tenantId), signal);
      } catch {
        result = null;
      }
      const settings = result?.ok ? mfaSettingsOf(result.data) : null;
      if (settings) return { kind: 'ready', settings };
      if (result !== null && !result.ok && result.status === 403 && result.problem?.code === 'access_denied')
        return { kind: 'forbidden', failure: failureOf(result) };
      return { kind: 'failed', failure: failureOf(result) };
    },
    [request, tenantId],
  );

  useEffect(() => {
    const controller = new AbortController();
    setLoad({ kind: 'loading' });
    void read(controller.signal).then((next) => {
      if (controller.signal.aborted) return;
      setLoad(next);
      if (next.kind === 'ready') setDraft(next.settings);
    });
    return () => controller.abort();
  }, [read, attempt]);

  /** After a refusal, the settings as the server holds them now, the Admin's choices kept: null when the reread failed. */
  const refresh = useCallback(async (): Promise<MfaSettings | null> => {
    const next = await read();
    if (next.kind !== 'ready') return null;
    setLoad(next);
    return next.settings;
  }, [read]);

  /**
   * Sends the draft and shows what it came to. From the lowering modal it goes through the fresh assertion, which
   * confirms only on the server's 403 fresh_assertion_required. Any other change is sent plainly; should the server answer
   * that it needs a confirmation after all (the policy became Always elsewhere), the settings are read again and the
   * modal opens only if the change is still a lowering, so the sheet still comes only after it; a failed reread is a
   * failed save.
   */
  const send = useCallback(
    async (next: MfaSettings, lowering: boolean) => {
      if (inFlight.current) return;
      inFlight.current = true;
      setSaving(true);
      setRefusal(null);
      if (lowering) setSlot({ kind: 'prompt' });

      const put = () =>
        request('put', () =>
          api.setTenantMfaSettings(tenantId, {
            policy: next.policy,
            factors: { totp: next.totp, securityKey: next.securityKey },
            emailRecovery: next.emailRecovery,
          }),
        );
      let answer: Awaited<ReturnType<typeof put>> | null = null;
      try {
        if (lowering) {
          const outcome = await fresh.withFreshAssertion({ action: 'tenant.mfa_policy.manage', target: null, tenantId }, put);
          if (outcome.kind === 'unconfirmed') {
            inFlight.current = false;
            setSaving(false);
            setSlot({ kind: 'failed', text: confirmationText(outcome.confirmation, messages) });
            return;
          }
          answer = outcome.answer;
        } else {
          answer = await put();
        }
      } catch {
        answer = null;
      }

      const saved = answer?.ok ? mfaSettingsOf(answer.data) : null;
      if (!lowering && needsFreshAssertion(answer && !answer.ok ? answer : null)) {
        // The policy may be Always on the server now: read it, still in flight so a second press sends nothing, and
        // confirm in the modal first only when the change is still a lowering.
        const refreshed = await refresh();
        inFlight.current = false;
        setSaving(false);
        setSlot({ kind: 'none' });
        if (refreshed !== null && lowersPolicy(refreshed, next)) {
          setConfirming(true);
          return;
        }
        setConfirming(false);
        setRefusal({ kind: 'saveFailed', failure: failureOf(answer) });
        return;
      }

      inFlight.current = false;
      setSaving(false);

      if (saved) {
        setConfirming(false);
        setSlot({ kind: 'none' });
        setLoad({ kind: 'ready', settings: saved });
        setDraft(saved);
        toast(messages.mfaSaved);
        return;
      }
      if (answer?.status === 401) {
        // The renewal brought the Admin back and didn't send it again: the choices are kept.
        setConfirming(false);
        setSlot({ kind: 'none' });
        return;
      }
      // Every other refusal: the settings are read again, so the page shows what the server holds.
      setConfirming(false);
      setSlot({ kind: 'none' });
      void refresh();
      const problem = answer && !answer.ok ? (answer.problem ?? null) : null;
      if (answer?.status === 409 && problem?.code === 'tenant_mismatch') {
        // The shell's banner names both Tenants: nothing else here.
        return;
      }
      if (answer?.status === 409 && problem?.code === 'tenant_not_active') {
        setRefusal({ kind: 'notActive' });
        return;
      }
      if (answer?.status === 403 && problem?.code !== 'fresh_assertion_required') {
        // access_denied, or the bodiless 403 of an earlier check: the server refuses this outright.
        setRefusal({ kind: 'forbidden' });
        return;
      }
      setRefusal({ kind: 'saveFailed', failure: failureOf(answer) });
    },
    [request, fresh, tenantId, messages, toast, refresh],
  );

  /**
   * Saves the draft. A change that lowers the bar against the page's settings first reads them again, still in flight so a
   * second press sends nothing: the modal, and whether one is needed at all, follow what the server holds now. Should the
   * policy have changed elsewhere, the page shows the settings as they are instead of saving, for the Admin to choose
   * again; a failed reread is a failed save.
   */
  async function save() {
    if (!canManage || stored === null || inFlight.current) return;
    if (!lowersPolicy(stored, outgoing)) {
      void send(outgoing, false);
      return;
    }
    inFlight.current = true;
    setSaving(true);
    setRefusal(null);
    const now = await read();
    inFlight.current = false;
    setSaving(false);
    if (now.kind === 'forbidden') {
      setLoad(now);
      return;
    }
    if (now.kind === 'failed') {
      setRefusal({ kind: 'saveFailed', failure: now.failure });
      return;
    }
    if (now.kind !== 'ready') return;
    setLoad(now);
    if (now.settings.policy !== stored.policy) {
      setDraft(now.settings);
      return;
    }
    const next = outgoingSettings(now.settings, draft);
    if (lowersPolicy(now.settings, next)) {
      setSlot({ kind: 'none' });
      setConfirming(true);
      return;
    }
    if (mfaChanged(next, now.settings)) void send(next, false);
  }

  function closeModal() {
    if (saving) return;
    setConfirming(false);
    setSlot({ kind: 'none' });
  }

  if (load.kind === 'forbidden') return <ForbiddenPage code={load.failure.code} traceId={load.failure.traceId} />;

  const editable = canManage && !saving;
  // The lowering modal names what lowers: Always to Never, or else allowing email recovery under Never (Story 6.9a).
  // Both from the settings as read again before the modal opened, so the modal names what the server would lower.
  const stopsRequiring = stored?.policy === 'always' && draft.policy === 'never';
  const policyOptions: { value: MfaPolicy; label: string }[] = [
    { value: 'never', label: messages.mfaPolicyNever },
    { value: 'always', label: messages.mfaPolicyAlways },
  ];

  let body: ReactNode;
  if (load.kind === 'loading') {
    body = <SkeletonRows rows={3} caption={false} />;
  } else if (load.kind === 'failed') {
    body = (
      <Banner tone="bad" action={{ label: messages.retry, onClick: () => setAttempt((n) => n + 1) }} data-testid="mfa-load-failed">
        <p>{messages.loadFailed}</p>
        <ErrorReference code={load.failure.code} traceId={load.failure.traceId} />
      </Banner>
    );
  } else {
    body = (
      <div className={styles.layout} data-testid="mfa-settings">
        {refusal?.kind === 'forbidden' && (
          <Banner tone="bad" data-testid="mfa-forbidden">
            {messages.actionForbidden}
          </Banner>
        )}
        {refusal?.kind === 'notActive' && (
          <Banner tone="warn" data-testid="mfa-not-active">
            {messages.tenantNotActive}
          </Banner>
        )}
        {refusal?.kind === 'saveFailed' && (
          <Banner tone="bad" data-testid="mfa-save-failed">
            <p>{messages.mfaSaveFailed}</p>
            <ErrorReference code={refusal.failure.code} traceId={refusal.failure.traceId} />
          </Banner>
        )}
        {!canManage && !viewOnly && (
          <p className={styles.note} data-testid="mfa-owner-only">
            {messages.tenantOwnerOnly}
          </p>
        )}
        <div className={styles.cards}>
          <section className={styles.card} aria-labelledby="mfa-factors-heading">
            <header className={styles.cardHeader}>
              <h2 id="mfa-factors-heading">{messages.mfaFactors}</h2>
            </header>
            <div className={styles.rows}>
              <SettingsRow label={messages.mfaTotp} description={messages.mfaTotpDescription}>
                <Toggle
                  label={messages.mfaTotp}
                  hideLabel
                  checked={draft.totp}
                  disabled={!editable}
                  onCheckedChange={(on) => setDraft((now) => ({ ...now, totp: on }))}
                  data-testid="mfa-totp"
                />
              </SettingsRow>
              <SettingsRow label={messages.mfaSecurityKey} description={messages.mfaSecurityKeyDescription}>
                <Toggle
                  label={messages.mfaSecurityKey}
                  hideLabel
                  checked={draft.securityKey}
                  disabled={!editable}
                  onCheckedChange={(on) => setDraft((now) => ({ ...now, securityKey: on }))}
                  data-testid="mfa-security-key"
                />
              </SettingsRow>
            </div>
          </section>
          <section className={styles.card} aria-labelledby="mfa-require-heading" data-testid="mfa-require">
            <header className={styles.cardHeader}>
              <h2 id="mfa-require-heading">{messages.mfaRequire}</h2>
              <p className={styles.note}>{messages.mfaRequireDescription}</p>
            </header>
            <div className={styles.cardBody}>
              <Segmented
                label={messages.mfaRequire}
                hideLabel
                options={policyOptions}
                value={draft.policy}
                disabled={!editable}
                onChange={(value) => {
                  if (value === 'never' || value === 'always') setDraft((now) => ({ ...now, policy: value }));
                }}
              />
            </div>
            {draft.policy === 'never' && (
              <div className={styles.rows} data-testid="mfa-email-recovery-row">
                <SettingsRow label={messages.mfaEmailRecovery} description={messages.mfaEmailRecoveryDescription}>
                  <Toggle
                    label={messages.mfaEmailRecovery}
                    hideLabel
                    checked={draft.emailRecovery}
                    disabled={!editable}
                    onCheckedChange={(on) => setDraft((now) => ({ ...now, emailRecovery: on }))}
                    data-testid="mfa-email-recovery"
                  />
                </SettingsRow>
              </div>
            )}
          </section>
        </div>
      </div>
    );
  }

  return (
    <SectionPage
      title={messages.mfaTitle}
      actions={
        canManage && load.kind === 'ready' ? (
          <Button type="button" variant="primary" pending={saving && !confirming} onClick={() => void save()} data-testid="mfa-save">
            {messages.mfaSave}
          </Button>
        ) : undefined
      }
      data-testid="mfa-page"
    >
      {viewOnly && (
        <Banner tone="info" live={false} data-testid="tenant-view-only">
          {messages.tenantViewOnly}
        </Banner>
      )}
      {body}
      <ConfirmModal
        open={confirming}
        onCancel={closeModal}
        onConfirm={() => void send(outgoing, true)}
        tone="destructive"
        title={stopsRequiring ? messages.mfaLowerTitle : messages.mfaEmailRecoveryTitle}
        confirmLabel={stopsRequiring ? messages.mfaLowerConfirm : messages.mfaEmailRecoveryConfirm}
        pending={saving}
        reauthentication={
          slot.kind === 'prompt' ? (
            <p data-testid="fresh-assertion-prompt">{messages.freshAssertionPrompt}</p>
          ) : slot.kind === 'failed' ? (
            <Banner tone="bad" data-testid="fresh-assertion-failed">
              {slot.text}
            </Banner>
          ) : null
        }
        data-testid="lower-mfa"
      >
        <p>
          {fillNodes(stopsRequiring ? messages.mfaLowerBody : messages.mfaEmailRecoveryBody, {
            name: <bdi>{tenant?.name ?? tenantId}</bdi>,
          })}
          {stopsRequiring && outgoing.emailRecovery && <> {messages.mfaLowerBodyEmailRecovery}</>}
        </p>
      </ConfirmModal>
    </SectionPage>
  );
}
