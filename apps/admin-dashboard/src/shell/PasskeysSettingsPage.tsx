import { Banner, Button, ErrorReference, SectionPage, SettingsRow, SkeletonRows, Toggle, useMessages, useToast } from '@gatekeep/ui/admin';
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { api } from '../session';
import { useCapabilities } from './capabilities';
import type { ShellRequest } from './CredentialsPage';
import { ForbiddenPage } from './ForbiddenPage';
import styles from './PasskeysSettingsPage.module.css';
import { useUnsavedChanges } from './unsavedChanges';

type Failure = { code: string; traceId: string };

type Load =
  | { kind: 'loading' }
  | { kind: 'ready'; promptOff: boolean }
  | { kind: 'forbidden'; failure: Failure }
  | { kind: 'failed'; failure: Failure };

/** Why the last save didn't happen, shown above the form. */
type Refusal = { kind: 'saveFailed'; failure: Failure } | { kind: 'forbidden' } | { kind: 'notActive' } | null;

/** A refusal's code and trace ID, as far as the answer carries them: a bodiless 503 has neither. */
function failureOf(result: { ok: boolean; problem?: { code?: string; traceId?: string } | null } | null): Failure {
  const problem = result && !result.ok ? result.problem : null;
  return { code: problem?.code ?? 'unavailable', traceId: problem?.traceId ?? '' };
}

/** How a save's refusal reads above the form, or null when the shell already says it. */
function refusalOf(answer: { ok: boolean; status: number; problem?: { code?: string; traceId?: string } | null } | null): Refusal {
  const problem = answer && !answer.ok ? (answer.problem ?? null) : null;
  if (answer?.status === 409 && problem?.code === 'tenant_mismatch') return null;
  if (answer?.status === 409 && problem?.code === 'tenant_not_active') return { kind: 'notActive' };
  if (answer?.status === 403) return { kind: 'forbidden' };
  return { kind: 'saveFailed', failure: failureOf(answer) };
}

export interface PasskeysSettingsPageProps {
  request: ShellRequest;
  /** The path Tenant this page was mounted with: every request it sends names this one. */
  tenantId: string;
}

/**
 * Passkeys (Story 6.1): one row, "Offer a passkey after email verification", on when Hosted Login offers a User who just
 * verified their email at sign-up to create a passkey (the setting's promptOff false). tenant.settings.manage (Editors
 * and Owners) saves it, with a toast; anyone else sees it read-only. No statistics, no attestation or user-verification
 * choice and no "Enable passkeys" switch. The server decides every request: the page follows the capability lists, never
 * a role (AD-20).
 */
export function PasskeysSettingsPage({ request, tenantId }: PasskeysSettingsPageProps) {
  const messages = useMessages();
  const toast = useToast();
  const { has } = useCapabilities();
  const [load, setLoad] = useState<Load>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  const [offer, setOffer] = useState(true);
  const [refusal, setRefusal] = useState<Refusal>(null);
  const [saving, setSaving] = useState(false);
  // Set at once, before React re-renders, so a second press sends nothing.
  const inFlight = useRef(false);

  const canManage = has('tenant.settings.manage');
  const stored = load.kind === 'ready' ? load.promptOff : null;
  const dirty = canManage && stored !== null && offer !== !stored;
  useUnsavedChanges(dirty && !saving);

  useEffect(() => {
    const controller = new AbortController();
    setLoad({ kind: 'loading' });

    void (async () => {
      let result;
      try {
        result = await request('get', () => api.getTenantPasskeySettings(tenantId), controller.signal);
      } catch {
        result = null;
      }
      if (controller.signal.aborted) return;
      const settings = result?.ok ? result.data : undefined;
      if (settings && typeof settings.promptOff === 'boolean') {
        setLoad({ kind: 'ready', promptOff: settings.promptOff });
        setOffer(!settings.promptOff);
      } else if (result !== null && !result.ok && result.status === 403 && result.problem?.code === 'access_denied')
        setLoad({ kind: 'forbidden', failure: failureOf(result) });
      else setLoad({ kind: 'failed', failure: failureOf(result) });
    })();

    return () => controller.abort();
  }, [request, tenantId, attempt]);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManage || stored === null || inFlight.current) return;
    inFlight.current = true;
    setSaving(true);
    setRefusal(null);

    let answer;
    try {
      answer = await request('put', () => api.setTenantPasskeySettings(tenantId, { promptOff: !offer }));
    } catch {
      answer = null;
    }
    inFlight.current = false;
    setSaving(false);

    if (answer?.ok && answer.data && typeof answer.data.promptOff === 'boolean') {
      setLoad({ kind: 'ready', promptOff: answer.data.promptOff });
      setOffer(!answer.data.promptOff);
      toast(messages.passkeysSaved);
      return;
    }
    // The renewal brought the Admin back and didn't send it again: the choice is kept.
    if (answer?.status === 401) return;
    setRefusal(refusalOf(answer));
  }

  if (load.kind === 'forbidden') return <ForbiddenPage code={load.failure.code} traceId={load.failure.traceId} />;

  let body: ReactNode;
  if (load.kind === 'loading') {
    body = <SkeletonRows rows={1} caption={false} />;
  } else if (load.kind === 'failed') {
    body = (
      <Banner tone="bad" action={{ label: messages.retry, onClick: () => setAttempt((n) => n + 1) }} data-testid="passkeys-load-failed">
        <p>{messages.loadFailed}</p>
        <ErrorReference code={load.failure.code} traceId={load.failure.traceId} />
      </Banner>
    );
  } else {
    body = (
      <form className={styles.form} onSubmit={save} noValidate data-testid="passkeys-settings">
        {refusal?.kind === 'forbidden' && (
          <Banner tone="bad" data-testid="passkeys-forbidden">
            {messages.actionForbidden}
          </Banner>
        )}
        {refusal?.kind === 'notActive' && (
          <Banner tone="warn" data-testid="passkeys-not-active">
            {messages.tenantNotActive}
          </Banner>
        )}
        {refusal?.kind === 'saveFailed' && (
          <Banner tone="bad" data-testid="passkeys-save-failed">
            <p>{messages.passkeysSaveFailed}</p>
            <ErrorReference code={refusal.failure.code} traceId={refusal.failure.traceId} />
          </Banner>
        )}
        <section className={styles.card} aria-label={messages.navPasskeys}>
          <div className={styles.rows}>
            <SettingsRow label={messages.passkeysPrompt} description={messages.passkeysPromptDescription}>
              <Toggle
                label={messages.passkeysPrompt}
                hideLabel
                checked={offer}
                disabled={!canManage || saving}
                onCheckedChange={setOffer}
                data-testid="passkeys-prompt"
              />
            </SettingsRow>
          </div>
        </section>
        {canManage && (
          <div className={styles.actions}>
            <Button type="submit" variant="primary" pending={saving} data-testid="passkeys-save">
              {messages.passkeysSave}
            </Button>
          </div>
        )}
      </form>
    );
  }

  return (
    <SectionPage title={messages.navPasskeys} description={messages.passkeysDescription} data-testid="passkeys-page">
      {!canManage && (
        <Banner tone="info" live={false} data-testid="tenant-view-only">
          {messages.tenantViewOnly}
        </Banner>
      )}
      {body}
    </SectionPage>
  );
}
