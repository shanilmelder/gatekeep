import type { TenantLogEvent, TenantLogEventDetail } from '@gatekeep/api-client';
import { Banner, ErrorReference, EventDrawer, SkeletonRows, useMessages, type EventSummaryRow } from '@gatekeep/ui/admin';
import { useEffect, useState } from 'react';
import { api } from '../session';
import type { ShellRequest } from './CredentialsPage';
import styles from './LogsPage.module.css';
import { eventSummary } from './logEvent';
import type { LogScope } from './LogsPage';

/** A read's failure: its status, when the server answered, and the problem's code and trace ID. */
interface EventFailure {
  status: number | null;
  code: string;
  traceId: string;
}

type EventRead = { kind: 'ready'; event: TenantLogEventDetail } | { kind: 'failed'; failure: EventFailure };

/** One event of the scope's Log, opened (Stories 7.5 and 7.7). A 2xx without the event's fields is a failure. */
export async function readLogEvent(request: ShellRequest, scope: LogScope, eventId: string, signal?: AbortSignal): Promise<EventRead> {
  try {
    const result = await request(
      'get',
      () => (scope.kind === 'deployment' ? api.getDeploymentLogEvent(eventId) : api.getTenantLogEvent(scope.tenantId, eventId)),
      signal,
    );
    if (result.ok) {
      const event = result.data;
      if (event && typeof event.id === 'string' && typeof event.type === 'string' && event.actor) return { kind: 'ready', event };
      return { kind: 'failed', failure: { status: null, code: '', traceId: '' } };
    }
    return { kind: 'failed', failure: { status: result.status, code: result.problem?.code ?? '', traceId: result.problem?.traceId ?? '' } };
  } catch {
    // A lost connection, or a read abandoned with its drawer: the caller checks its signal.
    return { kind: 'failed', failure: { status: null, code: '', traceId: '' } };
  }
}

export interface LogEventDrawerProps {
  request: ShellRequest;
  /** The Log the event is in. Pass a stable value: a new scope reads the event again. */
  scope: LogScope;
  /** The open row, or null when the drawer is shut. */
  opened: TenantLogEvent | null;
  /** Esc or Close: the owner sets `opened` to null. */
  onClose: () => void;
}

/**
 * The event drawer (Story 7.5, UX-DR18), shared by the Logs pages (Stories 7.4 and 7.7) and a User's History tab
 * (Story 7.6). Each opened row, and each Retry, reads `GET …/logs/{eventId}` with its own AbortController: skeleton rows
 * while it loads, a banner with Retry when it fails (a 404 without Retry), then the code badge, the summary rows and,
 * only when the server sent `raw`, the raw JSON with Copy JSON; otherwise the limited note. The server decides `raw`;
 * nothing here checks a capability. Esc and Close shut it; nothing of it is kept in the URL.
 */
export function LogEventDrawer({ request, scope, opened, onClose }: LogEventDrawerProps) {
  const messages = useMessages();
  const [currentRead, setEventRead] = useState<EventRead | null>(null);
  const [eventAttempt, setEventAttempt] = useState(0);

  const openedId = opened?.id ?? null;
  useEffect(() => {
    // A shut drawer, or a newly opened row, holds nothing of the earlier read.
    setEventRead(null);
    if (openedId === null) return;
    const controller = new AbortController();
    void readLogEvent(request, scope, openedId, controller.signal).then((result) => {
      if (!controller.signal.aborted) setEventRead(result);
    });
    return () => controller.abort();
  }, [request, scope, openedId, eventAttempt]);

  // Only a read of the open row counts: one of a row opened before shows as loading, so nothing
  // of the earlier event paints under the new one before its read starts.
  const eventRead = currentRead?.kind === 'ready' && currentRead.event.id !== openedId ? null : currentRead;
  // The drawer's header comes from the event once read, from its row until then.
  const shown = eventRead?.kind === 'ready' ? eventRead.event : opened;
  const summary: EventSummaryRow[] =
    eventRead?.kind === 'ready'
      ? eventSummary(
          eventRead.event,
          {
            time: messages.logsColumnTime,
            actor: messages.logsEventActor,
            target: messages.logsEventTarget,
            user: messages.logsColumnUser,
            application: messages.logsColumnApplication,
            ipAddress: messages.logsEventIpAddress,
            userAgent: messages.logsEventUserAgent,
            email: messages.logsEventEmail,
          },
          scope.kind,
        ).map((line) => ({
          key: line.key,
          label: line.label,
          value: line.code ? <code className={styles.reference}>{line.value}</code> : line.value,
        }))
      : [];
  const missing = eventRead?.kind === 'failed' && eventRead.failure.status === 404;
  const eventStatus =
    opened === null ? undefined : eventRead === null ? (
      <SkeletonRows rows={4} columns={2} caption={false} />
    ) : eventRead.kind === 'failed' ? (
      <Banner
        tone="bad"
        action={missing ? undefined : { label: messages.retry, onClick: () => setEventAttempt((n) => n + 1) }}
        data-testid={missing ? 'log-event-not-found' : 'log-event-failed'}
      >
        <p>
          {missing
            ? scope.kind === 'deployment'
              ? messages.logsDeploymentEventNotFound
              : messages.logsEventNotFound
            : messages.logsEventLoadFailed}
        </p>
        <ErrorReference code={eventRead.failure.code || 'unavailable'} traceId={eventRead.failure.traceId} />
      </Banner>
    ) : undefined;
  const drawer = {
    open: opened !== null,
    onClose,
    code: shown?.type ?? '',
    outcome: shown?.outcome === 'failure' ? ('failure' as const) : ('success' as const),
    title: shown ? (shown.summary ?? shown.type) : '',
    summary,
    status: eventStatus,
    'data-testid': 'log-event',
  };
  const raw = eventRead?.kind === 'ready' ? eventRead.event.raw : null;

  return raw != null ? <EventDrawer {...drawer} canSeeRaw raw={raw} /> : <EventDrawer {...drawer} canSeeRaw={false} />;
}
