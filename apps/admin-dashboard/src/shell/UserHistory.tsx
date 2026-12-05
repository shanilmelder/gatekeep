import type { TenantLogEvent, TenantLogsResponse } from '@gatekeep/api-client';
import {
  Banner,
  Button,
  CodeBadge,
  DataTable,
  EmptyState,
  ErrorReference,
  SkeletonRows,
  useMessages,
  type DataTableColumn,
} from '@gatekeep/ui/admin';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ShellRequest } from './CredentialsPage';
import { LogEventDrawer } from './LogEventDrawer';
import { readLogs, type LogScope } from './LogsPage';
import styles from './LogsPage.module.css';
import { referenceOf, utcTime, type LogQuery } from './logs';

type HistoryRead = Awaited<ReturnType<typeof readLogs>>;

export interface UserHistoryProps {
  request: ShellRequest;
  tenantId: string;
  /** The User, by its usr_ public ID: the Log search takes it as `user`. */
  userId: string;
}

/**
 * A User's History tab (Story 7.6, FR-30, FR-40, UX `User · History`): the path Tenant's Log searched by the User's
 * usr_ ID, so the events whose Actor or target is that User, newest first, 50 at a time with Load more. Time (UTC), the
 * type as a code badge toned by its outcome, the catalogue's description and the Application. "No events yet" when
 * there are none; a failure is a banner with Retry. No filters. Opening a row, by click or from its Description link
 * with the keyboard, opens the same event drawer as the Logs page, whose raw detail the server sends only to Editors and
 * Owners. Each read has its own AbortController, abandoned when a newer one starts or the tab leaves.
 */
export function UserHistory({ request, tenantId, userId }: UserHistoryProps) {
  const messages = useMessages();
  const scope = useMemo<LogScope>(() => ({ kind: 'tenant', tenantId }), [tenantId]);
  const query = useMemo<LogQuery>(() => ({ user: userId }), [userId]);
  const [read, setRead] = useState<HistoryRead | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [more, setMore] = useState<'idle' | 'loading' | 'failed'>('idle');
  // The tab's own life: a late Load more answer after a Retry or unmount lands nowhere.
  const alive = useRef(new AbortController());
  const [opened, setOpened] = useState<TenantLogEvent | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    alive.current = controller;
    setRead(null);
    setMore('idle');
    setOpened(null);
    void readLogs(request, scope, query, undefined, controller.signal).then((result) => {
      if (!controller.signal.aborted) setRead(result);
    });
    return () => controller.abort();
  }, [request, scope, query, attempt]);

  const closeEvent = useCallback(() => setOpened(null), []);

  const loadMore = useCallback(async () => {
    if (read?.kind !== 'ready' || read.list.nextCursor == null || more === 'loading') return;
    const signal = alive.current.signal;
    setMore('loading');
    const next = await readLogs(request, scope, query, read.list.nextCursor, signal);
    if (signal.aborted) return;
    if (next.kind === 'failed') {
      setMore('failed');
      return;
    }
    const list: TenantLogsResponse = { events: [...read.list.events, ...next.list.events], nextCursor: next.list.nextCursor };
    setRead({ kind: 'ready', list });
    setMore('idle');
  }, [read, more, request, scope, query]);

  const columns: DataTableColumn<TenantLogEvent>[] = [
    { key: 'time', header: messages.logsColumnTime, cell: (row) => <span className={styles.time}>{utcTime(row.occurredAt)}</span> },
    {
      key: 'type',
      header: messages.logsColumnType,
      cell: (row) => <CodeBadge outcome={row.outcome === 'failure' ? 'failure' : 'success'}>{row.type}</CodeBadge>,
    },
    { key: 'description', header: messages.logsColumnDescription, rowHeader: true, rowLink: true, cell: (row) => row.summary ?? row.type },
    {
      key: 'application',
      header: messages.logsColumnApplication,
      cell: (row) => {
        const id = referenceOf(row, 'client');
        return id === null ? null : <code className={styles.reference}>{id}</code>;
      },
    },
  ];

  return (
    <div className={styles.page} data-testid="user-history">
      {read === null && <SkeletonRows rows={3} columns={4} caption={false} />}
      {read?.kind === 'failed' && (
        <Banner tone="bad" action={{ label: messages.retry, onClick: () => setAttempt((n) => n + 1) }} data-testid="user-history-failed">
          <p>{messages.loadFailed}</p>
          <ErrorReference code={read.failure.code || 'unavailable'} traceId={read.failure.traceId} />
        </Banner>
      )}
      {read?.kind === 'ready' && (
        <div className={styles.page} data-testid="user-history-events">
          <DataTable
            caption={messages.userHistoryCaption}
            hideCaption
            columns={columns}
            rows={read.list.events}
            rowKey={(row) => row.id}
            onRowActivate={(row) => setOpened(row)}
            selectedKey={opened?.id}
            // Every loaded row on one page: Load more reads the next 50.
            pageSize={Math.max(read.list.events.length, 1)}
            empty={<EmptyState message={messages.userHistoryEmpty} />}
          />
          {more === 'failed' && (
            <Banner tone="bad" action={{ label: messages.retry, onClick: () => void loadMore() }} data-testid="user-history-more-failed">
              {messages.loadFailed}
            </Banner>
          )}
          {read.list.nextCursor != null && more !== 'failed' && (
            <div>
              <Button variant="secondary" pending={more === 'loading'} onClick={() => void loadMore()} data-testid="user-history-load-more">
                {messages.logsLoadMore}
              </Button>
            </div>
          )}
        </div>
      )}
      <LogEventDrawer request={request} scope={scope} opened={opened} onClose={closeEvent} />
    </div>
  );
}
