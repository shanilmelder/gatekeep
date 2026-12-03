import type { UserDetailResponse, UserSessionResponse } from '@gatekeep/api-client';
import {
  Banner,
  CopyButton,
  DataTable,
  EmptyState,
  ErrorReference,
  SectionPage,
  SkeletonRows,
  StatusBadge,
  Tabs,
  useMessages,
  type DataTableColumn,
} from '@gatekeep/ui/admin';
import { useEffect, useState, type MouseEvent, type ReactNode } from 'react';
import { navigate } from '../navigation';
import { api } from '../session';
import { day, failureOf } from './ApplicationsPage';
import { useCapabilities } from './capabilities';
import type { ShellRequest } from './CredentialsPage';
import { ForbiddenPage } from './ForbiddenPage';
import styles from './UserDetailPage.module.css';
import { ago, methodLabel, statusLabel, statusTone, usersPath } from './users';

type Messages = ReturnType<typeof useMessages>;

type Failure = { code: string; traceId: string };

type Load =
  | { kind: 'loading' }
  | { kind: 'ready'; user: UserDetailResponse }
  | { kind: 'notFound' }
  | { kind: 'forbidden'; failure: Failure }
  | { kind: 'failed'; failure: Failure };

const MOMENT = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

/** A date and time, in the browser's own time zone and locale. */
function moment(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : MOMENT.format(date);
}

function connectionText(connection: string | null | undefined, messages: Messages): string {
  return connection === 'database' ? messages.usersConnectionDatabase : '—';
}

function methodsText(methods: readonly string[], messages: Messages): string {
  if (methods.length === 0) return '—';
  return methods
    .map((method) => {
      const label = methodLabel(method);
      return label === null ? method : messages[label];
    })
    .join(', ');
}

/** A Session row: the server sends no Session identifier, so its place in the list keys it. */
type SessionRow = UserSessionResponse & { position: number };

export interface UserDetailPageProps {
  request: ShellRequest;
  /** The path Tenant this page was mounted with. */
  tenantId: string;
  /** The User the path names, as decoded: the server decides whether it is this Tenant's. */
  userId: string;
}

/**
 * One User (Story 5.2, FR-30; design User detail as the Design Delta changes it): the breadcrumb back to Users, the
 * email as the title with its status badge, whether it is verified, and a stat strip of the last login and the sign-up
 * date. Then the URL-addressable tabs: Details, the Profile card, every missing value "—"; and Sessions & devices, the
 * User's live Sessions as a table, "No active sessions" when there are none, and a note when only the 50 most recent are
 * shown. Read only: no Actions menu, Block, Delete, Revoke or Sign out everywhere (Stories 5.4 and 5.5), and no Roles,
 * MFA or History tab. A 404 is "This no longer exists." with a link back to Users, a 403 the forbidden page, and any
 * other failure a banner with Retry. Viewers see the same page under the view-only banner.
 */
export function UserDetailPage({ request, tenantId, userId }: UserDetailPageProps) {
  const messages = useMessages();
  const { tenantCapabilities } = useCapabilities();
  const viewOnly = ![...tenantCapabilities].some((capability) => capability.startsWith('tenant.') && capability.endsWith('.manage'));
  const [load, setLoad] = useState<Load>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setLoad({ kind: 'loading' });

    void (async () => {
      let result;
      try {
        result = await request('get', () => api.getUser(tenantId, userId), controller.signal);
      } catch {
        result = null;
      }
      if (controller.signal.aborted) return;
      const user = result?.ok ? result.data : undefined;
      if (user && typeof user.id === 'string' && Array.isArray(user.sessions)) setLoad({ kind: 'ready', user });
      else if (result !== null && !result.ok && result.status === 404) setLoad({ kind: 'notFound' });
      else if (result !== null && !result.ok && result.status === 403 && result.problem?.code === 'access_denied')
        setLoad({ kind: 'forbidden', failure: failureOf(result) });
      else setLoad({ kind: 'failed', failure: failureOf(result) });
    })();

    return () => controller.abort();
  }, [request, tenantId, userId, attempt]);

  if (load.kind === 'forbidden') return <ForbiddenPage code={load.failure.code} traceId={load.failure.traceId} />;

  const listHref = usersPath(tenantId);
  const back = (event: MouseEvent<HTMLAnchorElement>) => {
    // A plain click stays in the dashboard; a modified one opens the link as the browser does.
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(listHref);
  };

  const user = load.kind === 'ready' ? load.user : null;
  const eyebrow = (
    <nav aria-label={messages.userBreadcrumb}>
      <ol className={styles.crumbs} data-testid="user-breadcrumb">
        <li>
          <a href={listHref} onClick={back}>
            {messages.usersTitle}
          </a>
        </li>
        {user && (
          <li aria-current="page">
            <bdi>{user.email ?? user.id}</bdi>
          </li>
        )}
      </ol>
    </nav>
  );

  const banner = viewOnly && (
    <Banner tone="info" live={false} className={styles.wide} data-testid="tenant-view-only">
      {messages.tenantViewOnly}
    </Banner>
  );

  if (load.kind === 'loading') {
    return (
      <SectionPage eyebrow={eyebrow} title={messages.usersTitle} data-testid="user-page">
        <div className={styles.wide}>
          <SkeletonRows rows={3} caption={false} />
        </div>
      </SectionPage>
    );
  }

  if (load.kind === 'notFound') {
    return (
      <SectionPage eyebrow={eyebrow} title={messages.usersTitle} data-testid="user-page">
        <div className={styles.wide} data-testid="user-not-found">
          <EmptyState message={messages.notFoundTitle} action={{ label: messages.userBackToUsers, onClick: () => navigate(listHref) }} />
        </div>
      </SectionPage>
    );
  }

  if (load.kind === 'failed') {
    return (
      <SectionPage eyebrow={eyebrow} title={messages.usersTitle} data-testid="user-page">
        <Banner
          tone="bad"
          className={styles.wide}
          action={{ label: messages.retry, onClick: () => setAttempt((n) => n + 1) }}
          data-testid="user-load-failed"
        >
          <p>{messages.loadFailed}</p>
          <ErrorReference code={load.failure.code || 'unavailable'} traceId={load.failure.traceId} />
        </Banner>
      </SectionPage>
    );
  }

  const ready = load.user;
  const missing = (value: ReactNode) => (value === null || value === undefined || value === '' ? '—' : value);

  const profile: [string, ReactNode, string][] = [
    [messages.userEmail, missing(ready.email ? <bdi>{ready.email}</bdi> : null), 'user-detail-email'],
    [messages.userEmailVerified, ready.emailVerified ? messages.userYes : messages.userNo, 'user-detail-verified'],
    [messages.userStatus, messages[statusLabel(ready.status)], 'user-detail-status'],
    [messages.userConnection, connectionText(ready.connection, messages), 'user-detail-connection'],
    [
      messages.userId,
      <span className={styles.identifier} key="id">
        <code>{ready.id}</code>
        <CopyButton value={ready.id} what={messages.userIdWhat} />
      </span>,
      'user-detail-id',
    ],
    [messages.userSignedUp, day(ready.createdAt), 'user-detail-created'],
    [messages.userLastLogin, ready.lastLoginAt ? moment(ready.lastLoginAt) : '—', 'user-detail-last-login'],
  ];

  const columns: DataTableColumn<SessionRow>[] = [
    { key: 'signedIn', header: messages.userSessionSignedIn, rowHeader: true, cell: (row) => moment(row.authenticatedAt) },
    { key: 'started', header: messages.userSessionStarted, cell: (row) => moment(row.startedAt) },
    { key: 'method', header: messages.userSessionMethod, cell: (row) => methodsText(row.methods, messages) },
    { key: 'connection', header: messages.userSessionConnection, cell: (row) => connectionText(row.connection, messages) },
    { key: 'expires', header: messages.userSessionExpires, cell: (row) => moment(row.expiresAt) },
  ];

  return (
    <SectionPage
      eyebrow={eyebrow}
      title={
        <span className={styles.title}>
          <bdi data-testid="user-title">{ready.email ?? ready.id}</bdi>
          <StatusBadge status={statusTone(ready.status)} data-testid="user-status">
            {messages[statusLabel(ready.status)]}
          </StatusBadge>
        </span>
      }
      description={
        <span className={ready.emailVerified ? styles.verified : undefined} data-testid="user-verified">
          {ready.emailVerified ? messages.userVerified : messages.userUnverified}
        </span>
      }
      data-testid="user-page"
    >
      {banner}
      <dl className={styles.stats} aria-label={messages.userStats} data-testid="user-stats">
        <div>
          <dt>{messages.userLastLogin}</dt>
          <dd data-testid="user-last-login">
            {ready.lastLoginAt ? <time dateTime={ready.lastLoginAt} title={moment(ready.lastLoginAt)}>{ago(ready.lastLoginAt)}</time> : '—'}
          </dd>
        </div>
        <div>
          <dt>{messages.userSignedUp}</dt>
          <dd data-testid="user-signed-up">
            <time dateTime={ready.createdAt}>{day(ready.createdAt)}</time>
          </dd>
        </div>
      </dl>
      <div className={styles.wide}>
        <Tabs
          label={messages.userTabsLabel}
          param="tab"
          defaultSelected="details"
          tabs={[
            {
              id: 'details',
              label: messages.userTabDetails,
              panel: (
                <section className={styles.card} aria-labelledby="user-profile-heading" data-testid="user-profile">
                  <h2 id="user-profile-heading">{messages.userProfile}</h2>
                  <dl className={styles.profile}>
                    {profile.map(([term, value, testId]) => (
                      <div key={testId}>
                        <dt>{term}</dt>
                        <dd data-testid={testId}>{value}</dd>
                      </div>
                    ))}
                  </dl>
                </section>
              ),
            },
            {
              id: 'sessions',
              label: messages.userTabSessions,
              panel: (
                <div className={styles.sessions} data-testid="user-sessions">
                  <DataTable
                    caption={messages.userSessionsCaption}
                    hideCaption
                    columns={columns}
                    rows={ready.sessions.map((session, position) => ({ ...session, position }))}
                    rowKey={(row) => String(row.position)}
                    pageSize={Math.max(ready.sessions.length, 1)}
                    empty={<EmptyState message={messages.userSessionsEmpty} />}
                  />
                  {ready.moreSessions && (
                    <p className={styles.note} data-testid="user-sessions-more">
                      {messages.userSessionsMore}
                    </p>
                  )}
                </div>
              ),
            },
          ]}
        />
      </div>
    </SectionPage>
  );
}
