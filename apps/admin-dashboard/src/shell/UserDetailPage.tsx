import type { ApiResult, UserDetailResponse, UserSessionResponse } from '@gatekeep/api-client';
import {
  Banner,
  Button,
  CopyButton,
  DataTable,
  EmptyState,
  ErrorReference,
  Menu,
  SectionPage,
  SkeletonRows,
  StatusBadge,
  Tabs,
  useMessages,
  useToast,
  type DataTableColumn,
  type MenuItem,
} from '@gatekeep/ui/admin';
import { useCallback, useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react';
import { navigate } from '../navigation';
import { api } from '../session';
import { day, failureOf } from './ApplicationsPage';
import { BlockUserModal, UserActionModal, userActionOutcome, type UserActionEnd } from './BlockUserModal';
import { useCapabilities } from './capabilities';
import { DeleteUserModal } from './DeleteUserModal';
import { EraseUserModal } from './EraseUserModal';
import type { ShellRequest } from './CredentialsPage';
import { ForbiddenPage } from './ForbiddenPage';
import styles from './UserDetailPage.module.css';
import { UserHistory } from './UserHistory';
import { UserRoles } from './UserRoles';
import { ago, exportFileName, focusAfterRevoke, methodLabel, statusLabel, statusTone, userActions, usersPath } from './users';

type Messages = ReturnType<typeof useMessages>;

type Failure = { code: string; traceId: string };

type Load =
  | { kind: 'loading' }
  | { kind: 'ready'; user: UserDetailResponse }
  | { kind: 'notFound' }
  | { kind: 'forbidden'; failure: Failure }
  | { kind: 'failed'; failure: Failure };

/**
 * Why the last action on the page changed nothing, shown as a banner until the next one: Send verification's refusals
 * (Story 5.3), a User already blocked or not blocked (Story 5.4), and any action's 401, 403 or failure, with its text.
 */
type Notice =
  | { kind: 'alreadyVerified' }
  | { kind: 'hasPassword' }
  | { kind: 'alreadyBlocked' }
  | { kind: 'notBlocked' }
  | { kind: 'forbidden' }
  | { kind: 'signedInAgain' }
  | { kind: 'failed'; text: string; failure: Failure }
  | null;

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

/** A notice's words, but a failure's, which carries its own. */
function noticeText(kind: Exclude<NonNullable<Notice>['kind'], 'failed'>, messages: Messages): string {
  switch (kind) {
    case 'alreadyVerified':
      return messages.userAlreadyVerified;
    case 'hasPassword':
      return messages.userHasPassword;
    case 'alreadyBlocked':
      return messages.userAlreadyBlocked;
    case 'notBlocked':
      return messages.userNotBlocked;
    case 'forbidden':
      return messages.actionForbidden;
    case 'signedInAgain':
      return messages.actionRetryAfterSignIn;
  }
}

/** The Session a Revoke opened the modal for, and its row's place, for where focus goes once it is gone. */
type RevokeTarget = { id: string; index: number };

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
 * shown. No Impersonate or Sign out everywhere, and no MFA tab. A 404 is "This no longer
 * exists." with a link back to Users, a 403 the forbidden page, and any other failure a banner with Retry. Viewers see
 * the same page under the view-only banner, with no action at all.
 *
 * Story 5.3 adds Send verification: it emails an unverified User a link to set its own password, and says so in a
 * toast. A 409 for a User already verified, or one that already has a password, is a banner saying which; a 404 is the
 * User gone.
 *
 * Story 5.4 puts it in an Actions menu, shown only with tenant.users.manage: Send verification email while unverified,
 * then Block user, which confirms first, or Unblock user, which runs at once. Each toasts and reads the User again. A
 * Blocked status badge. On Sessions & devices, each row's Revoke and, under the table, Revoke all sessions, each after
 * a confirmation: a revoked row disappears, with focus on the row taking its place or the tab. Errors as
 * DeleteApplicationModal handles them; a User already blocked or not blocked is a banner, and the page reads it again.
 *
 * Story 5.5 adds Delete user, the menu's last item, destructive: a confirmation typing the email exactly, then the
 * DELETE. A 202 goes back to the Users list with "User deleted"; a 404 is "This no longer exists."
 *
 * Story 5.7 adds a third tab, Roles & permissions (`?tab=roles`): the Roles the User holds, with Assign and Remove for
 * tenant.users.manage, and its effective Permissions (UserRoles).
 *
 * Story 5.8 adds Export data, before Delete user, shown only with tenant.user_data.export (Owners), whatever the status. No
 * modal: it runs at once, the item aria-disabled while it does, and the answer is saved through a Blob and an object URL,
 * revoked once the download has started, under the file name the server gave, with the toast "Export downloaded". Its
 * refusals are a banner, as Send verification's are; a 404 is "This no longer exists."
 *
 * Story 5.9 adds Erase data, after Export data and before Delete user, destructive, shown only with tenant.user_data.erase
 * (Owners), whatever the status: a confirmation typing the email exactly, saying the Log keeps its record of the events
 * but their personal detail goes, then the POST. A 202 goes back to the Users list with "User erased"; a 404 is "This no
 * longer exists."; other refusals as Delete user's.
 *
 * Story 7.6 adds a fourth tab, History (`?tab=history`), shown only with tenant.logs.read (every Tenant Role): the User's
 * events from the Tenant's Log, newest first, each opening the Logs page's event drawer (UserHistory).
 */
export function UserDetailPage({ request, tenantId, userId }: UserDetailPageProps) {
  const messages = useMessages();
  const toast = useToast();
  const { has, tenantCapabilities } = useCapabilities();
  const viewOnly = ![...tenantCapabilities].some((capability) => capability.startsWith('tenant.') && capability.endsWith('.manage'));
  const canManage = has('tenant.users.manage');
  const canReadLogs = has('tenant.logs.read');
  const canExport = has('tenant.user_data.export');
  const canErase = has('tenant.user_data.erase');
  const [exporting, setExporting] = useState(false);
  const [load, setLoad] = useState<Load>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  // A read after an action: the page stays as it is until the answer arrives, and its notice stays.
  const [reread, setReread] = useState(0);
  const quiet = useRef(false);
  const [notice, setNotice] = useState<Notice>(null);
  const [blocking, setBlocking] = useState(false);
  const [revoking, setRevoking] = useState<RevokeTarget | null>(null);
  const [revokingAll, setRevokingAll] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [erasing, setErasing] = useState(false);
  // Where focus goes when the Revoke that opened the modal is gone with its row.
  const focusAfter = useRef<number | null>(null);
  // Set at once, before React re-renders, so a second press sends nothing.
  const inFlight = useRef(false);
  const userGone = useCallback(() => setLoad({ kind: 'notFound' }), []);

  // Another User, or the same one read again by Retry, starts with no notice showing.
  useEffect(() => {
    setNotice(null);
  }, [tenantId, userId, attempt]);

  function readAgain() {
    quiet.current = true;
    setReread((n) => n + 1);
  }

  /** Runs one of the menu's direct actions once, and returns how it ended, or nothing for a press while one runs. */
  async function direct<T>(call: () => Promise<ApiResult<T>>): Promise<ApiResult<T> | null | undefined> {
    if (inFlight.current) return undefined;
    inFlight.current = true;
    setNotice(null);
    let answer: ApiResult<T> | null;
    try {
      answer = await request('post', call);
    } catch {
      answer = null;
    }
    inFlight.current = false;
    return answer;
  }

  async function sendVerification() {
    const answer = await direct(() => api.sendUserVerification(tenantId, userId));
    if (answer === undefined) return;
    if (answer?.ok && answer.status === 202) {
      toast(messages.userVerificationSent);
      return;
    }
    const problem = answer && !answer.ok ? answer.problem : null;
    if (answer?.status === 409 && problem?.code === 'user_already_verified') {
      setNotice({ kind: 'alreadyVerified' });
      return;
    }
    if (answer?.status === 409 && problem?.code === 'user_has_password') {
      setNotice({ kind: 'hasPassword' });
      return;
    }
    const outcome = userActionOutcome(answer);
    // A 202 was the only success, so a 204 is a failure here too.
    if (outcome.kind === 'done') setNotice({ kind: 'failed', text: messages.userSendVerificationFailed, failure: failureOf(answer) });
    else refuse(outcome, messages.userSendVerificationFailed);
  }

  /** Exports the User's data and saves it as a file (Story 5.8): the body untouched, under the server's file name. */
  async function exportData() {
    if (inFlight.current) return;
    setExporting(true);
    const answer = await direct(() => api.exportUserData(tenantId, userId));
    setExporting(false);
    if (answer === undefined) return;
    if (answer?.ok && answer.status === 200) {
      const { blob, disposition } = answer.data;
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = exportFileName(disposition, userId);
      link.hidden = true;
      document.body.append(link);
      link.click();
      link.remove();
      // Some browsers start the download a little after the click: the URL is revoked a second later, never kept.
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast(messages.userExported);
      return;
    }
    const outcome = userActionOutcome(answer);
    // A 200 was the only success, so a 204 is a failure here too.
    if (outcome.kind === 'done') setNotice({ kind: 'failed', text: messages.userExportFailed, failure: failureOf(answer) });
    else refuse(outcome, messages.userExportFailed);
  }

  async function unblock() {
    const answer = await direct(() => api.unblockUser(tenantId, userId));
    if (answer === undefined) return;
    const outcome = userActionOutcome(answer);
    if (outcome.kind === 'done') {
      toast(messages.userUnblocked);
      readAgain();
      return;
    }
    refuse(outcome, messages.userUnblockFailed);
  }

  /** An action that didn't end as asked: the page shows why, or reads the User again for one already changed. */
  function refuse(outcome: ReturnType<typeof userActionOutcome>, failedText: string) {
    switch (outcome.kind) {
      case 'done':
        return;
      case 'gone':
        setLoad({ kind: 'notFound' });
        return;
      case 'mismatch':
        // The shell's banner names both Tenants: nothing changed.
        return;
      case 'alreadyBlocked':
      case 'notBlocked':
        setNotice({ kind: outcome.kind });
        readAgain();
        return;
      case 'signedInAgain':
      case 'forbidden':
        setNotice({ kind: outcome.kind });
        return;
      case 'failed':
        setNotice({ kind: 'failed', text: failedText, failure: outcome.failure });
    }
  }

  /** Empties the Session list at once, as a Block or Revoke all ended every Session; the quiet re-read confirms it. */
  function clearSessions() {
    setLoad((current) => (current.kind === 'ready' ? { kind: 'ready', user: { ...current.user, sessions: [], moreSessions: false } } : current));
  }

  function blocked(end: UserActionEnd) {
    setBlocking(false);
    if (end.kind === 'done') {
      clearSessions();
      toast(messages.userBlocked);
      readAgain();
      return;
    }
    refuse(end, messages.userBlockFailed);
  }

  /** Takes a revoked, or already ended, Session's row away, and moves focus as it goes. */
  function dropSession(target: RevokeTarget) {
    // The focus target is worked out here, from the rows on screen, so the state updater stays pure.
    if (load.kind !== 'ready') return;
    focusAfter.current = focusAfterRevoke(target.index, load.user.sessions.length);
    setLoad((current) =>
      current.kind === 'ready'
        ? { kind: 'ready', user: { ...current.user, sessions: current.user.sessions.filter((session) => session.id !== target.id) } }
        : current,
    );
  }

  function revoked(end: UserActionEnd) {
    const target = revoking;
    if (target === null) return;
    // A 404 is a Session that already ended, by sign-out or an earlier answer that didn't arrive: its row goes too.
    if (end.kind === 'done' || end.kind === 'gone') {
      dropSession(target);
      if (end.kind === 'done') toast(messages.userSessionRevoked);
    }
    setRevoking(null);
    if (end.kind !== 'done' && end.kind !== 'gone') refuse(end, messages.userSessionRevokeFailed);
  }

  function revokedAll(end: UserActionEnd) {
    setRevokingAll(false);
    if (end.kind === 'done') {
      clearSessions();
      toast(messages.userSessionsRevokedAll);
      readAgain();
      return;
    }
    refuse(end, messages.userSessionsRevokeAllFailed);
  }

  /** The element focus goes to once a revoked row is gone: the row now in its place, or the selected tab. */
  function afterRevokeFocus(): HTMLElement | null {
    const index = focusAfter.current;
    if (index !== null) {
      const revoke = document.querySelectorAll<HTMLElement>('[data-testid="user-session-revoke"]')[index];
      if (revoke) return revoke;
    }
    return document.querySelector<HTMLElement>('[data-testid="user-page"] [role="tab"][aria-selected="true"]');
  }

  useEffect(() => {
    const controller = new AbortController();
    if (quiet.current) quiet.current = false;
    else setLoad({ kind: 'loading' });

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
  }, [request, tenantId, userId, attempt, reread]);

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

  const columns: DataTableColumn<UserSessionResponse>[] = [
    { key: 'signedIn', header: messages.userSessionSignedIn, rowHeader: true, cell: (row) => moment(row.authenticatedAt) },
    { key: 'started', header: messages.userSessionStarted, cell: (row) => moment(row.startedAt) },
    { key: 'method', header: messages.userSessionMethod, cell: (row) => methodsText(row.methods, messages) },
    { key: 'connection', header: messages.userSessionConnection, cell: (row) => connectionText(row.connection, messages) },
    { key: 'expires', header: messages.userSessionExpires, cell: (row) => moment(row.expiresAt) },
  ];
  if (canManage) {
    columns.push({
      key: 'actions',
      header: messages.userSessionActions,
      cell: (row) => (
        <Button
          size="sm"
          onClick={() => setRevoking({ id: row.id, index: ready.sessions.findIndex((session) => session.id === row.id) })}
          data-testid="user-session-revoke"
        >
          {messages.userSessionRevoke}
        </Button>
      ),
    });
  }

  const actionLabels = {
    sendVerification: messages.userSendVerification,
    block: messages.userBlock,
    unblock: messages.userUnblock,
    export: messages.userExport,
    erase: messages.userErase,
    delete: messages.userDelete,
  } as const;
  const actions: MenuItem[] = userActions(ready.status, canManage, canExport, canErase).map((action) => ({
    key: action,
    label: actionLabels[action],
    tone: action === 'block' || action === 'erase' || action === 'delete' ? ('destructive' as const) : undefined,
    disabled: action === 'export' && exporting ? true : undefined,
    onSelect: () => {
      if (action === 'sendVerification') void sendVerification();
      else if (action === 'block') setBlocking(true);
      else if (action === 'export') void exportData();
      else if (action === 'erase') setErasing(true);
      else if (action === 'delete') setDeleting(true);
      else void unblock();
    },
  }));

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
      actions={
        actions.length > 0 ? (
          <Menu label={messages.userActions} items={actions} variant="secondary" align="end" data-testid="user-actions" />
        ) : undefined
      }
      data-testid="user-page"
    >
      {banner}
      {notice !== null && (
        <Banner tone="bad" className={styles.wide} data-testid="user-action-failed">
          {notice.kind === 'failed' ? (
            <>
              <p>{notice.text}</p>
              <ErrorReference code={notice.failure.code || 'unavailable'} traceId={notice.failure.traceId} />
            </>
          ) : (
            noticeText(notice.kind, messages)
          )}
        </Banner>
      )}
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
                    rows={ready.sessions}
                    rowKey={(row) => row.id}
                    pageSize={Math.max(ready.sessions.length, 1)}
                    empty={<EmptyState message={messages.userSessionsEmpty} />}
                  />
                  {ready.moreSessions && (
                    <p className={styles.note} data-testid="user-sessions-more">
                      {messages.userSessionsMore}
                    </p>
                  )}
                  {canManage && ready.sessions.length > 0 && (
                    <div>
                      <Button onClick={() => setRevokingAll(true)} data-testid="user-sessions-revoke-all">
                        {messages.userSessionsRevokeAll}
                      </Button>
                    </div>
                  )}
                </div>
              ),
            },
            {
              id: 'roles',
              label: messages.userTabRoles,
              panel: (
                <UserRoles
                  request={request}
                  tenantId={tenantId}
                  user={{ id: ready.id, email: ready.email ?? null }}
                  canManage={canManage}
                  onGone={userGone}
                  onForbidden={(failure) => setLoad({ kind: 'forbidden', failure })}
                />
              ),
            },
            ...(canReadLogs
              ? [
                  {
                    id: 'history',
                    label: messages.userTabHistory,
                    panel: <UserHistory request={request} tenantId={tenantId} userId={ready.id} />,
                  },
                ]
              : []),
          ]}
        />
      </div>
      <BlockUserModal
        user={blocking ? { id: ready.id, email: ready.email ?? null } : null}
        request={request}
        tenantId={tenantId}
        send={api.blockUser}
        onClose={() => setBlocking(false)}
        onEnd={blocked}
      />
      <UserActionModal
        open={revoking !== null}
        subject={revoking?.id ?? null}
        title={messages.userSessionRevokeTitle}
        body={messages.userSessionRevokeBody}
        confirmLabel={messages.userSessionRevokeConfirm}
        failedText={messages.userSessionRevokeFailed}
        request={request}
        method="delete"
        send={() => api.revokeUserSession(tenantId, userId, revoking!.id)}
        onClose={() => setRevoking(null)}
        onEnd={revoked}
        fallbackFocus={afterRevokeFocus}
        data-testid="revoke-session"
      />
      <UserActionModal
        open={revokingAll}
        subject={revokingAll ? userId : null}
        title={messages.userSessionsRevokeAllTitle}
        body={messages.userSessionsRevokeAllBody}
        confirmLabel={messages.userSessionsRevokeAllConfirm}
        failedText={messages.userSessionsRevokeAllFailed}
        request={request}
        method="delete"
        send={() => api.revokeUserSessions(tenantId, userId)}
        onClose={() => setRevokingAll(false)}
        onEnd={revokedAll}
        fallbackFocus={() => document.querySelector<HTMLElement>('[data-testid="user-page"] [role="tab"][aria-selected="true"]')}
        data-testid="revoke-sessions"
      />
      <DeleteUserModal
        user={deleting ? { id: ready.id, email: ready.email ?? null } : null}
        request={request}
        tenantId={tenantId}
        onClose={() => setDeleting(false)}
        onDeleted={() => {
          setDeleting(false);
          navigate(listHref);
          toast(messages.userDeleted);
        }}
        onGone={() => {
          setDeleting(false);
          setLoad({ kind: 'notFound' });
        }}
      />
      <EraseUserModal
        user={erasing ? { id: ready.id, email: ready.email ?? null } : null}
        request={request}
        tenantId={tenantId}
        onClose={() => setErasing(false)}
        onErased={() => {
          setErasing(false);
          navigate(listHref);
          toast(messages.userErased);
        }}
        onGone={() => {
          setErasing(false);
          setLoad({ kind: 'notFound' });
        }}
      />
    </SectionPage>
  );
}
