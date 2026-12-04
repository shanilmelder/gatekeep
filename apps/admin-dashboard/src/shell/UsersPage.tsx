import type { UserListResponse, UserResponse, UsersQuery } from '@gatekeep/api-client';
import {
  Banner,
  Button,
  DataTable,
  EmptyState,
  ErrorReference,
  Field,
  Input,
  SectionPage,
  Select,
  SkeletonRows,
  StatusBadge,
  useMessages,
  useToast,
  useUrlParams,
  type DataTableColumn,
} from '@gatekeep/ui/admin';
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { navigate } from '../navigation';
import { api } from '../session';
import { day, failureOf } from './ApplicationsPage';
import { useCapabilities } from './capabilities';
import { CreateUserModal } from './CreateUserModal';
import type { ShellRequest } from './CredentialsPage';
import { ForbiddenPage } from './ForbiddenPage';
import styles from './UsersPage.module.css';
import {
  CLEARED,
  USER_FIELDS,
  canSearch,
  isField,
  isFiltered,
  paramsOf,
  queryOf,
  searchOf,
  statusLabel,
  statusTone,
  userPath,
  type UserField,
  type UserSearch,
} from './users';

type Messages = ReturnType<typeof useMessages>;

/** The URL parameters the search is kept in. */
const PARAMS = ['field', 'value'] as const;

type Failure = { status: number | null; code: string; traceId: string };

type Load =
  | { kind: 'loading' }
  | { kind: 'ready'; list: UserListResponse }
  | { kind: 'forbidden'; failure: Failure }
  | { kind: 'failed'; failure: Failure };

/** One page of the Tenant's Users for `query`, after `cursor` when given. A 2xx without the list's fields is a failure. */
async function readUsers(
  request: ShellRequest,
  tenantId: string,
  query: UsersQuery,
  cursor: string | undefined,
  signal: AbortSignal,
): Promise<Exclude<Load, { kind: 'loading' }>> {
  const sent = cursor === undefined ? query : { ...query, cursor };
  let result;
  try {
    result = await request('get', () => api.listUsers(tenantId, sent), signal);
  } catch {
    // A lost connection, or a read abandoned with its page: the caller checks its signal.
    result = null;
  }
  const list = result?.ok ? result.data : undefined;
  if (list && Array.isArray(list.users)) return { kind: 'ready', list };
  const failure = { status: result && !result.ok ? result.status : null, ...failureOf(result) };
  if (result !== null && !result.ok && result.status === 403 && result.problem?.code === 'access_denied') return { kind: 'forbidden', failure };
  return { kind: 'failed', failure };
}

function fieldLabel(field: UserField, messages: Messages): string {
  switch (field) {
    case 'email':
      return messages.usersFieldEmail;
    case 'user':
      return messages.usersFieldUser;
    case 'connection':
      return messages.usersFieldConnection;
    case 'status':
      return messages.usersFieldStatus;
  }
}

function helper(field: UserField, messages: Messages): string {
  switch (field) {
    case 'email':
      return messages.usersEmailHelper;
    case 'user':
      return messages.usersUserHelper;
    case 'connection':
      return messages.usersConnectionHelper;
    case 'status':
      return messages.usersStatusHelper;
  }
}

export interface UsersPageProps {
  request: ShellRequest;
  /** The path Tenant this page was mounted with: every request it sends names this one. */
  tenantId: string;
}

/**
 * Users (Story 5.1, FR-30, UX-DR12; design Users as the Design Delta changes it): the Tenant's Users, newest first,
 * 50 at a time with Load more, searched by one field select (Email, User ID, Connection, Status) and a value, both
 * kept in the URL as `field` and `value`, so a reload, a shared link and Back repeat the search. Search with an
 * empty value is an inline error and sends nothing. Columns: User (the email), Connection, Status as a toned badge,
 * and Created. An unfiltered empty Tenant is "No users yet"; a search that matches nothing is "No results" with Clear
 * filters. A row's email, or a click anywhere on the row, opens the User (Story 5.2). Create user (Story 5.3), in the
 * header and the empty state, shows only with tenant.users.manage; a create opens the new User's page.
 * There is no Import, Export, bulk bar, checkbox, Organization filter, query bar or total count. Viewers see the same
 * page under the view-only banner. The server decides every request.
 */
export function UsersPage({ request, tenantId }: UsersPageProps) {
  const messages = useMessages();
  const toast = useToast();
  const { has, tenantCapabilities } = useCapabilities();
  const canCreate = has('tenant.users.manage');
  const viewOnly = ![...tenantCapabilities].some((capability) => capability.startsWith('tenant.') && capability.endsWith('.manage'));
  const [params, setParams] = useUrlParams(PARAMS);
  const search = searchOf(params);
  const [draft, setDraft] = useState<UserSearch>(search);
  const [valueError, setValueError] = useState(false);
  const [load, setLoad] = useState<Load>({ kind: 'loading' });
  const [query, setQuery] = useState<UsersQuery>({});
  const [attempt, setAttempt] = useState(0);
  const [more, setMore] = useState<{ kind: 'idle' | 'loading' } | { kind: 'failed'; failure: Failure }>({ kind: 'idle' });
  const [creating, setCreating] = useState(false);
  // The page's own life: a late Load more answer after a new search or unmount lands nowhere.
  const alive = useRef(new AbortController());

  // The URL is the search: on a reload, Back or Forward, the form shows what the URL holds.
  useEffect(() => {
    setDraft(search);
    setValueError(false);
  }, [search.field, search.value]);

  useEffect(() => {
    const controller = new AbortController();
    alive.current = controller;
    const sent = queryOf(search);
    setQuery(sent);
    setLoad({ kind: 'loading' });
    setMore({ kind: 'idle' });
    void readUsers(request, tenantId, sent, undefined, controller.signal).then((result) => {
      if (!controller.signal.aborted) setLoad(result);
    });
    return () => controller.abort();
  }, [request, tenantId, search.field, search.value, attempt]);

  const loadMore = useCallback(async () => {
    if (load.kind !== 'ready' || load.list.nextCursor == null || more.kind === 'loading') return;
    const controller = alive.current;
    setMore({ kind: 'loading' });
    const next = await readUsers(request, tenantId, query, load.list.nextCursor, controller.signal);
    if (controller.signal.aborted) return;
    if (next.kind !== 'ready') {
      setMore({ kind: 'failed', failure: next.failure });
      return;
    }
    setMore({ kind: 'idle' });
    setLoad((current) =>
      current.kind === 'ready' ? { kind: 'ready', list: { users: [...current.list.users, ...next.list.users], nextCursor: next.list.nextCursor } } : current,
    );
  }, [load, more, request, tenantId, query]);

  if (load.kind === 'forbidden') return <ForbiddenPage code={load.failure.code} traceId={load.failure.traceId} />;

  function submit(event: FormEvent) {
    event.preventDefault();
    // An empty value names no search: the field says so, and nothing is sent.
    if (!canSearch(draft)) {
      setValueError(true);
      return;
    }
    const wanted = paramsOf(draft);
    const current = paramsOf(search);
    // The same search again reads again: Users may have signed up since.
    if (wanted.field === current.field && wanted.value === current.value) setAttempt((n) => n + 1);
    setParams(wanted);
  }

  function pickField(value: string) {
    if (!isField(value)) return;
    setDraft({ field: value, value: '' });
    setValueError(false);
  }

  const open = (user: UserResponse) => navigate(userPath(tenantId, user.id));
  const create = () => setCreating(true);

  const columns: DataTableColumn<UserResponse>[] = [
    {
      key: 'user',
      header: messages.usersColumnUser,
      rowHeader: true,
      rowLink: true,
      cell: (row) => (
        <bdi className={styles.email} data-testid="user-email">
          {row.email ?? '—'}
        </bdi>
      ),
    },
    {
      key: 'connection',
      header: messages.usersColumnConnection,
      cell: (row) => (row.connection === 'database' ? messages.usersConnectionDatabase : '—'),
    },
    {
      key: 'status',
      header: messages.usersColumnStatus,
      cell: (row) => (
        <StatusBadge status={statusTone(row.status)} data-testid="user-status">
          {messages[statusLabel(row.status)]}
        </StatusBadge>
      ),
    },
    { key: 'created', header: messages.usersColumnCreated, cell: (row) => day(row.createdAt) },
  ];

  const invalid = load.kind === 'failed' && load.failure.status === 400;

  let body: ReactNode;
  if (load.kind === 'loading') {
    body = <SkeletonRows rows={4} caption={false} />;
  } else if (load.kind === 'failed') {
    body = (
      <Banner
        tone="bad"
        action={invalid ? undefined : { label: messages.retry, onClick: () => setAttempt((n) => n + 1) }}
        data-testid={invalid ? 'users-invalid' : 'users-load-failed'}
      >
        <p>{invalid ? messages.usersInvalid : messages.loadFailed}</p>
        <ErrorReference code={load.failure.code || 'unavailable'} traceId={load.failure.traceId} />
      </Banner>
    );
  } else {
    const { list } = load;
    body = (
      <div className={styles.content} data-testid="users">
        <DataTable
          caption={messages.usersTitle}
          hideCaption
          columns={columns}
          rows={list.users}
          rowKey={(row) => row.id}
          onRowActivate={open}
          // Every loaded row on one page: Load more reads the next 50.
          pageSize={Math.max(list.users.length, 1)}
          empty={
            isFiltered(search) ? (
              <EmptyState message={messages.usersNoResults} action={{ label: messages.usersClearFilters, onClick: () => setParams(CLEARED) }} />
            ) : (
              <EmptyState message={messages.usersEmpty} action={canCreate ? { label: messages.createUser, onClick: create } : undefined} />
            )
          }
        />
        {more.kind === 'failed' && (
          // A 400 would fail the same way again: no Retry for it.
          <Banner
            tone="bad"
            action={more.failure.status === 400 ? undefined : { label: messages.retry, onClick: () => void loadMore() }}
            data-testid="users-more-failed"
          >
            <p>{messages.loadFailed}</p>
            <ErrorReference code={more.failure.code || 'unavailable'} traceId={more.failure.traceId} />
          </Banner>
        )}
        {list.nextCursor != null && more.kind !== 'failed' && (
          <Button className={styles.more} variant="secondary" pending={more.kind === 'loading'} onClick={() => void loadMore()} data-testid="users-load-more">
            {messages.usersLoadMore}
          </Button>
        )}
      </div>
    );
  }

  // The header's Create user, but not over an unfiltered empty Tenant: its empty state carries its own.
  const emptyTenant = load.kind === 'ready' && load.list.users.length === 0 && !isFiltered(search);
  const showHeaderCreate = canCreate && !emptyTenant;
  return (
    <SectionPage
      title={messages.usersTitle}
      description={messages.usersDescription}
      actions={
        showHeaderCreate ? (
          <Button variant="primary" onClick={create} data-testid="users-create">
            {messages.createUser}
          </Button>
        ) : undefined
      }
      data-testid="users-page"
    >
      <div className={styles.page}>
        {viewOnly && (
          <Banner tone="info" live={false} data-testid="tenant-view-only">
            {messages.tenantViewOnly}
          </Banner>
        )}
        <form className={styles.search} onSubmit={submit} role="search" noValidate data-testid="users-search">
          <Field label={messages.usersField} className={styles.field}>
            <Select value={draft.field} onChange={(event) => pickField(event.target.value)} data-testid="users-field">
              {USER_FIELDS.map((field) => (
                <option key={field} value={field}>
                  {fieldLabel(field, messages)}
                </option>
              ))}
            </Select>
          </Field>
          <Field
            label={messages.usersValue}
            helper={helper(draft.field, messages)}
            error={valueError ? messages.usersValueRequired : undefined}
            className={styles.value}
          >
            <Input
              code
              value={draft.value}
              onChange={(event) => {
                setDraft({ ...draft, value: event.target.value });
                if (event.target.value.trim() !== '') setValueError(false);
              }}
              autoComplete="off"
              spellCheck={false}
              data-testid="users-value"
            />
          </Field>
          <Button type="submit" variant="primary" className={styles.submit} data-testid="users-submit">
            {messages.usersSearch}
          </Button>
        </form>
        {body}
      </div>
      {canCreate && (
        <CreateUserModal
          open={creating}
          request={request}
          tenantId={tenantId}
          onClose={() => setCreating(false)}
          onCreated={(user) => {
            setCreating(false);
            toast(messages.createUserCreated);
            open(user);
          }}
        />
      )}
    </SectionPage>
  );
}
