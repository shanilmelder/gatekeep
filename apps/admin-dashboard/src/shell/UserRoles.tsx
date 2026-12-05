import type { RoleResponse, UserPermissionResponse, UserRoleResponse, UserRolesResponse } from '@gatekeep/api-client';
import {
  Banner,
  Button,
  DataTable,
  EmptyState,
  ErrorReference,
  Field,
  Modal,
  Select,
  SkeletonRows,
  formatMessage,
  useMessages,
  useToast,
  type DataTableColumn,
} from '@gatekeep/ui/admin';
import { useEffect, useRef, useState, type FormEvent, type MouseEvent } from 'react';
import { navigate } from '../navigation';
import { api } from '../session';
import { failureOf } from './ApplicationsPage';
import { UserActionModal, type UserActionEnd } from './BlockUserModal';
import type { ShellRequest } from './CredentialsPage';
import { fillNodes } from './DeleteTenantModal';
import { assignableRoles, rolesWithout } from './rbac';
import { rolePath, rolesPath } from './roles';
import pageStyles from './ApplicationsPage.module.css';
import cards from './ApplicationTokens.module.css';
import styles from './ApiDetailPage.module.css';

type Failure = { code: string; traceId: string };

type Load =
  | { kind: 'loading' }
  | { kind: 'ready'; roles: UserRolesResponse }
  | { kind: 'failed'; failure: Failure };

/** Whether an answer is a User's Roles and Permissions, as the server sends them. */
function isUserRoles(data: unknown): data is UserRolesResponse {
  const value = data as Partial<UserRolesResponse> | undefined;
  return !!value && Array.isArray(value.roles) && Array.isArray(value.permissions);
}

/** A plain click stays in the dashboard; a modified one opens the link as the browser does. */
function inPage(href: string, before?: () => void) {
  return (event: MouseEvent<HTMLAnchorElement>) => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    before?.();
    navigate(href);
  };
}

export interface UserRolesProps {
  request: ShellRequest;
  tenantId: string;
  /** The User, by its ID and email, for the Remove confirmation. */
  user: { id: string; email: string | null };
  /** Whether the Admin holds tenant.users.manage: Assign and Remove show only then. */
  canManage: boolean;
  /** The User is gone (404): the page says "This no longer exists." */
  onGone: () => void;
  /** The read was refused (403 access_denied): the page is the forbidden page, as on the Role pages (Story 5.6). */
  onForbidden: (failure: Failure) => void;
}

/**
 * A User's Roles & permissions tab (Story 5.7, FR-32): the Roles card, each Role it holds by name, linking to the Role,
 * with Remove, which confirms first, and Assign, a header action opening a modal with a Role select; "No roles assigned",
 * with Assign, when it holds none. Then the Effective permissions card, each Permission its Roles give it with its API,
 * noting an API whose RBAC is off; "No permissions" when none. Without tenant.users.manage there is neither Assign nor
 * Remove. Errors as on the Role pages (Story 5.6): a 404 is the User gone, a 403 the forbidden page, a 401 or a failure a banner.
 */
export function UserRoles({ request, tenantId, user, canManage, onGone, onForbidden }: UserRolesProps) {
  const messages = useMessages();
  const toast = useToast();
  const [load, setLoad] = useState<Load>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  // A read after a change: the cards stay as they are until the answer arrives.
  const [reread, setReread] = useState(0);
  const quiet = useRef(false);
  const [assigning, setAssigning] = useState(false);
  const [removing, setRemoving] = useState<UserRoleResponse | null>(null);
  const assignButton = useRef<HTMLButtonElement>(null);
  // The latest onGone, so a new callback from the page doesn't read the Roles again.
  const gone = useRef(onGone);
  gone.current = onGone;
  const forbidden = useRef(onForbidden);
  forbidden.current = onForbidden;

  useEffect(() => {
    const controller = new AbortController();
    if (quiet.current) quiet.current = false;
    else setLoad({ kind: 'loading' });

    void (async () => {
      let result;
      try {
        result = await request('get', () => api.listUserRoles(tenantId, user.id), controller.signal);
      } catch {
        result = null;
      }
      if (controller.signal.aborted) return;
      if (result?.ok && isUserRoles(result.data)) setLoad({ kind: 'ready', roles: result.data });
      else if (result !== null && !result.ok && result.status === 404) gone.current();
      else if (result !== null && !result.ok && result.status === 403 && result.problem?.code === 'access_denied')
        forbidden.current(failureOf(result));
      else setLoad({ kind: 'failed', failure: failureOf(result) });
    })();

    return () => controller.abort();
  }, [request, tenantId, user.id, attempt, reread]);

  function readAgain() {
    quiet.current = true;
    setReread((n) => n + 1);
  }

  /** Where focus goes once a removed Role's row is gone: Assign, or the selected tab. */
  function afterRemoveFocus(): HTMLElement | null {
    return (
      assignButton.current ??
      document.querySelector<HTMLElement>('[data-testid="user-page"] [role="tab"][aria-selected="true"]')
    );
  }

  function removed(end: UserActionEnd) {
    const target = removing;
    setRemoving(null);
    if (target === null) return;
    if (end.kind === 'done') {
      // The row goes at once; the read that follows brings the Permissions it gave.
      setLoad((current) =>
        current.kind === 'ready' ? { kind: 'ready', roles: { ...current.roles, roles: rolesWithout(current.roles.roles, target.id) } } : current,
      );
      toast(messages.userRoleRemoved);
      readAgain();
      return;
    }
    // A 404 is the User gone, or a Role it no longer holds: the read again says which.
    if (end.kind === 'gone') readAgain();
  }

  if (load.kind === 'loading') return <SkeletonRows rows={3} caption={false} />;

  if (load.kind === 'failed') {
    return (
      <Banner tone="bad" action={{ label: messages.retry, onClick: () => setAttempt((n) => n + 1) }} data-testid="user-roles-load-failed">
        <p>{messages.userRolesLoadFailed}</p>
        <ErrorReference code={load.failure.code} traceId={load.failure.traceId} />
      </Banner>
    );
  }

  const { roles, permissions } = load.roles;
  const assign = () => setAssigning(true);

  const roleColumns: DataTableColumn<UserRoleResponse>[] = [
    {
      key: 'name',
      header: messages.userRolesColumnRole,
      rowHeader: true,
      cell: (row) => (
        <a href={rolePath(tenantId, row.id)} onClick={inPage(rolePath(tenantId, row.id))} data-testid="user-role-name">
          <bdi>{row.name}</bdi>
        </a>
      ),
    },
  ];
  if (canManage) {
    roleColumns.push({
      key: 'remove',
      header: messages.userRolesColumnActions,
      cell: (row) => (
        <Button
          variant="secondary"
          aria-label={formatMessage(messages.userRoleRemoveLabel, { role: row.name })}
          onClick={() => setRemoving(row)}
          data-testid="user-role-remove"
        >
          {messages.userRoleRemove}
        </Button>
      ),
    });
  }

  const permissionColumns: DataTableColumn<UserPermissionResponse>[] = [
    {
      key: 'value',
      header: messages.userPermissionsColumnPermission,
      rowHeader: true,
      cell: (row) => (
        <code className={styles.value} data-testid="user-permission-value">
          {row.value}
        </code>
      ),
    },
    {
      key: 'api',
      header: messages.userPermissionsColumnApi,
      cell: (row) => (
        <span data-testid="user-permission-api">
          <bdi>{row.api.name}</bdi>
          {!row.api.rbac && (
            <>
              {' '}
              <span className={styles.muted} data-testid="user-permission-rbac-off">
                {messages.userPermissionsRbacOff}
              </span>
            </>
          )}
        </span>
      ),
    },
  ];

  return (
    <div className={pageStyles.form} data-testid="user-roles">
      <section className={cards.card} aria-labelledby="user-roles-heading" data-testid="user-roles-card">
        <header className={cards.cardHeader}>
          <div className={styles.headerRow}>
            <h2 id="user-roles-heading">{messages.userRolesTitle}</h2>
            {canManage && (
              <Button ref={assignButton} variant="secondary" onClick={assign} data-testid="user-role-assign">
                {messages.userRoleAssign}
              </Button>
            )}
          </div>
        </header>
        <div className={styles.table}>
          <DataTable
            caption={messages.userRolesTitle}
            hideCaption
            columns={roleColumns}
            rows={roles}
            rowKey={(row) => row.id}
            pageSize={Math.max(roles.length, 1)}
            empty={
              <EmptyState
                message={messages.userRolesEmpty}
                action={canManage ? { label: messages.userRoleAssign, onClick: assign } : undefined}
              />
            }
          />
        </div>
      </section>
      <section className={cards.card} aria-labelledby="user-permissions-heading" data-testid="user-permissions">
        <header className={cards.cardHeader}>
          <h2 id="user-permissions-heading">{messages.userPermissionsTitle}</h2>
        </header>
        <div className={styles.table}>
          <DataTable
            caption={messages.userPermissionsTitle}
            hideCaption
            columns={permissionColumns}
            rows={permissions}
            rowKey={(row) => `${row.api.id} ${row.value}`}
            pageSize={Math.max(permissions.length, 1)}
            empty={<EmptyState message={messages.userPermissionsEmpty} />}
          />
        </div>
      </section>
      {canManage && (
        <>
          <AssignRoleModal
            open={assigning}
            request={request}
            tenantId={tenantId}
            userId={user.id}
            held={roles}
            onClose={() => setAssigning(false)}
            onAssigned={() => {
              setAssigning(false);
              readAgain();
              toast(messages.userRoleAssigned);
            }}
            onGone={() => {
              setAssigning(false);
              onGone();
            }}
            onRolesRead={(read) => setLoad({ kind: 'ready', roles: read })}
            onStale={readAgain}
          />
          <UserActionModal
            open={removing !== null}
            subject={removing?.id ?? null}
            title={fillNodes(messages.userRoleRemoveTitle, { role: removing ? <bdi>{removing.name}</bdi> : null })}
            body={fillNodes(messages.userRoleRemoveBody, { email: <bdi>{user.email ?? user.id}</bdi> })}
            confirmLabel={messages.userRoleRemoveConfirm}
            failedText={messages.userRoleRemoveFailed}
            request={request}
            method="delete"
            send={() => api.removeUserRole(tenantId, user.id, removing!.id)}
            onClose={() => setRemoving(null)}
            onEnd={removed}
            fallbackFocus={afterRemoveFocus}
            data-testid="remove-user-role"
          />
        </>
      )}
    </div>
  );
}

/** The modal's Roles: loading, every Role of the Tenant (those the User holds are left out as it renders), or why not. */
type Choices = { kind: 'loading' } | { kind: 'ready'; roles: RoleResponse[] } | { kind: 'failed'; failure: Failure };

/**
 * The most pages of Roles the modal reads: 50 a page, so the first 1,000 Roles. Past this the modal stops reading rather
 * than send hundreds of requests; a Role beyond it isn't offered.
 */
const MAX_ROLE_PAGES = 20;

/** Every Role of the Tenant, page by page, or why not. */
async function readRoles(request: ShellRequest, tenantId: string, signal: AbortSignal): Promise<{ roles: RoleResponse[] } | { failure: Failure }> {
  const roles: RoleResponse[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_ROLE_PAGES; page++) {
    let result;
    try {
      result = await request('get', () => api.listRoles(tenantId, cursor), signal);
    } catch {
      result = null;
    }
    const list = result?.ok ? result.data : undefined;
    if (!list || !Array.isArray(list.roles)) return { failure: failureOf(result) };
    roles.push(...list.roles);
    if (!list.nextCursor) break;
    cursor = list.nextCursor;
  }
  return { roles };
}

interface AssignRoleModalProps {
  open: boolean;
  request: ShellRequest;
  tenantId: string;
  userId: string;
  held: readonly UserRoleResponse[];
  onClose: () => void;
  /** The server assigned it: the modal has closed, and the tab reads the User's Roles again. */
  onAssigned: () => void;
  /** The User is gone. */
  onGone: () => void;
  /** The User's Roles as a re-check read them: the tab shows them, and the modal offers what they leave. */
  onRolesRead: (roles: UserRolesResponse) => void;
  /** The User's Roles changed since the tab read them: the tab reads them again, and the modal offers what they leave. */
  onStale: () => void;
}

/**
 * Assign role: a Role select of the Roles the User doesn't hold. When it holds them all, or the Tenant has none, it says
 * "No roles to assign." with a link to Roles. A Role held since, one gone since, or the 50-Role limit shows inline; a
 * Role gone since reads the Roles again.
 */
function AssignRoleModal({ open, request, tenantId, userId, held, onClose, onAssigned, onGone, onRolesRead, onStale }: AssignRoleModalProps) {
  const messages = useMessages();
  const [choices, setChoices] = useState<Choices>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  // A read after a Role gone since: the form stays as it is, with its error, until the answer arrives.
  const quiet = useRef(false);
  const [roleId, setRoleId] = useState('');
  const [roleError, setRoleError] = useState<string | null>(null);
  const [failure, setFailure] = useState<Failure | { kind: 'forbidden' | 'signedInAgain' } | null>(null);
  const [pending, setPending] = useState(false);
  const roleSelect = useRef<HTMLSelectElement>(null);
  const inFlight = useRef(false);
  // A refusal's field: focused once the send is over and the select is enabled again, not while it is disabled.
  const focusAfter = useRef(false);
  // Aborted when the modal closes: a re-check answering after it is ignored.
  const session = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!open) return undefined;
    const controller = new AbortController();
    session.current = controller;
    return () => {
      controller.abort();
      if (session.current === controller) session.current = null;
    };
  }, [open]);

  // The select renders only once an opening's read answers, after the modal's initial focus ran: focus it then.
  const focusOnReady = useRef(false);
  useEffect(() => {
    if (!open || choices.kind !== 'ready' || !focusOnReady.current) return;
    focusOnReady.current = false;
    roleSelect.current?.focus();
  }, [open, choices]);

  useEffect(() => {
    if (pending || !focusAfter.current) return;
    roleSelect.current?.focus();
    focusAfter.current = false;
  }, [pending]);

  // Each opening reads the Roles again, so a Role created since shows.
  useEffect(() => {
    if (!open) return undefined;
    const controller = new AbortController();
    const opening = !quiet.current;
    if (quiet.current) quiet.current = false;
    else setChoices({ kind: 'loading' });
    void (async () => {
      const read = await readRoles(request, tenantId, controller.signal);
      if (controller.signal.aborted) return;
      focusOnReady.current = opening;
      setChoices('failure' in read ? { kind: 'failed', failure: read.failure } : { kind: 'ready', roles: read.roles });
    })();
    return () => controller.abort();
  }, [open, request, tenantId, attempt]);

  function reset() {
    setRoleId('');
    setRoleError(null);
    setFailure(null);
  }

  function close() {
    if (pending) return;
    reset();
    onClose();
  }

  // Those the User doesn't hold, as the tab last read them: a Role it holds since leaves the select once the tab reads again.
  const listed = choices.kind === 'ready' ? assignableRoles(choices.roles, held) : [];

  async function submit(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();
    if (inFlight.current || choices.kind !== 'ready' || listed.length === 0) return;
    if (!listed.some((role) => role.id === roleId)) {
      setRoleError(messages.userRoleAssignRequired);
      roleSelect.current?.focus();
      return;
    }

    inFlight.current = true;
    setPending(true);
    setFailure(null);
    setRoleError(null);
    const signal = session.current?.signal;
    let answer;
    try {
      answer = await request('post', () => api.assignUserRole(tenantId, userId, { role: roleId }));
    } catch {
      answer = null;
    }

    // A 404 is the User gone, or the Role: the User's Roles read again say which. The send stays pending until they answer,
    // and an answer after the modal closed is ignored.
    let recheck = null;
    if (answer?.status === 404) {
      try {
        recheck = await request('get', () => api.listUserRoles(tenantId, userId), signal);
      } catch {
        recheck = null;
      }
    }
    inFlight.current = false;
    setPending(false);
    if (signal?.aborted) return;

    if (answer?.ok) {
      reset();
      onAssigned();
      return;
    }
    if (answer?.status === 401) {
      // The renewal brought the Admin back and didn't send it again: the choice is kept.
      setFailure({ kind: 'signedInAgain' });
      return;
    }
    const problem = answer && !answer.ok ? answer.problem : null;
    if (answer?.status === 404) {
      if (recheck !== null && !recheck.ok && recheck.status === 404) {
        reset();
        onGone();
        return;
      }
      if (!recheck?.ok || !isUserRoles(recheck.data)) {
        // The re-check itself failed: nothing says the Role is gone, so the failure banner, with the choice kept.
        const failed = failureOf(recheck);
        setFailure({ code: failed.code || 'unavailable', traceId: failed.traceId });
        return;
      }
      // The User is there, so the Role is gone: the tab shows the User's Roles as read, and the Roles are read again.
      onRolesRead(recheck.data);
      setRoleError(messages.userRoleAssignUnknown);
      setRoleId('');
      focusAfter.current = true;
      quiet.current = true;
      setAttempt((n) => n + 1);
      return;
    }
    if (answer?.status === 409 && problem?.code === 'tenant_mismatch') {
      close();
      return;
    }
    if (answer?.status === 409 && problem?.code === 'user_role_taken') {
      // Held since the tab read: the tab reads the Roles again, so the card shows it and the select no longer offers it.
      setRoleError(messages.userRoleAssignTaken);
      setRoleId('');
      focusAfter.current = true;
      onStale();
      return;
    }
    if (answer?.status === 400 && problem?.code === 'user_role_invalid' && problem.errors?.some((e) => e.field === 'roles')) {
      setRoleError(messages.userRoleAssignLimit);
      focusAfter.current = true;
      return;
    }
    if (answer?.status === 403) {
      setFailure({ kind: 'forbidden' });
      return;
    }
    setFailure({ code: problem?.code ?? 'unavailable', traceId: problem?.traceId ?? '' });
  }

  return (
    <Modal
      open={open}
      onClose={close}
      dismissible={!pending}
      title={messages.userRoleAssignTitle}
      initialFocus={() => roleSelect.current}
      fallbackFocus={() => document.querySelector<HTMLElement>('[data-testid="user-role-assign"]') ?? document.querySelector<HTMLElement>('main h1')}
      data-testid="assign-user-role"
      footer={
        <>
          <Button aria-disabled={pending || undefined} onClick={close}>
            {messages.cancel}
          </Button>
          {listed.length > 0 && (
            <Button variant="primary" pending={pending} onClick={() => void submit()} data-testid="assign-user-role-submit">
              {messages.userRoleAssign}
            </Button>
          )}
        </>
      }
    >
      <form className={pageStyles.form} noValidate onSubmit={(event) => void submit(event)}>
        {failure && !('kind' in failure) && (
          <Banner tone="bad" data-testid="assign-user-role-failed">
            <p>{messages.userRoleAssignFailed}</p>
            <ErrorReference code={failure.code} traceId={failure.traceId} />
          </Banner>
        )}
        {failure && 'kind' in failure && failure.kind === 'signedInAgain' && (
          <Banner tone="bad" data-testid="assign-user-role-signed-in-again">
            {messages.actionRetryAfterSignIn}
          </Banner>
        )}
        {failure && 'kind' in failure && failure.kind === 'forbidden' && (
          <Banner tone="bad" data-testid="assign-user-role-forbidden">
            {messages.actionForbidden}
          </Banner>
        )}
        {choices.kind === 'loading' && <SkeletonRows rows={1} caption={false} />}
        {choices.kind === 'failed' && (
          <Banner tone="bad" action={{ label: messages.retry, onClick: () => setAttempt((n) => n + 1) }} data-testid="assign-user-role-roles-failed">
            <p>{messages.userRoleAssignRolesFailed}</p>
            <ErrorReference code={choices.failure.code} traceId={choices.failure.traceId} />
          </Banner>
        )}
        {choices.kind === 'ready' && listed.length === 0 && (
          <p className={styles.muted} data-testid="assign-user-role-none">
            {messages.userRoleAssignNone}{' '}
            <a href={rolesPath(tenantId)} onClick={inPage(rolesPath(tenantId), close)} data-testid="assign-user-role-roles-link">
              {messages.userRoleAssignGoToRoles}
            </a>
          </p>
        )}
        {choices.kind === 'ready' && listed.length > 0 && (
          <Field label={messages.userRoleAssignRole} error={roleError}>
            <Select
              ref={roleSelect}
              name="role"
              value={roleId}
              disabled={pending}
              onChange={(event) => {
                setRoleId(event.target.value);
                setRoleError(null);
              }}
              data-testid="assign-user-role-role"
            >
              <option value="">{messages.userRoleAssignChoose}</option>
              {listed.map((role) => (
                <option key={role.id} value={role.id}>
                  {role.name}
                </option>
              ))}
            </Select>
          </Field>
        )}
        <button type="submit" hidden aria-hidden tabIndex={-1} />
      </form>
    </Modal>
  );
}
