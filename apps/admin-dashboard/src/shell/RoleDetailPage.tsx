import type { RoleDetailResponse, RolePermissionResponse } from '@gatekeep/api-client';
import {
  Banner,
  Button,
  ConfirmModal,
  DataTable,
  EmptyState,
  ErrorReference,
  Field,
  Input,
  Menu,
  Modal,
  SectionPage,
  Select,
  SkeletonRows,
  formatMessage,
  useMessages,
  useToast,
  type DataTableColumn,
  type MenuItem,
} from '@gatekeep/ui/admin';
import { useEffect, useRef, useState, type FormEvent, type MouseEvent } from 'react';
import { navigate } from '../navigation';
import { api } from '../session';
import { apisPath } from './apis';
import { failureOf } from './ApplicationsPage';
import { useCapabilities } from './capabilities';
import type { ShellRequest } from './CredentialsPage';
import { fillNodes } from './DeleteTenantModal';
import { ForbiddenPage } from './ForbiddenPage';
import { checkRoleName, isRoleDescription, permissionChoices, permissionsWithout, roleChanges, rolesPath, type ApiWithPermissions, type PermissionChoice } from './roles';
import { useUnsavedChanges } from './unsavedChanges';
import pageStyles from './ApplicationsPage.module.css';
import cards from './ApplicationTokens.module.css';
import styles from './ApiDetailPage.module.css';

type Failure = { code: string; traceId: string };

type Load =
  | { kind: 'loading' }
  | { kind: 'ready'; detail: RoleDetailResponse }
  | { kind: 'notFound' }
  | { kind: 'forbidden'; failure: Failure }
  | { kind: 'failed'; failure: Failure };

type Refusal = { kind: 'saveFailed'; code: string; traceId: string } | { kind: 'forbidden' } | { kind: 'signedInAgain' } | null;

export interface RoleDetailPageProps {
  request: ShellRequest;
  /** The path Tenant this page was mounted with. */
  tenantId: string;
  /** The Role the path names, as decoded: the server decides whether it is this Tenant's. */
  roleId: string;
}

/**
 * One Role (Story 5.6): the breadcrumb back to Roles and the Role's name, then Details, its name and description with Save
 * changes, and Permissions, each with its API, value and description, with Remove, and Add permission, which picks an
 * API and then one of its Permissions. The Actions menu has Delete role, which confirms first; a deletion goes back to
 * Roles. Without tenant.roles.manage everything is read-only, with no button and no menu; a view-only Admin also sees
 * the view-only banner. A 404 is "This no longer
 * exists." with a link back to Roles, a 403 the forbidden page, and any other failure a banner with Retry.
 */
export function RoleDetailPage({ request, tenantId, roleId }: RoleDetailPageProps) {
  const messages = useMessages();
  const toast = useToast();
  const { has, tenantCapabilities } = useCapabilities();
  const viewOnly = ![...tenantCapabilities].some((capability) => capability.startsWith('tenant.') && capability.endsWith('.manage'));
  const canManage = has('tenant.roles.manage');
  const [load, setLoad] = useState<Load>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  // A read after an add: the page stays as it is until the answer arrives.
  const [reread, setReread] = useState(0);
  const quiet = useRef(false);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    if (quiet.current) quiet.current = false;
    else setLoad({ kind: 'loading' });

    void (async () => {
      let result;
      try {
        result = await request('get', () => api.getRole(tenantId, roleId), controller.signal);
      } catch {
        result = null;
      }
      if (controller.signal.aborted) return;
      const detail = result?.ok ? result.data : undefined;
      if (detail && typeof detail.role?.id === 'string' && Array.isArray(detail.permissions)) setLoad({ kind: 'ready', detail });
      else if (result !== null && !result.ok && result.status === 404) setLoad({ kind: 'notFound' });
      else if (result !== null && !result.ok && result.status === 403 && result.problem?.code === 'access_denied')
        setLoad({ kind: 'forbidden', failure: failureOf(result) });
      else setLoad({ kind: 'failed', failure: failureOf(result) });
    })();

    return () => controller.abort();
  }, [request, tenantId, roleId, attempt, reread]);

  if (load.kind === 'forbidden') return <ForbiddenPage code={load.failure.code} traceId={load.failure.traceId} />;

  const listHref = rolesPath(tenantId);
  const back = (event: MouseEvent<HTMLAnchorElement>) => {
    // A plain click stays in the dashboard; a modified one opens the link as the browser does.
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(listHref);
  };

  const ready = load.kind === 'ready' ? load.detail : null;
  const eyebrow = (
    <nav aria-label={messages.roleBreadcrumb}>
      <ol className={pageStyles.crumbs} data-testid="role-breadcrumb">
        <li>
          <a href={listHref} onClick={back}>
            {messages.rolesTitle}
          </a>
        </li>
        {ready && (
          <li aria-current="page">
            <bdi>{ready.role.name}</bdi>
          </li>
        )}
      </ol>
    </nav>
  );

  if (load.kind === 'loading') {
    return (
      <SectionPage eyebrow={eyebrow} title={messages.rolesTitle} data-testid="role-page">
        <SkeletonRows rows={3} caption={false} />
      </SectionPage>
    );
  }

  if (load.kind === 'notFound') {
    return (
      <SectionPage eyebrow={eyebrow} title={messages.rolesTitle} data-testid="role-page">
        <div className={pageStyles.section} data-testid="role-not-found">
          <EmptyState message={messages.notFoundTitle} action={{ label: messages.roleBackToRoles, onClick: () => navigate(listHref) }} />
        </div>
      </SectionPage>
    );
  }

  if (load.kind === 'failed') {
    return (
      <SectionPage eyebrow={eyebrow} title={messages.rolesTitle} data-testid="role-page">
        <Banner tone="bad" action={{ label: messages.retry, onClick: () => setAttempt((n) => n + 1) }} data-testid="role-load-failed">
          <p>{messages.loadFailed}</p>
          <ErrorReference code={load.failure.code} traceId={load.failure.traceId} />
        </Banner>
      </SectionPage>
    );
  }

  const { detail } = load;
  const changed = (next: RoleDetailResponse) => setLoad({ kind: 'ready', detail: next });
  const gone = () => setLoad({ kind: 'notFound' });
  const readAgain = () => {
    quiet.current = true;
    setReread((n) => n + 1);
  };
  const actions: MenuItem[] = canManage
    ? [{ key: 'delete', label: messages.roleDelete, tone: 'destructive', onSelect: () => setDeleting(true) }]
    : [];

  return (
    <SectionPage
      eyebrow={eyebrow}
      title={<bdi data-testid="role-title">{detail.role.name}</bdi>}
      actions={
        actions.length > 0 ? <Menu label={messages.roleActions} items={actions} variant="secondary" align="end" data-testid="role-actions" /> : undefined
      }
      data-testid="role-page"
    >
      {viewOnly && (
        <div className={pageStyles.section}>
          <Banner tone="info" live={false} data-testid="tenant-view-only">
            {messages.tenantViewOnly}
          </Banner>
        </div>
      )}
      <div className={pageStyles.section}>
        {/* Keyed by the Role's stored values, so a save elsewhere starts the form again from them. */}
        <RoleDetails
          key={`${detail.role.name}\n${detail.role.description}`}
          request={request}
          tenantId={tenantId}
          detail={detail}
          canManage={canManage}
          onSaved={changed}
          onGone={gone}
        />
      </div>
      <div className={pageStyles.section}>
        <RolePermissions
          request={request}
          tenantId={tenantId}
          detail={detail}
          canManage={canManage}
          onChanged={changed}
          onAdded={readAgain}
          onGone={gone}
        />
      </div>
      {canManage && (
        <DeleteRoleModal
          role={deleting ? detail.role : null}
          request={request}
          tenantId={tenantId}
          onClose={() => setDeleting(false)}
          onDeleted={() => {
            setDeleting(false);
            navigate(listHref);
            toast(messages.roleDeleted);
          }}
          onGone={() => {
            setDeleting(false);
            gone();
          }}
        />
      )}
    </SectionPage>
  );
}

interface RoleDetailsProps {
  request: ShellRequest;
  tenantId: string;
  detail: RoleDetailResponse;
  canManage: boolean;
  onSaved: (detail: RoleDetailResponse) => void;
  onGone: () => void;
}

/**
 * The Role's Details card: its name and description, checked as Create role checks them before anything is sent. Save
 * changes sends only what changed and shows "Role updated"; a taken name shows inline under Name. Read-only, with the
 * read-only note in place of Save changes, without tenant.roles.manage.
 */
function RoleDetails({ request, tenantId, detail, canManage, onSaved, onGone }: RoleDetailsProps) {
  const messages = useMessages();
  const toast = useToast();
  const [name, setName] = useState(detail.role.name);
  const [description, setDescription] = useState(detail.role.description);
  const [nameError, setNameError] = useState<string | null>(null);
  const [descriptionError, setDescriptionError] = useState<string | null>(null);
  const [refusal, setRefusal] = useState<Refusal>(null);
  const [saving, setSaving] = useState(false);
  const nameInput = useRef<HTMLInputElement>(null);
  const descriptionInput = useRef<HTMLInputElement>(null);
  const inFlight = useRef(false);

  const dirty = roleChanges(detail.role, { name, description }) !== null;
  useUnsavedChanges(canManage && dirty && !saving);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManage || inFlight.current) return;
    const checkedName = checkRoleName(name);
    const nameText =
      checkedName.kind === 'ok' ? null : checkedName.kind === 'empty' ? messages.createRoleNameRequired : messages.createRoleNameInvalid;
    const descriptionText = isRoleDescription(description) ? null : messages.createRoleDescriptionInvalid;
    if (nameText !== null || descriptionText !== null) {
      setNameError(nameText);
      setDescriptionError(descriptionText);
      (nameText !== null ? nameInput : descriptionInput).current?.focus();
      return;
    }
    const body = roleChanges(detail.role, { name, description });
    if (body === null) {
      // Nothing changed: nothing to send.
      setName(detail.role.name);
      setDescription(detail.role.description);
      return;
    }

    inFlight.current = true;
    setSaving(true);
    setRefusal(null);
    let answer;
    try {
      answer = await request('patch', () => api.updateRole(tenantId, detail.role.id, body));
    } catch {
      answer = null;
    }
    inFlight.current = false;
    setSaving(false);

    if (answer?.ok && answer.data && typeof answer.data.role?.id === 'string') {
      setNameError(null);
      setDescriptionError(null);
      setName(answer.data.role.name);
      setDescription(answer.data.role.description);
      onSaved(answer.data);
      toast(messages.roleUpdated);
      return;
    }
    if (answer?.status === 401) {
      // The renewal brought the Admin back and didn't send it again: everything typed is kept.
      setRefusal({ kind: 'signedInAgain' });
      return;
    }
    const problem = answer && !answer.ok ? answer.problem : null;
    if (answer?.status === 404) {
      onGone();
      return;
    }
    if (answer?.status === 409 && problem?.code === 'tenant_mismatch') return;
    if (answer?.status === 409 && problem?.code === 'role_name_taken') {
      setNameError(messages.createRoleNameTaken);
      nameInput.current?.focus();
      return;
    }
    if (answer?.status === 400 && problem?.code === 'role_invalid' && problem.errors && problem.errors.length > 0) {
      const nameRefused = problem.errors.some((e) => e.field === 'name');
      const descriptionRefused = problem.errors.some((e) => e.field === 'description');
      if (nameRefused || descriptionRefused) {
        setNameError(nameRefused ? messages.createRoleNameInvalid : null);
        setDescriptionError(descriptionRefused ? messages.createRoleDescriptionInvalid : null);
        (nameRefused ? nameInput : descriptionInput).current?.focus();
        return;
      }
    }
    if (answer?.status === 403) {
      setRefusal({ kind: 'forbidden' });
      return;
    }
    setRefusal({ kind: 'saveFailed', code: problem?.code ?? 'unavailable', traceId: problem?.traceId ?? '' });
  }

  return (
    <form className={cards.form} onSubmit={submit} noValidate data-testid="role-details">
      {refusal?.kind === 'saveFailed' && (
        <Banner tone="bad" data-testid="role-save-failed">
          <p>{messages.roleSaveFailed}</p>
          <ErrorReference code={refusal.code} traceId={refusal.traceId} />
        </Banner>
      )}
      {refusal?.kind === 'signedInAgain' && (
        <Banner tone="bad" data-testid="role-save-signed-in-again">
          {messages.actionRetryAfterSignIn}
        </Banner>
      )}
      {refusal?.kind === 'forbidden' && (
        <Banner tone="bad" data-testid="role-save-forbidden">
          {messages.actionForbidden}
        </Banner>
      )}
      <section className={cards.card} aria-labelledby="role-details-heading">
        <header className={cards.cardHeader}>
          <h2 id="role-details-heading">{messages.roleDetailsTitle}</h2>
        </header>
        <div className={cards.cardBody}>
          <Field label={messages.roleName} error={nameError}>
            <Input
              ref={nameInput}
              name="name"
              value={name}
              autoComplete="off"
              readOnly={!canManage || saving}
              onChange={(event) => {
                setName(event.currentTarget.value);
                setNameError(null);
              }}
              data-testid="role-name-input"
            />
          </Field>
          <Field label={messages.roleDescription} error={descriptionError}>
            <Input
              ref={descriptionInput}
              name="description"
              value={description}
              autoComplete="off"
              readOnly={!canManage || saving}
              onChange={(event) => {
                setDescription(event.currentTarget.value);
                setDescriptionError(null);
              }}
              data-testid="role-description-input"
            />
          </Field>
        </div>
      </section>
      {canManage ? (
        <div className={cards.actions}>
          <Button type="submit" variant="primary" pending={saving} data-testid="role-save">
            {messages.roleSave}
          </Button>
        </div>
      ) : (
        <p className={cards.note} data-testid="role-read-only">
          {messages.apiReadOnly}
        </p>
      )}
    </form>
  );
}

interface RolePermissionsProps {
  request: ShellRequest;
  tenantId: string;
  detail: RoleDetailResponse;
  canManage: boolean;
  onChanged: (detail: RoleDetailResponse) => void;
  /** A Permission was added: the page reads the Role again, in the server's order. */
  onAdded: () => void;
  onGone: () => void;
}

/** One Permission's row key: its API and value. */
const keyOf = (permission: RolePermissionResponse) => `${permission.api.id} ${permission.value}`;

/**
 * The Role's Permissions card: each Permission it holds, with its API, value and description, and Remove; "No permissions
 * yet" with Add permission when it holds none. Without tenant.roles.manage there is neither Add nor Remove.
 */
function RolePermissions({ request, tenantId, detail, canManage, onChanged, onAdded, onGone }: RolePermissionsProps) {
  const messages = useMessages();
  const toast = useToast();
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const [failure, setFailure] = useState<Failure | { kind: 'forbidden' } | null>(null);
  const addButton = useRef<HTMLButtonElement>(null);

  /** Takes a removed Permission's row away, and counts the rest. */
  function dropRow(permission: RolePermissionResponse) {
    const permissions = permissionsWithout(detail.permissions, permission.api.id, permission.value);
    onChanged({ role: { ...detail.role, permissionCount: permissions.length }, permissions });
  }

  async function remove(permission: RolePermissionResponse) {
    if (removing !== null) return;
    setRemoving(keyOf(permission));
    setFailure(null);
    let answer;
    try {
      answer = await request('delete', () => api.removeRolePermission(tenantId, detail.role.id, permission.api.id, permission.value));
    } catch {
      answer = null;
    }
    if (answer?.status === 404) {
      // The Role is gone, or no longer holds the Permission: the Role read again says which.
      let reread;
      try {
        reread = await request('get', () => api.getRole(tenantId, detail.role.id));
      } catch {
        reread = null;
      }
      setRemoving(null);
      if (reread !== null && !reread.ok && reread.status === 404) {
        onGone();
        return;
      }
      const fresh = reread?.ok ? reread.data : undefined;
      if (fresh && typeof fresh.role?.id === 'string' && Array.isArray(fresh.permissions)) onChanged(fresh);
      else dropRow(permission);
      addButton.current?.focus();
      return;
    }
    setRemoving(null);
    if (answer?.ok) {
      dropRow(permission);
      toast(messages.rolePermissionRemoved);
      // Focus goes to the card's Add permission, since the row and its Remove are gone.
      addButton.current?.focus();
      return;
    }
    if (answer?.status === 401) return;
    const problem = answer && !answer.ok ? answer.problem : null;
    if (answer?.status === 409 && problem?.code === 'tenant_mismatch') return;
    if (answer?.status === 403) {
      setFailure({ kind: 'forbidden' });
      return;
    }
    setFailure({ code: problem?.code ?? 'unavailable', traceId: problem?.traceId ?? '' });
  }

  const columns: DataTableColumn<RolePermissionResponse>[] = [
    { key: 'api', header: messages.rolePermissionsColumnApi, cell: (row) => <bdi data-testid="role-permission-api">{row.api.name}</bdi> },
    {
      key: 'value',
      header: messages.rolePermissionsColumnValue,
      rowHeader: true,
      cell: (row) => (
        <code className={styles.value} data-testid="role-permission-value">
          {row.value}
        </code>
      ),
    },
    { key: 'description', header: messages.rolePermissionsColumnDescription, cell: (row) => <bdi>{row.description}</bdi> },
  ];
  if (canManage) {
    columns.push({
      key: 'remove',
      header: messages.rolePermissionRemove,
      cell: (row) => (
        <Button
          variant="secondary"
          pending={removing === keyOf(row)}
          aria-label={formatMessage(messages.rolePermissionRemoveLabel, { value: row.value, api: row.api.name })}
          onClick={() => void remove(row)}
          data-testid="role-permission-remove"
        >
          {messages.rolePermissionRemove}
        </Button>
      ),
    });
  }

  const add = () => setAdding(true);
  return (
    <section className={cards.card} aria-labelledby="role-permissions-heading" data-testid="role-permissions">
      <header className={cards.cardHeader}>
        <div className={styles.headerRow}>
          <h2 id="role-permissions-heading">{messages.rolePermissionsTitle}</h2>
          {canManage && (
            <Button ref={addButton} variant="secondary" onClick={add} data-testid="role-permission-add">
              {messages.rolePermissionAdd}
            </Button>
          )}
        </div>
      </header>
      <div className={styles.table}>
        {failure && 'kind' in failure && (
          <Banner tone="bad" data-testid="role-permission-forbidden">
            {messages.actionForbidden}
          </Banner>
        )}
        {failure && !('kind' in failure) && (
          <Banner tone="bad" data-testid="role-permission-failed">
            <p>{messages.rolePermissionFailed}</p>
            <ErrorReference code={failure.code} traceId={failure.traceId} />
          </Banner>
        )}
        <DataTable
          caption={messages.rolePermissionsTitle}
          hideCaption
          columns={columns}
          rows={detail.permissions}
          rowKey={keyOf}
          pageSize={Math.max(detail.permissions.length, 1)}
          empty={<EmptyState message={messages.rolePermissionsEmpty} />}
        />
      </div>
      {canManage && (
        <AddRolePermissionModal
          open={adding}
          request={request}
          tenantId={tenantId}
          detail={detail}
          onClose={() => setAdding(false)}
          onAdded={() => {
            setAdding(false);
            onAdded();
            toast(messages.rolePermissionAdded);
          }}
          onGone={() => {
            setAdding(false);
            onGone();
          }}
        />
      )}
    </section>
  );
}

/** The modal's APIs: loading, or the choices with whether any API defines a Permission at all, or why not. */
type Choices =
  | { kind: 'loading' }
  | { kind: 'ready'; choices: PermissionChoice[]; defined: boolean }
  | { kind: 'failed'; failure: Failure };

/**
 * The most pages of APIs the modal reads: 50 a page, so the first 1,000 APIs. A Tenant has no API limit, but past this
 * the modal stops reading rather than send hundreds of requests; an API beyond it isn't offered.
 */
const MAX_API_PAGES = 20;

/** How many API details the modal reads at once. */
const API_READS_AT_ONCE = 4;

/** Every API of the Tenant with its Permissions, page by page then one detail each, or why not. */
export async function readApis(request: ShellRequest, tenantId: string, signal: AbortSignal): Promise<{ apis: ApiWithPermissions[] } | { failure: Failure }> {
  const ids: string[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_API_PAGES; page++) {
    let result;
    try {
      result = await request('get', () => api.listApis(tenantId, cursor), signal);
    } catch {
      result = null;
    }
    const list = result?.ok ? result.data : undefined;
    if (!list || !Array.isArray(list.apis)) return { failure: failureOf(result) };
    // The built-in Management API's Permissions are never a Role's: its detail isn't read.
    ids.push(...list.apis.filter((resource) => !resource.builtIn).map((resource) => resource.id));
    if (!list.nextCursor) break;
    cursor = list.nextCursor;
  }
  // A few details at a time, in the list's order: the first failure stops the read.
  const apis: ApiWithPermissions[] = [];
  for (let start = 0; start < ids.length; start += API_READS_AT_ONCE) {
    if (signal.aborted) return { apis };
    const details = await Promise.all(
      ids.slice(start, start + API_READS_AT_ONCE).map(async (id) => {
        try {
          return await request('get', () => api.getApi(tenantId, id), signal);
        } catch {
          return null;
        }
      }),
    );
    for (const result of details) {
      const detail = result?.ok ? result.data : undefined;
      if (detail && typeof detail.api?.id === 'string' && Array.isArray(detail.permissions)) apis.push(detail);
      // An API deleted since the list was read is left out; any other failure fails the whole read.
      else if (!(result !== null && !result.ok && result.status === 404)) return { failure: failureOf(result) };
    }
  }
  return { apis };
}

interface AddRolePermissionModalProps {
  open: boolean;
  request: ShellRequest;
  tenantId: string;
  detail: RoleDetailResponse;
  onClose: () => void;
  /** The server added it: the modal has closed, and the page reads the Role again. */
  onAdded: () => void;
  onGone: () => void;
}

/**
 * Add permission: an API, of those that aren't built in and have a Permission the Role doesn't hold yet, then one of
 * those Permissions. When no API has any, it says so with a link to APIs; when the Role holds them all, it says that. A
 * duplicate, the limit, the built-in API or a Permission gone since shows inline, and one gone since reads the APIs again.
 */
function AddRolePermissionModal({ open, request, tenantId, detail, onClose, onAdded, onGone }: AddRolePermissionModalProps) {
  const messages = useMessages();
  const [choices, setChoices] = useState<Choices>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  // A read after a Permission gone since: the form stays as it is, with its error, until the answer arrives.
  const quiet = useRef(false);
  const [apiId, setApiId] = useState('');
  const [value, setValue] = useState('');
  const [apiError, setApiError] = useState<string | null>(null);
  const [valueError, setValueError] = useState<string | null>(null);
  const [failure, setFailure] = useState<Failure | { kind: 'forbidden' | 'signedInAgain' } | null>(null);
  const [pending, setPending] = useState(false);
  const apiSelect = useRef<HTMLSelectElement>(null);
  const valueSelect = useRef<HTMLSelectElement>(null);
  const inFlight = useRef(false);
  // A refusal's field: focused once the send is over and the selects are enabled again, not while they are disabled.
  const focusAfter = useRef<HTMLSelectElement | null>(null);
  const held = detail.permissions;

  useEffect(() => {
    if (pending || focusAfter.current === null) return;
    focusAfter.current.focus();
    focusAfter.current = null;
  }, [pending]);

  // Each opening reads the APIs again, so a Permission added to an API since shows.
  useEffect(() => {
    if (!open) return undefined;
    const controller = new AbortController();
    if (quiet.current) quiet.current = false;
    else setChoices({ kind: 'loading' });
    void (async () => {
      const read = await readApis(request, tenantId, controller.signal);
      if (controller.signal.aborted) return;
      setChoices(
        'failure' in read
          ? { kind: 'failed', failure: read.failure }
          : {
              kind: 'ready',
              choices: permissionChoices(read.apis, held),
              defined: read.apis.some((detail) => !detail.api.builtIn && detail.permissions.length > 0),
            },
      );
    })();
    return () => controller.abort();
  }, [open, request, tenantId, held, attempt]);

  function reset() {
    setApiId('');
    setValue('');
    setApiError(null);
    setValueError(null);
    setFailure(null);
  }

  function close() {
    if (pending) return;
    reset();
    onClose();
  }

  const listed = choices.kind === 'ready' ? choices.choices : [];
  const chosen = listed.find((choice) => choice.apiId === apiId) ?? null;

  async function submit(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();
    if (inFlight.current || choices.kind !== 'ready' || listed.length === 0) return;
    const apiText = chosen === null ? messages.rolePermissionApiRequired : null;
    const valueText = chosen !== null && !chosen.permissions.some((p) => p.value === value) ? messages.rolePermissionValueRequired : null;
    if (apiText !== null || valueText !== null || chosen === null) {
      setApiError(apiText);
      setValueError(valueText);
      (apiText !== null ? apiSelect : valueSelect).current?.focus();
      return;
    }

    inFlight.current = true;
    setPending(true);
    setFailure(null);
    // A new send starts with no inline error: the answer shows its own.
    setApiError(null);
    setValueError(null);
    let answer;
    try {
      answer = await request('post', () => api.addRolePermission(tenantId, detail.role.id, { api: chosen.apiId, value }));
    } catch {
      answer = null;
    }
    inFlight.current = false;
    setPending(false);

    if (answer?.ok) {
      reset();
      onAdded();
      return;
    }
    if (answer?.status === 401) {
      // The renewal brought the Admin back and didn't send it again: the choice is kept.
      setFailure({ kind: 'signedInAgain' });
      return;
    }
    const problem = answer && !answer.ok ? answer.problem : null;
    if (answer?.status === 404) {
      reset();
      onGone();
      return;
    }
    if (answer?.status === 409 && problem?.code === 'tenant_mismatch') {
      close();
      return;
    }
    if (answer?.status === 409 && problem?.code === 'role_permission_taken') {
      setValueError(messages.rolePermissionTaken);
      focusAfter.current = valueSelect.current;
      return;
    }
    if (answer?.status === 409 && problem?.code === 'api_built_in') {
      setApiError(messages.rolePermissionBuiltIn);
      focusAfter.current = apiSelect.current;
      return;
    }
    if (answer?.status === 400 && problem?.code === 'role_invalid' && problem.errors && problem.errors.length > 0) {
      if (problem.errors.some((e) => e.field === 'permissions')) {
        setValueError(messages.rolePermissionLimit);
        focusAfter.current = valueSelect.current;
        return;
      }
      const apiRefused = problem.errors.some((e) => e.field === 'api');
      if (apiRefused || problem.errors.some((e) => e.field === 'value')) {
        // Removed since the modal read it: the choices are read again, quietly, and the gone choice is cleared.
        setApiError(apiRefused ? messages.rolePermissionUnknown : null);
        setValueError(apiRefused ? null : messages.rolePermissionUnknown);
        if (apiRefused) setApiId('');
        setValue('');
        focusAfter.current = (apiRefused ? apiSelect : valueSelect).current;
        quiet.current = true;
        setAttempt((n) => n + 1);
        return;
      }
    }
    if (answer?.status === 403) {
      setFailure({ kind: 'forbidden' });
      return;
    }
    setFailure({ code: problem?.code ?? 'unavailable', traceId: problem?.traceId ?? '' });
  }

  const toApis = (event: MouseEvent<HTMLAnchorElement>) => {
    // A plain click stays in the dashboard; a modified one opens the link as the browser does.
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    close();
    navigate(apisPath(tenantId));
  };

  return (
    <Modal
      open={open}
      onClose={close}
      dismissible={!pending}
      title={messages.rolePermissionAddTitle}
      initialFocus={() => apiSelect.current}
      fallbackFocus={() => document.querySelector<HTMLElement>('[data-testid="role-permission-add"]') ?? document.querySelector<HTMLElement>('main h1')}
      data-testid="add-role-permission"
      footer={
        <>
          <Button aria-disabled={pending || undefined} onClick={close}>
            {messages.cancel}
          </Button>
          {listed.length > 0 && (
            <Button variant="primary" pending={pending} onClick={() => void submit()} data-testid="add-role-permission-submit">
              {messages.rolePermissionAdd}
            </Button>
          )}
        </>
      }
    >
      <form className={pageStyles.form} noValidate onSubmit={(event) => void submit(event)}>
        {failure && !('kind' in failure) && (
          <Banner tone="bad" data-testid="add-role-permission-failed">
            <p>{messages.rolePermissionFailed}</p>
            <ErrorReference code={failure.code} traceId={failure.traceId} />
          </Banner>
        )}
        {failure && 'kind' in failure && failure.kind === 'signedInAgain' && (
          <Banner tone="bad" data-testid="add-role-permission-signed-in-again">
            {messages.actionRetryAfterSignIn}
          </Banner>
        )}
        {failure && 'kind' in failure && failure.kind === 'forbidden' && (
          <Banner tone="bad" data-testid="add-role-permission-forbidden">
            {messages.actionForbidden}
          </Banner>
        )}
        {choices.kind === 'loading' && <SkeletonRows rows={2} caption={false} />}
        {choices.kind === 'failed' && (
          <Banner tone="bad" action={{ label: messages.retry, onClick: () => setAttempt((n) => n + 1) }} data-testid="add-role-permission-apis-failed">
            <p>{messages.rolePermissionApisFailed}</p>
            <ErrorReference code={choices.failure.code} traceId={choices.failure.traceId} />
          </Banner>
        )}
        {choices.kind === 'ready' && listed.length === 0 && choices.defined && (
          <p className={styles.muted} data-testid="add-role-permission-all-held">
            {messages.rolePermissionAllHeld}
          </p>
        )}
        {choices.kind === 'ready' && listed.length === 0 && !choices.defined && (
          <p className={styles.muted} data-testid="add-role-permission-no-apis">
            {messages.rolePermissionNoApis}{' '}
            <a href={apisPath(tenantId)} onClick={toApis} data-testid="add-role-permission-apis-link">
              {messages.rolePermissionGoToApis}
            </a>
          </p>
        )}
        {choices.kind === 'ready' && listed.length > 0 && (
          <>
            <Field label={messages.rolePermissionApi} error={apiError}>
              <Select
                ref={apiSelect}
                name="api"
                value={apiId}
                disabled={pending}
                onChange={(event) => {
                  setApiId(event.target.value);
                  setValue('');
                  setApiError(null);
                  setValueError(null);
                }}
                data-testid="add-role-permission-api"
              >
                <option value="">{messages.rolePermissionChooseApi}</option>
                {listed.map((choice) => (
                  <option key={choice.apiId} value={choice.apiId}>
                    {choice.name}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label={messages.rolePermissionValue} error={valueError}>
              <Select
                ref={valueSelect}
                name="value"
                value={value}
                disabled={pending || chosen === null}
                onChange={(event) => {
                  setValue(event.target.value);
                  setValueError(null);
                }}
                data-testid="add-role-permission-value"
              >
                <option value="">{messages.rolePermissionChooseValue}</option>
                {(chosen?.permissions ?? []).map((permission) => (
                  <option key={permission.value} value={permission.value}>
                    {permission.value}
                  </option>
                ))}
              </Select>
            </Field>
          </>
        )}
        <button type="submit" hidden aria-hidden tabIndex={-1} />
      </form>
    </Modal>
  );
}

/** What the failure slot shows: nothing, or a failure, with its reference when it has one. */
type Slot = { kind: 'none' } | { kind: 'failed'; text: string; reference?: { code: string; traceId: string } };

interface DeleteRoleModalProps {
  /** The Role to delete, or null when the modal is closed. */
  role: { id: string; name: string } | null;
  request: ShellRequest;
  tenantId: string;
  /** Cancel or Esc, with nothing sent or after a failure shown here. */
  onClose: () => void;
  /** The server deleted it: the page leaves for the list and says so. */
  onDeleted: () => void;
  /** The Role was already gone (404): the page says "This no longer exists." */
  onGone: () => void;
}

/**
 * Delete role (Story 5.6; EXPERIENCE.md, Destructive confirmation): "Delete {name}?", saying its Users lose its
 * Permissions, with no typed confirmation and no fresh assertion. Cancel and Esc send nothing; Delete role sends the
 * DELETE once. A 204 closes it and the page leaves for the list; a 404 is a Role already gone; a 409 tenant_mismatch is
 * the shell's banner; every other refusal shows here as a banner, with the modal open, as DeleteApplicationModal does.
 */
function DeleteRoleModal({ role, request, tenantId, onClose, onDeleted, onGone }: DeleteRoleModalProps) {
  const messages = useMessages();
  const [slot, setSlot] = useState<Slot>({ kind: 'none' });
  const [pending, setPending] = useState(false);
  // Set at once, before React re-renders, so a second press sends nothing.
  const inFlight = useRef(false);
  // The Role the slot is for: a new opening starts with an empty slot.
  const opening = role?.id ?? null;
  const [shownFor, setShownFor] = useState<string | null>(null);
  if (shownFor !== opening) {
    setShownFor(opening);
    setSlot({ kind: 'none' });
  }

  function close() {
    if (pending) return;
    setSlot({ kind: 'none' });
    onClose();
  }

  async function confirm() {
    if (!role || inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setSlot({ kind: 'none' });

    let answer;
    try {
      answer = await request('delete', () => api.deleteRole(tenantId, role.id));
    } catch {
      answer = null;
    }
    inFlight.current = false;
    setPending(false);

    if (answer?.ok) {
      onDeleted();
      return;
    }
    if (answer?.status === 404) {
      onGone();
      return;
    }
    const problem = answer && !answer.ok ? answer.problem : null;
    if (answer?.status === 409 && problem?.code === 'tenant_mismatch') {
      // The shell's banner names both Tenants: nothing else here.
      return;
    }
    if (answer?.status === 401) {
      // The renewal brought the Admin back and didn't send it again: nothing changed.
      setSlot({ kind: 'failed', text: messages.actionRetryAfterSignIn });
      return;
    }
    if (answer?.status === 403) {
      setSlot({ kind: 'failed', text: messages.actionForbidden });
      return;
    }
    setSlot({
      kind: 'failed',
      text: messages.roleDeleteFailed,
      reference: { code: problem?.code ?? 'unavailable', traceId: problem?.traceId ?? '' },
    });
  }

  const failure =
    slot.kind === 'failed' ? (
      <Banner tone="bad" data-testid="delete-role-failed">
        {slot.reference ? (
          <>
            <p>{slot.text}</p>
            <ErrorReference code={slot.reference.code} traceId={slot.reference.traceId} />
          </>
        ) : (
          slot.text
        )}
      </Banner>
    ) : null;

  return (
    <ConfirmModal
      open={role !== null}
      onCancel={close}
      onConfirm={() => void confirm()}
      tone="destructive"
      title={fillNodes(messages.roleDeleteTitle, { name: role ? <bdi>{role.name}</bdi> : null })}
      confirmLabel={messages.roleDeleteConfirm}
      pending={pending}
      reauthentication={failure}
      fallbackFocus={() => document.querySelector<HTMLElement>('main h1')}
      data-testid="delete-role"
    >
      <p>{messages.roleDeleteBody}</p>
    </ConfirmModal>
  );
}
