import type { RoleDetailResponse, RoleListResponse, RoleResponse } from '@gatekeep/api-client';
import {
  Banner,
  Button,
  DataTable,
  EmptyState,
  ErrorReference,
  SectionPage,
  SkeletonRows,
  useMessages,
  useToast,
  type DataTableColumn,
} from '@gatekeep/ui/admin';
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { navigate } from '../navigation';
import { api } from '../session';
import { failureOf } from './ApplicationsPage';
import { useCapabilities } from './capabilities';
import { CreateRoleModal } from './CreateRoleModal';
import type { ShellRequest } from './CredentialsPage';
import { ForbiddenPage } from './ForbiddenPage';
import { rolePath } from './roles';
import styles from './ApplicationsPage.module.css';

type Failure = { code: string; traceId: string };

type Load =
  | { kind: 'loading' }
  | { kind: 'ready'; list: RoleListResponse }
  | { kind: 'forbidden'; failure: Failure }
  | { kind: 'failed'; failure: Failure };

/** One page read: the list, or why there is none. */
async function readPage(request: ShellRequest, tenantId: string, cursor: string | undefined, signal: AbortSignal): Promise<Exclude<Load, { kind: 'loading' }>> {
  let result;
  try {
    result = await request('get', () => api.listRoles(tenantId, cursor), signal);
  } catch {
    result = null;
  }
  const list = result?.ok ? result.data : undefined;
  if (list && Array.isArray(list.roles)) return { kind: 'ready', list };
  if (result !== null && !result.ok && result.status === 403 && result.problem?.code === 'access_denied')
    return { kind: 'forbidden', failure: failureOf(result) };
  return { kind: 'failed', failure: failureOf(result) };
}

export interface RolesPageProps {
  request: ShellRequest;
  /** The path Tenant this page was mounted with: every request it sends names this one. */
  tenantId: string;
}

/**
 * Roles (Story 5.6): the Tenant's Roles by name, with Role, Description and how many Permissions each holds, then Load
 * more while another page follows. "No roles yet" when there are none. Create role shows only with tenant.roles.manage,
 * in the header and in the empty state; a create opens the new Role's page. A view-only Admin sees the view-only banner.
 * A 403 is the forbidden page. The server decides every request.
 */
export function RolesPage({ request, tenantId }: RolesPageProps) {
  const messages = useMessages();
  const toast = useToast();
  const { has, tenantCapabilities } = useCapabilities();
  const viewOnly = ![...tenantCapabilities].some((capability) => capability.startsWith('tenant.') && capability.endsWith('.manage'));
  const canCreate = has('tenant.roles.manage');
  const [load, setLoad] = useState<Load>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  const [more, setMore] = useState<{ kind: 'idle' | 'loading' } | { kind: 'failed'; failure: Failure }>({ kind: 'idle' });
  const [creating, setCreating] = useState(false);
  // The page's own life: a late Load more after unmount lands nowhere.
  const alive = useRef(new AbortController());

  useEffect(() => {
    const controller = new AbortController();
    alive.current = controller;
    setLoad({ kind: 'loading' });
    setMore({ kind: 'idle' });
    void readPage(request, tenantId, undefined, controller.signal).then((result) => {
      if (!controller.signal.aborted) setLoad(result);
    });
    return () => controller.abort();
  }, [request, tenantId, attempt]);

  const loadMore = useCallback(async () => {
    if (load.kind !== 'ready' || load.list.nextCursor == null || more.kind === 'loading') return;
    const controller = alive.current;
    setMore({ kind: 'loading' });
    const next = await readPage(request, tenantId, load.list.nextCursor, controller.signal);
    if (controller.signal.aborted) return;
    if (next.kind !== 'ready') {
      setMore({ kind: 'failed', failure: next.failure });
      return;
    }
    setMore({ kind: 'idle' });
    setLoad((current) =>
      current.kind === 'ready' ? { kind: 'ready', list: { roles: [...current.list.roles, ...next.list.roles], nextCursor: next.list.nextCursor } } : current,
    );
  }, [load, more, request, tenantId]);

  if (load.kind === 'forbidden') return <ForbiddenPage code={load.failure.code} traceId={load.failure.traceId} />;

  const open = (role: { id: string }) => navigate(rolePath(tenantId, role.id));

  const columns: DataTableColumn<RoleResponse>[] = [
    {
      key: 'name',
      header: messages.rolesColumnRole,
      rowHeader: true,
      rowLink: true,
      cell: (row) => (
        <bdi className={styles.name} data-testid="role-name">
          {row.name}
        </bdi>
      ),
    },
    {
      key: 'description',
      header: messages.rolesColumnDescription,
      cell: (row) => (
        <bdi className={styles.name} data-testid="role-description">
          {row.description}
        </bdi>
      ),
    },
    { key: 'permissions', header: messages.rolesColumnPermissions, cell: (row) => <span data-testid="role-permission-count">{row.permissionCount}</span> },
  ];

  const create = () => setCreating(true);

  let body: ReactNode;
  if (load.kind === 'loading') {
    body = <SkeletonRows rows={2} caption={false} />;
  } else if (load.kind === 'failed') {
    body = (
      <Banner tone="bad" action={{ label: messages.retry, onClick: () => setAttempt((n) => n + 1) }} data-testid="roles-load-failed">
        <p>{messages.loadFailed}</p>
        <ErrorReference code={load.failure.code} traceId={load.failure.traceId} />
      </Banner>
    );
  } else {
    const { list } = load;
    body = (
      <div className={styles.content} data-testid="roles">
        <DataTable
          caption={messages.rolesTitle}
          hideCaption
          columns={columns}
          rows={list.roles}
          rowKey={(row) => row.id}
          onRowActivate={open}
          // Every loaded row on one page: Load more reads the next 50.
          pageSize={Math.max(list.roles.length, 1)}
          empty={<EmptyState message={messages.rolesEmpty} action={canCreate ? { label: messages.createRole, onClick: create } : undefined} />}
        />
        {more.kind === 'failed' && (
          <Banner tone="bad" action={{ label: messages.retry, onClick: () => void loadMore() }} data-testid="roles-more-failed">
            <p>{messages.loadFailed}</p>
            <ErrorReference code={more.failure.code} traceId={more.failure.traceId} />
          </Banner>
        )}
        {list.nextCursor != null && more.kind !== 'failed' && (
          <Button className={styles.more} variant="secondary" pending={more.kind === 'loading'} onClick={() => void loadMore()} data-testid="roles-load-more">
            {messages.rolesLoadMore}
          </Button>
        )}
      </div>
    );
  }

  return (
    <SectionPage
      title={messages.rolesTitle}
      description={messages.rolesDescription}
      actions={
        canCreate && load.kind === 'ready' ? (
          <Button variant="primary" onClick={create} data-testid="roles-create">
            {messages.createRole}
          </Button>
        ) : undefined
      }
      data-testid="roles-page"
    >
      {viewOnly && (
        <div className={styles.section}>
          <Banner tone="info" live={false} data-testid="tenant-view-only">
            {messages.tenantViewOnly}
          </Banner>
        </div>
      )}
      {body}
      {canCreate && (
        <CreateRoleModal
          open={creating}
          request={request}
          tenantId={tenantId}
          onClose={() => setCreating(false)}
          onCreated={(created: RoleDetailResponse) => {
            setCreating(false);
            toast(messages.createRoleCreated);
            open(created.role);
          }}
        />
      )}
    </SectionPage>
  );
}
