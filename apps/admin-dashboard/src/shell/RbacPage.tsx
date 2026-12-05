import type { ApiRoleResponse, ApiRolesResponse } from '@gatekeep/api-client';
import {
  Banner,
  DataTable,
  EmptyState,
  ErrorReference,
  Field,
  SectionPage,
  Select,
  SkeletonRows,
  StatusBadge,
  useMessages,
  useUrlParams,
  type DataTableColumn,
} from '@gatekeep/ui/admin';
import { useEffect, useState, type MouseEvent } from 'react';
import { navigate } from '../navigation';
import { api } from '../session';
import { apiPath, apisPath } from './apis';
import { failureOf } from './ApplicationsPage';
import { useCapabilities } from './capabilities';
import type { ShellRequest } from './CredentialsPage';
import { ForbiddenPage } from './ForbiddenPage';
import { chosenApi, holds, rbacApiChoices, RBAC_API_PARAM, type RbacApiChoice } from './rbac';
import { readApis } from './RoleDetailPage';
import styles from './ApplicationsPage.module.css';
import cards from './ApplicationTokens.module.css';
import apiStyles from './ApiDetailPage.module.css';

type Failure = { code: string; traceId: string };

/** The page's APIs: loading, the choices, or why not. */
type Apis =
  | { kind: 'loading' }
  | { kind: 'ready'; choices: RbacApiChoice[] }
  | { kind: 'forbidden'; failure: Failure }
  | { kind: 'failed'; failure: Failure };

/** The chosen API's matrix: loading, the matrix, the API gone, or why not. */
type Matrix =
  | { kind: 'loading' }
  | { kind: 'ready'; matrix: ApiRolesResponse }
  | { kind: 'notFound' }
  | { kind: 'forbidden'; failure: Failure }
  | { kind: 'failed'; failure: Failure };

const PARAMS = [RBAC_API_PARAM] as const;

/** Whether an answer is an API's matrix, as the server sends it. */
function isMatrix(data: unknown): data is ApiRolesResponse {
  const value = data as Partial<ApiRolesResponse> | undefined;
  return !!value && typeof value.api?.id === 'string' && Array.isArray(value.permissions) && Array.isArray(value.roles);
}

/** A plain click stays in the dashboard; a modified one opens the link as the browser does. */
function inPage(href: string) {
  return (event: MouseEvent<HTMLAnchorElement>) => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(href);
  };
}

export interface RbacPageProps {
  request: ShellRequest;
  /** The path Tenant this page was mounted with. */
  tenantId: string;
}

/**
 * Role-based access control (Story 5.7, FR-32): an API select, of the APIs that aren't built in and have Permissions,
 * kept in the URL as `api`, then that API's matrix, read-only: a row per Permission, a column per Role holding any of
 * them, each cell "✓" or "—". Its RBAC status shows with a link to the API's settings. With no API that has Permissions,
 * "No API has permissions yet." links to APIs. Permissions are edited on the Role pages, never here. Errors as on the Role
 * pages (Story 5.6): a 403 is the forbidden page, a 404 "This no longer exists.", any other failure a banner with Retry.
 */
export function RbacPage({ request, tenantId }: RbacPageProps) {
  const messages = useMessages();
  const { tenantCapabilities } = useCapabilities();
  const viewOnly = ![...tenantCapabilities].some((capability) => capability.startsWith('tenant.') && capability.endsWith('.manage'));
  const [params, setParams] = useUrlParams(PARAMS);
  const [apis, setApis] = useState<Apis>({ kind: 'loading' });
  const [apisAttempt, setApisAttempt] = useState(0);
  const [matrix, setMatrix] = useState<Matrix>({ kind: 'loading' });
  const [matrixAttempt, setMatrixAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setApis({ kind: 'loading' });
    void (async () => {
      const read = await readApis(request, tenantId, controller.signal);
      if (controller.signal.aborted) return;
      if ('apis' in read) setApis({ kind: 'ready', choices: rbacApiChoices(read.apis) });
      else if (read.failure.code === 'access_denied') setApis({ kind: 'forbidden', failure: read.failure });
      else setApis({ kind: 'failed', failure: read.failure });
    })();
    return () => controller.abort();
  }, [request, tenantId, apisAttempt]);

  const choices = apis.kind === 'ready' ? apis.choices : [];
  const apiId = apis.kind === 'ready' ? chosenApi(choices, params[RBAC_API_PARAM]) : null;
  const named = params[RBAC_API_PARAM];

  // With no API in the URL, the default chosen is written into it, replacing this entry, so the URL says what the page shows.
  useEffect(() => {
    if (apiId !== null && (named === null || named === '')) setParams({ [RBAC_API_PARAM]: apiId }, { replace: true });
  }, [apiId, named, setParams]);

  useEffect(() => {
    if (apiId === null) return undefined;
    const controller = new AbortController();
    setMatrix({ kind: 'loading' });
    void (async () => {
      let result;
      try {
        result = await request('get', () => api.getApiRoles(tenantId, apiId), controller.signal);
      } catch {
        result = null;
      }
      if (controller.signal.aborted) return;
      if (result?.ok && isMatrix(result.data)) setMatrix({ kind: 'ready', matrix: result.data });
      else if (result !== null && !result.ok && result.status === 404) setMatrix({ kind: 'notFound' });
      else if (result !== null && !result.ok && result.status === 403 && result.problem?.code === 'access_denied')
        setMatrix({ kind: 'forbidden', failure: failureOf(result) });
      else setMatrix({ kind: 'failed', failure: failureOf(result) });
    })();
    return () => controller.abort();
  }, [request, tenantId, apiId, matrixAttempt]);

  if (apis.kind === 'forbidden') return <ForbiddenPage code={apis.failure.code} traceId={apis.failure.traceId} />;
  // The matrix refused as the APIs are: the forbidden page, as on the Role pages (Story 5.6).
  if (matrix.kind === 'forbidden') return <ForbiddenPage code={matrix.failure.code} traceId={matrix.failure.traceId} />;

  let body;
  if (apis.kind === 'loading') {
    body = <SkeletonRows rows={3} caption={false} />;
  } else if (apis.kind === 'failed') {
    body = (
      <Banner tone="bad" action={{ label: messages.retry, onClick: () => setApisAttempt((n) => n + 1) }} data-testid="rbac-apis-failed">
        <p>{messages.rbacApisFailed}</p>
        <ErrorReference code={apis.failure.code || 'unavailable'} traceId={apis.failure.traceId} />
      </Banner>
    );
  } else if (choices.length === 0) {
    body = (
      <div data-testid="rbac-no-apis">
        <EmptyState
          message={
            <>
              {messages.rbacNoApis}{' '}
              <a href={apisPath(tenantId)} onClick={inPage(apisPath(tenantId))} data-testid="rbac-apis-link">
                {messages.rbacGoToApis}
              </a>
            </>
          }
        />
      </div>
    );
  } else {
    body = (
      <div className={styles.content} data-testid="rbac">
        <Field label={messages.rbacApi}>
          <Select
            name="api"
            value={apiId ?? ''}
            onChange={(event) => setParams({ [RBAC_API_PARAM]: event.target.value })}
            data-testid="rbac-api"
          >
            {/* An API the URL names that isn't offered still shows as chosen, so the select says what the page shows. */}
            {apiId !== null && !choices.some((choice) => choice.id === apiId) && <option value={apiId}>{apiId}</option>}
            {choices.map((choice) => (
              <option key={choice.id} value={choice.id}>
                {choice.name}
              </option>
            ))}
          </Select>
        </Field>
        <MatrixView matrix={matrix} tenantId={tenantId} onRetry={() => setMatrixAttempt((n) => n + 1)} />
      </div>
    );
  }

  return (
    <SectionPage title={messages.rbacTitle} description={messages.rbacDescription} data-testid="rbac-page">
      {viewOnly && (
        <div className={styles.section}>
          <Banner tone="info" live={false} data-testid="tenant-view-only">
            {messages.tenantViewOnly}
          </Banner>
        </div>
      )}
      {body}
    </SectionPage>
  );
}

interface MatrixViewProps {
  matrix: Matrix;
  tenantId: string;
  onRetry: () => void;
}

/** One row of the matrix: a Permission of the API. */
type Row = { value: string; description: string };

/** The chosen API's matrix, read-only, with its RBAC status and a link to its settings. */
function MatrixView({ matrix, tenantId, onRetry }: MatrixViewProps) {
  const messages = useMessages();

  if (matrix.kind === 'loading') return <SkeletonRows rows={3} caption={false} />;
  // The page shows the forbidden page instead, never this view.
  if (matrix.kind === 'forbidden') return null;
  if (matrix.kind === 'notFound') {
    return (
      <div data-testid="rbac-not-found">
        <EmptyState message={messages.notFoundTitle} />
      </div>
    );
  }
  if (matrix.kind === 'failed') {
    return (
      <Banner tone="bad" action={{ label: messages.retry, onClick: onRetry }} data-testid="rbac-load-failed">
        <p>{messages.loadFailed}</p>
        <ErrorReference code={matrix.failure.code || 'unavailable'} traceId={matrix.failure.traceId} />
      </Banner>
    );
  }

  const { api: resource, permissions, roles } = matrix.matrix;
  const settings = apiPath(tenantId, resource.id);
  const columns: DataTableColumn<Row>[] = [
    {
      key: 'value',
      header: messages.rbacColumnPermission,
      rowHeader: true,
      cell: (row) => (
        <code className={apiStyles.value} data-testid="rbac-permission">
          {row.value}
        </code>
      ),
    },
    ...roles.map(
      (role: ApiRoleResponse): DataTableColumn<Row> => ({
        key: role.id,
        header: <bdi data-testid="rbac-role">{role.name}</bdi>,
        cell: (row) => (
          <span data-testid="rbac-cell">{holds(role, row.value) ? messages.rbacHeld : messages.rbacNotHeld}</span>
        ),
      }),
    ),
  ];

  return (
    <section className={cards.card} aria-labelledby="rbac-matrix-heading" data-testid="rbac-matrix">
      <header className={cards.cardHeader}>
        <div className={apiStyles.headerRow}>
          <h2 id="rbac-matrix-heading">
            <bdi>{resource.name}</bdi>
          </h2>
          <StatusBadge status={resource.rbac ? 'active' : 'pending'} data-testid="rbac-status">
            {resource.rbac ? messages.rbacStatusOn : messages.rbacStatusOff}
          </StatusBadge>
        </div>
        <p className={cards.note}>
          <a href={settings} onClick={inPage(settings)} data-testid="rbac-api-settings">
            {messages.rbacApiSettings}
          </a>
        </p>
      </header>
      <div className={apiStyles.table}>
        <DataTable
          caption={messages.rbacMatrixCaption}
          hideCaption
          columns={columns}
          rows={[...permissions]}
          rowKey={(row) => row.value}
          pageSize={Math.max(permissions.length, 1)}
          empty={<EmptyState message={messages.rolePermissionsEmpty} />}
        />
        {roles.length === 0 && (
          <p className={apiStyles.muted} data-testid="rbac-no-roles">
            {messages.rbacNoRoles}
          </p>
        )}
      </div>
    </section>
  );
}
