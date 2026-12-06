// The hand-written fetch wrapper over the generated types (Story 1.21). It has no runtime
// dependency: the browser's fetch only. Every call stays on the page's own origin with its
// cookies (credentials: 'same-origin'), a state-changing call carries the Session's CSRF token
// in X-Gatekeep-CSRF, and a refusal's problem body is read into { code, traceId }. Each call's
// request and response types come from the committed OpenAPI document, by path and method.

import type { components, operations, paths } from './schema.generated';

export type ApiProblem = components['schemas']['ApiProblem'];
export type BootstrapClaimResponse = components['schemas']['BootstrapClaimResponse'];
export type AdminSessionResponse = components['schemas']['AdminSessionResponse'];
export type CapabilitiesResponse = components['schemas']['CapabilitiesResponse'];
/** The capabilities the current Admin holds in one Tenant, named by the path. */
export type TenantCapabilities = CapabilitiesResponse;
export type CredentialCreationOptionsResponse = components['schemas']['CredentialCreationOptionsResponse'];
export type CredentialRegistrationRequest = components['schemas']['CredentialRegistrationRequest'];
export type CredentialRegistrationResponse = components['schemas']['CredentialRegistrationResponse'];
export type AdminSignInOptionsResponse = components['schemas']['AdminSignInOptionsResponse'];
export type AdminSignInRequest = components['schemas']['AdminSignInRequest'];
export type AdminSignInResponse = components['schemas']['AdminSignInResponse'];
export type FreshAssertionBeginRequest = components['schemas']['FreshAssertionBeginRequest'];
export type AdminCredentialsResponse = components['schemas']['AdminCredentialsResponse'];
export type AdminCredentialResponse = components['schemas']['AdminCredentialResponse'];
export type AdminRecoveryCodeResponse = components['schemas']['AdminRecoveryCodeResponse'];
export type CreateTenantRequest = components['schemas']['CreateTenantRequest'];
export type TenantResponse = components['schemas']['TenantResponse'];
export type TenantListResponse = components['schemas']['TenantListResponse'];
export type TenantCreatedResponse = components['schemas']['TenantCreatedResponse'];
export type OperationResponse = components['schemas']['OperationResponse'];
export type AdminTenantListResponse = components['schemas']['AdminTenantListResponse'];
export type AdminTenant = components['schemas']['AdminTenantResponse'];
export type TenantLabelResponse = components['schemas']['TenantLabelResponse'];
export type SetTenantLabelRequest = components['schemas']['SetTenantLabelRequest'];
export type DeleteTenantRequest = components['schemas']['DeleteTenantRequest'];
export type TenantDeletion = components['schemas']['TenantDeletion'];
export type TenantLogsResponse = components['schemas']['TenantLogsResponse'];
export type TenantLogEvent = components['schemas']['TenantLogEventResponse'];
export type LogReference = components['schemas']['LogReference'];
/** One event of a Tenant's Log, opened (Story 7.5): a search row's fields, and `raw` for an Editor or Owner only. */
export type TenantLogEventDetail = components['schemas']['TenantLogEventDetailResponse'];
/** An event's raw detail: its envelope, its seal and its detail row. */
export type TenantLogRaw = components['schemas']['TenantLogRawResponse'];
export type TenantLogSeal = components['schemas']['TenantLogSealResponse'];
export type TenantLogRawDetail = components['schemas']['TenantLogRawDetailResponse'];

/** A Log search's filters (Story 7.4), each optional and sent at most once, and the next page's cursor. */
export type TenantLogsQuery = NonNullable<operations['SearchTenantLogs']['parameters']['query']>;
/** A Deployment Log search's filters (Story 7.7): event type, Admin, Tenant, outcome, time range and cursor. */
export type DeploymentLogsQuery = NonNullable<operations['SearchDeploymentLogs']['parameters']['query']>;
export type SigningKeysResponse = components['schemas']['SigningKeysResponse'];
export type SigningKey = components['schemas']['SigningKeyResponse'];
export type SigningKeysJwksResponse = components['schemas']['SigningKeysJwksResponse'];
export type Jwk = components['schemas']['JwkResponse'];
export type RevokeSigningKeyRequest = components['schemas']['RevokeSigningKeyRequest'];
export type ApplicationResponse = components['schemas']['ApplicationResponse'];
export type ApplicationListResponse = components['schemas']['ApplicationListResponse'];
/** One User as the Users list shows it (Story 5.1): never a credential, Session or internal ID. */
export type UserResponse = components['schemas']['UserResponse'];
/** A page of the Tenant's Users (Story 5.1), newest first. */
export type UserListResponse = components['schemas']['UserListResponse'];
/** One User with its last login and live Sessions (Story 5.2): never a credential, Session identifier or internal ID. */
export type UserDetailResponse = components['schemas']['UserDetailResponse'];
/** One of a User's live Sessions (Story 5.2): its times, methods and Connection only. */
export type UserSessionResponse = components['schemas']['UserSessionResponse'];
/** A Users search (Story 5.1): one field and its value, both or neither, and the next page's cursor. */
export type UsersQuery = NonNullable<operations['ListUsers']['parameters']['query']>;
/** A User an Admin creates (Story 5.3): its email only, never a password. */
export type CreateUserRequest = components['schemas']['CreateUserRequest'];
export type CreateApplicationRequest = components['schemas']['CreateApplicationRequest'];
/** An Application's type (Story 3.1): single-page, regular web, native or machine-to-machine. */
export type ApplicationType = ApplicationResponse['type'];
export type ApplicationSettingsRequest = components['schemas']['ApplicationSettingsRequest'];
export type ApplicationTokensRequest = components['schemas']['ApplicationTokensRequest'];
/** One refused line or field of a settings save (Story 3.2) or tokens save (Story 3.4), with the limit in seconds on above_maximum. */
export type ApiProblemError = components['schemas']['ApiProblemError'];
/** A grant type an Application can hold (Story 3.2). */
export type ApplicationGrantType = ApplicationResponse['grantTypes'][number];
/** One of an Application's live client secrets (Story 3.3): its `sec_` ID and times, never a value or hash. */
export type ApplicationSecretResponse = components['schemas']['ApplicationSecretResponse'];
/** An Application's live client secrets, newest first. */
export type ApplicationSecretListResponse = components['schemas']['ApplicationSecretListResponse'];
/** A client secret just created or rotated in: the value, shown in this response only, and the live secrets after it. */
export type ApplicationSecretCreatedResponse = components['schemas']['ApplicationSecretCreatedResponse'];

/** One API, a resource server of the Tenant (Story 3.6): its `api_` ID, identifier, settings and lifetimes. */
export type ApiResource = components['schemas']['ApiResourceResponse'];
/** One API with its Permissions (Story 3.6). */
export type ApiResourceDetail = components['schemas']['ApiResourceDetailResponse'];
/** A page of the Tenant's APIs, the built-in Management API first (Story 3.6). */
export type ApiResourceListResponse = components['schemas']['ApiResourceListResponse'];
/** One of an API's `resource:action` Permissions (Story 3.6). */
export type ApiPermission = components['schemas']['ApiPermissionResponse'];
export type CreateApiRequest = components['schemas']['CreateApiRequest'];
export type ApiSettingsRequest = components['schemas']['ApiSettingsRequest'];
export type AddApiPermissionRequest = components['schemas']['AddApiPermissionRequest'];
/** A machine-to-machine Application's grant on an API (Story 3.7): its `app_` ID, name and the Permissions it holds. */
export type ApiGrant = components['schemas']['ApiGrantResponse'];
/** The Permissions to grant a machine-to-machine Application on an API (Story 3.7): they replace what it holds. */
export type SetApiGrantRequest = components['schemas']['SetApiGrantRequest'];
/** One Role of the Tenant (Story 5.6): its `rol_` ID, name, description and how many Permissions it holds. */
export type RoleResponse = components['schemas']['RoleResponse'];
/** One Role with the Permissions it holds, ordered by API name then value (Story 5.6). */
export type RoleDetailResponse = components['schemas']['RoleDetailResponse'];
/** A page of the Tenant's Roles, by name (Story 5.6). */
export type RoleListResponse = components['schemas']['RoleListResponse'];
/** One Permission a Role holds (Story 5.6): its API's ID, name and identifier, its value and description. */
export type RolePermissionResponse = components['schemas']['RolePermissionResponse'];
export type CreateRoleRequest = components['schemas']['CreateRoleRequest'];
/** A Role save (Story 5.6): a field left out keeps its value. */
export type UpdateRoleRequest = components['schemas']['UpdateRoleRequest'];
export type AddRolePermissionRequest = components['schemas']['AddRolePermissionRequest'];
/** The API a User's effective Permission is of, with whether RBAC is on for it (Story 5.7). */
export type PermissionApiResponse = components['schemas']['PermissionApiResponse'];
/** One Role a User holds (Story 5.7): its `rol_` ID, name and description. */
export type UserRoleResponse = components['schemas']['UserRoleResponse'];
/** One of a User's effective Permissions (Story 5.7): its API, value and description. */
export type UserPermissionResponse = components['schemas']['UserPermissionResponse'];
/** A User's Roles, by name, and effective Permissions across every API, by API name then value (Story 5.7). */
export type UserRolesResponse = components['schemas']['UserRolesResponse'];
/** A User's data export (Story 5.8), format `gatekeep.user-export.v1`: what a saved export file holds. */
export type UserExportResponse = components['schemas']['UserExportResponse'];
/** Assigns one Role to a User by its `rol_` ID (Story 5.7). */
export type AssignUserRoleRequest = components['schemas']['AssignUserRoleRequest'];
/** One of an API's Permissions as the RBAC matrix lists it (Story 5.7). */
export type ApiRolePermissionResponse = components['schemas']['ApiRolePermissionResponse'];
/** One Role holding at least one of an API's Permissions, with the values it holds (Story 5.7). */
export type ApiRoleResponse = components['schemas']['ApiRoleResponse'];
/** One API's RBAC matrix (Story 5.7): the API, its Permissions, and the Roles holding any of them. */
export type ApiRolesResponse = components['schemas']['ApiRolesResponse'];
/** The Tenant's email provider (Story 4.4): `configured` only when it has none, and never its secret. */
export type EmailProviderResponse = components['schemas']['EmailProviderResponse'];
/** An email provider's non-secret settings: only its kind's members (Story 4.4). */
export type EmailProviderSettings = components['schemas']['EmailProviderSettings'];
/** An email provider save (Story 4.4): leave `secret` out to keep the stored one. */
export type SetEmailProviderRequest = components['schemas']['SetEmailProviderRequest'];
/** An email provider's kind (Story 4.4). */
export type EmailProviderKind = NonNullable<SetEmailProviderRequest['kind']>;

/** A Tenant's database Connection (Story 4.6): its sign-up switch and password policy. */
export type DatabaseConnectionResponse = components['schemas']['DatabaseConnectionResponse'];
/** A database Connection's password policy (Story 4.6). */
export type PasswordPolicyResponse = components['schemas']['PasswordPolicyResponse'];
/** A database Connection's sign-up save (Story 4.6). */
export type SetDatabaseConnectionSettingsRequest = components['schemas']['SetDatabaseConnectionSettingsRequest'];
/** A database Connection's password policy save (Story 4.6): every member. */
export type SetPasswordPolicyRequest = components['schemas']['SetPasswordPolicyRequest'];
/** A password strength level (Story 4.6). */
export type PasswordStrength = NonNullable<SetPasswordPolicyRequest['strength']>;
/** An Application's Connections (Story 4.12): each Connection, whether it is on for the Application and in the Tenant. */
export type ApplicationConnectionsResponse = components['schemas']['ApplicationConnectionsResponse'];
/** One Connection as an Application sees it (Story 4.12). */
export type ApplicationConnectionResponse = components['schemas']['ApplicationConnectionResponse'];
/** An Application's Connection toggle (Story 4.12). */
export type SetApplicationConnectionRequest = components['schemas']['SetApplicationConnectionRequest'];
/** The Applications a Connection is enabled for (Story 4.12), ordered by name. */
export type ConnectionApplicationsResponse = components['schemas']['ConnectionApplicationsResponse'];
/** One Application a Connection is enabled for (Story 4.12). */
export type ConnectionApplicationResponse = components['schemas']['ConnectionApplicationResponse'];
/** A Tenant's settings a sign-up reads (Story 4.6). */
export type TenantSettingsResponse = components['schemas']['TenantSettingsResponse'];
/** A Tenant settings save (Story 4.6): every member; a null clears a URL or the audience. */
export type SetTenantSettingsRequest = components['schemas']['SetTenantSettingsRequest'];
/** Whether Hosted Login's Passkey offer after email verification is off (Story 6.1). */
export type TenantPasskeySettingsResponse = components['schemas']['TenantPasskeySettingsResponse'];
/** The Passkey offer switch's save (Story 6.1). */
export type SetTenantPasskeySettingsRequest = components['schemas']['SetTenantPasskeySettingsRequest'];
/** A Tenant's MFA policy and allowed Factors (Story 6.4). */
export type TenantMfaSettingsResponse = components['schemas']['TenantMfaSettingsResponse'];
/** An MFA settings save (Story 6.4): the policy and both Factor switches, every member required. */
export type SetTenantMfaSettingsRequest = components['schemas']['SetTenantMfaSettingsRequest'];

/** A path the committed OpenAPI document has, so a removed endpoint fails to compile. */
export type ApiPath = keyof paths;

type Method = 'get' | 'put' | 'post' | 'delete' | 'patch';

/** The methods the document defines for `P`: an undefined one is `?: never` there. */
export type ApiMethod<P extends ApiPath> = {
  [M in Method]-?: [NonNullable<paths[P][M]>] extends [never] ? never : M;
}[Method];

type Operation<P extends ApiPath, M extends ApiMethod<P>> = NonNullable<paths[P][M]>;

type JsonOf<T> = T extends { content: { 'application/json': infer B } } ? B : undefined;

/** The JSON body of the operation's 2xx response, or undefined when it has none, as a 204. */
export type ApiResponse<P extends ApiPath, M extends ApiMethod<P>> =
  Operation<P, M> extends { responses: infer R }
    ? { [S in keyof R]: S extends 200 | 201 | 202 | 204 ? JsonOf<R[S]> : never }[keyof R]
    : never;

/** The JSON request body the operation takes, or undefined when it takes none. */
export type ApiRequest<P extends ApiPath, M extends ApiMethod<P>> =
  Operation<P, M> extends { requestBody?: infer B } ? JsonOf<NonNullable<B>> : undefined;

/** The CSRF header every state-changing call carries. */
export const CSRF_HEADER = 'X-Gatekeep-CSRF';

/**
 * The Tenant the page shows (Story 1.28), which every state-changing call on the Tenant surface
 * carries. The server only compares it with the path's Tenant: it never selects one.
 */
export const TENANT_HEADER = 'X-Gatekeep-Tenant';

/** The Tenant surface's paths: only these carry TENANT_HEADER. */
const TENANT_SURFACE = '/api/v1/tenants/';

/** What a call sent that its answer is read against (Story 1.28): its path, and the page Tenant it carried. */
export interface ApiSent {
  /** The request's path and query, as sent, its IDs encoded. */
  path: string;
  /** The TENANT_HEADER value it carried, or null when it carried none. */
  pageTenant: string | null;
}

/**
 * The outcome of one call: the body on success, or the problem the server refused it with, and
 * the response's headers either way, such as a 429's Retry-After, and what it sent.
 */
export type ApiResult<T> =
  | ({ ok: true; status: number; headers: Headers; data: T } & ApiSent)
  | ({
      ok: false;
      status: number;
      headers: Headers;
      /** The problem body's code and trace ID. Null when the response had none, such as a 401 or 404. */
      problem: ApiProblem | null;
    } & ApiSent);

/** A file a call answered with (Story 5.8): its body, untouched, and the Content-Disposition naming it, if any. */
export interface ApiDownload {
  blob: Blob;
  disposition: string | null;
}

export interface ApiClientOptions {
  /** Where the API is. The page's own origin when empty, as on Host.Admin. */
  baseUrl?: string;
  /** The current CSRF token, kept in memory only. Read at each state-changing call. */
  csrfToken?: () => string | null | undefined;
  /** The fetch to use. The browser's by default. */
  fetch?: (input: string, init: RequestInit) => Promise<Response>;
  /**
   * The Tenant the page shows at send time, its `ten_` ID, or null on a page that shows none.
   * Read at each state-changing call on the Tenant surface and sent as TENANT_HEADER.
   */
  pageTenant?: () => string | null | undefined;
}

const STATE_CHANGING: ReadonlySet<string> = new Set(['post', 'put', 'patch', 'delete']);

/** A Log search's parameters, in the order the query string carries them. */
const LOG_QUERY = ['type', 'user', 'application', 'outcome', 'from', 'to', 'cursor'] as const satisfies readonly (keyof TenantLogsQuery)[];
/** A Users search's parameters (Story 5.1), in the order the query string carries them. */
const USERS_QUERY = ['field', 'value', 'cursor'] as const satisfies readonly (keyof UsersQuery)[];
const DEPLOYMENT_LOG_QUERY = ['type', 'admin', 'tenant', 'outcome', 'from', 'to', 'cursor'] as const satisfies readonly (keyof DeploymentLogsQuery)[];

/**
 * `{ code, traceId }` from a problem body, or null for anything else, with `errors` too when the body
 * carries a well-formed list of them (Story 3.2's settings save), and `retryAfterSeconds` when it
 * carries a positive whole number (Story 9.2's signing_key_not_ready). Nothing else in it is kept,
 * and a malformed error entry is dropped.
 */
export function parseProblem(body: unknown): ApiProblem | null {
  if (typeof body !== 'object' || body === null) return null;
  const { code, traceId, errors, retryAfterSeconds } = body as Record<string, unknown>;
  if (typeof code !== 'string' || code === '') return null;
  const problem: ApiProblem = { code: code as ApiProblem['code'], traceId: typeof traceId === 'string' ? traceId : '' };
  if (Array.isArray(errors)) {
    // A tokens save's above_maximum carries the limit in seconds (Story 3.4), and a Story 4.6 save the rule's text as
    // detail; nothing else is kept.
    problem.errors = errors.filter(isProblemError).map(({ field, index, reason, maximum, detail }) => {
      const kept: ApiProblemError = { field, index, reason };
      if (typeof maximum === 'number' && Number.isInteger(maximum) && maximum > 0) kept.maximum = maximum;
      if (typeof detail === 'string' && detail !== '') kept.detail = detail;
      return kept;
    });
  }
  if (typeof retryAfterSeconds === 'number' && Number.isInteger(retryAfterSeconds) && retryAfterSeconds > 0) {
    problem.retryAfterSeconds = retryAfterSeconds;
  }
  return problem;
}

function isProblemError(value: unknown): value is ApiProblemError {
  if (typeof value !== 'object' || value === null) return false;
  const { field, index, reason } = value as Record<string, unknown>;
  return (
    typeof field === 'string' &&
    typeof reason === 'string' &&
    (index === null || (typeof index === 'number' && Number.isInteger(index) && index >= 0))
  );
}

export function createApiClient(options: ApiClientOptions = {}) {
  const baseUrl = options.baseUrl ?? '';
  const send = options.fetch ?? ((input: string, init: RequestInit) => globalThis.fetch(input, init));

  /** One call to `path` with `method`, its body and response typed by the document. */
  /** The headers a call to `path` with `method` carries, and the page Tenant among them. */
  function headersFor(path: string, method: string, hasBody: boolean): { headers: Record<string, string>; pageTenant: string | null } {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (hasBody) headers['Content-Type'] = 'application/json';
    let pageTenant: string | null = null;
    if (STATE_CHANGING.has(method)) {
      const token = options.csrfToken?.();
      if (token) headers[CSRF_HEADER] = token;
      if (path.startsWith(TENANT_SURFACE)) {
        const page = options.pageTenant?.();
        if (typeof page === 'string' && page !== '') headers[TENANT_HEADER] = pageTenant = page;
      }
    }
    return { headers, pageTenant };
  }

  /**
   * A POST to `path` whose success is a file to save, not JSON to read (Story 5.8): its body as a Blob, untouched, and the
   * Content-Disposition it was named by. A refusal is read as `request` reads one.
   */
  async function download(path: string): Promise<ApiResult<ApiDownload>> {
    const { headers, pageTenant } = headersFor(path, 'post', false);
    const response = await send(`${baseUrl}${path}`, { method: 'POST', headers, credentials: 'same-origin', cache: 'no-store' });
    const { status, headers: responseHeaders } = response;
    const sent: ApiSent = { path, pageTenant };
    if (response.ok) {
      const blob = await response.blob();
      return { ok: true, status, headers: responseHeaders, data: { blob, disposition: responseHeaders.get('Content-Disposition') }, ...sent };
    }
    const text = await response.text();
    let json: unknown;
    try {
      json = text === '' ? undefined : JSON.parse(text);
    } catch {
      json = undefined;
    }
    return { ok: false, status, headers: responseHeaders, problem: parseProblem(json), ...sent };
  }

  async function request<P extends ApiPath, M extends ApiMethod<P>>(
    path: P,
    method: M,
    ...[body]: ApiRequest<P, M> extends undefined ? [] : [ApiRequest<P, M>]
  ): Promise<ApiResult<ApiResponse<P, M>>> {
    const { headers, pageTenant } = headersFor(path, method, body !== undefined);

    const response = await send(`${baseUrl}${path}`, {
      method: method.toUpperCase(),
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
      cache: 'no-store',
    });

    const text = await response.text();
    let json: unknown;
    if (text !== '') {
      try {
        json = JSON.parse(text);
      } catch {
        json = undefined;
      }
    }

    const { status, headers: responseHeaders } = response;
    const sent: ApiSent = { path, pageTenant };
    return response.ok
      ? { ok: true, status, headers: responseHeaders, data: json as ApiResponse<P, M>, ...sent }
      : { ok: false, status, headers: responseHeaders, problem: parseProblem(json), ...sent };
  }

  return {
    request,
    /** Claims bootstrap with the one-time token. Surrounding whitespace is trimmed here and by the server. */
    claimBootstrap: (token: string) => request('/api/v1/deployment/bootstrap', 'post', { token: token.trim() }),
    /** The current Admin Session and its CSRF token, the same each time. */
    getSession: () => request('/api/v1/deployment/session', 'get'),
    /** Signs out: ends the current Admin Session. A setup Session can't. */
    endSession: () => request('/api/v1/deployment/session', 'delete'),
    /** The Deployment capabilities the current Admin holds: every one for the Deployment Owner, none for anyone else. */
    getCapabilities: () => request('/api/v1/deployment/capabilities', 'get'),
    /**
     * The Tenant capabilities the current Admin holds in the Tenant `tenantId` names, its public ID
     * (`ten_…`). The ID goes into the path encoded, so it can never reach another path. A Tenant
     * where the Admin holds no role is a 403 `access_denied`.
     */
    getTenantCapabilities: (tenantId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/capabilities` as '/api/v1/tenants/{tenantId}/capabilities',
        'get',
      ),
    /** Begins a WebAuthn credential registration: the options for navigator.credentials.create. */
    beginCredentialRegistration: () => request('/api/v1/deployment/credentials/registration', 'post'),
    /** Completes it with the browser's attestation response, in WebAuthn's JSON form. */
    completeCredentialRegistration: (credential: CredentialRegistrationRequest) =>
      request('/api/v1/deployment/credentials/registration/complete', 'post', credential),
    /** Begins an Admin sign-in: the options for navigator.credentials.get, and the binding cookie. Needs no Session. */
    beginSignIn: () => request('/api/v1/deployment/signin', 'post'),
    /** Completes it with the browser's assertion response, in WebAuthn's JSON form, and starts a Session. */
    completeSignIn: (assertion: AdminSignInRequest) => request('/api/v1/deployment/signin/complete', 'post', assertion),
    /**
     * Begins a fresh WebAuthn assertion for one sensitive action and its target, exactly as the
     * action's own request will name it: the options for navigator.credentials.get (Story 1.26).
     */
    beginFreshAssertion: (binding: FreshAssertionBeginRequest) => request('/api/v1/deployment/assertions', 'post', binding),
    /** Completes it with the browser's assertion: a 204 leaves a grant on the Session, never in the page. */
    completeFreshAssertion: (assertion: AdminSignInRequest) => request('/api/v1/deployment/assertions/complete', 'post', assertion),
    /** Your credentials: the current Admin's own, oldest first. */
    listCredentials: () => request('/api/v1/deployment/credentials', 'get'),
    /** Removes one of them by its `acr_` ID, which goes into the path encoded. It needs a fresh assertion for that ID. */
    removeCredential: (credentialId: string) =>
      request(
        `/api/v1/deployment/credentials/${encodeURIComponent(credentialId)}` as '/api/v1/deployment/credentials/{credentialId}',
        'delete',
      ),
    /** Issues an offline Recovery Code at credential setup, shown in this one response. */
    issueRecoveryCode: () => request('/api/v1/deployment/credentials/recovery-code', 'post'),
    /** Confirms the code the issue `issueId` showed was saved, which completes setup. A later issue makes it 409. */
    confirmRecoveryCode: (issueId: string) => request('/api/v1/deployment/credentials/recovery-code/confirm', 'post', { issueId }),
    /** Redeems a Recovery Code at sign-in, sessionless: a Session that reaches only credential registration. */
    redeemRecoveryCode: (code: string) => request('/api/v1/deployment/signin/recovery-code', 'post', { code }),
    /**
     * Redeems a gatekeep recover-admin enrolment, the fragment of the link it printed, sessionless
     * (Story 1.32): a Session that reaches only credential registration.
     */
    redeemEnrolment: (enrolment: string) => request('/api/v1/deployment/signin/enrolment', 'post', { enrolment }),
    /**
     * The Deployment's Tenants, oldest first, 50 a page, with the Tenant zone (Story 1.27).
     * `cursor` is the previous page's `nextCursor`, which goes into the query encoded.
     */
    listTenants: (cursor?: string) =>
      request(
        (cursor === undefined
          ? '/api/v1/deployment/tenants'
          : `/api/v1/deployment/tenants?cursor=${encodeURIComponent(cursor)}`) as '/api/v1/deployment/tenants',
        'get',
      ),
    /** Creates a Tenant: a 202 with the Tenant, still creating, and the Operation that finishes it. */
    createTenant: (body: CreateTenantRequest) => request('/api/v1/deployment/tenants', 'post', body),
    /** One Operation as the Tenant `tenantId` sees it: only that Tenant's steps. Both IDs go into the path encoded. */
    getTenantOperation: (tenantId: string, operationId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/operations/${encodeURIComponent(operationId)}` as '/api/v1/tenants/{tenantId}/operations/{operationId}',
        'get',
      ),
    /** The active Tenants the current Admin holds a Tenant Role in, oldest first, for the Tenant switcher (Story 1.28). Never a role. */
    listMyTenants: () => request('/api/v1/deployment/my-tenants', 'get'),
    /** The Tenant's environment label. Its ID goes into the path encoded. */
    getTenantLabel: (tenantId: string) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/label` as '/api/v1/tenants/{tenantId}/label', 'get'),
    /**
     * One page of the Tenant's Log (Story 7.4), newest first, 50 a page. Each filter in `query`
     * that is set, and the previous page's `nextCursor` as `cursor`, goes into the query string
     * encoded, in a fixed order; the Tenant's ID goes into the path encoded.
     */
    searchTenantLogs: (tenantId: string, query: TenantLogsQuery = {}) => {
      const search = new URLSearchParams();
      for (const name of LOG_QUERY) {
        const value = query[name];
        if (typeof value === 'string' && value !== '') search.set(name, value);
      }
      const text = search.toString();
      return request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/logs${text === '' ? '' : `?${text}`}` as '/api/v1/tenants/{tenantId}/logs',
        'get',
      );
    },
    /**
     * One event of the Tenant's Log (Story 7.5), by its `evt_` ID. `raw` is null unless the server
     * finds the caller may read raw detail. Both IDs go into the path encoded.
     */
    getTenantLogEvent: (tenantId: string, eventId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/logs/${encodeURIComponent(eventId)}` as '/api/v1/tenants/{tenantId}/logs/{eventId}',
        'get',
      ),
    /**
     * One page of the Deployment Log (Story 7.7), newest first, 50 a page: Deployment Owner only.
     * Each filter in `query` that is set, and the previous page's `nextCursor` as `cursor`, goes
     * into the query string encoded, in a fixed order.
     */
    searchDeploymentLogs: (query: DeploymentLogsQuery = {}) => {
      const search = new URLSearchParams();
      for (const name of DEPLOYMENT_LOG_QUERY) {
        const value = query[name];
        if (typeof value === 'string' && value !== '') search.set(name, value);
      }
      const text = search.toString();
      return request(
        `/api/v1/deployment/logs${text === '' ? '' : `?${text}`}` as '/api/v1/deployment/logs',
        'get',
      );
    },
    /** One event of the Deployment Log (Story 7.7), by its `evt_` ID, always with `raw`. The ID goes into the path encoded. */
    getDeploymentLogEvent: (eventId: string) =>
      request(`/api/v1/deployment/logs/${encodeURIComponent(eventId)}` as '/api/v1/deployment/logs/{eventId}', 'get'),
    /** Changes the Tenant's environment label. Removing Prod needs a fresh assertion bound to this Tenant. */
    setTenantLabel: (tenantId: string, body: SetTenantLabelRequest) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/label` as '/api/v1/tenants/{tenantId}/label', 'put', body),
    /** The Tenant's Signing Keys in every state (Story 9.1), next first. Never a Management key. Its ID goes into the path encoded. */
    listSigningKeys: (tenantId: string) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/signing-keys` as '/api/v1/tenants/{tenantId}/signing-keys', 'get'),
    /** The Tenant's public JWKS sample and its JWKS URI (Story 9.1): a 503 when key custody is down. Its ID goes into the path encoded. */
    getSigningKeysJwks: (tenantId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/signing-keys/jwks` as '/api/v1/tenants/{tenantId}/signing-keys/jwks',
        'get',
      ),
    /**
     * Rotates the Tenant's Signing Key now (Story 9.2): next becomes current and a new next is created, and the
     * answer is the keys after it. Tenant Owners only; no fresh assertion. A next key published less than 15
     * minutes ago is 409 signing_key_not_ready with `retryAfterSeconds`. Its ID goes into the path encoded.
     */
    rotateSigningKeys: (tenantId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/signing-keys/rotate` as '/api/v1/tenants/{tenantId}/signing-keys/rotate',
        'post',
      ),
    /**
     * Revokes one of the Tenant's published Signing Keys by its key ID (Story 9.3): it leaves the JWKS at once and its
     * private material is destroyed; a revoked current or next key is replaced. With `revokeAccess`, every Session and
     * refresh token of the Tenant is revoked too. The answer is the keys after it. Tenant Owners only, after a fresh
     * assertion for tenant.signing_keys.revoke with the key ID as its target. Both IDs go into the path encoded.
     */
    revokeSigningKey: (tenantId: string, keyId: string, body: RevokeSigningKeyRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/signing-keys/${encodeURIComponent(keyId)}/revoke` as '/api/v1/tenants/{tenantId}/signing-keys/{keyId}/revoke',
        'post',
        body,
      ),
    /**
     * One page of the Tenant's Applications (Story 3.1), newest first, 50 a page. `cursor` is the
     * previous page's `nextCursor`; it and the Tenant's ID go into the URL encoded.
     */
    listApplications: (tenantId: string, cursor?: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/applications${
          cursor === undefined ? '' : `?cursor=${encodeURIComponent(cursor)}`
        }` as '/api/v1/tenants/{tenantId}/applications',
        'get',
      ),
    /**
     * One page of the Tenant's Users (Story 5.1), newest first, 50 a page, with any Tenant Role. `field` and `value` go
     * into the query string only together, both set, else neither; the previous page's `nextCursor` as `cursor` when set.
     * All encoded, in a fixed order; the Tenant's ID goes into the path encoded.
     */
    listUsers: (tenantId: string, query: UsersQuery = {}) => {
      const search = new URLSearchParams();
      // The server answers one without the other 400 invalid_request.
      const paired = typeof query.field === 'string' && query.field !== '' && typeof query.value === 'string' && query.value !== '';
      for (const name of USERS_QUERY) {
        const value = query[name];
        if (name !== 'cursor' && !paired) continue;
        if (typeof value === 'string' && value !== '') search.set(name, value);
      }
      const text = search.toString();
      return request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users${text === '' ? '' : `?${text}`}` as '/api/v1/tenants/{tenantId}/users',
        'get',
      );
    },
    /**
     * One of the Tenant's Users by its `usr_` ID (Story 5.2), with its last login and live Sessions; the ID goes into the
     * path encoded. Any other is a 404 `not_found`.
     */
    getUser: (tenantId: string, userId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}` as '/api/v1/tenants/{tenantId}/users/{userId}',
        'get',
      ),
    /**
     * Creates a User with an email and no password (Story 5.3): a 201 with it, unverified. Editors and Owners only. A
     * Tenant User with the same address, in any case, is 409 `user_email_taken`; a bad email 400 `user_invalid`.
     */
    createUser: (tenantId: string, body: CreateUserRequest) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/users` as '/api/v1/tenants/{tenantId}/users', 'post', body),
    /**
     * Emails an unverified User a link to set its password (Story 5.3), superseding any earlier one: a 202. Editors and
     * Owners only. A verified User is 409 `user_already_verified`, one with a password 409 `user_has_password`. Both IDs
     * go into the path encoded.
     */
    sendUserVerification: (tenantId: string, userId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}/verification` as '/api/v1/tenants/{tenantId}/users/{userId}/verification',
        'post',
      ),
    /**
     * Blocks a User (Story 5.4): it can't sign in, and every one of its Sessions ends. A 204. Editors and Owners only. A
     * User already blocked is 409 `user_already_blocked`. Both IDs go into the path encoded.
     */
    blockUser: (tenantId: string, userId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}/block` as '/api/v1/tenants/{tenantId}/users/{userId}/block',
        'post',
      ),
    /**
     * Exports what the Tenant holds about a User (Story 5.8): a 200 whose body, format `gatekeep.user-export.v1`, is returned
     * as a Blob to save, with the Content-Disposition naming the file. Owners only; the server logs it before reading
     * anything. Any other ID is a 404 `not_found`. Both IDs go into the path encoded.
     */
    exportUserData: (tenantId: string, userId: string) =>
      download(`/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}/export`),
    /** Unblocks a User (Story 5.4): a 204. Editors and Owners only. A User not blocked is 409 `user_not_blocked`. */
    unblockUser: (tenantId: string, userId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}/unblock` as '/api/v1/tenants/{tenantId}/users/{userId}/unblock',
        'post',
      ),
    /**
     * Revokes one of a User's live Sessions by its `ses_` ID (Story 5.4): a 204. Editors and Owners only. Any other ID is a
     * 404 `not_found`. All three IDs go into the path encoded.
     */
    revokeUserSession: (tenantId: string, userId: string, sessionId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}/sessions/${encodeURIComponent(sessionId)}` as '/api/v1/tenants/{tenantId}/users/{userId}/sessions/{sessionId}',
        'delete',
      ),
    /** Revokes every one of a User's Sessions (Story 5.4): a 204, even with none. Editors and Owners only. */
    revokeUserSessions: (tenantId: string, userId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}/sessions` as '/api/v1/tenants/{tenantId}/users/{userId}/sessions',
        'delete',
      ),
    /**
     * Deletes a User (Story 5.5): it is hidden and every Session and refresh token of it ends at once; access tokens stay
     * valid until they expire. A 202 with the Tenant's `identity.user.purge` Operation, which removes its rows; the Log keeps
     * its record. Editors and Owners only; no body. An unknown, deleted or another Tenant's User is a 404 `not_found`. Both
     * IDs go into the path encoded.
     */
    deleteUser: (tenantId: string, userId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}` as '/api/v1/tenants/{tenantId}/users/{userId}',
        'delete',
      ),
    /**
     * Erases a User's data (Story 5.9): it is deleted, hidden and every Session and refresh token of it ends at once, as
     * `deleteUser` does. A 202 with the Tenant's `identity.user.purge` Operation, which removes its rows and the personal
     * detail of its events in the Log; the Log keeps its record of the events. Owners only; no body. An unknown, deleted or
     * another Tenant's User is a 404 `not_found`. Both IDs go into the path encoded.
     */
    eraseUser: (tenantId: string, userId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}/erase` as '/api/v1/tenants/{tenantId}/users/{userId}/erase',
        'post',
      ),
    /** One of the Tenant's Applications by its `app_` ID, which goes into the path encoded. Any other is a 404 `not_found`. */
    getApplication: (tenantId: string, applicationId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/applications/${encodeURIComponent(applicationId)}` as '/api/v1/tenants/{tenantId}/applications/{applicationId}',
        'get',
      ),
    /** Creates an Application with a name and a type, and no secret: a 201 with it. Editors and Owners only. */
    createApplication: (tenantId: string, body: CreateApplicationRequest) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/applications` as '/api/v1/tenants/{tenantId}/applications', 'post', body),
    /**
     * Saves an Application's full settings (Story 3.2): its callback, logout and web origin URLs and grants.
     * Both IDs go into the path encoded. A Prod Tenant's changed callbacks need a fresh assertion for
     * tenant.application_callbacks.manage with the Application's ID as its target.
     */
    updateApplicationSettings: (tenantId: string, applicationId: string, body: ApplicationSettingsRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/applications/${encodeURIComponent(applicationId)}/settings` as '/api/v1/tenants/{tenantId}/applications/{applicationId}/settings',
        'put',
        body,
      ),
    /**
     * Saves an Application's four token lifetimes (Story 3.4), in whole seconds: a full replace. Tenant Editors and
     * Owners; no fresh assertion. A value over its hard limit is 400 application_invalid with errors naming the
     * field, above_maximum and the limit as maximum. Both IDs go into the path encoded.
     */
    updateApplicationTokens: (tenantId: string, applicationId: string, body: ApplicationTokensRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/applications/${encodeURIComponent(applicationId)}/tokens` as '/api/v1/tenants/{tenantId}/applications/{applicationId}/tokens',
        'put',
        body,
      ),
    /**
     * Deletes an Application (Story 3.5): it is hidden and its secrets, refresh tokens and grants are revoked at once;
     * access tokens it holds stay valid until they expire. A 202 with the Tenant's purge Operation, which removes its
     * rows. Tenant Editors and Owners; no fresh assertion and no body. Both IDs go into the path encoded.
     */
    deleteApplication: (tenantId: string, applicationId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/applications/${encodeURIComponent(applicationId)}` as '/api/v1/tenants/{tenantId}/applications/{applicationId}',
        'delete',
      ),
    /** An Application's live client secrets (Story 3.3), newest first: never a value or hash. Both IDs go into the path encoded. */
    listApplicationSecrets: (tenantId: string, applicationId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/applications/${encodeURIComponent(applicationId)}/secrets` as '/api/v1/tenants/{tenantId}/applications/{applicationId}/secrets',
        'get',
      ),
    /**
     * Creates or rotates a web or machine Application's client secret (Story 3.3): a 201 with the value, shown this
     * once, and the live secrets. Tenant Owners only, after a fresh assertion for tenant.client_secrets.manage with
     * the Application's ID as its target. Both IDs go into the path encoded.
     */
    createApplicationSecret: (tenantId: string, applicationId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/applications/${encodeURIComponent(applicationId)}/secrets` as '/api/v1/tenants/{tenantId}/applications/{applicationId}/secrets',
        'post',
      ),
    /**
     * Revokes one of an Application's live client secrets, or ends a rotated-out one's overlap now (Story 3.3): the
     * live secrets after it. The same access as a create. Every ID goes into the path encoded.
     */
    revokeApplicationSecret: (tenantId: string, applicationId: string, secretId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/applications/${encodeURIComponent(applicationId)}/secrets/${encodeURIComponent(secretId)}/revoke` as '/api/v1/tenants/{tenantId}/applications/{applicationId}/secrets/{secretId}/revoke',
        'post',
      ),
    /**
     * One page of the Tenant's APIs (Story 3.6): the built-in Management API first, then newest first, 50 a page.
     * `cursor` is the previous page's `nextCursor`; it and the Tenant's ID go into the URL encoded.
     */
    listApis: (tenantId: string, cursor?: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/apis${
          cursor === undefined ? '' : `?cursor=${encodeURIComponent(cursor)}`
        }` as '/api/v1/tenants/{tenantId}/apis',
        'get',
      ),
    /** One of the Tenant's APIs by its `api_` ID, with its Permissions. Both IDs go into the path encoded. */
    getApi: (tenantId: string, apiId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/apis/${encodeURIComponent(apiId)}` as '/api/v1/tenants/{tenantId}/apis/{apiId}',
        'get',
      ),
    /** Creates an API with a name and an identifier that never changes (Story 3.6): a 201 with it. A taken identifier is 409 api_identifier_taken. */
    createApi: (tenantId: string, body: CreateApiRequest) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/apis` as '/api/v1/tenants/{tenantId}/apis', 'post', body),
    /** Saves an API's offline access, RBAC and four token lifetimes (Story 3.6): a full replace. Both IDs go into the path encoded. */
    updateApiSettings: (tenantId: string, apiId: string, body: ApiSettingsRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/apis/${encodeURIComponent(apiId)}/settings` as '/api/v1/tenants/{tenantId}/apis/{apiId}/settings',
        'put',
        body,
      ),
    /** Adds a `resource:action` Permission to an API (Story 3.6): a 201 with the API and its Permissions. Both IDs go into the path encoded. */
    addApiPermission: (tenantId: string, apiId: string, body: AddApiPermissionRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/apis/${encodeURIComponent(apiId)}/permissions` as '/api/v1/tenants/{tenantId}/apis/{apiId}/permissions',
        'post',
        body,
      ),
    /** Removes one of an API's Permissions by its value (Story 3.6): a 204. The IDs and the value go into the path encoded. */
    removeApiPermission: (tenantId: string, apiId: string, value: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/apis/${encodeURIComponent(apiId)}/permissions/${encodeURIComponent(value)}` as '/api/v1/tenants/{tenantId}/apis/{apiId}/permissions/{value}',
        'delete',
      ),
    /**
     * Authorizes a machine-to-machine Application on an API with exactly `body.permissions` (Story 3.7): a 200 with the API,
     * its Permissions and grants. Another kind of Application is 409 application_not_machine; the built-in Management API
     * is 409 api_built_in. Every ID goes into the path encoded.
     */
    setApiGrant: (tenantId: string, apiId: string, applicationId: string, body: SetApiGrantRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/apis/${encodeURIComponent(apiId)}/grants/${encodeURIComponent(applicationId)}` as '/api/v1/tenants/{tenantId}/apis/{apiId}/grants/{applicationId}',
        'put',
        body,
      ),
    /** Removes a machine-to-machine Application's authorization on an API (Story 3.7): a 204, even when it held none. Every ID goes into the path encoded. */
    removeApiGrant: (tenantId: string, apiId: string, applicationId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/apis/${encodeURIComponent(apiId)}/grants/${encodeURIComponent(applicationId)}` as '/api/v1/tenants/{tenantId}/apis/{apiId}/grants/{applicationId}',
        'delete',
      ),
    /**
     * One page of the Tenant's Roles (Story 5.6): by name, 50 a page. `cursor` is the previous page's `nextCursor`; it
     * and the Tenant's ID go into the URL encoded.
     */
    listRoles: (tenantId: string, cursor?: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/roles${
          cursor === undefined ? '' : `?cursor=${encodeURIComponent(cursor)}`
        }` as '/api/v1/tenants/{tenantId}/roles',
        'get',
      ),
    /** One of the Tenant's Roles by its `rol_` ID, with the Permissions it holds (Story 5.6). Both IDs go into the path encoded. */
    getRole: (tenantId: string, roleId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/roles/${encodeURIComponent(roleId)}` as '/api/v1/tenants/{tenantId}/roles/{roleId}',
        'get',
      ),
    /** Creates a Role with a name and an optional description (Story 5.6): a 201 with it. A taken name is 409 role_name_taken. */
    createRole: (tenantId: string, body: CreateRoleRequest) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/roles` as '/api/v1/tenants/{tenantId}/roles', 'post', body),
    /** Renames a Role or changes its description (Story 5.6): a field left out keeps its value. Both IDs go into the path encoded. */
    updateRole: (tenantId: string, roleId: string, body: UpdateRoleRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/roles/${encodeURIComponent(roleId)}` as '/api/v1/tenants/{tenantId}/roles/{roleId}',
        'patch',
        body,
      ),
    /** Deletes a Role and every Permission it holds (Story 5.6): a 204. Both IDs go into the path encoded. */
    deleteRole: (tenantId: string, roleId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/roles/${encodeURIComponent(roleId)}` as '/api/v1/tenants/{tenantId}/roles/{roleId}',
        'delete',
      ),
    /**
     * Adds one of an API's Permissions to a Role (Story 5.6): a 204. A Permission the Role holds already is 409
     * role_permission_taken; the built-in Management API's is 409 api_built_in. Both IDs go into the path encoded.
     */
    addRolePermission: (tenantId: string, roleId: string, body: AddRolePermissionRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/roles/${encodeURIComponent(roleId)}/permissions` as '/api/v1/tenants/{tenantId}/roles/{roleId}/permissions',
        'post',
        body,
      ),
    /** Removes a Permission from a Role by its API and value (Story 5.6): a 204. Every ID and the value go into the path encoded. */
    removeRolePermission: (tenantId: string, roleId: string, apiId: string, value: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/roles/${encodeURIComponent(roleId)}/permissions/${encodeURIComponent(apiId)}/${encodeURIComponent(value)}` as '/api/v1/tenants/{tenantId}/roles/{roleId}/permissions/{apiId}/{value}',
        'delete',
      ),
    /**
     * One User's Roles and effective Permissions (Story 5.7): tenant.users.read. Both IDs go into the path encoded.
     */
    listUserRoles: (tenantId: string, userId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}/roles` as '/api/v1/tenants/{tenantId}/users/{userId}/roles',
        'get',
      ),
    /**
     * Assigns a Role to a User (Story 5.7): a 204. A Role the User holds already is 409 user_role_taken; past 50 Roles is
     * 400 user_role_invalid. Both IDs go into the path encoded.
     */
    assignUserRole: (tenantId: string, userId: string, body: AssignUserRoleRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}/roles` as '/api/v1/tenants/{tenantId}/users/{userId}/roles',
        'post',
        body,
      ),
    /** Removes a Role from a User (Story 5.7): a 204, or 404 when the User doesn't hold it. Every ID goes into the path encoded. */
    removeUserRole: (tenantId: string, userId: string, roleId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/users/${encodeURIComponent(userId)}/roles/${encodeURIComponent(roleId)}` as '/api/v1/tenants/{tenantId}/users/{userId}/roles/{roleId}',
        'delete',
      ),
    /** One API's RBAC matrix (Story 5.7): its Permissions and the Roles holding them. The built-in API is 404. Both IDs go into the path encoded. */
    getApiRoles: (tenantId: string, apiId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/apis/${encodeURIComponent(apiId)}/roles` as '/api/v1/tenants/{tenantId}/apis/{apiId}/roles',
        'get',
      ),
    /** The Tenant's email provider without its secret (Story 4.4): `{ configured: false }` when it has none. Its ID goes into the path encoded. */
    getEmailProvider: (tenantId: string) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/email-provider` as '/api/v1/tenants/{tenantId}/email-provider', 'get'),
    /**
     * Saves the Tenant's email provider (Story 4.4): a full replace, but `secret` left out keeps the stored one. Tenant
     * Owners only, after a fresh assertion for tenant.email_provider.manage. A refused field is 400
     * email_provider_invalid with errors naming it. The answer is the provider as the read gives it. Its ID goes into
     * the path encoded.
     */
    setEmailProvider: (tenantId: string, body: SetEmailProviderRequest) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/email-provider` as '/api/v1/tenants/{tenantId}/email-provider', 'put', body),
    /** Removes the Tenant's email provider and its secret (Story 4.4): a 204, even when it had none. The same access as a save. */
    removeEmailProvider: (tenantId: string) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/email-provider` as '/api/v1/tenants/{tenantId}/email-provider', 'delete'),
    /** The Tenant's database Connection (Story 4.6): any Tenant Role. Its ID goes into the path encoded. */
    getDatabaseConnection: (tenantId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/connections/database` as '/api/v1/tenants/{tenantId}/connections/database',
        'get',
      ),
    /** Turns sign-up on or off (Story 4.6): Editors and Owners. The answer is the Connection as the read gives it. */
    setDatabaseConnectionSettings: (tenantId: string, body: SetDatabaseConnectionSettingsRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/connections/database/settings` as '/api/v1/tenants/{tenantId}/connections/database/settings',
        'put',
        body,
      ),
    /**
     * Replaces the password policy (Story 4.6): Tenant Owners only. A refused field is 400 connection_invalid with errors
     * naming it and the rule's text as detail. The answer is the Connection as the read gives it.
     */
    setPasswordPolicy: (tenantId: string, body: SetPasswordPolicyRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/connections/database/password-policy` as '/api/v1/tenants/{tenantId}/connections/database/password-policy',
        'put',
        body,
      ),
    /**
     * The Applications the database Connection is enabled for (Story 4.12), ordered by name: never the hidden system
     * Application. Any Tenant Role. Its ID goes into the path encoded.
     */
    listDatabaseConnectionApplications: (tenantId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/connections/database/applications` as '/api/v1/tenants/{tenantId}/connections/database/applications',
        'get',
      ),
    /** An Application's Connections (Story 4.12): any Tenant Role. Both IDs go into the path encoded. */
    listApplicationConnections: (tenantId: string, applicationId: string) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/applications/${encodeURIComponent(applicationId)}/connections` as '/api/v1/tenants/{tenantId}/applications/{applicationId}/connections',
        'get',
      ),
    /**
     * Turns a Connection on or off for one Application (Story 4.12): Editors and Owners. The answer is the Connection as
     * the list gives it. Every ID goes into the path encoded.
     */
    setApplicationConnection: (tenantId: string, applicationId: string, connectionId: string, body: SetApplicationConnectionRequest) =>
      request(
        `/api/v1/tenants/${encodeURIComponent(tenantId)}/applications/${encodeURIComponent(applicationId)}/connections/${encodeURIComponent(connectionId)}` as '/api/v1/tenants/{tenantId}/applications/{applicationId}/connections/{connectionId}',
        'put',
        body,
      ),
    /** The Tenant's settings a sign-up reads (Story 4.6): any Tenant Role. Its ID goes into the path encoded. */
    getTenantSettings: (tenantId: string) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/settings` as '/api/v1/tenants/{tenantId}/settings', 'get'),
    /**
     * Replaces the Tenant's terms URL, default audience and Dev-only verification switch (Story 4.6): Editors and Owners.
     * A refused field is 400 tenant_settings_invalid with errors naming it.
     */
    setTenantSettings: (tenantId: string, body: SetTenantSettingsRequest) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/settings` as '/api/v1/tenants/{tenantId}/settings', 'put', body),
    /** Whether Hosted Login offers a Passkey after email verification (Story 6.1): any Tenant Role. */
    getTenantPasskeySettings: (tenantId: string) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/settings/passkeys` as '/api/v1/tenants/{tenantId}/settings/passkeys', 'get'),
    /** Turns the Passkey offer off or on (Story 6.1): Editors and Owners. A missing or non-boolean value is 400 tenant_settings_invalid. */
    setTenantPasskeySettings: (tenantId: string, body: SetTenantPasskeySettingsRequest) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/settings/passkeys` as '/api/v1/tenants/{tenantId}/settings/passkeys', 'put', body),
    /** The Tenant's MFA policy, never or always, and its allowed Factors (Story 6.4): any Tenant Role. */
    getTenantMfaSettings: (tenantId: string) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/settings/mfa` as '/api/v1/tenants/{tenantId}/settings/mfa', 'get'),
    /**
     * Sets the Tenant's MFA policy and allowed Factors (Story 6.4): Tenant Owners only. Lowering always to never is 403
     * fresh_assertion_required until a fresh assertion for tenant.mfa_policy.manage in this Tenant; a malformed body is 400
     * tenant_settings_invalid.
     */
    setTenantMfaSettings: (tenantId: string, body: SetTenantMfaSettingsRequest) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/settings/mfa` as '/api/v1/tenants/{tenantId}/settings/mfa', 'put', body),
    /** Begins a fresh assertion for a Tenant action, bound to the Tenant `tenantId` names. The Deployment complete finishes it. */
    beginTenantFreshAssertion: (tenantId: string, binding: FreshAssertionBeginRequest) =>
      request(`/api/v1/tenants/${encodeURIComponent(tenantId)}/assertions` as '/api/v1/tenants/{tenantId}/assertions', 'post', binding),
    /** Retries a failed Tenant creation's failed steps: a 202 with the Operation running again, or 409 when it isn't failed. */
    retryOperation: (operationId: string) =>
      request(
        `/api/v1/deployment/operations/${encodeURIComponent(operationId)}/retry` as '/api/v1/deployment/operations/{operationId}/retry',
        'post',
      ),
    /**
     * Deletes the Tenant `tenantId` names (Story 1.29): `confirmation` is its stored host, typed. It
     * needs a fresh assertion for deployment.tenants.delete with this ID as its target. The ID goes
     * into the path encoded. A 202 with its deletion Operation.
     */
    deleteTenant: (tenantId: string, body: DeleteTenantRequest) =>
      request(
        `/api/v1/deployment/tenants/${encodeURIComponent(tenantId)}/deletion` as '/api/v1/deployment/tenants/{targetTenantId}/deletion',
        'post',
        body,
      ),
    /** The Tenant's newest deletion Operation, with every step, or a 404. Its ID goes into the path encoded. */
    getTenantDeletion: (tenantId: string) =>
      request(
        `/api/v1/deployment/tenants/${encodeURIComponent(tenantId)}/deletion` as '/api/v1/deployment/tenants/{targetTenantId}/deletion',
        'get',
      ),
    /** Retries a failed Tenant deletion's failed steps. It needs a new fresh assertion for this Tenant. Its ID goes into the path encoded. */
    retryTenantDeletion: (tenantId: string) =>
      request(
        `/api/v1/deployment/tenants/${encodeURIComponent(tenantId)}/deletion/retry` as '/api/v1/deployment/tenants/{targetTenantId}/deletion/retry',
        'post',
      ),
  };
}

export type ApiClient = ReturnType<typeof createApiClient>;
