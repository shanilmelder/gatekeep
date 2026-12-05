// Story 1.21: the api-client's fetch wrapper with a fake fetch. Node runs the TypeScript source
// directly, its types stripped.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { CSRF_HEADER, TENANT_HEADER, createApiClient, parseProblem } from '../src/client.ts';

/** A fetch that records each call and answers with `status` and `body`. */
function fakeFetch(status, body = '', contentType = 'application/json') {
  const calls = [];
  const fetch = async (input, init) => {
    calls.push({ input, init });
    return new Response(status === 204 ? null : body, { status, headers: body === '' ? {} : { 'Content-Type': contentType } });
  };
  return { calls, fetch };
}

describe('api-client', () => {
  it('sends the CSRF header on a state-changing call when a token is set', async () => {
    const { calls, fetch } = fakeFetch(204);
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1' });

    const result = await client.endSession();

    assert.equal(result.ok, true);
    assert.equal(calls[0].init.method, 'DELETE');
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
  });

  it('sends no CSRF header without a token, or on a GET', async () => {
    const { calls, fetch } = fakeFetch(201, JSON.stringify({ csrfToken: 'c', adminId: 'a' }));
    const withToken = createApiClient({ fetch, csrfToken: () => 'csrf-1' });
    const withoutToken = createApiClient({ fetch, csrfToken: () => null });

    await withoutToken.claimBootstrap('  token  ');
    await withToken.getSession();

    assert.equal(CSRF_HEADER in calls[0].init.headers, false);
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, JSON.stringify({ token: 'token' }));
    assert.equal(CSRF_HEADER in calls[1].init.headers, false);
    assert.equal(calls[1].init.method, 'GET');
  });

  it("stays on the page's origin with its cookies", async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ capabilities: [] }));

    const result = await createApiClient({ fetch }).getCapabilities();

    assert.equal(calls[0].input, '/api/v1/deployment/capabilities');
    assert.equal(calls[0].init.credentials, 'same-origin');
    assert.equal(calls[0].init.cache, 'no-store');
    const { headers, ...rest } = result;
    assert.ok(headers instanceof Headers);
    assert.deepEqual(rest, { ok: true, status: 200, data: { capabilities: [] }, path: '/api/v1/deployment/capabilities', pageTenant: null });
  });

  it("puts the Tenant's public ID into the templated path, encoded", async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ capabilities: ['tenant.configuration.read'] }));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1' });

    const result = await client.getTenantCapabilities('ten_aaaaaaaaaaaaaaaaaaaaaaaaab');
    await client.getTenantCapabilities('../deployment/session?x=1#y');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_aaaaaaaaaaaaaaaaaaaaaaaaab/capabilities');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(CSRF_HEADER in calls[0].init.headers, false);
    assert.deepEqual(result.data, { capabilities: ['tenant.configuration.read'] });
    // Encoded, a hostile ID stays one path segment and can't reach another path.
    assert.equal(calls[1].input, '/api/v1/tenants/..%2Fdeployment%2Fsession%3Fx%3D1%23y/capabilities');
  });

  it('reads an access_denied refusal as its problem', async () => {
    const { fetch } = fakeFetch(403, JSON.stringify({ code: 'access_denied', traceId: 't-3' }), 'application/problem+json');

    const result = await createApiClient({ fetch }).getTenantCapabilities('ten_aaaaaaaaaaaaaaaaaaaaaaaaab');

    const { headers, ...rest } = result;
    assert.ok(headers instanceof Headers);
    assert.deepEqual(rest, {
      ok: false,
      status: 403,
      problem: { code: 'access_denied', traceId: 't-3' },
      path: '/api/v1/tenants/ten_aaaaaaaaaaaaaaaaaaaaaaaaab/capabilities',
      pageTenant: null,
    });
  });

  it('reads a problem body into its code and trace ID only', async () => {
    const { fetch } = fakeFetch(400, JSON.stringify({ code: 'bootstrap_refused', traceId: 't-1', detail: 'x' }), 'application/problem+json');

    const result = await createApiClient({ fetch }).claimBootstrap('x');

    const { headers, ...rest } = result;
    assert.ok(headers instanceof Headers);
    assert.deepEqual(rest, {
      ok: false,
      status: 400,
      problem: { code: 'bootstrap_refused', traceId: 't-1' },
      path: '/api/v1/deployment/bootstrap',
      pageTenant: null,
    });
  });

  it("exposes the response's headers, such as a 429's Retry-After", async () => {
    const fetch = async () =>
      new Response(JSON.stringify({ code: 'rate_limited', traceId: 't-2' }), {
        status: 429,
        headers: { 'Content-Type': 'application/problem+json', 'Retry-After': '300' },
      });

    const result = await createApiClient({ fetch }).claimBootstrap('x');

    assert.equal(result.ok, false);
    assert.equal(result.headers.get('Retry-After'), '300');
  });

  it('has no problem for an empty or non-JSON body', async () => {
    for (const [status, body, type] of [
      [401, '', 'application/json'],
      [404, '', 'application/json'],
      [503, '<html>busy</html>', 'text/html'],
      [403, 'not json', 'text/plain'],
    ]) {
      const { fetch } = fakeFetch(status, body, type);
      const result = await createApiClient({ fetch }).getSession();
      const { headers, ...rest } = result;
      assert.ok(headers instanceof Headers);
      assert.deepEqual(rest, { ok: false, status, problem: null, path: '/api/v1/deployment/session', pageTenant: null }, `${status} ${body}`);
    }
  });

  it('begins a credential registration with the CSRF header and no body, and completes it with the credential', async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ credentials: 1, setupComplete: false }));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1' });
    const credential = {
      id: 'AQ',
      rawId: 'AQ',
      type: 'public-key',
      response: { clientDataJSON: 'e30', attestationObject: 'oA', transports: ['usb'] },
    };

    await client.beginCredentialRegistration();
    const result = await client.completeCredentialRegistration(credential);

    assert.equal(calls[0].input, '/api/v1/deployment/credentials/registration');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, undefined);
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[1].input, '/api/v1/deployment/credentials/registration/complete');
    assert.equal(calls[1].init.method, 'POST');
    assert.equal(calls[1].init.body, JSON.stringify(credential));
    assert.equal(calls[1].init.headers['Content-Type'], 'application/json');
    assert.equal(calls[1].init.headers[CSRF_HEADER], 'csrf-1');
    assert.deepEqual(result.data, { credentials: 1, setupComplete: false });
  });

  it('begins and completes an Admin sign-in on its own paths, with the body as given', async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ adminId: 'a', csrfToken: 'c', setupComplete: true }));
    const client = createApiClient({ fetch, csrfToken: () => null });
    const assertion = {
      id: 'AQ',
      rawId: 'AQ',
      type: 'public-key',
      response: { clientDataJSON: 'e30', authenticatorData: 'AA', signature: 'AA', userHandle: 'AQ' },
    };

    await client.beginSignIn();
    const result = await client.completeSignIn(assertion);

    // No Session yet, so no CSRF token: sign-in relies on the exact Origin and its binding cookie.
    assert.equal(calls[0].input, '/api/v1/deployment/signin');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, undefined);
    assert.equal(CSRF_HEADER in calls[0].init.headers, false);
    assert.equal(calls[1].input, '/api/v1/deployment/signin/complete');
    assert.equal(calls[1].init.body, JSON.stringify(assertion));
    assert.equal(calls[1].init.credentials, 'same-origin');
    assert.deepEqual(result.data, { adminId: 'a', csrfToken: 'c', setupComplete: true });
  });

  it('lists, creates and retries Tenants on their own paths, IDs and the cursor encoded', async () => {
    const { calls, fetch } = fakeFetch(202, JSON.stringify({ id: 'opr_a' }));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1' });
    const body = { name: 'Acme Dev', subdomain: 'acme-dev', label: 'dev' };

    await client.listTenants();
    await client.listTenants('ten_a&b=c');
    await client.createTenant(body);
    await client.getTenantOperation('ten_a/b', 'opr_c?d');
    const result = await client.retryOperation('opr_e#f');

    assert.equal(calls[0].input, '/api/v1/deployment/tenants');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[1].input, '/api/v1/deployment/tenants?cursor=ten_a%26b%3Dc');
    assert.equal(calls[2].input, '/api/v1/deployment/tenants');
    assert.equal(calls[2].init.method, 'POST');
    assert.equal(calls[2].init.body, JSON.stringify(body));
    assert.equal(calls[2].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[3].input, '/api/v1/tenants/ten_a%2Fb/operations/opr_c%3Fd');
    assert.equal(CSRF_HEADER in calls[3].init.headers, false);
    assert.equal(calls[4].input, '/api/v1/deployment/operations/opr_e%23f/retry');
    assert.equal(calls[4].init.method, 'POST');
    assert.equal(calls[4].init.body, undefined);
    assert.equal(calls[4].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(result.status, 202);
  });

  it('deletes a Tenant, reads and retries its deletion on the Deployment paths, the ID encoded', async () => {
    const { calls, fetch } = fakeFetch(202, JSON.stringify({ id: 'opr_a' }));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_page' });
    const body = { confirmation: 'acme.id.example.com' };

    const deleted = await client.deleteTenant('ten_a/b', body);
    await client.getTenantDeletion('ten_c?d');
    const retried = await client.retryTenantDeletion('ten_e#f');

    assert.equal(calls[0].input, '/api/v1/deployment/tenants/ten_a%2Fb/deletion');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, JSON.stringify(body));
    assert.equal(calls[0].init.headers['Content-Type'], 'application/json');
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    // The Deployment surface: no page Tenant is ever sent.
    assert.equal(TENANT_HEADER in calls[0].init.headers, false);
    assert.equal(deleted.status, 202);
    assert.equal(calls[1].input, '/api/v1/deployment/tenants/ten_c%3Fd/deletion');
    assert.equal(calls[1].init.method, 'GET');
    assert.equal(CSRF_HEADER in calls[1].init.headers, false);
    assert.equal(calls[2].input, '/api/v1/deployment/tenants/ten_e%23f/deletion/retry');
    assert.equal(calls[2].init.method, 'POST');
    assert.equal(calls[2].init.body, undefined);
    assert.equal(calls[2].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(TENANT_HEADER in calls[2].init.headers, false);
    assert.equal(retried.status, 202);
  });

  it("reads a Tenant's Signing Keys and its JWKS sample on their own paths, the ID encoded, with no page Tenant", async () => {
    const keys = { keys: [{ keyId: 'sig-a.v1', algorithm: 'RS256', state: 'current', createdAt: '2026-11-06T09:00:00.000Z' }] };
    const { calls, fetch } = fakeFetch(200, JSON.stringify(keys));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const listed = await client.listSigningKeys('ten_a/b');
    const sample = await client.getSigningKeysJwks('ten_c?d');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/signing-keys');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[1].input, '/api/v1/tenants/ten_c%3Fd/signing-keys/jwks');
    assert.equal(calls[1].init.method, 'GET');
    for (const call of calls) {
      assert.equal(call.init.body, undefined);
      assert.equal(CSRF_HEADER in call.init.headers, false);
      assert.equal(TENANT_HEADER in call.init.headers, false);
    }
    assert.equal(listed.ok, true);
    assert.deepEqual(listed.data, keys);
    assert.equal(sample.ok, true);
  });

  it("rotates a Tenant's Signing Key with a POST, the ID encoded, the CSRF header and the page Tenant, and no body", async () => {
    const keys = { keys: [{ keyId: 'sig-b.v1', algorithm: 'RS256', state: 'next', createdAt: '2026-11-14T09:00:00.000Z' }] };
    const { calls, fetch } = fakeFetch(200, JSON.stringify(keys));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const rotated = await client.rotateSigningKeys('ten_a/b');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/signing-keys/rotate');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, undefined);
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(rotated.ok, true);
    assert.deepEqual(rotated.data, keys);
  });

  it('revokes a Signing Key on its own path, both IDs encoded, with its body, the CSRF token and the page Tenant', async () => {
    const keys = { keys: [{ keyId: 'sig-b.v1', algorithm: 'RS256', state: 'current', createdAt: '2026-11-14T09:00:00.000Z' }] };
    const { calls, fetch } = fakeFetch(200, JSON.stringify(keys));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const revoked = await client.revokeSigningKey('ten_a/b', 'sig-a.v1/../x?y', { revokeAccess: true });

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/signing-keys/sig-a.v1%2F..%2Fx%3Fy/revoke');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, JSON.stringify({ revokeAccess: true }));
    assert.equal(calls[0].init.headers['Content-Type'], 'application/json');
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(revoked.ok, true);
    assert.deepEqual(revoked.data, keys);
  });

  it("keeps a not-ready rotation's retryAfterSeconds, and only a positive whole number", async () => {
    const { fetch } = fakeFetch(409, JSON.stringify({ code: 'signing_key_not_ready', traceId: 't-1', retryAfterSeconds: 600 }), 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const refused = await client.rotateSigningKeys('ten_a');

    assert.equal(refused.ok, false);
    assert.deepEqual(refused.problem, { code: 'signing_key_not_ready', traceId: 't-1', retryAfterSeconds: 600 });
    for (const retryAfterSeconds of [0, -5, 1.5, '600', null]) {
      assert.deepEqual(parseProblem({ code: 'signing_key_not_ready', traceId: 't', retryAfterSeconds }), { code: 'signing_key_not_ready', traceId: 't' });
    }
  });

  it("lists, reads and creates a Tenant's Applications, the IDs and cursor encoded, the page Tenant on the create only", async () => {
    const application = { id: 'app_a', clientId: 'app_a', name: 'Web', type: 'web', credentialRequired: true, createdAt: '2026-11-11T09:00:00.000Z' };
    const { calls, fetch } = fakeFetch(200, JSON.stringify(application));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    await client.listApplications('ten_a/b');
    await client.listApplications('ten_a', 'app_c&d');
    const read = await client.getApplication('ten_a', 'app_e/f');
    await client.createApplication('ten_a', { name: 'Web', type: 'web' });

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/applications');
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/applications?cursor=app_c%26d');
    assert.equal(calls[2].input, '/api/v1/tenants/ten_a/applications/app_e%2Ff');
    for (const call of calls.slice(0, 3)) {
      assert.equal(call.init.method, 'GET');
      assert.equal(call.init.body, undefined);
      assert.equal(TENANT_HEADER in call.init.headers, false);
    }
    assert.deepEqual(read.data, application);
    assert.equal(calls[3].input, '/api/v1/tenants/ten_a/applications');
    assert.equal(calls[3].init.method, 'POST');
    assert.equal(calls[3].init.body, JSON.stringify({ name: 'Web', type: 'web' }));
    assert.equal(calls[3].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[3].init.headers[TENANT_HEADER], 'ten_a');
  });

  it("reads a JWKS sample's 503 as a failure with no problem body", async () => {
    const { fetch } = fakeFetch(503);
    const client = createApiClient({ fetch });

    const sample = await client.getSigningKeysJwks('ten_a');

    assert.equal(sample.ok, false);
    assert.equal(sample.status, 503);
    assert.equal(sample.path, '/api/v1/tenants/ten_a/signing-keys/jwks');
  });

  it('sends the page Tenant only on state-changing Tenant-surface calls, when there is one', async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ label: 'dev' }));
    let page = 'ten_a';
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => page });

    await client.setTenantLabel('ten_a', { label: 'dev' });
    await client.beginTenantFreshAssertion('ten_a', { action: 'tenant.label.manage', target: null });
    await client.getTenantLabel('ten_a');
    await client.listMyTenants();
    await client.createTenant({ name: 'A', subdomain: 'acme', label: 'dev' });
    page = null;
    await client.setTenantLabel('ten_a', { label: 'prod' });
    page = 'ten_b';
    await client.setTenantLabel('ten_a/x', { label: 'prod' });

    // The page's Tenant, read at send time, never the path's: the server compares the two.
    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/label');
    assert.equal(calls[0].init.method, 'PUT');
    assert.equal(calls[0].init.body, JSON.stringify({ label: 'dev' }));
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/assertions');
    assert.equal(calls[1].init.method, 'POST');
    assert.equal(calls[1].init.headers[TENANT_HEADER], 'ten_a');
    // Reads, Deployment paths and a page with no Tenant send none.
    assert.equal(calls[2].input, '/api/v1/tenants/ten_a/label');
    assert.equal(calls[2].init.method, 'GET');
    assert.equal(TENANT_HEADER in calls[2].init.headers, false);
    assert.equal(calls[3].input, '/api/v1/deployment/my-tenants');
    assert.equal(TENANT_HEADER in calls[3].init.headers, false);
    assert.equal(TENANT_HEADER in calls[4].init.headers, false);
    assert.equal(TENANT_HEADER in calls[5].init.headers, false);
    assert.equal(calls[6].input, '/api/v1/tenants/ten_a%2Fx/label');
    assert.equal(calls[6].init.headers[TENANT_HEADER], 'ten_b');
  });

  it('returns with each answer the path it sent and the page Tenant it carried, if any', async () => {
    const { fetch } = fakeFetch(409, JSON.stringify({ code: 'tenant_mismatch', traceId: 't' }), 'application/problem+json');
    let page = 'ten_b';
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => page });

    const mismatch = await client.setTenantLabel('ten_a', { label: 'dev' });
    page = null;
    const none = await client.setTenantLabel('ten_a', { label: 'dev' });
    const read = await client.getTenantLabel('ten_c');

    assert.deepEqual([mismatch.path, mismatch.pageTenant, mismatch.problem?.code], ['/api/v1/tenants/ten_a/label', 'ten_b', 'tenant_mismatch']);
    assert.deepEqual([none.path, none.pageTenant], ['/api/v1/tenants/ten_a/label', null]);
    assert.deepEqual([read.path, read.pageTenant], ['/api/v1/tenants/ten_c/label', null]);
  });

  it('sends no page Tenant without the option', async () => {
    const { calls, fetch } = fakeFetch(200, '{}');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1' });

    await client.setTenantLabel('ten_a', { label: 'dev' });

    assert.equal(TENANT_HEADER in calls[0].init.headers, false);
  });

  it('searches a Tenant Log with only the set filters, encoded, in a fixed order, as a read', async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ events: [], nextCursor: null }));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    await client.searchTenantLogs('ten_a');
    await client.searchTenantLogs('ten_a/b', { cursor: 'evt_c', user: 'a+b@example.test', type: '', outcome: undefined });
    await client.searchTenantLogs('ten_a', { from: '2026-11-06T09:00:00.000Z', application: 'x&y=z' });

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/logs');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a%2Fb/logs?user=a%2Bb%40example.test&cursor=evt_c');
    assert.equal(calls[2].input, '/api/v1/tenants/ten_a/logs?application=x%26y%3Dz&from=2026-11-06T09%3A00%3A00.000Z');
    // A read carries neither the CSRF token nor the page Tenant.
    assert.equal(CSRF_HEADER in calls[1].init.headers, false);
    assert.equal(TENANT_HEADER in calls[1].init.headers, false);
  });

  it("lists the Tenant's Users with only the set field, value and cursor, encoded, in a fixed order, as a read", async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ users: [], nextCursor: null }));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    await client.listUsers('ten_a');
    await client.listUsers('ten_a/b', { cursor: 'usr_c', value: 'A+b@example.test', field: 'email' });
    await client.listUsers('ten_a', { field: 'status', value: '', cursor: undefined });
    await client.listUsers('ten_a', { value: 'active', cursor: 'usr_c' });

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/users');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a%2Fb/users?field=email&value=A%2Bb%40example.test&cursor=usr_c');
    // A field without a value, or a value without a field, sends neither: the server would refuse it.
    assert.equal(calls[2].input, '/api/v1/tenants/ten_a/users');
    assert.equal(calls[3].input, '/api/v1/tenants/ten_a/users?cursor=usr_c');
    // A read carries neither the CSRF token nor the page Tenant.
    assert.equal(CSRF_HEADER in calls[1].init.headers, false);
    assert.equal(TENANT_HEADER in calls[1].init.headers, false);
  });

  it("opens one of the Tenant's Users as a read, both IDs encoded", async () => {
    const user = { id: 'usr_a', email: 'a@example.test', emailVerified: true, connection: 'database', status: 'active', createdAt: '2026-12-03T09:00:00.000Z', lastLoginAt: null, sessions: [], moreSessions: false };
    const { calls, fetch } = fakeFetch(200, JSON.stringify(user));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const read = await client.getUser('ten_a/b', 'usr_c?d');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/users/usr_c%3Fd');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[0].init.body, undefined);
    assert.equal(CSRF_HEADER in calls[0].init.headers, false);
    assert.equal(TENANT_HEADER in calls[0].init.headers, false);
    assert.deepEqual(read.data, user);
  });

  it("creates a User and sends it verification, the IDs encoded, with the CSRF token and the page Tenant", async () => {
    const user = { id: 'usr_a', email: 'new@example.test', connection: 'database', status: 'unverified', createdAt: '2026-12-04T09:00:00.000Z' };
    const { calls, fetch } = fakeFetch(201, JSON.stringify(user));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const created = await client.createUser('ten_a/b', { email: 'new@example.test' });
    await client.sendUserVerification('ten_a/b', 'usr_c?d');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/users');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, JSON.stringify({ email: 'new@example.test' }));
    assert.deepEqual(created.data, user);
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a%2Fb/users/usr_c%3Fd/verification');
    assert.equal(calls[1].init.method, 'POST');
    assert.equal(calls[1].init.body, undefined);
    for (const call of calls) {
      assert.equal(call.init.headers[CSRF_HEADER], 'csrf-1');
      assert.equal(call.init.headers[TENANT_HEADER], 'ten_a');
    }
  });

  it("blocks, unblocks and revokes a User's Sessions, the IDs encoded, with the CSRF token and the page Tenant", async () => {
    const { calls, fetch } = fakeFetch(204, '');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    await client.blockUser('ten_a/b', 'usr_c?d');
    await client.unblockUser('ten_a/b', 'usr_c?d');
    await client.revokeUserSession('ten_a/b', 'usr_c?d', 'ses_e#f');
    await client.revokeUserSessions('ten_a/b', 'usr_c?d');

    assert.deepEqual(
      calls.map((call) => [call.init.method, call.input]),
      [
        ['POST', '/api/v1/tenants/ten_a%2Fb/users/usr_c%3Fd/block'],
        ['POST', '/api/v1/tenants/ten_a%2Fb/users/usr_c%3Fd/unblock'],
        ['DELETE', '/api/v1/tenants/ten_a%2Fb/users/usr_c%3Fd/sessions/ses_e%23f'],
        ['DELETE', '/api/v1/tenants/ten_a%2Fb/users/usr_c%3Fd/sessions'],
      ],
    );
    for (const call of calls) {
      assert.equal(call.init.body, undefined);
      assert.equal(call.init.headers[CSRF_HEADER], 'csrf-1');
      assert.equal(call.init.headers[TENANT_HEADER], 'ten_a');
    }
  });

  it("exports a User's data as an untouched Blob with its Content-Disposition, the IDs encoded, the CSRF token and the page Tenant (Story 5.8)", async () => {
    const body = '{"format":"gatekeep.user-export.v1"}';
    const disposition = 'attachment; filename="gatekeep-user-usr_aaaaaaaaaaaaaaaaaaaaaaaaaa-20261205T101112Z.json"';
    const calls = [];
    const fetch = async (input, init) => {
      calls.push({ input, init });
      return new Response(body, { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Disposition': disposition } });
    };
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const result = await client.exportUserData('ten_a/b', 'usr_c?d');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/users/usr_c%3Fd/export');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, undefined);
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(result.ok, true);
    assert.equal(result.data.disposition, disposition);
    assert.equal(await result.data.blob.text(), body);
  });

  it("reads an export's refusal as any problem", async () => {
    const { fetch } = fakeFetch(403, '{"code":"access_denied","traceId":"t-1"}', 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const result = await client.exportUserData('ten_a', 'usr_c');

    assert.equal(result.ok, false);
    assert.equal(result.status, 403);
    assert.deepEqual(result.problem, { code: 'access_denied', traceId: 't-1' });
  });

  it('deletes a User with both IDs encoded, no body, the page Tenant and the CSRF header, and reads its Operation (Story 5.5)', async () => {
    const operation = {
      id: 'op_a',
      type: 'identity.user.purge',
      tenantId: 'ten_a',
      status: 'running',
      createdAt: '2026-12-04T00:00:00Z',
      updatedAt: '2026-12-04T00:00:00Z',
      finishedAt: null,
      steps: [],
    };
    const { calls, fetch } = fakeFetch(202, JSON.stringify(operation));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const result = await client.deleteUser('ten_a/b', 'usr_c?d');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/users/usr_c%3Fd');
    assert.equal(calls[0].init.method, 'DELETE');
    assert.equal(calls[0].init.body, undefined);
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(result.ok, true);
    assert.equal(result.status, 202);
    assert.equal(result.data.type, 'identity.user.purge');
  });

  it('erases a User with a body-less POST to its erase route, both IDs encoded, and reads the 202 Operation', async () => {
    const operation = {
      id: 'op_a',
      type: 'identity.user.purge',
      tenantId: 'ten_a',
      status: 'pending',
      createdAt: '2026-12-05T00:00:00Z',
      updatedAt: '2026-12-05T00:00:00Z',
      finishedAt: null,
      steps: [],
    };
    const { calls, fetch } = fakeFetch(202, JSON.stringify(operation));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const result = await client.eraseUser('ten_a/b', 'usr_c?d');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/users/usr_c%3Fd/erase');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, undefined);
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(result.ok, true);
    assert.equal(result.status, 202);
    assert.equal(result.data.type, 'identity.user.purge');
  });

  it("opens one Tenant Log event as a read, both IDs encoded", async () => {
    const event = { id: 'evt_a', occurredAt: '2026-11-14T09:30:00.000Z', type: 'a.b.c', outcome: 'success', summary: 'S', actor: { kind: 'system', id: null }, target: null, raw: null };
    const { calls, fetch } = fakeFetch(200, JSON.stringify(event));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const read = await client.getTenantLogEvent('ten_a/b', 'evt_c?d');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/logs/evt_c%3Fd');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(CSRF_HEADER in calls[0].init.headers, false);
    assert.equal(TENANT_HEADER in calls[0].init.headers, false);
    assert.deepEqual(read.data, event);
  });

  it('searches the Deployment Log with only its own set filters, encoded, in a fixed order, as a read', async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ events: [], nextCursor: null }));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    await client.searchDeploymentLogs();
    await client.searchDeploymentLogs({
      cursor: 'evt_c',
      to: '2026-11-14T10:00:00.000Z',
      from: '2026-11-14T09:00:00.000Z',
      outcome: 'failure',
      tenant: 'ten_b',
      admin: 'x&y=z',
      type: 'a.b.c',
    });
    await client.searchDeploymentLogs({ type: '', admin: undefined, tenant: 'ten_a', user: 'u-1', application: 'c-1' });

    assert.equal(calls[0].input, '/api/v1/deployment/logs');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(
      calls[1].input,
      '/api/v1/deployment/logs?type=a.b.c&admin=x%26y%3Dz&tenant=ten_b&outcome=failure&from=2026-11-14T09%3A00%3A00.000Z&to=2026-11-14T10%3A00%3A00.000Z&cursor=evt_c',
    );
    // Empty and undefined filters are dropped, and a Tenant Log's User and Application are never sent.
    assert.equal(calls[2].input, '/api/v1/deployment/logs?tenant=ten_a');
    // A read carries neither the CSRF token nor the page Tenant.
    for (const call of calls) {
      assert.equal(call.init.method, 'GET');
      assert.equal(CSRF_HEADER in call.init.headers, false);
      assert.equal(TENANT_HEADER in call.init.headers, false);
    }
  });

  it('opens one Deployment Log event as a read, its ID encoded', async () => {
    const event = { id: 'evt_a', occurredAt: '2026-11-14T09:30:00.000Z', type: 'a.b.c', outcome: null, summary: null, actor: { kind: 'system', id: null }, target: null, raw: null };
    const { calls, fetch } = fakeFetch(200, JSON.stringify(event));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const read = await client.getDeploymentLogEvent('evt_c?d/e');

    assert.equal(calls[0].input, '/api/v1/deployment/logs/evt_c%3Fd%2Fe');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(CSRF_HEADER in calls[0].init.headers, false);
    assert.equal(TENANT_HEADER in calls[0].init.headers, false);
    assert.deepEqual(read.data, event);
  });

  it('parses only a string code, and a missing trace ID as empty', () => {
    assert.equal(parseProblem(null), null);
    assert.equal(parseProblem('x'), null);
    assert.equal(parseProblem({ code: 5 }), null);
    assert.equal(parseProblem({ code: '' }), null);
    assert.deepEqual(parseProblem({ code: 'rate_limited' }), { code: 'rate_limited', traceId: '' });
  });

  it("keeps a settings save's well-formed errors and drops malformed ones", () => {
    const problem = parseProblem({
      code: 'application_invalid',
      traceId: 't',
      errors: [
        { field: 'callbackUrls', index: 1, reason: 'wildcard', value: 'https://*.a.example/cb' },
        { field: 'grantTypes', index: null, reason: 'not_allowed_for_type' },
        { field: 'webOrigins', index: -1, reason: 'too_long' },
        { field: 'logoutUrls', index: 1.5, reason: 'duplicate' },
        { field: 5, index: 0, reason: 'duplicate' },
        'nope',
      ],
    });

    assert.deepEqual(problem, {
      code: 'application_invalid',
      traceId: 't',
      errors: [
        { field: 'callbackUrls', index: 1, reason: 'wildcard' },
        { field: 'grantTypes', index: null, reason: 'not_allowed_for_type' },
      ],
    });
  });

  it("saves an Application's settings with both IDs encoded, the page Tenant and the CSRF header", async () => {
    const { calls, fetch } = fakeFetch(400, JSON.stringify({ code: 'application_invalid', traceId: 't', errors: [{ field: 'callbackUrls', index: 0, reason: 'not_absolute' }] }), 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });
    const body = { callbackUrls: ['/cb'], logoutUrls: [], webOrigins: [], grantTypes: ['authorization_code'] };

    const result = await client.updateApplicationSettings('ten_a', 'app_b/c', body);

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/applications/app_b%2Fc/settings');
    assert.equal(calls[0].init.method, 'PUT');
    assert.equal(calls[0].init.body, JSON.stringify(body));
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(result.ok, false);
    assert.deepEqual(result.problem?.errors, [{ field: 'callbackUrls', index: 0, reason: 'not_absolute' }]);
  });

  it("saves an Application's token lifetimes with both IDs encoded, the page Tenant and the CSRF header, and keeps each limit", async () => {
    const { calls, fetch } = fakeFetch(
      400,
      JSON.stringify({
        code: 'application_invalid',
        traceId: 't',
        errors: [
          { field: 'accessTokenLifetime', index: null, reason: 'above_maximum', maximum: 3600 },
          { field: 'idTokenLifetime', index: null, reason: 'below_minimum' },
          { field: 'refreshTokenAbsoluteLifetime', index: null, reason: 'above_maximum', maximum: 'lots' },
        ],
      }),
      'application/problem+json',
    );
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });
    const body = { accessTokenLifetime: 3601, idTokenLifetime: 0, refreshTokenAbsoluteLifetime: 2592000, refreshTokenInactivityLifetime: 604800 };

    const result = await client.updateApplicationTokens('ten_a', 'app_b/c', body);

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/applications/app_b%2Fc/tokens');
    assert.equal(calls[0].init.method, 'PUT');
    assert.equal(calls[0].init.body, JSON.stringify(body));
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(result.ok, false);
    assert.deepEqual(result.problem?.errors, [
      { field: 'accessTokenLifetime', index: null, reason: 'above_maximum', maximum: 3600 },
      { field: 'idTokenLifetime', index: null, reason: 'below_minimum' },
      { field: 'refreshTokenAbsoluteLifetime', index: null, reason: 'above_maximum' },
    ]);
  });

  it('deletes an Application with both IDs encoded, no body, the page Tenant and the CSRF header, and reads its Operation', async () => {
    const operation = {
      id: 'op_a',
      type: 'directory.application.purge',
      tenantId: 'ten_a',
      status: 'running',
      createdAt: '2026-11-14T00:00:00Z',
      updatedAt: '2026-11-14T00:00:00Z',
      finishedAt: null,
      steps: [],
    };
    const { calls, fetch } = fakeFetch(202, JSON.stringify(operation));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const result = await client.deleteApplication('ten_a', 'app_b/c');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/applications/app_b%2Fc');
    assert.equal(calls[0].init.method, 'DELETE');
    assert.equal(calls[0].init.body, undefined);
    assert.equal('Content-Type' in calls[0].init.headers, false);
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(result.ok, true);
    assert.equal(result.status, 202);
    assert.equal(result.data.type, 'directory.application.purge');
  });

  it('lists, reads and creates APIs with the cursor and IDs encoded, the page Tenant and the CSRF header (Story 3.6)', async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ apis: [], nextCursor: null }));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    await client.listApis('ten_a');
    await client.listApis('ten_a', 'api_b/c');
    await client.getApi('ten_a', 'api_b/c');
    await client.createApi('ten_a', { name: 'Billing', identifier: 'https://api.example.com' });

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/apis');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/apis?cursor=api_b%2Fc');
    assert.equal(calls[2].input, '/api/v1/tenants/ten_a/apis/api_b%2Fc');
    assert.equal(calls[2].init.method, 'GET');
    assert.equal(calls[3].input, '/api/v1/tenants/ten_a/apis');
    assert.equal(calls[3].init.method, 'POST');
    assert.equal(calls[3].init.body, JSON.stringify({ name: 'Billing', identifier: 'https://api.example.com' }));
    assert.equal(calls[3].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[3].init.headers[TENANT_HEADER], 'ten_a');
  });

  it("saves an API's settings and reads a refused lifetime's field, reason and maximum (Story 3.6)", async () => {
    const problem = {
      code: 'api_invalid',
      traceId: 't',
      errors: [{ field: 'accessTokenLifetime', index: null, reason: 'above_maximum', maximum: 3600 }],
    };
    const { calls, fetch } = fakeFetch(400, JSON.stringify(problem), 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });
    const body = {
      offlineAccess: true,
      rbac: false,
      accessTokenLifetime: 3601,
      idTokenLifetime: 900,
      refreshTokenAbsoluteLifetime: 2592000,
      refreshTokenInactivityLifetime: 604800,
    };

    const result = await client.updateApiSettings('ten_a', 'api_b/c', body);

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/apis/api_b%2Fc/settings');
    assert.equal(calls[0].init.method, 'PUT');
    assert.equal(calls[0].init.body, JSON.stringify(body));
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(result.ok, false);
    assert.equal(result.problem?.code, 'api_invalid');
    assert.deepEqual(result.problem?.errors, problem.errors);
  });

  it("adds and removes an API's Permission with the value encoded, and reads a duplicate's code (Story 3.6)", async () => {
    const { calls, fetch } = fakeFetch(409, JSON.stringify({ code: 'permission_taken', traceId: 't' }), 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const added = await client.addApiPermission('ten_a', 'api_b', { value: 'invoices:read', description: 'Read invoices' });
    await client.removeApiPermission('ten_a', 'api_b', 'invoices:read');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/apis/api_b/permissions');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, JSON.stringify({ value: 'invoices:read', description: 'Read invoices' }));
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/apis/api_b/permissions/invoices%3Aread');
    assert.equal(calls[1].init.method, 'DELETE');
    assert.equal(calls[1].init.body, undefined);
    assert.equal(calls[1].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(added.ok, false);
    assert.equal(added.problem?.code, 'permission_taken');
  });

  it("sets and removes an Application's grant on an API with every ID encoded, the page Tenant and the CSRF header", async () => {
    const { fetch, calls } = fakeFetch(409, JSON.stringify({ code: 'application_not_machine', traceId: 't' }), 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const set = await client.setApiGrant('ten_a', 'api_b', 'app/c', { permissions: ['invoices:read', 'payments:write'] });
    await client.removeApiGrant('ten_a', 'api_b', 'app_c');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/apis/api_b/grants/app%2Fc');
    assert.equal(calls[0].init.method, 'PUT');
    assert.equal(calls[0].init.body, JSON.stringify({ permissions: ['invoices:read', 'payments:write'] }));
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(calls[0].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/apis/api_b/grants/app_c');
    assert.equal(calls[1].init.method, 'DELETE');
    assert.equal(calls[1].init.body, undefined);
    assert.equal(calls[1].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(set.ok, false);
    assert.equal(set.problem?.code, 'application_not_machine');
  });

  it('lists, reads, creates, renames and deletes Roles with the cursor and IDs encoded, the page Tenant and the CSRF header (Story 5.6)', async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ roles: [], nextCursor: null }));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    await client.listRoles('ten_a');
    // The cursor is opaque: it goes back verbatim, encoded.
    await client.listRoles('ten_a', 'eyJu/+=');
    await client.getRole('ten_a', 'rol_b/c');
    await client.createRole('ten_a', { name: 'Support', description: 'Answers tickets' });
    await client.updateRole('ten_a', 'rol_b/c', { name: 'Support desk' });
    await client.deleteRole('ten_a', 'rol_b/c');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/roles');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[0].init.headers[CSRF_HEADER], undefined);
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/roles?cursor=eyJu%2F%2B%3D');
    assert.equal(calls[2].input, '/api/v1/tenants/ten_a/roles/rol_b%2Fc');
    assert.equal(calls[2].init.method, 'GET');
    assert.equal(calls[3].input, '/api/v1/tenants/ten_a/roles');
    assert.equal(calls[3].init.method, 'POST');
    assert.equal(calls[3].init.body, JSON.stringify({ name: 'Support', description: 'Answers tickets' }));
    assert.equal(calls[3].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[3].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(calls[4].input, '/api/v1/tenants/ten_a/roles/rol_b%2Fc');
    assert.equal(calls[4].init.method, 'PATCH');
    assert.equal(calls[4].init.body, JSON.stringify({ name: 'Support desk' }));
    assert.equal(calls[4].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[4].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(calls[5].input, '/api/v1/tenants/ten_a/roles/rol_b%2Fc');
    assert.equal(calls[5].init.method, 'DELETE');
    assert.equal(calls[5].init.body, undefined);
    assert.equal(calls[5].init.headers[CSRF_HEADER], 'csrf-1');
  });

  it("adds and removes a Role's Permission with every ID and the value encoded, and reads a duplicate's code (Story 5.6)", async () => {
    const { calls, fetch } = fakeFetch(409, JSON.stringify({ code: 'role_permission_taken', traceId: 't' }), 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const added = await client.addRolePermission('ten_a', 'rol_b', { api: 'api_c', value: 'orders:read' });
    await client.removeRolePermission('ten_a', 'rol_b', 'api_c/d', 'orders:read');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/roles/rol_b/permissions');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, JSON.stringify({ api: 'api_c', value: 'orders:read' }));
    assert.equal(calls[0].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/roles/rol_b/permissions/api_c%2Fd/orders%3Aread');
    assert.equal(calls[1].init.method, 'DELETE');
    assert.equal(calls[1].init.body, undefined);
    assert.equal(calls[1].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(added.ok, false);
    assert.equal(added.problem?.code, 'role_permission_taken');
  });

  it("reads, assigns and removes a User's Roles with every ID encoded, the page Tenant and the CSRF header on the writes (Story 5.7)", async () => {
    const { calls, fetch } = fakeFetch(409, JSON.stringify({ code: 'user_role_taken', traceId: 't' }), 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    await client.listUserRoles('ten_a', 'usr_b/c');
    const assigned = await client.assignUserRole('ten_a', 'usr_b/c', { role: 'rol_d' });
    await client.removeUserRole('ten_a', 'usr_b/c', 'rol_d/e');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/users/usr_b%2Fc/roles');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[0].init.headers[CSRF_HEADER], undefined);
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/users/usr_b%2Fc/roles');
    assert.equal(calls[1].init.method, 'POST');
    assert.equal(calls[1].init.body, JSON.stringify({ role: 'rol_d' }));
    assert.equal(calls[1].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[1].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(calls[2].input, '/api/v1/tenants/ten_a/users/usr_b%2Fc/roles/rol_d%2Fe');
    assert.equal(calls[2].init.method, 'DELETE');
    assert.equal(calls[2].init.body, undefined);
    assert.equal(calls[2].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(assigned.ok, false);
    assert.equal(assigned.problem?.code, 'user_role_taken');
  });

  it("reads an API's RBAC matrix with both IDs encoded (Story 5.7)", async () => {
    const { calls, fetch } = fakeFetch(200, JSON.stringify({ api: {}, permissions: [], roles: [] }));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    await client.getApiRoles('ten_a', 'api_b/c');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/apis/api_b%2Fc/roles');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[0].init.headers[CSRF_HEADER], undefined);
  });

  it("reads, saves and removes a Tenant's email provider with its ID encoded, the page Tenant and the CSRF header on the writes", async () => {
    const provider = {
      configured: true,
      kind: 'smtp',
      settings: { host: 'smtp.example.com', port: 587, tls: 'starttls', username: 'mailer' },
      fromAddress: 'no-reply@example.com',
      updatedAt: '2026-11-16T00:00:00.000Z',
      secretSet: true,
    };
    const { fetch, calls } = fakeFetch(200, JSON.stringify(provider));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const read = await client.getEmailProvider('ten_a/b');
    const body = { kind: 'smtp', settings: provider.settings, fromAddress: 'no-reply@example.com', secret: 'pa55word' };
    const saved = await client.setEmailProvider('ten_a', body);
    await client.removeEmailProvider('ten_a');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/email-provider');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[0].init.headers[CSRF_HEADER], undefined);
    assert.equal(calls[0].init.headers[TENANT_HEADER], undefined);
    assert.deepEqual(read.data, provider);
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/email-provider');
    assert.equal(calls[1].init.method, 'PUT');
    assert.equal(calls[1].init.body, JSON.stringify(body));
    assert.equal(calls[1].init.headers['Content-Type'], 'application/json');
    assert.equal(calls[1].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[1].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(saved.ok, true);
    assert.equal(calls[2].input, '/api/v1/tenants/ten_a/email-provider');
    assert.equal(calls[2].init.method, 'DELETE');
    assert.equal(calls[2].init.body, undefined);
    assert.equal(calls[2].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[2].init.headers[TENANT_HEADER], 'ten_a');
  });

  it("keeps an email provider save's field errors", async () => {
    const problem = { code: 'email_provider_invalid', traceId: 't', errors: [{ field: 'secret', index: null, reason: 'required' }] };
    const { fetch } = fakeFetch(400, JSON.stringify(problem), 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const refused = await client.setEmailProvider('ten_a', { kind: 'sendgrid', settings: { region: 'eu' }, fromAddress: 'a@example.com' });

    assert.equal(refused.ok, false);
    assert.equal(refused.problem?.code, 'email_provider_invalid');
    assert.deepEqual(refused.problem?.errors, [{ field: 'secret', index: null, reason: 'required' }]);
  });

  it("reads and saves a Tenant's database Connection and settings with its ID encoded, the page Tenant and the CSRF header on the writes", async () => {
    const connection = {
      kind: 'database',
      name: 'Username-Password',
      enabled: true,
      signupEnabled: true,
      passwordPolicy: { minLength: 12, strength: 'good', historyCount: 5, dictionary: true, personalData: true },
      updatedAt: '2026-11-16T00:00:00.000Z',
    };
    const { fetch, calls } = fakeFetch(200, JSON.stringify(connection));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const read = await client.getDatabaseConnection('ten_a/b');
    await client.setDatabaseConnectionSettings('ten_a', { signupEnabled: false });
    const policy = { minLength: 16, strength: 'excellent', historyCount: 0, dictionary: false, personalData: true };
    await client.setPasswordPolicy('ten_a', policy);
    await client.getTenantSettings('ten_a/b');
    const settings = { termsUrl: 'https://example.com/terms', emailVerificationOff: false, defaultAudience: null };
    await client.setTenantSettings('ten_a', settings);

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a%2Fb/connections/database');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[0].init.headers[CSRF_HEADER], undefined);
    assert.deepEqual(read.data, connection);
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/connections/database/settings');
    assert.equal(calls[1].init.method, 'PUT');
    assert.equal(calls[1].init.body, JSON.stringify({ signupEnabled: false }));
    assert.equal(calls[1].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[1].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(calls[2].input, '/api/v1/tenants/ten_a/connections/database/password-policy');
    assert.equal(calls[2].init.method, 'PUT');
    assert.equal(calls[2].init.body, JSON.stringify(policy));
    assert.equal(calls[3].input, '/api/v1/tenants/ten_a%2Fb/settings');
    assert.equal(calls[3].init.method, 'GET');
    assert.equal(calls[4].input, '/api/v1/tenants/ten_a/settings');
    assert.equal(calls[4].init.method, 'PUT');
    assert.equal(calls[4].init.body, JSON.stringify(settings));
    assert.equal(calls[4].init.headers[TENANT_HEADER], 'ten_a');
  });

  it("keeps a password policy refusal's rule text as each error's detail", async () => {
    const problem = {
      code: 'connection_invalid',
      traceId: 't',
      errors: [{ field: 'minLength', index: null, reason: 'below_minimum', detail: 'Minimum is 12 characters.' }],
    };
    const { fetch } = fakeFetch(400, JSON.stringify(problem), 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const refused = await client.setPasswordPolicy('ten_a', { minLength: 11, strength: 'good', historyCount: 5, dictionary: true, personalData: true });

    assert.equal(refused.ok, false);
    assert.deepEqual(refused.problem?.errors, problem.errors);
  });

  it('reads an Application deletion refusal as its problem code', async () => {
    const { fetch } = fakeFetch(404, JSON.stringify({ code: 'not_found', traceId: 't' }), 'application/problem+json');
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const result = await client.deleteApplication('ten_a', 'app_b');

    assert.equal(result.ok, false);
    assert.equal(result.problem?.code, 'not_found');
  });

  it("lists, creates and revokes an Application's secrets with every ID encoded, the page Tenant and the CSRF header", async () => {
    const created = { secret: 'ten_a.value', items: [{ id: 'sec_n', createdAt: '2026-11-13T00:00:00.000Z', expiresAt: null }] };
    const { calls, fetch } = fakeFetch(201, JSON.stringify(created));
    const client = createApiClient({ fetch, csrfToken: () => 'csrf-1', pageTenant: () => 'ten_a' });

    const list = await client.listApplicationSecrets('ten_a', 'app_b/c');
    const create = await client.createApplicationSecret('ten_a', 'app_b/c');
    await client.revokeApplicationSecret('ten_a', 'app_b/c', 'sec_d/e');

    assert.equal(calls[0].input, '/api/v1/tenants/ten_a/applications/app_b%2Fc/secrets');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[1].input, '/api/v1/tenants/ten_a/applications/app_b%2Fc/secrets');
    assert.equal(calls[1].init.method, 'POST');
    assert.equal(calls[1].init.body, undefined);
    assert.equal(calls[1].init.headers[CSRF_HEADER], 'csrf-1');
    assert.equal(calls[1].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(calls[2].input, '/api/v1/tenants/ten_a/applications/app_b%2Fc/secrets/sec_d%2Fe/revoke');
    assert.equal(calls[2].init.method, 'POST');
    assert.equal(calls[2].init.headers[TENANT_HEADER], 'ten_a');
    assert.equal(list.ok, true);
    assert.equal(create.ok, true);
    assert.deepEqual(create.data, created);
  });
});
