// The restore round trip's checks (Story 12.2), run by deploy/ci/restore/run.sh in a gatekeep/tests:local container whose
// --add-host entry sends the seeded Tenant's host to the Docker host, so every request goes through Caddy's published 443.
// It reads the seed's client from /out/seed/suite-config.json, and keeps the signing key IDs it saw in /out/seed/kids.json.
//
//   node check.mjs before   discovery answers 200, the seeded client's secret authenticates at the token endpoint (a
//                           bogus code gets invalid_grant, not invalid_client), and the JWKS key IDs are saved.
//   node check.mjs gated    discovery answers 503 restore_in_progress with a Retry-After: the restore gate holds.
//   node check.mjs after    the same as before, against the restored Deployment, and the JWKS still holds every saved
//                           key ID, now as previous or current, and a key ID the restore's rotation made (Story 12.3).
//
// Nothing secret is printed: a failure names the check and a status or an OAuth error code only.

import { readFile, writeFile } from 'node:fs/promises';

const ISSUER = 'https://conformance.gatekeep.test/';
const CALLBACK = 'https://suite.gatekeep.test:8443/test/a/gatekeep/callback';
const SEED = '/out/seed';

const say = (message) => console.log(`restore-check: ${message}`);

class CheckError extends Error {}

const fail = (message) => {
  throw new CheckError(message);
};

async function discovery(expected) {
  const response = await fetch(`${ISSUER}.well-known/openid-configuration`);
  if (response.status !== expected) fail(`discovery answered ${response.status}, not ${expected}.`);
  return response;
}

async function kids(metadata) {
  const response = await fetch(metadata.jwks_uri);
  if (response.status !== 200) fail(`the JWKS answered ${response.status}, not 200.`);
  const jwks = await response.json();
  const ids = (jwks.keys ?? []).map((key) => key.kid).filter((kid) => typeof kid === 'string');
  if (ids.length === 0) fail('the JWKS holds no key ID.');
  return ids;
}

/** A bogus code with the seeded client's secret: invalid_grant proves the secret authenticated, invalid_client that it didn't. */
async function clientAuthenticates(metadata) {
  const config = JSON.parse(await readFile(`${SEED}/suite-config.json`, 'utf8'));
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: 'restore-check-bogus-code',
    redirect_uri: CALLBACK,
    client_id: config.client.client_id,
    client_secret: config.client.client_secret,
  });
  const response = await fetch(metadata.token_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
  let error = null;
  try {
    error = (await response.json()).error ?? null;
  } catch {
    error = null;
  }
  if (error !== 'invalid_grant') {
    fail(`the token endpoint answered ${response.status} ${error ?? 'with no OAuth error'}, not invalid_grant.`);
  }
}

async function live() {
  const metadata = await (await discovery(200)).json();
  await clientAuthenticates(metadata);
  return { metadata, ids: await kids(metadata) };
}

async function main(mode) {
  switch (mode) {
    case 'before': {
      const { ids } = await live();
      await writeFile(`${SEED}/kids.json`, JSON.stringify(ids), { mode: 0o600 });
      say(`discovery answers, the client's secret authenticates, and ${ids.length} signing key ID(s) are saved.`);
      break;
    }
    case 'gated': {
      const response = await discovery(503);
      let code = null;
      try {
        code = (await response.json()).code ?? null;
      } catch {
        code = null;
      }
      if (code !== 'restore_in_progress') fail(`the 503 carries ${code ?? 'no problem code'}, not restore_in_progress.`);
      if (!response.headers.get('retry-after')) fail('the 503 carries no Retry-After.');
      say('Hosted answers 503 restore_in_progress through Caddy while the restore is pending.');
      break;
    }
    case 'after': {
      const { ids } = await live();
      const saved = JSON.parse(await readFile(`${SEED}/kids.json`, 'utf8'));
      const missing = saved.filter((kid) => !ids.includes(kid));
      if (missing.length > 0) fail(`the JWKS lost ${missing.length} of the backup's ${saved.length} signing key ID(s).`);
      // Story 12.3: a default restore rotates every Signing Key, so the JWKS also holds a key ID made after the backup.
      const added = ids.filter((kid) => !saved.includes(kid));
      if (added.length === 0) fail('the JWKS holds no key ID made by the restore: the Signing Keys were not rotated.');
      say(`discovery answers, the backup-time client secret authenticates, and the JWKS holds all ${saved.length} backup-time key ID(s) and ${added.length} new one(s).`);
      break;
    }
    default:
      fail(`unknown mode ${mode}: before, gated or after.`);
  }
}

main(process.argv[2]).catch((error) => {
  const detail = error instanceof CheckError ? error.message : `${error?.name ?? 'Error'}: ${String(error?.message ?? '').split('\n')[0]}`;
  console.error(`restore-check: FAIL ${detail}`);
  process.exit(1);
});
