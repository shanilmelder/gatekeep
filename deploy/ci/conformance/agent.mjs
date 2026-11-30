// The conformance browser agent (Story 4.14), run by deploy/ci/conformance/run.sh in a gatekeep/tests:local container
// beside the suite's own runner (run-test-plan.py). It is the User at the browser, as a person running the plans by hand
// would be, through the suite's API at release-v5.3.5 (the calls conformance.py and the suite's static pages make):
//
//   - It polls GET api/runner/running. For each test module whose GET api/info/{id} status is WAITING, it reads GET api/runner/browser/{id} and
//     visits every URL it hasn't yet, in Chromium, marking it visited (POST api/runner/browser/{id}/visit), in a page of
//     its own in the one browser context the whole run shares, as one person's browser would be.
//   - On Hosted Login it types the seeded User's email, then the password, and on "Log out of conformance?" it confirms.
//     It stops on any other page, an error or "You're logged out." included, and once the browser leaves the Tenant's host.
//   - A module waiting on an image placeholder (GET api/log/{id}/images, an entry with `upload`) gets the last Gatekeep
//     page it saw, as a PNG data URL (POST api/log/{id}/images/{placeholder}), and lands as REVIEW.
//
// Once the runner writes out/runner.done, it saves each plan's JSON and HTML exports under out/results/{plan}/ and writes
// out/summary.md: per plan, the count of modules by result, and each failure's module and condition. It never logs the
// User's password or anything a page holds.

import { createHash, X509Certificate } from 'node:crypto';
import { access, mkdir, readFile, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';

const require = createRequire('/src/tests/browser/package.json');
const { chromium } = require('playwright-core');

const SUITE = 'https://suite.gatekeep.test:8443/';
const TENANT_HOST = 'conformance.gatekeep.test';
const OUT = '/out';
const DONE = `${OUT}/runner.done`;
const POLL_MS = 1000;
const DRIVE_MS = 60000;

const say = (message) => console.log(`agent: ${message}`);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const exists = (path) => access(path).then(() => true, () => false);

/** A suite API call, as JSON; null on any failure, which the next poll retries. The suite's certificate is self-signed. */
async function api(path, init = {}) {
  try {
    const response = await fetch(new URL(path, SUITE), { ...init, signal: AbortSignal.timeout(30000) });
    if (!response.ok) return null;
    const text = await response.text();
    return text ? JSON.parse(text) : {};
  } catch {
    return null;
  }
}

async function download(path, file) {
  const response = await fetch(new URL(path, SUITE), { signal: AbortSignal.timeout(300000) });
  if (!response.ok) throw new Error(`${path} answered ${response.status}`);
  await writeFile(file, Buffer.from(await response.arrayBuffer()));
}

async function spkiHashes() {
  const hashes = [];
  for (const name of ['root.crt', 'intermediate.crt']) {
    try {
      const certificate = new X509Certificate(await readFile(`${OUT}/ca/${name}`));
      hashes.push(createHash('sha256').update(certificate.publicKey.export({ type: 'spki', format: 'der' })).digest('base64'));
    } catch {
      // ignoreHTTPSErrors still covers navigation.
    }
  }
  return hashes;
}

const urlOf = (entry) => (typeof entry === 'string' ? entry : entry?.url);

/** The Hosted Login step the page shows, by the screens' own test IDs and the Login email field. */
async function stepOf(page) {
  const visible = (selector) => page.locator(selector).first().isVisible().catch(() => false);
  if (await visible('[data-testid="logout-confirm"]')) return 'logout';
  if (await visible('[data-testid="password-input"]')) return 'password';
  if (await visible('input[autocomplete="username webauthn"]')) return 'email';
  return 'other';
}

/** Visits `url` and acts as the User until the browser leaves the Tenant's host or stops on a page it doesn't act on. */
async function drive(module, url, user) {
  const { page } = module;
  try {
    await page.goto(url, { waitUntil: 'load', timeout: 30000 });
  } catch {
    // A navigation that ends on an error page, or is replaced by a redirect, still leaves a page to read.
  }

  const deadline = Date.now() + DRIVE_MS;
  const acted = {};
  while (Date.now() < deadline) {
    await page.waitForLoadState('networkidle', { timeout: 10000 }).catch(() => {});
    let host;
    try {
      host = new URL(page.url()).host;
    } catch {
      return;
    }
    if (host !== TENANT_HOST) return;

    // The last Gatekeep page the module showed: what a screenshot placeholder asks for.
    module.shot = await page.screenshot({ type: 'png' }).catch(() => module.shot);

    const step = await stepOf(page);
    acted[step] = (acted[step] ?? 0) + 1;
    if (step === 'other' || acted[step] > 3) return;

    say(`${module.id}: ${step} step.`);
    try {
      if (step === 'email') {
        await page.locator('input[autocomplete="username webauthn"]').fill(user.email);
        await page.getByRole('button', { name: 'Continue', exact: true }).click();
      } else if (step === 'password') {
        await page.getByTestId('password-input').fill(user.password);
        await page.getByTestId('password-login').click();
      } else {
        await page.getByTestId('logout-confirm').click();
      }
    } catch {
      // The page changed under the action: read it again.
    }
    await page.waitForTimeout(500);
  }
}

async function uploadPlaceholders(module) {
  const images = await api(`api/log/${encodeURIComponent(module.id)}/images`);
  if (!Array.isArray(images)) return;
  for (const placeholder of images.filter((i) => i?.upload && !i.img).map((i) => i.upload)) {
    if (module.uploaded.has(placeholder)) continue;
    // A browser that never stopped on a Gatekeep page shows where it ended: the module still lands as REVIEW.
    module.shot ??= await module.page.screenshot({ type: 'png' }).catch(() => undefined);
    if (!module.shot) return;
    module.uploaded.add(placeholder);
    const posted = await api(`api/log/${encodeURIComponent(module.id)}/images/${encodeURIComponent(placeholder)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: `data:image/png;base64,${module.shot.toString('base64')}`,
    });
    say(`${module.id}: ${posted === null ? "couldn't upload" : 'uploaded'} a screenshot for a placeholder.`);
  }
}

async function serve(browser, user) {
  // One browser, as one person running the plans has: its Session carries from module to module, so the User types the
  // password only when a module asks for a new sign-in (prompt=login, max_age, or after a logout). A fresh context per
  // module would sign in for nearly every one, past the 30 password submits one source may make in 15 minutes.
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1024, height: 768 } });

  /** Each running module this agent has opened a page for. */
  const modules = new Map();

  const handle = async (id) => {
    // Registered, and marked busy, before any await: the next poll finds this module taken, so no second driver opens a
    // page for it or visits its URLs again while the status call or the new page is still on its way.
    let module = modules.get(id);
    if (module?.busy) return;
    if (!module) {
      module = { id, page: null, visited: new Set(), uploaded: new Set(), busy: true };
      modules.set(id, module);
    }
    module.busy = true;
    try {
      // The module's state is in its persisted info (as conformance.py reads it): api/runner/{id} carries no status.
      const info = await api(`api/info/${encodeURIComponent(id)}`);
      if (info?.status && info.status !== module.status) {
        module.status = info.status;
        say(`${id}: ${info.status}.`);
      }
      if (info?.status !== 'WAITING') return;
      module.page ??= await context.newPage();

      const browserStatus = await api(`api/runner/browser/${encodeURIComponent(id)}`);
      for (const url of (browserStatus?.urls ?? []).map(urlOf).filter(Boolean)) {
        if (module.visited.has(url)) continue;
        module.visited.add(url);
        await api(`api/runner/browser/${encodeURIComponent(id)}/visit?url=${encodeURIComponent(url)}`, { method: 'POST' });
        say(`${id}: visiting a URL the module exposed.`);
        await drive(module, url, user);
      }
      if (module.visited.size > 0) await uploadPlaceholders(module);
    } catch (error) {
      // A module that never got its page is forgotten, so the next poll starts it afresh.
      if (!module.page && modules.get(id) === module) modules.delete(id);
      throw error;
    } finally {
      module.busy = false;
    }
  };

  while (!(await exists(DONE))) {
    // A poll that failed says nothing about what is running: the tick is skipped, and no module's page or visited URLs
    // are dropped for it.
    const listed = await api('api/runner/running');
    if (!Array.isArray(listed)) {
      await sleep(POLL_MS);
      continue;
    }
    const running = new Set(listed);
    for (const id of running) {
      // Never awaited, so one module's failure is caught here and never reaches the loop or the process.
      handle(id).catch((error) => say(`${id}: ${error?.name ?? 'error'} while driving the browser.`));
    }
    for (const [id, module] of modules) {
      if (!running.has(id) && !module.busy) {
        await module.page?.close().catch(() => {});
        modules.delete(id);
      }
    }
    await sleep(POLL_MS);
  }

  await context.close().catch(() => {});
}

const slugOf = (name) =>
  name.includes('rp-initiated-logout') ? 'logout' : name.includes('config') ? 'config' : name.includes('basic') ? 'basic' : name.replace(/[^a-z0-9-]/gi, '-');

/** Each plan's exports under out/results/{plan}/, and out/summary.md. */
async function evidence() {
  const runner = (await readFile(DONE, 'utf8').catch(() => '')).trim();
  const listing = await api('api/plan?length=100&start=0');
  const plans = Array.isArray(listing) ? listing : listing?.data ?? [];
  const lines = ['## OpenID conformance', '', `run-test-plan.py exited ${runner || 'with no status'}. \`REVIEW\` counts as a pass.`, ''];

  for (const plan of plans) {
    const id = plan._id ?? plan.id;
    const name = plan.planName ?? plan.name ?? id;
    const slug = slugOf(String(name));
    const directory = `${OUT}/results/${slug}`;
    await mkdir(directory, { recursive: true });
    for (const [kind, suffix] of [['export', 'json'], ['exporthtml', 'html']]) {
      try {
        await download(`api/plan/${kind}/${encodeURIComponent(id)}`, `${directory}/${slug}-${id}-${suffix}.zip`);
      } catch (error) {
        say(`plan ${id}: the ${kind} download failed (${error.message}).`);
      }
    }

    const counts = {};
    const failures = [];
    for (const entry of plan.modules ?? []) {
      const instances = entry.instances ?? [];
      const testId = instances[instances.length - 1];
      if (!testId) {
        counts.NOT_RUN = (counts.NOT_RUN ?? 0) + 1;
        continue;
      }
      const info = await api(`api/info/${encodeURIComponent(testId)}`);
      const result = info?.result ?? 'UNKNOWN';
      counts[result] = (counts[result] ?? 0) + 1;
      const log = await api(`api/log/${encodeURIComponent(testId)}`);
      for (const item of Array.isArray(log) ? log : []) {
        if (item?.result === 'FAILURE' || item?.result === 'WARNING') {
          failures.push(`| ${info?.testName ?? entry.testModule} | ${item.result} | \`${item.src}\` |`);
        }
      }
    }

    lines.push(`### ${name}`, '', `Plan \`${id}\`.`, '', '| Result | Modules |', '| --- | --- |');
    for (const [result, count] of Object.entries(counts).sort()) lines.push(`| ${result} | ${count} |`);
    lines.push('');
    if (failures.length > 0) {
      lines.push('| Module | Result | Condition |', '| --- | --- | --- |', ...failures, '');
    } else {
      lines.push('No failure or warning.', '');
    }
  }

  if (plans.length === 0) lines.push('The suite listed no plan.', '');
  await writeFile(`${OUT}/summary.md`, `${lines.join('\n')}\n`);
  say('wrote out/summary.md and the per-plan exports.');
}

async function main() {
  const user = JSON.parse(await readFile(`${OUT}/seed/user.json`, 'utf8'));
  const hashes = await spkiHashes();
  const browser = await chromium.launch({
    args: hashes.length > 0 ? [`--ignore-certificate-errors-spki-list=${hashes.join(',')}`] : [],
  });
  try {
    say('serving the suite.');
    await serve(browser, user);
  } finally {
    await browser.close().catch(() => {});
  }
  await evidence();
}

// A rejection or exception that escapes one module's handling is logged and the run goes on: only main() failing ends
// the agent.
process.on('unhandledRejection', (error) => say(`${error?.name ?? 'error'} outside a module, ignored.`));
process.on('uncaughtException', (error) => say(`${error?.name ?? 'error'} outside a module, ignored.`));

main().catch(async (error) => {
  say(`FAIL ${error?.name ?? 'Error'}: ${String(error?.message ?? '').split('\n')[0]}`);
  // The evidence is still worth writing when the browser failed.
  await evidence().catch(() => {});
  process.exit(1);
});
