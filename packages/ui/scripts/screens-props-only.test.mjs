// Story 1.18: every screen in packages/hosted-screens is props-only. What it shows comes from
// its props and the catalogue, with no fetch, storage, navigation, global state, router or
// state library: serving the steps is Story 4.1's. This scans the screens' source for them, and
// the Hosted Login client's (apps/hosted-login/src), which serves them.

import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { importsIn, packageOf, stripComments } from './check-dependencies.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const source = path.join(repository, 'packages/hosted-screens/src');

/** What a props-only screen never uses, each with the pattern that finds it outside comments. */
const BANNED = [
  ['fetch(', /\bfetch\s*\(/],
  ['XMLHttpRequest', /\bXMLHttpRequest\b/],
  ['localStorage', /\blocalStorage\b/],
  ['sessionStorage', /\bsessionStorage\b/],
  ['location.', /(?<![\w.])location\s*\./],
  ['history.', /(?<![\w.])history\s*\./],
  ['window.', /\bwindow\s*\./],
];
/**
 * Story 4.2: what one Hosted Login client file may use, by file name: api.ts makes the API posts,
 * and navigate.ts the one top-level GET and (Story 4.7) drops a verification link's token from the address bar.
 */
const HOSTED_LOGIN_ALLOWED = Object.freeze({ 'api.ts': ['fetch('], 'navigate.ts': ['location.', 'window.'] });

/** Router and state libraries, by package name. */
const STATE_LIBRARY =
  /^(?:react-router(?:-dom)?|@remix-run\/router|wouter|@tanstack\/.+|redux|react-redux|@reduxjs\/toolkit|zustand|jotai|mobx(?:-react(?:-lite)?)?|recoil|valtio|xstate|@xstate\/react|swr)$/;

/** The banned uses in one file's text, as short names. */
export function impurities(text) {
  const code = stripComments(text);
  const found = BANNED.filter(([, pattern]) => pattern.test(code)).map(([name]) => name);
  for (const specifier of importsIn(text)) {
    if (STATE_LIBRARY.test(packageOf(specifier))) found.push(`import ${specifier}`);
  }
  return found;
}

async function sources(directory) {
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...(await sources(full)));
    else if (/\.(?:ts|tsx|mts|js|jsx|mjs)$/.test(entry.name)) files.push(full);
  }
  return files;
}

describe('Props-only screens', () => {
  it('finds no fetch, storage, navigation, global state or router in packages/hosted-screens/src', async () => {
    const files = await sources(source);
    assert.ok(files.length > 0);
    for (const file of files) {
      assert.deepEqual(impurities(await readFile(file, 'utf8')), [], path.relative(repository, file));
    }
  });

  // Story 4.1: the Hosted Login client reads the step the server embedded and renders its screen.
  // Story 4.2: its only network requests are the two API posts, in api.ts alone, and its only
  // navigation a top-level GET, in navigate.ts alone. It never uses XMLHttpRequest, storage or history.
  it('finds none of them in apps/hosted-login/src but the API posts and the one navigation', async () => {
    const files = await sources(path.join(repository, 'apps/hosted-login/src'));
    assert.ok(files.length > 0);
    for (const file of files) {
      const allowed = HOSTED_LOGIN_ALLOWED[path.basename(file)] ?? [];
      const found = impurities(await readFile(file, 'utf8')).filter((name) => !allowed.includes(name));
      assert.deepEqual(found, [], path.relative(repository, file));
    }
  });

  // Story 4.7 adds sign-up's and the verification link's requests, Story 4.9 the Password step's, Story 4.11 reset's and
  // Story 5.3 a setup link's Set password, Story 6.1 the Passkey offer's options, create and Not now, and Story 6.2 the
  // Recovery Codes' reveal and Continue, Story 6.3 Passkey sign-in's options and assertion at Login, and Story 6.5a the
  // enrolment email check's code and "Send a new code" and the Factor choice, and Story 6.5b an authenticator app's setup and
  // its "Verify & continue", and Story 6.6 a security key's options and registration, and Story
  // 6.7a the authenticator app challenge's "Verify", and Story 6.7b "Try another method" and the security key and Passkey
  // challenges' options and assertions, and Story 6.8a "Use a recovery code"'s "Verify", and Story 6.8b Login's "Use a recovery
  // code", its "Continue" and its Back, and Story 6.9b email recovery's start, cancel and new Passkey's options and credential,
  // and "No codes? Recover by email", each a fixed path.
  it('lets api.ts fetch only the Hosted Login API paths, once', async () => {
    const code = stripComments(await readFile(path.join(repository, 'apps/hosted-login/src/api.ts'), 'utf8'));
    assert.equal(code.match(/\bfetch\s*\(/g)?.length, 1);
    const paths = [...code.matchAll(/'(\/[^']*)'/g)].map((match) => match[1]).sort();
    assert.deepEqual(paths, [
      '/login/api/email-recovery/cancel',
      '/login/api/email-recovery/passkey',
      '/login/api/email-recovery/passkey/options',
      '/login/api/email-recovery/start',
      '/login/api/enrolment/choose',
      '/login/api/enrolment/email-code',
      '/login/api/enrolment/email-code/resend',
      '/login/api/enrolment/security-key',
      '/login/api/enrolment/security-key/options',
      '/login/api/enrolment/totp',
      '/login/api/enrolment/totp/confirm',
      '/login/api/identifier',
      '/login/api/logout',
      '/login/api/mfa/choose',
      '/login/api/mfa/passkey',
      '/login/api/mfa/passkey/options',
      '/login/api/mfa/recovery-code',
      '/login/api/mfa/security-key',
      '/login/api/mfa/security-key/options',
      '/login/api/mfa/totp',
      '/login/api/passkey',
      '/login/api/passkey-signin',
      '/login/api/passkey-signin/options',
      '/login/api/passkey/options',
      '/login/api/passkey/skip',
      '/login/api/password',
      '/login/api/password/back',
      '/login/api/recovery-codes',
      '/login/api/recovery-codes/confirm',
      '/login/api/recovery-login',
      '/login/api/recovery-login/back',
      '/login/api/recovery-login/reset',
      '/login/api/recovery-login/start',
      '/login/api/reset',
      '/login/api/reset/back',
      '/login/api/reset/complete',
      '/login/api/reset/new-link',
      '/login/api/reset/open',
      '/login/api/setup/complete',
      '/login/api/signup',
      '/login/api/signup/back',
      '/login/api/signup/open',
      '/login/api/transaction/extend',
      '/login/api/verification/continue',
      '/login/api/verification/new-link',
      '/login/api/verification/resend',
    ]);
  });

  it('catches each banned use, and ignores comments and look-alikes', () => {
    const cases = {
      "const r = await fetch('/api');": ['fetch('],
      'new XMLHttpRequest();': ['XMLHttpRequest'],
      "localStorage.getItem('a');": ['localStorage'],
      "sessionStorage.setItem('a', 'b');": ['sessionStorage'],
      "location.assign('/');": ['location.'],
      'history.back();': ['history.'],
      'window.open();': ['window.'],
      "import { useNavigate } from 'react-router';": ['import react-router'],
      "import { createStore } from 'zustand';": ['import zustand'],
      "import { useQuery } from '@tanstack/react-query';": ['import @tanstack/react-query'],
      "import { configureStore } from '@reduxjs/toolkit';": ['import @reduxjs/toolkit'],
      "import { useState } from 'react';\n// fetch(x) and window.open in a comment\nconst backHref = props.location;": [],
    };
    for (const [text, expected] of Object.entries(cases)) assert.deepEqual(impurities(text), expected, text);
  });
});
