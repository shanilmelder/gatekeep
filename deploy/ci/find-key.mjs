// CI only, run by deploy/ci/stack-check.sh inside a container. Searches a directory tree,
// or a stream on stdin (an exported container filesystem), for the Master Key in any form
// it could be stored in: its raw bytes, hex in either case, and base64. Exits 1 naming
// where it was found, 0 if it's nowhere, 2 on a usage error. It never prints the key.
//
//   node find-key.mjs <key-file> <directory | ->
//   node find-key.mjs --text <key-file> <directory | ->
//
// --text (Story 12.1) is for a key that is itself text, such as the pgBackRest repository key: the
// file's text, its trailing newline removed, at least 32 characters, searched as it is and as base64.
// The key is read from a file, so it is never in an argument or an environment variable.
import { createReadStream, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const args = process.argv.slice(2);
const text = args[0] === '--text';
const [keyFile, target] = text ? args.slice(1) : args;
let key = keyFile ? readFileSync(keyFile) : Buffer.alloc(0);
let patterns;
if (text) {
  key = Buffer.from(key.toString('utf8').replace(/\n+$/, ''));
  if (key.length < 32 || !target) {
    console.error('usage: node find-key.mjs --text <key file of at least 32 characters> <directory | ->');
    process.exit(2);
  }
  patterns = [
    ['text', key],
    ['base64', Buffer.from(key.toString('base64').replace(/=+$/, ''))],
  ];
} else {
  const keyHex = key.toString('hex');
  if (key.length !== 32 || !target) {
    console.error('usage: node find-key.mjs <32-byte key file> <directory | ->');
    process.exit(2);
  }
  patterns = [
    ['raw', key],
    ['hex', Buffer.from(keyHex)],
    ['HEX', Buffer.from(keyHex.toUpperCase())],
    ['base64', Buffer.from(key.toString('base64').replace(/=+$/, ''))],
    ['base64url', Buffer.from(key.toString('base64url'))],
  ];
}
const overlap = Math.max(...patterns.map(([, p]) => p.length)) - 1;

async function search(stream) {
  let tail = Buffer.alloc(0);
  for await (const chunk of stream) {
    const window = Buffer.concat([tail, chunk]);
    for (const [form, pattern] of patterns) {
      if (window.indexOf(pattern) >= 0) {
        stream.destroy?.();
        return form;
      }
    }
    tail = window.subarray(Math.max(0, window.length - overlap));
  }
  return null;
}

const found = [];
if (target === '-') {
  const form = await search(process.stdin);
  if (form) found.push(`stdin (${form})`);
} else {
  // A live volume (Postgres's data directory) drops files such as pg_internal.init between the listing and the read.
  // A file that is gone holds nothing, so it is skipped; every other error still fails the scan.
  const gone = (error) => error?.code === 'ENOENT';
  const walk = async (path) => {
    let stat;
    try {
      stat = lstatSync(path);
    } catch (error) {
      if (gone(error)) return;
      throw error;
    }
    if (stat.isDirectory()) {
      let entries;
      try {
        entries = readdirSync(path);
      } catch (error) {
        if (gone(error)) return;
        throw error;
      }
      for (const entry of entries) await walk(join(path, entry));
    } else if (stat.isFile()) {
      let form;
      try {
        form = await search(createReadStream(path));
      } catch (error) {
        if (gone(error)) return;
        throw error;
      }
      if (form) found.push(`${path} (${form})`);
    }
  };
  await walk(target);
}

if (found.length > 0) {
  console.error(`find-key: the ${text ? 'key' : 'Master Key'} is in ${found.join(', ')}`);
  process.exit(1);
}
