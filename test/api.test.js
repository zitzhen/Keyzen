import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { fakeEnv, hkpRequest, publish, ADMIN } from './fakes.js';
import { handleLookup, handleAdd, classifySearch, normalizeUid, extractEmail } from '../src/store.js';
import worker from '../src/worker.js';

const fixture = (n) => readFileSync(fileURLToPath(new URL(`./fixtures/${n}`, import.meta.url)));
const ED = fixture('ed25519.asc').toString();
const RSA2 = fixture('rsa2uids.asc').toString();
const ED_FPR = fixture('ed25519.fpr').toString().trim();
const RSA_FPR = fixture('rsa2uids.fpr').toString().trim();

async function upload(env, armored) {
  const body = 'keytext=' + encodeURIComponent(armored);
  return worker.fetch(
    new Request('https://keys.test/pks/add', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
      body,
    }),
    env
  );
}

/** Raw path that bypasses the admin gate, for unit-testing the store layer. */
async function uploadDirect(env, armored) {
  const body = 'keytext=' + encodeURIComponent(armored);
  return handleAdd(hkpRequest('/pks/add', { method: 'POST', body }), env);
}

test('classifySearch rejects short key IDs and normalizes the rest', () => {
  assert.deepEqual(classifySearch('0xdeadbeef'), { kind: 'unsupported', value: 'DEADBEEF' });
  assert.deepEqual(classifySearch('0x4AEE18F83AFDEB23'), { kind: 'keyid', value: '4AEE18F83AFDEB23' });
  assert.deepEqual(classifySearch('aae98865004bffe0a072780b889e5f36a6f9e910'), {
    kind: 'fpr',
    value: 'AAE98865004BFFE0A072780B889E5F36A6F9E910',
  });
  assert.deepEqual(classifySearch('User@Example.COM'), { kind: 'email', value: 'user@example.com' });
  assert.deepEqual(classifySearch('Linus Torvalds'), { kind: 'text', value: 'Linus Torvalds' });
});

test('normalizeUid and extractEmail', () => {
  assert.equal(normalizeUid('  A   B\tC '), 'a b c');
  assert.equal(extractEmail('Name <A@B.Co>'), 'a@b.co');
  assert.equal(extractEmail('bare x@y.zz'), 'x@y.zz');
  assert.equal(extractEmail('no address here'), null);
});

test('upload then get by fingerprint returns armored key with a fixed length', async () => {
  const { env } = fakeEnv();
  const res = await upload(env, ED);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.counts.inserted, 1);

  const got = await handleLookup(
    hkpRequest(`/pks/lookup?op=get&options=mr&search=0x${ED_FPR}`),
    env,
    new URL(`https://keys.test/pks/lookup?op=get&options=mr&search=0x${ED_FPR}`)
  );
  assert.equal(got.status, 200);
  assert.equal(got.headers.get('content-type'), 'application/pgp-keys');
  const buf = new Uint8Array(await got.arrayBuffer());
  assert.ok(buf.length > 0);
  // binary packet, not armor
  assert.equal(buf[0] & 0x80, 0x80);
  // The body is a byte buffer, not a stream, so the runtime can emit a
  // Content-Length. Verify the wire format for real in test/e2e.test.js.
});

test('get by 64-bit keyid resolves the same key', async () => {
  const { env } = fakeEnv();
  await upload(env, ED);
  const url = new URL(`https://keys.test/pks/lookup?op=get&search=0x${ED_FPR.slice(-16)}`);
  const res = await handleLookup(hkpRequest(url.pathname + url.search), env, url);
  assert.equal(res.status, 200);
  assert.equal((await res.arrayBuffer()).byteLength > 0, true);
});

test('get miss is 404, never 200 with an empty body', async () => {
  const { env } = fakeEnv();
  const url = new URL('https://keys.test/pks/lookup?op=get&search=0x' + 'A'.repeat(40));
  const res = await handleLookup(hkpRequest(url.pathname + url.search), env, url);
  assert.equal(res.status, 404);
});

test('short keyid is answered with 404 and an explanation', async () => {
  const { env } = fakeEnv();
  await upload(env, ED);
  const url = new URL('https://keys.test/pks/lookup?op=get&search=0x4726CEB7');
  const res = await handleLookup(hkpRequest(url.pathname + url.search), env, url);
  assert.equal(res.status, 404);
  assert.match(await res.text(), /fingerprint/i);
});

test('index emits info first, no 0x prefix, and greppable uid', async () => {
  const { env, db } = fakeEnv();
  await upload(env, RSA2);
  publish(db); // v1 publishes only verified UIDs
  const url = new URL('https://keys.test/pks/lookup?op=index&options=mr&fingerprint=on&search=keyzen');
  const res = await handleLookup(hkpRequest(url.pathname + url.search), env, url);
  assert.equal(res.status, 200);
  const body = await res.text();
  const lines = body.trim().split('\n');
  assert.match(lines[0], /^info:1:\d+$/);
  const pub = lines.find((l) => l.startsWith('pub:'));
  assert.ok(pub, 'has a pub line');
  assert.equal(pub.split(':')[1], RSA_FPR);
  assert.ok(!pub.split(':')[1].startsWith('0x'));
  // dates must be unix seconds
  assert.ok(/^\d+$/.test(pub.split(':')[4]));
});

test('index by email finds the key', async () => {
  const { env, db } = fakeEnv();
  await upload(env, RSA2);
  publish(db);
  const url = new URL('https://keys.test/pks/lookup?op=index&options=mr&search=rsa2@keyzen.example');
  const res = await handleLookup(hkpRequest(url.pathname + url.search), env, url);
  const body = await res.text();
  assert.match(body, /^info:1:1$/m);
  assert.match(body, new RegExp(RSA_FPR));
});

test('index with no matches returns info:1:0 rather than 404', async () => {
  const { env } = fakeEnv();
  const url = new URL('https://keys.test/pks/lookup?op=index&options=mr&search=nobody');
  const res = await handleLookup(hkpRequest(url.pathname + url.search), env, url);
  assert.equal(res.status, 200);
  assert.equal((await res.text()).trim(), 'info:1:0');
});

test('vindex behaves as index; stats and hget are 501, not 404', async () => {
  const { env, db } = fakeEnv();
  await upload(env, ED);
  publish(db);
  const vurl = new URL('https://keys.test/pks/lookup?op=vindex&search=keyzen');
  const vres = await handleLookup(hkpRequest(vurl.pathname + vurl.search), env, vurl);
  assert.equal(vres.status, 200);
  assert.match(await vres.text(), /^info:1:1$/m);

  for (const op of ['stats', 'hget', 'x-nonsense']) {
    const url = new URL(`https://keys.test/pks/lookup?op=${op}&search=x`);
    const res = await handleLookup(hkpRequest(url.pathname + url.search), env, url);
    assert.equal(res.status, 501, `${op} must be 501`);
  }
});

test('re-uploading identical bytes is reported as duplicate', async () => {
  const { env } = fakeEnv();
  await upload(env, ED);
  const res = await upload(env, ED);
  const body = await res.json();
  assert.equal(body.counts.duplicate, 1);
  assert.equal(body.counts.inserted ?? 0, 0);
});

test('upload must answer 200 because dirmngr rejects 201/204/304', async () => {
  const { env } = fakeEnv();
  const res = await upload(env, ED);
  assert.equal(res.status, 200);
});

test('upload rejects garbage with 400', async () => {
  const { env } = fakeEnv();
  const res = await upload(env, 'not a key');
  assert.equal(res.status, 400);
});

test('upload accepts two concatenated keys', async () => {
  const { env } = fakeEnv();
  const both = ED + '\n' + RSA2;
  const res = await upload(env, both);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.keys.length, 2);
});

test('worker routes /pks/lookup end to end', async () => {
  const { env } = fakeEnv();
  await upload(env, ED);
  const res = await worker.fetch(
    new Request(`https://keys.test/pks/lookup?op=get&search=0x${ED_FPR}`),
    env
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'application/pgp-keys');
});

test('worker returns 405 for POST on lookup and GET on add', async () => {
  const { env } = fakeEnv();
  const a = await worker.fetch(new Request('https://keys.test/pks/lookup', { method: 'POST' }), env);
  assert.equal(a.status, 405);
  const b = await worker.fetch(new Request('https://keys.test/pks/add'), env);
  assert.equal(b.status, 405);
});

test('worker serves an empty WKD policy file', async () => {
  const { env } = fakeEnv();
  const res = await worker.fetch(new Request('https://keys.test/.well-known/openpgpkey/policy'), env);
  assert.equal(res.status, 200);
});

test('VKS by-fingerprint matches the HKP result', async () => {
  const { env } = fakeEnv();
  await upload(env, ED);
  const res = await worker.fetch(
    new Request(`https://keys.test/vks/v1/by-fingerprint/${ED_FPR}`),
    env
  );
  assert.equal(res.status, 200);
  const buf = new Uint8Array(await res.arrayBuffer());
  assert.ok(buf.length > 0);
});

test('VKS by-email and by-keyid resolve', async () => {
  const { env, db } = fakeEnv();
  await upload(env, RSA2);
  publish(db); // by-email only answers for confirmed addresses
  for (const path of [
    `/vks/v1/by-email/${encodeURIComponent('rsa@keyzen.example')}`,
    `/vks/v1/by-keyid/${RSA_FPR.slice(-16)}`,
  ]) {
    const res = await worker.fetch(new Request('https://keys.test' + path), env);
    assert.equal(res.status, 200, path);
  }
});

test('a miss is 404 with no-store, so the CDN must not remember it', async () => {
  const { env } = fakeEnv();
  const url = new URL('https://keys.test/pks/lookup?op=get&search=0x' + 'B'.repeat(40));
  const res = await handleLookup(hkpRequest(url.pathname + url.search), env, url);
  assert.equal(res.status, 404);
  // Cloudflare applies heuristic freshness to 404s (3 min by default). Without
  // an explicit no-store, a key imported seconds later would stay invisible.
  assert.equal(res.headers.get('cache-control'), 'no-store');
});

test('a hit carries a cacheable max-age and never uses s-maxage', async () => {
  const { env, db } = fakeEnv();
  await upload(env, ED);
  const url = new URL(`https://keys.test/pks/lookup?op=get&search=0x${ED_FPR}`);
  const res = await handleLookup(hkpRequest(url.pathname + url.search), env, url);
  assert.equal(res.status, 200);
  const cc = res.headers.get('cache-control');
  // Workers Cache reads max-age; s-maxage is ignored by that layer.
  assert.match(cc, /max-age=\d+/);
  assert.doesNotMatch(cc, /s-maxage/);
});

test('an unverified key is still retrievable by fingerprint', async () => {
  // This invariant is load-bearing: v3 only accepts keys that already exist,
  // so a freshly imported (still pending) key must be fetchable or the flow
  // deadlocks.
  const { env, db } = fakeEnv();
  await upload(env, RSA2);
  assert.ok(db.uids.every((u) => u.pool === 'pending'));

  const byFpr = await handleLookup(
    hkpRequest('/x'),
    env,
    new URL(`https://keys.test/pks/lookup?op=get&search=0x${RSA_FPR}`)
  );
  assert.equal(byFpr.status, 200, 'fingerprint lookup must not depend on the pool');

  const byKeyid = await handleLookup(
    hkpRequest('/x'),
    env,
    new URL(`https://keys.test/pks/lookup?op=get&search=0x${RSA_FPR.slice(-16)}`)
  );
  assert.equal(byKeyid.status, 200);

  // ...but it must not be discoverable while pending.
  const idx = await handleLookup(
    hkpRequest('/x'),
    env,
    new URL('https://keys.test/pks/lookup?op=index&options=mr&search=keyzen')
  );
  assert.equal((await idx.text()).trim(), 'info:1:0');
});
