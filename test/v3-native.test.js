// @license AGPL-3.0-only
// v3: the native GPG protocol (POST /pks/add), Option A from docs/roadmap.md.
//
// `gpg --send-keys` sends only keytext: no Turnstile token, no Authorization
// header. The native path therefore cannot create new fingerprints -- those
// still go through the web page -- but it may merge updates into a key that is
// already registered. The merge is additive and verifies every new packet
// against the primary key, so an anonymous caller cannot drop a UID, roll a key
// back, or attach an unsigned address to someone else's key.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { fakeEnv, ADMIN, publish } from './fakes.js';
import { dearmor, packetRecords } from '../src/openpgp.js';
import { armor } from '../src/store.js';
import worker from '../src/worker.js';

const fixture = (n) => readFileSync(fileURLToPath(new URL(`./fixtures/${n}`, import.meta.url))).toString();
const NATIVE1 = fixture('native-v1.asc');
const NATIVE2 = fixture('native-v2.asc');
const NATIVE3 = fixture('native-v3.asc');
const NATIVE_FPR = fixture('native.fpr').trim();

/** Submit through the admin/web entry point, which may create keys. */
async function seedWeb(env, armored) {
  const res = await worker.fetch(
    new Request('https://keys.test/vks/v1/upload', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
      body: 'keytext=' + encodeURIComponent(armored),
    }),
    env
  );
  assert.equal(res.status, 200);
  return res;
}

/** Reproduce the exact request dirmngr sends for gpg --send-keys. */
function nativeAdd(env, armored, { ip = '203.0.113.50' } = {}) {
  const pending = [];
  const body = 'keytext=' + encodeURIComponent(armored);
  const res = worker.fetch(
    new Request('https://keys.test/pks/add', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        pragma: 'no-cache',
        'cache-control': 'no-cache',
        'cf-connecting-ip': ip,
      },
      body,
    }),
    env,
    { waitUntil: (p) => pending.push(p), cache: { purge: async () => {} } }
  );
  res.pending = pending;
  return res;
}

async function settle(res) {
  const r = await res;
  await Promise.allSettled(res.pending ?? []);
  return r;
}

/** Concatenate selected raw packets into a valid key stream. */
function joinPackets(records) {
  const total = records.reduce((n, r) => n + r.raw.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const r of records) {
    out.set(r.raw, off);
    off += r.raw.length;
  }
  return out;
}

/** Append an unsigned UID packet, mirroring the tampering shape in v2 tests. */
function withUnsignedUid(armored, uidText) {
  const bin = dearmor(armored);
  const uid = new TextEncoder().encode(uidText);
  const out = new Uint8Array(bin.length + 2 + uid.length);
  out.set(bin, 0);
  out[bin.length] = 0xcd;
  out[bin.length + 1] = uid.length;
  out.set(uid, bin.length + 2);
  return armor(out);
}

async function storedBytes(env, fpr) {
  const res = await worker.fetch(
    new Request(`https://keys.test/vks/v1/by-fingerprint/${fpr}`),
    env
  );
  assert.equal(res.status, 200);
  return new Uint8Array(await res.arrayBuffer());
}

test('native /pks/add refuses a new fingerprint with 403 and points at the web page', async () => {
  const { env, db } = fakeEnv(); // no TURNSTILE_SECRET: native updates must not need it
  const res = await settle(nativeAdd(env, NATIVE1));
  assert.equal(res.status, 403, '403, never 404, for a refusal');
  const body = await res.json();
  assert.equal(body.ok, false);
  assert.match(body.message, /web page first/i);
  assert.match(body.message, /\/submit\//);
  assert.equal(body.submit, 'https://keys.test/submit/');
  assert.deepEqual(body.counts, { rejected: 1 });
  assert.equal(db.keys.size, 0, 'an unknown key must never be stored');
  assert.equal(db.uploadRows.at(-1).status, 'rejected');
});

test('native /pks/add ignores a web token and still refuses creation', async () => {
  const { env, db } = fakeEnv({ TURNSTILE_SECRET: 'test-secret' });
  const pending = [];
  const res = await worker.fetch(
    new Request('https://keys.test/pks/add', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body:
        'keytext=' +
        encodeURIComponent(NATIVE1) +
        '&cf-turnstile-response=some-token',
    }),
    env,
    { waitUntil: (p) => pending.push(p), cache: { purge: async () => {} } }
  );
  assert.equal(res.status, 403);
  assert.equal(db.keys.size, 0);
});

test('native /pks/add accepts an existing fingerprint and is idempotent', async () => {
  const { env, db } = fakeEnv();
  await seedWeb(env, NATIVE1);
  const before = db.keys.get(NATIVE_FPR).sha256;

  const res = await settle(nativeAdd(env, NATIVE1));
  assert.equal(res.status, 200, 'gpg treats anything other than 200 as failure');
  const body = await res.json();
  assert.deepEqual(body.counts, { duplicate: 1 });
  assert.equal(db.keys.get(NATIVE_FPR).sha256, before);
});

test('native /pks/add merges a real gpg update and keeps verification state', async () => {
  const { env, db } = fakeEnv();
  await seedWeb(env, NATIVE1);
  publish(db, NATIVE_FPR);
  assert.equal(db.uids.length, 1);
  assert.equal(db.uids[0].pool, 'verified');

  const res = await settle(nativeAdd(env, NATIVE2));
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body.counts, { updated: 1 });

  assert.equal(db.uids.length, 2, 'the new signed UID is merged in');
  assert.equal(
    db.uids.find((u) => u.email === 'native@keyzen.example').pool,
    'verified',
    'existing verification must survive a native update'
  );
  assert.equal(
    db.uids.find((u) => u.email === 'native2@keyzen.example').pool,
    'pending',
    'a new UID still has to prove its address'
  );

  // The stored object is the merged key: both UIDs, plus the original subkey.
  const stored = await storedBytes(env, NATIVE_FPR);
  const { parseKey } = await import('../src/openpgp.js');
  const parsed = await parseKey(stored);
  assert.deepEqual(
    parsed.uids.map((u) => u.uid),
    ['Keyzen Native <native@keyzen.example>', 'Keyzen Native Two <native2@keyzen.example>']
  );
  assert.equal(parsed.subkeys, 1);

  // The new address gets a verification attempt, the old one is not re-mailed.
  const mailed = db.mailLog.filter((r) => r.fpr === NATIVE_FPR).map((r) => r.to_addr);
  assert.deepEqual(mailed, ['native2@keyzen.example']);
  assert.equal(db.uploadQuota.length, 0, 'native updates do not consume the web quota');
});

test('native /pks/add merges a new properly bound subkey', async () => {
  const { env, db } = fakeEnv();
  await seedWeb(env, NATIVE2);
  publish(db, NATIVE_FPR);

  const res = await settle(nativeAdd(env, NATIVE3));
  assert.equal(res.status, 200);
  assert.deepEqual((await res.json()).counts, { updated: 1 });

  const stored = await storedBytes(env, NATIVE_FPR);
  const { parseKey } = await import('../src/openpgp.js');
  const parsed = await parseKey(stored);
  assert.equal(parsed.subkeys, 2, 'the new bound subkey must be merged in');
  assert.equal(db.uids.length, 2, 'existing UIDs remain unchanged');
  assert.ok(db.uids.every((u) => u.pool === 'verified'), 'verification state survives');
});

test('native /pks/add cannot strip existing UIDs from a stored key', async () => {
  const { env, db } = fakeEnv();
  await seedWeb(env, NATIVE2);
  publish(db, NATIVE_FPR);
  const before = await storedBytes(env, NATIVE_FPR);

  // Keep only primary + first UID + its signature. This is a well-formed key
  // whose fingerprint is the same, but it drops the second UID and subkey.
  const recs = packetRecords(dearmor(NATIVE2));
  const stripped = armor(joinPackets(recs.slice(0, 3)));

  const res = await settle(nativeAdd(env, stripped));
  assert.equal(res.status, 200, 'nothing new verified, so this is a duplicate');
  assert.deepEqual((await res.json()).counts, { duplicate: 1 });

  const after = await storedBytes(env, NATIVE_FPR);
  assert.deepEqual(after, before, 'a public update must never replace or truncate stored bytes');
  assert.equal(db.uids.length, 2, 'existing UIDs must remain');
});

test('native /pks/add ignores an unsigned UID attached to an existing key', async () => {
  const { env, db } = fakeEnv();
  await seedWeb(env, NATIVE1);

  const evil = withUnsignedUid(NATIVE1, 'Attacker <attacker@example.org>');
  const res = await settle(nativeAdd(env, evil));
  assert.equal(res.status, 200);
  assert.deepEqual((await res.json()).counts, { duplicate: 1 });

  assert.equal(db.uids.length, 1, 'an unsigned UID is not a valid update');
  assert.equal(db.uids[0].email, 'native@keyzen.example');
});

test('native /pks/add rejects a tampered key outright', async () => {
  const { env } = fakeEnv();
  await seedWeb(env, NATIVE1);
  // Same-length replacement breaks the self-signature over the UID text.
  const text = Buffer.from(dearmor(NATIVE1)).toString('latin1');
  const tampered = text.replace('native@keyzen.example', 'hacker@keyzen.example');
  assert.equal(tampered.length, text.length);
  const bytes = new Uint8Array(tampered.length);
  for (let i = 0; i < tampered.length; i++) bytes[i] = tampered.charCodeAt(i);

  const res = await settle(nativeAdd(env, armor(bytes)));
  assert.equal(res.status, 400);
  assert.match(await res.text(), /self-signature/i);
});

test('the admin bearer token can still create through /pks/add', async () => {
  const { env, db } = fakeEnv();
  const res = await worker.fetch(
    new Request('https://keys.test/pks/add', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
      body: 'keytext=' + encodeURIComponent(NATIVE1),
    }),
    env
  );
  assert.equal(res.status, 200);
  assert.equal(db.keys.size, 1);
});
