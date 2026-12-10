// Tests for the /search page's client-side helpers.
//
// The page parses the same mr index gpg consumes, so these tests feed it real
// Worker output rather than hand-written strings: if the index format changes,
// the page breaks here instead of silently in a browser.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { fakeEnv, hkpRequest, publish, ADMIN } from './fakes.js';
import { handleLookup } from '../src/store.js';
import { renderIndexFromRows } from '../src/openpgp.js';
import worker from '../src/worker.js';
import {
  classifyQuery,
  parseMrIndex,
  unescapeUid,
  describeAlgo,
  groupFpr,
  isoDate,
} from '../src/site/scripts/mr-index.js';

const fixture = (n) => readFileSync(fileURLToPath(new URL(`./fixtures/${n}`, import.meta.url)));
const RSA2 = fixture('rsa2uids.asc').toString();
const ED = fixture('ed25519.asc').toString();
const RSA_FPR = fixture('rsa2uids.fpr').toString().trim();
const ED_FPR = fixture('ed25519.fpr').toString().trim();

async function upload(env, armored) {
  const res = await worker.fetch(
    new Request('https://keys.test/pks/add', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
      body: 'keytext=' + encodeURIComponent(armored),
    }),
    env
  );
  assert.equal(res.status, 200);
}

/** What the page does: classify, then ask op=index for the normalized query. */
async function search(env, raw) {
  const { query } = classifyQuery(raw);
  const url = new URL(
    `https://keys.test/pks/lookup?op=index&options=mr&search=${encodeURIComponent(query)}`
  );
  const res = await handleLookup(hkpRequest(url.pathname + url.search), env, url);
  assert.equal(res.status, 200);
  return parseMrIndex(await res.text());
}

test('classifyQuery mirrors the Worker and tolerates grouped fingerprints', () => {
  assert.deepEqual(classifyQuery('  '), { kind: 'empty', query: '' });
  assert.deepEqual(classifyQuery('0xdeadbeef'), { kind: 'unsupported', query: 'DEADBEEF' });
  assert.equal(classifyQuery('a'.repeat(32)).kind, 'unsupported');
  assert.deepEqual(classifyQuery('0x4aee18f83afdeb23'), { kind: 'keyid', query: '4AEE18F83AFDEB23' });
  assert.deepEqual(classifyQuery('AAE9 8865 004B FFE0 A072  780B 889E 5F36 A6F9 E910'), {
    kind: 'fpr',
    query: 'AAE98865004BFFE0A072780B889E5F36A6F9E910',
  });
  assert.equal(classifyQuery('b'.repeat(64)).kind, 'fpr');
  assert.deepEqual(classifyQuery('Alice@Example.ORG'), { kind: 'email', query: 'alice@example.org' });
  assert.deepEqual(classifyQuery('Alice Example'), { kind: 'text', query: 'Alice Example' });
  // A hex-looking word of the wrong length is just text.
  assert.equal(classifyQuery('cafe').kind, 'text');
});

test('parseMrIndex round-trips renderIndexFromRows, including escaped UIDs', () => {
  const now = 2_000_000_000;
  const body = renderIndexFromRows(
    [
      { fpr: 'A'.repeat(40), algo: 1, bits: 4096, created: 1_600_000_000, expires: null, revoked: 0 },
      { fpr: 'B'.repeat(40), algo: 22, bits: 255, created: 1_600_000_000, expires: 1_700_000_000, revoked: 1 },
    ],
    [
      { key_fpr: 'A'.repeat(40), uid: 'Zoë: 100% <zoe@example.org>', created: 1_600_000_001, expires: null, revoked: 0 },
      { key_fpr: 'A'.repeat(40), uid: '张三 <zhang@example.org>', created: 1_600_000_002, expires: 1_700_000_000, revoked: 0 },
    ],
    { now }
  );
  const keys = parseMrIndex(body);
  assert.equal(keys.length, 2);

  const [a, b] = keys;
  assert.equal(a.fpr, 'A'.repeat(40));
  assert.equal(a.algo, 1);
  assert.equal(a.bits, 4096);
  assert.equal(a.expires, null);
  assert.equal(a.verified, true);
  assert.equal(a.revoked, false);
  assert.deepEqual(
    a.uids.map((u) => u.uid),
    ['Zoë: 100% <zoe@example.org>', '张三 <zhang@example.org>']
  );
  assert.equal(a.uids[0].expired, false);
  assert.equal(a.uids[1].expired, true);

  // A key with no uid lines is a key nobody has confirmed.
  assert.equal(b.verified, false);
  assert.deepEqual(b.uids, []);
  assert.equal(b.revoked, true);
  assert.equal(b.expired, true);
});

test('parseMrIndex treats an empty index as no keys', () => {
  assert.deepEqual(parseMrIndex('info:1:0\n'), []);
  assert.deepEqual(parseMrIndex(''), []);
});

test('unescapeUid leaves a lone percent sign alone', () => {
  assert.equal(unescapeUid('50%off'), '50%off');
  assert.equal(unescapeUid('a%3Ab'), 'a:b');
});

test('formatting helpers', () => {
  assert.equal(describeAlgo(1, 3072), 'RSA 3072');
  assert.equal(describeAlgo(22, 255), 'EdDSA');
  assert.equal(describeAlgo(99, 0), 'algorithm 99');
  assert.equal(groupFpr('AAAABBBBCCCC'), 'AAAA BBBB CCCC');
  assert.equal(isoDate(0), '');
  assert.equal(isoDate(86_400), '1970-01-02');
});

test('an unverified key is found by fingerprint and key ID, and marked', async () => {
  const { env } = fakeEnv();
  await upload(env, ED); // imported, never confirmed

  for (const q of [ED_FPR, groupFpr(ED_FPR), '0x' + ED_FPR.slice(-16)]) {
    const keys = await search(env, q);
    assert.equal(keys.length, 1, `found by ${q}`);
    assert.equal(keys[0].fpr, ED_FPR);
    assert.equal(keys[0].verified, false);
    assert.deepEqual(keys[0].uids, [], 'pending user IDs must not leak');
  }
});

test('an unverified key is invisible to name and address search', async () => {
  const { env } = fakeEnv();
  await upload(env, RSA2);
  assert.deepEqual(await search(env, 'keyzen'), []);
  assert.deepEqual(await search(env, 'rsa2@keyzen.example'), []);
});

test('a verified key is found by every query kind and shows its user IDs', async () => {
  const { env, db } = fakeEnv();
  await upload(env, RSA2);
  publish(db);

  for (const q of [RSA_FPR, RSA_FPR.slice(-16), 'rsa2@keyzen.example', 'keyzen']) {
    const keys = await search(env, q);
    assert.equal(keys.length, 1, `found by ${q}`);
    assert.equal(keys[0].fpr, RSA_FPR);
    assert.equal(keys[0].verified, true);
    assert.ok(keys[0].uids.length >= 1);
  }
});
