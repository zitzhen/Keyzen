// @license AGPL-3.0-only
// v2: public submissions.
//
// The write path stops being operator-only, so three gates have to hold: the
// per-network quota, server-side Turnstile validation, and the rule that a
// submission never publishes itself -- it only sends verification mail.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { fakeEnv, ADMIN } from './fakes.js';
import worker from '../src/worker.js';

const fixture = (n) => readFileSync(fileURLToPath(new URL(`./fixtures/${n}`, import.meta.url))).toString();
const RSA = fixture('rsa2uids.asc');
const ED = fixture('ed25519.asc');

/** A fetch stand-in for Turnstile's Siteverify endpoint. */
function siteverify(success, codes = []) {
  const calls = [];
  const impl = async (url, init) => {
    calls.push({ url, init });
    return {
      ok: true,
      async json() {
        return success ? { success: true } : { success: false, 'error-codes': codes };
      },
    };
  };
  impl.calls = calls;
  return impl;
}

/** The Worker calls the global fetch for Siteverify; swap it for the test. */
function withTurnstile(impl, fn) {
  const original = globalThis.fetch;
  globalThis.fetch = impl;
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      globalThis.fetch = original;
    });
}

function envWithTurnstile(extra = {}) {
  const { env, db } = fakeEnv();
  return {
    env: { ...env, TURNSTILE_SECRET: 'test-secret', ...extra },
    db,
  };
}

/**
 * Submit as the Worker's route does. Returns the response plus the promises the
 * handler handed to ctx.waitUntil, so a test can await background work instead
 * of racing it.
 */
function submit(env, { token = 'good-token', ip = '203.0.113.5', keytext = RSA, admin = false } = {}) {
  const body = new URLSearchParams();
  body.set('keytext', keytext);
  if (token) body.set('cf-turnstile-response', token);
  const headers = { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': ip };
  if (admin) Object.assign(headers, ADMIN);
  const pending = [];
  const res = worker.fetch(
    new Request('https://keys.test/vks/v1/upload', { method: 'POST', headers, body: body.toString() }),
    env,
    { waitUntil: (p) => pending.push(p), cache: { purge: async () => {} } }
  );
  res.pending = pending;
  return res;
}

/** Flush the background jobs a submit() call queued. */
async function settle(res) {
  await res;
  await Promise.allSettled(res.pending ?? []);
  return res;
}

test('a public submission without a token is refused', async () => {
  const { env, db } = envWithTurnstile();
  const res = await submit(env, { token: null });
  assert.equal(res.status, 400);
  assert.equal(db.keys.size, 0, 'nothing may be stored');
});

test('a forged token is refused when Siteverify says no', async () => {
  const { env, db } = envWithTurnstile();
  await withTurnstile(siteverify(false, ['invalid-input-response']), async () => {
    const res = await submit(env);
    assert.equal(res.status, 400);
    assert.match(await res.text(), /invalid-input-response/);
  });
  assert.equal(db.keys.size, 0);
});

test('a valid token stores the key as pending, never verified', async () => {
  const { env, db } = envWithTurnstile();
  await withTurnstile(siteverify(true), async () => {
    const res = await submit(env);
    assert.equal(res.status, 200);
  });
  assert.equal(db.keys.size, 1);
  assert.ok(
    db.uids.every((u) => u.pool === 'pending'),
    'a public submission must not publish itself'
  );
});

test('a public submission sends one verification message per address', async () => {
  const { env, db } = envWithTurnstile();
  await withTurnstile(siteverify(true), async () => {
    // requestVerify self-limits to three messages per network per minute, so a
    // key with two UIDs stays inside it; the assertion below is about the
    // upload path fanning out, not about that limit.
    await settle(submit(env, { ip: '198.18.7.1' }));
  });
  // No SMTP is configured here, so delivery fails, but the attempt is logged
  // once per user ID: the key carries two. Filter by fingerprint because the
  // in-memory database is shared with the surrounding test file.
  const fpr = fixture('rsa2uids.fpr').trim();
  const rows = db.mailLog.filter((r) => r.fpr === fpr);
  assert.equal(rows.length, 2, 'one attempt per UID');
  for (const row of rows) {
    assert.equal(row.ok, 0);
    assert.match(row.error, /SMTP/i);
  }
});

test('the quota caps public submissions at five per hour', async () => {
  const { env, db } = envWithTurnstile();
  await withTurnstile(siteverify(true), async () => {
    const statuses = [];
    for (let i = 0; i < 6; i++) {
      // Distinct keys: re-uploading the same bytes is a no-op and must not
      // count against the allowance, so the quota test needs new material each
      // time. addUid() appends a fresh user ID packet to keep the hash unique.
      const res = await submit(env, { ip: '198.51.100.9', keytext: withExtraUid(ED, `q${i}@example.org`) });
      statuses.push(res.status);
    }
    assert.deepEqual(statuses.slice(0, 5), [200, 200, 200, 200, 200]);
    assert.equal(statuses[5], 429, 'the sixth must be refused');
  });
  assert.equal(db.uploadQuota.length, 5);
});

test('re-uploading the same key does not consume the quota', async () => {
  // Idempotency is not a loophole to close: a user who retries after a network
  // blip should not lose an allowance slot for a key already stored.
  const { env, db } = envWithTurnstile();
  await withTurnstile(siteverify(true), async () => {
    for (let i = 0; i < 3; i++) await submit(env, { ip: '203.0.113.99', keytext: ED });
  });
  assert.equal(db.uploadQuota.length, 1, 'only the first submission landed');
});

/** Append a user ID packet so the key hashes differently each time. */
function withExtraUid(armored, uidText) {
  const body = armored
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('-----') && !/^[A-Za-z][A-Za-z0-9-]*: /.test(l) && !l.startsWith('='))
    .join('');
  const bin = Buffer.from(body, 'base64');
  const uid = Buffer.from(uidText, 'utf8');
  const merged = Buffer.concat([bin, Buffer.from([0xcd, uid.length]), uid]);
  const b64 = merged.toString('base64').match(/.{1,64}/g).join('\n');
  return ['-----BEGIN PGP PUBLIC KEY BLOCK-----', '', b64, '-----END PGP PUBLIC KEY BLOCK-----', ''].join('\n');
}

test('the quota is per network, not global', async () => {
  const { env } = envWithTurnstile();
  await withTurnstile(siteverify(true), async () => {
    for (let i = 0; i < 5; i++) await submit(env, { ip: '198.51.100.1', keytext: ED });
    const other = await submit(env, { ip: '198.51.100.2', keytext: ED });
    assert.equal(other.status, 200, 'a different network keeps its own budget');
  });
});

test('the operator bypasses both the challenge and the quota', async () => {
  const { env, db } = envWithTurnstile();
  // No Siteverify stub installed: a fetch to the real endpoint would fail, so
  // reaching 200 proves the challenge was skipped.
  const res = await submit(env, { admin: true, token: null, keytext: RSA });
  assert.equal(res.status, 200);
  assert.equal(db.keys.size, 1);
  assert.equal(db.uploadQuota.length, 0, 'admin imports do not consume the quota');
  assert.equal(db.mailLog.length, 0, 'admin imports do not send mail');
});

test('an unconfigured Turnstile refuses rather than silently allowing', async () => {
  const { env, db } = fakeEnv(); // no TURNSTILE_SECRET
  const res = await submit(env, { token: 'anything' });
  assert.equal(res.status, 503);
  assert.match(await res.text(), /not open/i);
  assert.equal(db.keys.size, 0);
});

test('a miss on Siteverify fails closed', async () => {
  const { env, db } = envWithTurnstile();
  const failing = async () => {
    throw new Error('network down');
  };
  await withTurnstile(failing, async () => {
    const res = await submit(env);
    assert.equal(res.status, 400);
  });
  assert.equal(db.keys.size, 0, 'a transport error must never be read as a pass');
});

test('garbage submissions do not consume the quota', async () => {
  const { env, db } = envWithTurnstile();
  await withTurnstile(siteverify(true), async () => {
    for (let i = 0; i < 3; i++) {
      await submit(env, { ip: '192.0.2.77', keytext: 'not a key' });
    }
    const ok = await submit(env, { ip: '192.0.2.77', keytext: ED });
    assert.equal(ok.status, 200, 'only accepted material counts');
  });
  assert.equal(db.uploadQuota.length, 1);
});
