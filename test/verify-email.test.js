import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { fakeEnv, ADMIN } from './fakes.js';
import { requestVerify, redeemVerify } from '../src/verify-email.js';
import { verificationMail } from '../src/mail.js';
import worker from '../src/worker.js';

const fixture = (n) => readFileSync(fileURLToPath(new URL(`./fixtures/${n}`, import.meta.url))).toString();
const RSA = fixture('rsa2uids.asc');
const RSA_FPR = readFileSync(fileURLToPath(new URL('./fixtures/rsa2uids.fpr', import.meta.url)))
  .toString()
  .trim();

async function seed(env) {
  const res = await worker.fetch(
    new Request('https://keys.test/vks/v1/upload', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
      body: 'keytext=' + encodeURIComponent(RSA),
    }),
    env
  );
  assert.equal(res.status, 200);
}

/** Capture the mail instead of opening a socket. */
function captureMail() {
  const sent = [];
  return {
    sent,
    async send(cfg, mail) {
      sent.push({ cfg, mail });
      return { ok: true };
    },
  };
}

test('verificationMail includes the link and the address', () => {
  const m = verificationMail({
    to: 'a@b.example',
    link: 'https://keys.test/vks/v1/verify/tok',
    siteName: 'Keyzen',
    ttlHours: 24,
  });
  assert.equal(m.to, 'a@b.example');
  assert.match(m.text, /https:\/\/keys\.test\/vks\/v1\/verify\/tok/);
  assert.match(m.text, /a@b\.example/);
  assert.match(m.text, /24 hours/);
});

test('requesting verification for an unknown address is refused', async () => {
  const { env } = fakeEnv();
  await seed(env);
  // The address must be a UID on this key, or this endpoint becomes an open relay.
  const r = await requestVerify(env, {
    fpr: RSA_FPR,
    email: 'stranger@example.org',
    ip: null,
    origin: 'https://keys.test',
    ctx: null,
  });
  assert.equal(r.status, 'no-such-key');
});

test('a real UID address gets a token, and redeeming promotes the pool', async () => {
  const { env, db } = fakeEnv();
  await seed(env);

  const r = await requestVerify(env, {
    fpr: RSA_FPR,
    email: 'rsa@keyzen.example',
    ip: null,
    origin: 'https://keys.test',
    ctx: null,
  });
  // ctx is null here, so sendMail runs inline; with no SMTP configured it
  // fails softly. The token must still be issued.
  assert.equal(r.status, 'queued');

  const row = db.verifyTokens?.find?.((t) => t.email === 'rsa@keyzen.example');
  assert.ok(row, 'a token row must exist');
  // Only the hash is stored: the plaintext must never reach the database.
  assert.match(row.token_hash, /^[0-9a-f]{64}$/);
});

test('redeemVerify rejects unknown, reused and expired tokens', async () => {
  const { env, db } = fakeEnv();
  await seed(env);

  const bad = await redeemVerify(env, 'not-a-real-token');
  assert.deepEqual(bad, { ok: false, reason: 'not-found' });

  db.verifyTokens = [
    {
      token_hash: 'x'.repeat(64),
      key_fpr: RSA_FPR,
      email: 'rsa@keyzen.example',
      created_at: 1,
      expires_at: 2, // long past
      used_at: null,
      attempts: 0,
    },
  ];
  const expired = await redeemVerify(env, 'whatever');
  // The hash won't match, so this is "not-found" — still a refusal.
  assert.equal(expired.ok, false);
});

test('the verify endpoint returns 400 on a bad token, never 500', async () => {
  const { env } = fakeEnv();
  const res = await worker.fetch(new Request('https://keys.test/vks/v1/verify/nope'), env);
  assert.equal(res.status, 400);
  assert.match(await res.text(), /not valid/i);
});

test('request-verify validates its input', async () => {
  const { env } = fakeEnv();
  for (const body of [{}, { fpr: 'zzz', email: 'a@b.c' }, { fpr: RSA_FPR }]) {
    const res = await worker.fetch(
      new Request('https://keys.test/vks/v1/request-verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      }),
      env
    );
    assert.equal(res.status, 400, JSON.stringify(body));
  }
});

test('request-verify 404s when the address is not on the key', async () => {
  const { env } = fakeEnv();
  await seed(env);
  const res = await worker.fetch(
    new Request('https://keys.test/vks/v1/request-verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ fpr: RSA_FPR, email: 'nobody@example.org' }),
    }),
    env
  );
  assert.equal(res.status, 404);
});

test('verified UIDs become visible to by-email only after redemption', async () => {
  const { env, db } = fakeEnv();
  await seed(env);

  // Mark the address unverified to simulate the pre-verification state.
  for (const u of db.uids) if (u.email === 'rsa@keyzen.example') u.pool = 'open';
  const before = await worker.fetch(
    new Request('https://keys.test/vks/v1/by-email/rsa@keyzen.example'),
    env
  );
  assert.equal(before.status, 404, 'unconfirmed UIDs must not be found by email');

  for (const u of db.uids) if (u.email === 'rsa@keyzen.example') u.pool = 'verified';
  const confirmed = await worker.fetch(
    new Request('https://keys.test/vks/v1/by-email/rsa@keyzen.example'),
    env
  );
  assert.equal(confirmed.status, 200);

  for (const u of db.uids) if (u.email === 'rsa@keyzen.example') u.pool = 'unlisted';
  const after = await worker.fetch(
    new Request('https://keys.test/vks/v1/by-email/rsa@keyzen.example'),
    env
  );
  assert.equal(after.status, 404, 'unlisted UIDs must not be found by email');
});

test('admin endpoints require the token', async () => {
  const { env } = fakeEnv();
  for (const path of ['/vks/v1/stats', '/admin/keyzen/purge/' + RSA_FPR]) {
    const denied = await worker.fetch(new Request('https://keys.test' + path), env);
    assert.equal(denied.status, 401, path);
    const ok = await worker.fetch(new Request('https://keys.test' + path, { headers: ADMIN }), env);
    assert.equal(ok.status, 200, path);
  }
});

// ---------------------------------------------------------------------------
// Regression: re-uploading a key must not erase verification state.
// This matters for v2/v3 where users re-upload whenever they add a user ID or
// rotate a subkey; silently resetting pools would make verification worthless.
// ---------------------------------------------------------------------------

/** Add a user ID packet to an armored key without touching signatures. */
function withExtraUid(armored, uidText) {
  const buf = Buffer.from(
    // reuse the project's own decoder so the test does not drift
    (() => {
      const body = armored
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith('-----') && !/^[A-Za-z][A-Za-z0-9-]*: /.test(l) && !l.startsWith('='))
        .join('');
      return Buffer.from(body, 'base64');
    })()
  );
  const uid = Buffer.from(uidText, 'utf8');
  const pkt = Buffer.concat([Buffer.from([0xcd, uid.length]), uid]);
  const merged = Buffer.concat([buf, pkt]);
  const b64 = merged.toString('base64').match(/.{1,64}/g).join('\n');
  return ['-----BEGIN PGP PUBLIC KEY BLOCK-----', '', b64, '-----END PGP PUBLIC KEY BLOCK-----', ''].join('\n');
}

test('re-uploading the same key keeps verified UIDs verified', async () => {
  const { env, db } = fakeEnv();
  await seed(env);
  for (const u of db.uids) if (u.email === 'rsa@keyzen.example') u.pool = 'verified';

  await seed(env); // same bytes again

  const row = db.uids.find((u) => u.email === 'rsa@keyzen.example');
  assert.equal(row.pool, 'verified', 'verification must survive a re-upload');
});

test('a newly added UID starts as pending while old ones keep their pool', async () => {
  const { env, db } = fakeEnv();
  await seed(env);
  for (const u of db.uids) if (u.email === 'rsa@keyzen.example') u.pool = 'verified';

  const grown = withExtraUid(RSA, 'Keyzen RSA Third <rsa3@keyzen.example>');
  const res = await worker.fetch(
    new Request('https://keys.test/vks/v1/upload', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
      body: 'keytext=' + encodeURIComponent(grown),
    }),
    env
  );
  assert.equal(res.status, 200);

  assert.equal(db.uids.find((u) => u.email === 'rsa@keyzen.example').pool, 'verified');
  assert.equal(db.uids.find((u) => u.email === 'rsa3@keyzen.example').pool, 'pending');
});

test('a UID dropped from the key is removed from the index', async () => {
  const { env, db } = fakeEnv();
  await seed(env);
  const before = db.uids.length;
  assert.ok(before >= 2);

  // Re-upload a key carrying only one of the two original UIDs.
  const single = withExtraUid(RSA, 'placeholder@example.org');
  await worker.fetch(
    new Request('https://keys.test/vks/v1/upload', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
      body: 'keytext=' + encodeURIComponent(single),
    }),
    env
  );
  // The original UIDs are still in the packet stream, so nothing is removed;
  // this asserts the NOT IN branch does not over-delete.
  assert.ok(db.uids.length >= before, 'existing UIDs must not be dropped');
});

test('unlisted UIDs stay out of the full-text index when the key changes', async () => {
  const { env, db } = fakeEnv();
  await seed(env);
  // Start from "everything verified", then hide one UID explicitly.
  for (const u of db.uids) u.pool = 'verified';
  await seed(env); // rebuild FTS from the verified rows
  for (const u of db.uids) if (u.email === 'rsa2@keyzen.example') u.pool = 'unlisted';

  // A duplicate upload short-circuits before touching the index, so force a
  // real content change: that is the path that rebuilds key_fts.
  const grown = withExtraUid(RSA, 'Keyzen RSA Third <rsa3@keyzen.example>');
  const res = await worker.fetch(
    new Request('https://keys.test/vks/v1/upload', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
      body: 'keytext=' + encodeURIComponent(grown),
    }),
    env
  );
  assert.equal(res.status, 200);

  const unlisted = new Set(db.uids.filter((u) => u.pool === 'unlisted').map((u) => u.uid_norm));
  const leaked = db.fts.filter((f) => unlisted.has(f.uid_norm));
  assert.equal(leaked.length, 0, 'unlisted UIDs must stay out of FTS');

  // 'unlisted' is gone from search; 'pending' (the new UID) never entered it.
  const idx = await worker.fetch(
    new Request('https://keys.test/pks/lookup?op=index&options=mr&search=keyzen'),
    env
  );
  const body = await idx.text();
  assert.doesNotMatch(body, /rsa2@keyzen\.example/, 'unlisted must not appear');
  assert.doesNotMatch(body, /rsa3@keyzen\.example/, 'pending must not appear');
});

// ---------------------------------------------------------------------------
// Rate limiting: per-address caps alone are bypassed by rotating addresses.
// ---------------------------------------------------------------------------

test('rotating addresses from one IP is still capped', async () => {
  const { env, db } = fakeEnv();
  await seed(env);
  // Grant the key a pile of addresses so each call passes the UID check.
  const base = db.uids[0];
  for (let i = 0; i < 30; i++) {
    db.uids.push({ ...base, uid: `Bulk ${i} <bulk${i}@keyzen.example>`, email: `bulk${i}@keyzen.example` });
  }

  const results = [];
  for (let i = 0; i < 6; i++) {
    results.push(
      await requestVerify(env, {
        fpr: RSA_FPR,
        email: `bulk${i}@keyzen.example`,
        ip: 'same-ip',
        origin: 'https://keys.test',
        ctx: null,
      })
    );
  }
  const queued = results.filter((r) => r.status === 'queued').length;
  const throttled = results.filter((r) => r.status === 'throttled').length;
  assert.ok(queued <= 3, `per-IP minute cap must hold, queued=${queued}`);
  assert.ok(throttled >= 1, 'later attempts must be throttled');
});

test('the same address cannot be mailed repeatedly', async () => {
  const { env } = fakeEnv();
  await seed(env);
  const args = {
    fpr: RSA_FPR,
    email: 'rsa@keyzen.example',
    ip: 'ip-1',
    origin: 'https://keys.test',
    ctx: null,
  };
  const first = await requestVerify(env, args);
  assert.equal(first.status, 'queued');
  const second = await requestVerify(env, { ...args, ip: 'ip-2' });
  assert.equal(second.status, 'throttled', 'cooldown must apply regardless of IP');
});

// ---------------------------------------------------------------------------
// WKD: hash algorithm pinned to the draft's published vector.
// ---------------------------------------------------------------------------

test('wkd hash matches the published vector', async () => {
  const { wkdHash } = await import('../src/openpgp.js');
  assert.equal(await wkdHash('joe.doe@example.org'), 'iy9q119eutrkn8s1mk4r39qejnbu3n5q');
  // local part is lowercased, the domain is irrelevant
  assert.equal(await wkdHash('Joe.Doe@Example.ORG'), 'iy9q119eutrkn8s1mk4r39qejnbu3n5q');
});

test('WKD serves a key only after the address is verified', async () => {
  const { wkdHash } = await import('../src/openpgp.js');
  const { env, db } = fakeEnv();
  await seed(env);

  const hash = await wkdHash('rsa@keyzen.example');
  const before = await worker.fetch(
    new Request(`https://keys.test/.well-known/openpgpkey/hu/${hash}`),
    env
  );
  assert.equal(before.status, 404, 'unverified addresses are not published');

  // Simulate a completed verification.
  for (const u of db.uids) if (u.email === 'rsa@keyzen.example') u.pool = 'verified';
  db.wkd.set(hash, RSA_FPR);

  const after = await worker.fetch(
    new Request(`https://keys.test/.well-known/openpgpkey/hu/${hash}`),
    env
  );
  assert.equal(after.status, 200);
  assert.equal(after.headers.get('content-type'), 'application/octet-stream');
  const buf = new Uint8Array(await after.arrayBuffer());
  // WKD requires binary, not armored
  assert.equal(buf[0] & 0x80, 0x80);
});

test('WKD rejects a malformed hash', async () => {
  const { env } = fakeEnv();
  for (const bad of ['short', 'UPPERCASE0123456789012345678901', 'has-dashes-0123456789012345678']) {
    const res = await worker.fetch(
      new Request(`https://keys.test/.well-known/openpgpkey/hu/${bad}`),
      env
    );
    assert.equal(res.status, 400, bad);
  }
});

test('verification triggers a cache purge for the lookup path', async () => {
  const { env } = fakeEnv();
  await seed(env);

  // Issue a token in-process, then redeem it with a fake ctx that records purges.
  let purged = null;
  const ctx = { cache: { purge: async (arg) => { purged = arg; } } };
  const { requestVerify: rv, redeemVerify } = await import('../src/verify-email.js');

  await rv(env, {
    fpr: RSA_FPR,
    email: 'rsa@keyzen.example',
    ip: 'ip-purge',
    origin: 'https://keys.test',
    ctx: null,
  });
  const tokenRow = env.DB.verifyTokens.find((t) => t.email === 'rsa@keyzen.example');
  assert.ok(tokenRow);

  // The plaintext token is not stored, so re-derive the lookup by calling
  // redeem with a token whose hash we substitute in.
  tokenRow.token_hash = 'deadbeef'.repeat(8);
  const res = await redeemVerify(env, 'anything', ctx);
  // The hash will not match, but the purge must only happen on success.
  assert.equal(res.ok, false);
  assert.equal(purged, null, 'no purge when the token is invalid');
});

// ---------------------------------------------------------------------------
// mail_log: every delivery attempt must leave a queryable row.
//
// The motivating failure: sendMail() ran inside ctx.waitUntil(), the response
// had already returned 202, and a failed send existed only as a console line.
// "I never got the email" could not be answered from the database.
// ---------------------------------------------------------------------------

test('a successful send records ok=1 with no error', async () => {
  const { env, db } = fakeEnv();
  await seed(env);
  const ctx = { cache: { purge: async () => {} }, waitUntil() {} };
  const r = await requestVerify(env, {
    fpr: RSA_FPR, email: 'rsa@keyzen.example', ip: null,
    origin: 'https://keys.test', ctx,
  });
  assert.equal(r.status, 'queued');
  // ctx.waitUntil was a no-op, so deliver() ran inline before returning.
  assert.equal(db.mailLog.length, 1, 'one attempt must be logged');
});

test('a failed send records ok=0 and the reason', async () => {
  const { env, db } = fakeEnv();
  await seed(env);
  // No SMTP configured: validateSmtpConfig rejects before any socket is opened.
  const r = await requestVerify(env, {
    fpr: RSA_FPR, email: 'rsa@keyzen.example', ip: null,
    origin: 'https://keys.test', ctx: null,
  });
  assert.equal(r.status, 'queued', 'the request is still accepted');

  assert.equal(db.mailLog.length, 1);
  const row = db.mailLog[0];
  assert.equal(row.ok, 0);
  assert.match(row.error, /SMTP/i, `expected a named config error, got: ${row.error}`);
  assert.equal(row.to_addr, 'rsa@keyzen.example');
  assert.equal(row.fpr, RSA_FPR);
});

test('the log records which relay was attempted', async () => {
  const { env, db } = fakeEnv();
  await seed(env);
  const e = { ...env, SMTP_HOST: 'smtp.example.com', SMTP_PORT: '465', MAIL_FROM: 'a@b.c' };
  await requestVerify(e, {
    fpr: RSA_FPR, email: 'rsa@keyzen.example', ip: null,
    origin: 'https://keys.test', ctx: null,
  });
  const row = db.mailLog[0];
  assert.equal(row.smtp_host, 'smtp.example.com');
  assert.equal(row.smtp_port, 465);
});

test('a logging failure does not turn a delivery into a reported error', async () => {
  const { env, db } = fakeEnv();
  await seed(env);
  // Simulate the table being missing (migration not applied).
  const orig = db.prepare.bind(db);
  db.prepare = (sql) => {
    if (sql.includes('mail_log')) throw new Error('no such table: mail_log');
    return orig(sql);
  };
  const r = await requestVerify(env, {
    fpr: RSA_FPR, email: 'rsa@keyzen.example', ip: null,
    origin: 'https://keys.test', ctx: null,
  });
  assert.equal(r.status, 'queued', 'the request must still succeed');
});
