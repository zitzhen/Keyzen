// @license AGPL-3.0-only
// The full v1 user journey, end to end:
//
//   admin import -> request verification -> real SMTP delivery -> owner clicks
//   the link -> the key becomes searchable
//
// Every hop is real: the Worker runs in-process, src/mail.js speaks SMTP over a
// TCP socket to a protocol-correct test server, and the captured message is
// parsed to extract the link. This is the test that proves the product works.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { startSmtpServer } from './smtp-server.js';
import { makeSocketImpl } from './socket-bridge.js';
import { setSocketImpl } from '../src/mail.js';
import { fakeEnv, ADMIN } from './fakes.js';
import worker from '../src/worker.js';

const fixture = (n) => readFileSync(fileURLToPath(new URL(`./fixtures/${n}`, import.meta.url))).toString();
const RSA = fixture('rsa2uids.asc');
const RSA_FPR = fixture('rsa2uids.fpr').trim();
const ADDRESS = 'rsa@keyzen.example';

import { smtpTlsMaterial } from './make-cert.js';

// Generated on demand: a committed private key would trip secret scanners.
const tlsOpts = smtpTlsMaterial();

// Install the TCP bridge once for this whole file. Installing it per test and
// tearing it down in a finally block is racy: node --test may interleave the
// teardown of one test with the pending ctx.waitUntil() of another.
setSocketImpl(makeSocketImpl());

/** Bring up the SMTP relay; mail.js is already pointed at the bridge. */
async function withSmtp(fn) {
  const smtp = await startSmtpServer({ user: 'keyzen', pass: 'secret', tls: tlsOpts });
  try {
    return await fn(smtp);
  } finally {
    await smtp.close();
  }
}

function smtpEnv(env, port) {
  return {
    ...env,
    SMTP_HOST: '127.0.0.1',
    SMTP_PORT: String(port),
    SMTP_USER: 'keyzen',
    SMTP_PASS: 'secret',
    MAIL_FROM: 'noreply@keyzen.zitzhen.cn',
  };
}

/** Collect work handed to ctx.waitUntil so it can be awaited deterministically. */
function makeCtx() {
  const pending = [];
  return {
    pending,
    cache: { purge: async () => {} },
    waitUntil(p) { pending.push(p); },
    async settle() { await Promise.all(pending); },
  };
}

function findLink(body) {
  const m = body.match(/https?:\/\/\S+\/vks\/v1\/verify\/[A-Za-z0-9_-]+/);
  return m ? m[0] : null;
}

test('full v1 journey: import -> verify by mail -> searchable', async () => {
  await withSmtp(async (smtp) => {
    const { env, db } = fakeEnv();
    const e = smtpEnv(env, smtp.port);
    const ctx = makeCtx();

    // --- 1. admin import -------------------------------------------------
    const up = await worker.fetch(
      new Request('https://keyzen.zitzhen.cn/vks/v1/upload', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
        body: 'keytext=' + encodeURIComponent(RSA),
      }),
      e,
      ctx
    );
    assert.equal(up.status, 200);
    assert.ok(db.uids.every((u) => u.pool === 'pending'), 'import must not publish');

    // Not searchable yet, but already retrievable by fingerprint.
    const beforeSearch = await worker.fetch(
      new Request('https://keyzen.zitzhen.cn/pks/lookup?op=index&options=mr&search=keyzen'),
      e, ctx
    );
    assert.equal((await beforeSearch.text()).trim(), 'info:1:0');

    const beforeGet = await worker.fetch(
      new Request(`https://keyzen.zitzhen.cn/pks/lookup?op=get&search=0x${RSA_FPR}`),
      e, ctx
    );
    assert.equal(beforeGet.status, 200, 'fingerprint lookup works while pending');

    // --- 2. request verification ----------------------------------------
    const req = await worker.fetch(
      new Request('https://keyzen.zitzhen.cn/vks/v1/request-verify', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'cf-connecting-ip': '203.0.113.7',
        },
        body: JSON.stringify({ fpr: RSA_FPR, email: ADDRESS }),
      }),
      e, ctx
    );
    assert.equal(req.status, 202);

    // --- 3. the mail actually goes out ----------------------------------
    await ctx.settle();
    assert.equal(smtp.messages.length, 1, 'one verification mail must be delivered');

    const mail = smtp.messages[0];
    assert.deepEqual(mail.to, [ADDRESS]);
    assert.equal(mail.secure, true, 'the relay requires STARTTLS');
    assert.match(mail.raw, /Subject: .*keyzen/i);

    const link = findLink(mail.body);
    assert.ok(link, `the mail body must carry a verification link, got:\n${mail.body}`);

    // --- 4. the user clicks it ------------------------------------------
    const redeem = await worker.fetch(new Request(link.replace(/^https?:\/\/[^/]+/, 'https://keyzen.zitzhen.cn')), e, ctx);
    assert.equal(redeem.status, 200);
    assert.match(await redeem.text(), new RegExp(ADDRESS.replace(/[.]/g, '\\.')));

    assert.equal(db.uids.find((u) => u.email === ADDRESS).pool, 'verified');

    // --- 5. now it is discoverable --------------------------------------
    const afterSearch = await worker.fetch(
      new Request('https://keyzen.zitzhen.cn/pks/lookup?op=index&options=mr&search=keyzen'),
      e, ctx
    );
    const body = await afterSearch.text();
    assert.match(body, /^info:1:1$/m);
    assert.match(body, new RegExp(RSA_FPR));

    const byEmail = await worker.fetch(
      new Request(`https://keyzen.zitzhen.cn/vks/v1/by-email/${encodeURIComponent(ADDRESS)}`),
      e, ctx
    );
    assert.equal(byEmail.status, 200);

    // --- 6. and WKD resolves -------------------------------------------
    const { wkdHash } = await import('../src/openpgp.js');
    const hash = await wkdHash(ADDRESS);
    const wkd = await worker.fetch(
      new Request(`https://keyzen.zitzhen.cn/.well-known/openpgpkey/hu/${hash}`),
      e, ctx
    );
    assert.equal(wkd.status, 200, 'WKD must serve the verified address');
    const wkdBytes = new Uint8Array(await wkd.arrayBuffer());
    assert.equal(wkdBytes[0] & 0x80, 0x80, 'WKD returns binary, not armor');

    // --- 7. the token is single-use -------------------------------------
    const again = await worker.fetch(new Request(link.replace(/^https?:\/\/[^/]+/, 'https://keyzen.zitzhen.cn')), e, ctx);
    assert.equal(again.status, 400);
    assert.match(await again.text(), /already been used/i);
  });
});

test('a failed SMTP handshake does not lose the import', async () => {
  // The key is stored before mail is attempted, so a relay outage must not
  // force the operator to redo the import.
  const { env, db } = fakeEnv();
  const e = smtpEnv(env, 1); // nothing listens on port 1
  const ctx = makeCtx();

  await worker.fetch(
    new Request('https://keyzen.zitzhen.cn/vks/v1/upload', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
      body: 'keytext=' + encodeURIComponent(RSA),
    }),
    e, ctx
  );
  assert.equal(db.keys.size, 1);

  const req = await worker.fetch(
    new Request('https://keyzen.zitzhen.cn/vks/v1/request-verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ fpr: RSA_FPR, email: ADDRESS }),
    }),
    e, ctx
  );
  assert.equal(req.status, 202, 'the request is accepted even if mail fails later');
  await ctx.settle(); // the send failure is swallowed, not thrown

  assert.equal(db.verifyTokens.length, 1, 'the token row survives');
});
