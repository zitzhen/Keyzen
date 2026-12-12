// @license AGPL-3.0-only
// End-to-end test against a real `gpg --keyserver hkp://` client.
//
// This is the test that matters: it proves the wire format is one dirmngr
// actually accepts. If it fails, no amount of unit coverage helps.
//
// The Worker is served over plain HTTP by Node's http module because the
// HKP layer is what we are validating; TLS termination is Cloudflare's job.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { existsSync } from 'node:fs';

import { fakeEnv, ADMIN, publish } from './fakes.js';
import worker from '../src/worker.js';

const run = promisify(execFile);
const fixture = (n) => readFile(fileURLToPath(new URL(`./fixtures/${n}`, import.meta.url)));
const hasGpg = existsSync('/usr/bin/gpg') || existsSync('/usr/local/bin/gpg');

/** Bridge a Node request into the Worker's fetch handler. */
function toWebRequest(req) {
  const chunks = [];
  return new Promise((resolve, reject) => {
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = chunks.length ? Buffer.concat(chunks) : undefined;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) v.forEach((x) => headers.append(k, x));
        else if (v !== undefined) headers.set(k, v);
      }
      resolve(
        new Request(`https://keys.test${req.url}`, {
          method: req.method,
          headers,
          body: body && body.length ? body : undefined,
        })
      );
    });
    req.on('error', reject);
  });
}

async function withServer(fn) {
  const { env, db, bucket } = fakeEnv();
  const server = createServer(async (req, res) => {
    try {
      const request = await toWebRequest(req);
      const response = await worker.fetch(request, env);
      const buf = Buffer.from(await response.arrayBuffer());
      const out = {};
      response.headers.forEach((v, k) => (out[k] = v));
      // Emulate what a real HTTP server does: a known-length body is sent as
      // Content-Length, never chunked. This is the property dirmngr requires.
      out['content-length'] = String(buf.length);
      delete out['transfer-encoding'];
      res.writeHead(response.status, out);
      res.end(buf);
    } catch (e) {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end(String(e && e.stack));
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  try {
    return await fn({ port, env, db, bucket });
  } finally {
    await new Promise((r) => server.close(r));
  }
}

async function gpgHome() {
  const dir = await mkdtemp(join(tmpdir(), 'keyzen-gpg-'));
  await run('chmod', ['700', dir]);
  return dir;
}

test('gpg --recv-keys imports a key from the Worker', { skip: !hasGpg }, async () => {
  await withServer(async ({ port, env }) => {
    const ed = (await fixture('ed25519.asc')).toString();
    // seed via the same code path dirmngr's --send-keys would use
    const body = 'keytext=' + encodeURIComponent(ed);
    const seed = await worker.fetch(
      new Request('https://keys.test/pks/add', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
        body,
      }),
      env
    );
    assert.equal(seed.status, 200);

    const fpr = (await fixture('ed25519.fpr')).toString().trim();
    const home = await gpgHome();
    try {
      const { stdout, stderr } = await run(
        'gpg',
        [
          '--homedir', home,
          '--batch', '--no-tty',
          '--keyserver', `hkp://127.0.0.1:${port}`,
          '--recv-keys', fpr,
        ],
        { timeout: 30000 }
      ).catch((e) => ({ stdout: e.stdout || '', stderr: e.stderr || String(e) }));
      const combined = String(stdout) + String(stderr);
      assert.ok(
        !/无可用密钥服务器|no keyserver available|failed/i.test(combined),
        `gpg reported a transport failure:\n${combined}`
      );
      const listed = await run('gpg', ['--homedir', home, '--with-colons', '--list-keys']);
      assert.match(listed.stdout, new RegExp(fpr), 'key must be in the local keyring');
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });
});

test('gpg --send-keys is refused while uploads are closed', { skip: !hasGpg }, async () => {
  // v1 does not accept public submissions. gpg cannot attach an Authorization
  // header, so --send-keys must fail cleanly rather than silently do nothing.
  await withServer(async ({ port, db }) => {
    const home = await gpgHome();
    try {
      await run('gpg', [
        '--homedir', home, '--batch', '--no-tty', '--passphrase', '',
        '--quick-gen-key', 'E2E Test <e2e@keyzen.example>', 'ed25519', 'sign', 'never',
      ]);
      const colon = await run('gpg', ['--homedir', home, '--with-colons', '--list-keys']);
      const fpr = colon.stdout.split('\n').find((l) => l.startsWith('fpr:')).split(':')[9];
      assert.ok(fpr);

      const { stderr } = await run(
        'gpg',
        [
          '--homedir', home, '--batch', '--no-tty',
          '--keyserver', `hkp://127.0.0.1:${port}`,
          '--send-keys', fpr,
        ],
        { timeout: 30000 }
      ).catch((e) => ({ stderr: e.stderr || String(e) }));
      // dirmngr turns a 401 into a generic "no data" failure.
      assert.ok(
        /失败|failed|无数据/i.test(String(stderr)),
        `expected the upload to be refused, got:\n${stderr}`
      );
      assert.equal(db.keys.size, 0, 'nothing must be stored');
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });
});

test('an admin-authenticated upload does land in the store', async () => {
  // The counterpart to the test above: the same POST succeeds with the token.
  await withServer(async ({ port, env, db }) => {
    const ed = (await fixture('ed25519.asc')).toString();
    const res = await fetch(`http://127.0.0.1:${port}/vks/v1/upload`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
      body: 'keytext=' + encodeURIComponent(ed),
    });
    assert.equal(res.status, 200);
    assert.equal(db.keys.size, 1);
  });
});

test('an unauthenticated upload is refused, not silently stored', async () => {
  // Since v2 the endpoint is open to the public, so a missing bearer token no
  // longer means 401: it means the caller must pass Turnstile. With no
  // TURNSTILE_SECRET configured the server refuses outright rather than falling
  // back to accepting anonymous uploads.
  await withServer(async ({ port, db }) => {
    const ed = (await fixture('ed25519.asc')).toString();
    for (const url of ['/pks/add', '/vks/v1/upload']) {
      const res = await fetch(`http://127.0.0.1:${port}${url}`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'keytext=' + encodeURIComponent(ed),
      });
      assert.equal(res.status, 503, url);
      assert.match(await res.text(), /not open/i);
    }
    assert.equal(db.keys.size, 0, 'nothing may be stored');
  });
});

test('gpg --search-keys parses the mr index', { skip: !hasGpg }, async () => {
  await withServer(async ({ port, env, db }) => {
    const rsa = (await fixture('rsa2uids.asc')).toString();
    await worker.fetch(
      new Request('https://keys.test/pks/add', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
        body: 'keytext=' + encodeURIComponent(rsa),
      }),
      env
    );
    // v1 publishes nothing until the address owner proves control of it.
    // This mirrors the real flow: import, then verify, then search.
    publish(db);

    const home = await gpgHome();
    try {
      // --search-keys is interactive; --batch makes it list and stop.
      const { stdout, stderr } = await run(
        'gpg',
        [
          '--homedir', home, '--batch', '--no-tty',
          '--keyserver', `hkp://127.0.0.1:${port}`,
          '--search-keys', 'keyzen',
        ],
        { timeout: 30000 }
      ).catch((e) => ({ stdout: e.stdout || '', stderr: e.stderr || String(e) }));
      const out = String(stdout) + String(stderr);
      assert.ok(/Keyzen RSA/.test(out), `expected the UID in the listing, got:\n${out}`);
      assert.ok(
        !/不支持的编码|unsupported encoding/i.test(out),
        'the server must not answer an index with HTML'
      );
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });
});
