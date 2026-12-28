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

test('gpg --send-keys cannot create a new key; the refusal is a readable 403', async () => {
  // v3 opens the native protocol for updates only. A key that is not
  // registered is refused with 403 (never 404, which HKP reserves for a
  // missing lookup), and the body names the web page because gpg itself only
  // prints "send failed".
  //
  // This is asserted over HTTP rather than through `gpg --send-keys` on purpose:
  // dirmngr spends ten seconds resolving the DNS name before it even opens the
  // socket when the target is a loopback address, so driving it here would test
  // the resolver's latency instead of the server's behaviour. The HTTP request
  // dirmngr would send is reproduced exactly.
  await withServer(async ({ port, db }) => {
    const ed = (await fixture('ed25519.asc')).toString();
    const res = await fetch(`http://127.0.0.1:${port}/pks/add`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        pragma: 'no-cache',
        'cache-control': 'no-cache',
      },
      body: 'keytext=' + encodeURIComponent(ed),
    });
    assert.equal(res.status, 403, 'a new key must be refused without creating it');
    const body = await res.text();
    assert.match(body, /web page first/i);
    assert.match(body, /\/submit\//);
    assert.equal(db.keys.size, 0, 'nothing must be stored');
  });
});

test('gpg --send-keys updates an existing key over the native protocol', async () => {
  await withServer(async ({ port, env, db }) => {
    const v1 = (await fixture('native-v1.asc')).toString();
    const v2 = (await fixture('native-v2.asc')).toString();
    const fpr = (await fixture('native.fpr')).toString().trim();

    // Registration happens once through the web/admin entry point.
    const seeded = await worker.fetch(
      new Request('https://keys.test/vks/v1/upload', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
        body: 'keytext=' + encodeURIComponent(v1),
      }),
      env
    );
    assert.equal(seeded.status, 200);

    // Then the exact POST dirmngr sends: keytext only, no token, no auth.
    const res = await fetch(`http://127.0.0.1:${port}/pks/add`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        pragma: 'no-cache',
        'cache-control': 'no-cache',
      },
      body: 'keytext=' + encodeURIComponent(v2),
    });
    assert.equal(res.status, 200, 'gpg requires 200 to report success');
    assert.deepEqual((await res.json()).counts, { updated: 1 });
    assert.equal(db.uids.length, 2);
    assert.equal(
      db.uids.find((u) => u.email === 'native2@keyzen.example').pool,
      'pending'
    );

    // And a real gpg fetches the merged key back.
    if (hasGpg) {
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
        assert.ok(
          !/no keyserver available|failed/i.test(String(stdout) + String(stderr)),
          `gpg reported a transport failure:\n${stdout}${stderr}`
        );
        const listed = await run('gpg', ['--homedir', home, '--with-colons', '--list-keys']);
        assert.match(listed.stdout, /native2@keyzen\.example/, 'updated UID must be in the keyring');
      } finally {
        await rm(home, { recursive: true, force: true });
      }
    }
  });
});

test('a real gpg --send-keys updates an existing fingerprint', { skip: !hasGpg }, async () => {
  await withServer(async ({ port, env, db }) => {
    const v1 = (await fixture('native-v1.asc')).toString();
    const fpr = (await fixture('native.fpr')).toString().trim();

    // Register first; then gpg can only merge updates into this fingerprint.
    const seeded = await worker.fetch(
      new Request('https://keys.test/vks/v1/upload', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...ADMIN },
        body: 'keytext=' + encodeURIComponent(v1),
      }),
      env
    );
    assert.equal(seeded.status, 200);

    const home = await gpgHome();
    try {
      const v2path = fileURLToPath(new URL('./fixtures/native-v2.asc', import.meta.url));
      await run('gpg', ['--homedir', home, '--batch', '--import', v2path]);
      const { stdout, stderr } = await run(
        'gpg',
        [
          '--homedir', home,
          '--batch', '--no-tty',
          '--keyserver', `hkp://127.0.0.1:${port}`,
          '--send-keys', fpr,
        ],
        { timeout: 30000 }
      ).catch((e) => ({ stdout: e.stdout || '', stderr: e.stderr || String(e) }));
      const combined = String(stdout) + String(stderr);
      assert.doesNotMatch(
        combined,
        /发送至公钥服务器失败|sending to keyserver failed|no data/i,
        `gpg --send-keys failed:\n${combined}`
      );
      assert.equal(db.uids.length, 2, 'the second UID must have been merged in');
      assert.equal(
        db.uids.find((u) => u.email === 'native2@keyzen.example').pool,
        'pending'
      );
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
  // The web endpoint requires Turnstile; with no TURNSTILE_SECRET configured
  // it refuses outright rather than falling back to anonymous uploads. The
  // native endpoint refuses creation for a different reason (v3 Option A),
  // and both leave the store empty.
  await withServer(async ({ port, db }) => {
    const ed = (await fixture('ed25519.asc')).toString();
    const post = (url) =>
      fetch(`http://127.0.0.1:${port}${url}`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'keytext=' + encodeURIComponent(ed),
      });

    const web = await post('/vks/v1/upload');
    assert.equal(web.status, 503);
    assert.match(await web.text(), /not open/i);

    const native = await post('/pks/add');
    assert.equal(native.status, 403);
    assert.match(await native.text(), /web page first/i);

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
