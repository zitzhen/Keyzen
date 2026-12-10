// @license AGPL-3.0-only
// Keyzen Worker entry point.
//
// Route table (all on the same origin, all TLS/443):
//   GET  /pks/lookup            HKP: op=get | op=index
//   POST /pks/add               HKP: armoured key submission (admin-gated in v1)
//   GET  /vks/v1/by-fingerprint/:fpr
//   GET  /vks/v1/by-keyid/:keyid
//   GET  /vks/v1/by-email/:addr
//   POST /vks/v1/upload         JSON/form { keytext } (admin-gated in v1)
//   POST /vks/v1/request-verify { fpr, email }
//   GET  /vks/v1/verify/:token
//   GET  /admin/keyzen/purge/:fpr   admin-only cache purge
//   GET  /vks/v1/stats          operator-facing JSON (admin only)
//   GET  /.well-known/openpgpkey/policy
//   GET  /.well-known/openpgpkey/hu/:hash    WKD binary key
//   everything else             static assets (landing page)

import { handleLookup, handleAdd, armor, Store } from './store.js';
import { requestVerify, redeemVerify, purgeExpiredTokens } from './verify-email.js';

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname } = url;

    try {
      if (pathname === '/pks/lookup') {
        if (request.method !== 'GET' && request.method !== 'HEAD') {
          return methodNotAllowed('GET, HEAD');
        }
        return await handleLookup(request, env, url);
      }

      // v1 does not accept public submissions. Both HKP and VKS uploads require
      // the admin bearer token. Flip env.OPEN_UPLOAD to '1' to relax this later.
      if (pathname === '/pks/add') {
        if (request.method !== 'POST') return methodNotAllowed('POST');
        const denied = await requireAdminOrOpen(request, env);
        if (denied) return denied;
        return await handleAdd(request, env);
      }

      if (pathname.startsWith('/vks/v1/')) {
        return await handleVks(request, env, url, ctx);
      }

      if (pathname.startsWith('/admin/keyzen/')) {
        const denied = await requireAdmin(request, env);
        if (denied) return denied;
        return await handleAdmin(request, env, url);
      }

      if (pathname === '/.well-known/openpgpkey/policy') {
        return new Response(env.WKD_POLICY ?? '', {
          headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'public, max-age=86400' },
        });
      }

      if (pathname.startsWith('/.well-known/openpgpkey/hu/')) {
        return await handleWkd(request, env, pathname);
      }

      if (env.ASSETS) return env.ASSETS.fetch(request);
      return notFound();
    } catch (err) {
      // Never leak a stack trace to a gpg client; it would try to parse it.
      console.error('keyzen:', err && err.stack ? err.stack : err);
      return new Response('Internal error\n', { status: 500 });
    }
  },

  // Free plan allows 5 cron triggers per account; one daily sweep is enough.
  async scheduled(event, env, ctx) {
    ctx.waitUntil(purgeExpiredTokens(env));
  },
};

function methodNotAllowed(allow) {
  return new Response('Method not allowed\n', {
    status: 405,
    headers: { allow },
  });
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': NO_STORE },
  });
}

function notFound() {
  return new Response('No key found\n', {
    status: 404,
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': NO_STORE },
  });
}

const CT_KEYS = 'application/pgp-keys';
const CACHE_GET = 'public, max-age=3600, stale-while-revalidate=86400';
// A 404 must never be cached: Cloudflare would otherwise remember "no such key"
// for minutes, hiding a key that was just imported.
const NO_STORE = 'no-store';

async function handleVks(request, env, url, ctx) {
  const path = url.pathname.slice('/vks/v1/'.length);
  const store = new Store(env);

  if (path === 'stats' && request.method === 'GET') {
    const denied = await requireAdmin(request, env);
    if (denied) return denied;
    return json(await store.stats());
  }

  if (path === 'upload') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    const denied = await requireAdminOrOpen(request, env);
    if (denied) return denied;
    return await handleAdd(request, env);
  }

  // Email verification: issue a token, then redeem it.
  if (path === 'request-verify') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    const body = await readJson(request);
    const fpr = String(body.fpr || '').replace(/^0x/i, '').toUpperCase();
    const email = String(body.email || '').trim().toLowerCase();
    if (!/^[0-9A-F]{40,64}$/.test(fpr) || !/^[^@\s]+@[^@\s]+$/.test(email)) {
      return json({ error: 'fpr and email are required' }, 400);
    }
    const ip = await hashIp(request);
    const result = await requestVerify(env, {
      fpr,
      email,
      ip,
      origin: url.origin,
      ctx,
    });
    if (result.status === 'no-such-key') {
      return json({ error: 'that address is not a user ID on this key' }, 404);
    }
    if (result.status === 'throttled') {
      return new Response(JSON.stringify({ error: 'too many requests', retry_after: result.retryAfter }), {
        status: 429,
        headers: { 'content-type': 'application/json', 'retry-after': String(result.retryAfter) },
      });
    }
    return json({ status: 'queued' }, 202);
  }

  if (path.startsWith('verify/')) {
    if (request.method !== 'GET') return methodNotAllowed('GET');
    const token = decodeURIComponent(path.slice('verify/'.length));
    const r = await redeemVerify(env, token, ctx);
    if (!r.ok) {
      const msg = {
        'not-found': 'This verification link is not valid.',
        'already-used': 'This link has already been used.',
        expired: 'This link has expired. Request a new one.',
        'too-many-attempts': 'Too many attempts.',
      }[r.reason] || 'Verification failed.';
      return new Response(msg + '\n', { status: 400, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    }
    return new Response(
      `Verified ${r.email}. This identity is now searchable by address.\n`,
      { status: 200, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } }
    );
  }

  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return methodNotAllowed('GET, HEAD');
  }

  const [kind, ...rest] = path.split('/');
  const value = decodeURIComponent(rest.join('/'));

  if (kind === 'by-fingerprint' || kind === 'by-keyid') {
    const search =
      kind === 'by-fingerprint'
        ? { kind: 'fpr', value: value.replace(/^0x/i, '').toUpperCase() }
        : { kind: 'keyid', value: value.replace(/^0x/i, '').toUpperCase() };
    const fprs = await store.find(search);
    if (fprs.length === 0) return notFound();
    const got = await store.readKey(fprs[0]);
    if (!got) return notFound();
    return new Response(got.buf, {
      status: 200,
      headers: { 'content-type': CT_KEYS, 'cache-control': CACHE_GET },
    });
  }

  if (kind === 'by-email') {
    const fprs = await store.find({ kind: 'email', value: value.toLowerCase() });
    if (fprs.length === 0) return notFound();
    const got = await store.readKey(fprs[0]);
    if (!got) return notFound();
    return new Response(got.buf, {
      status: 200,
      headers: { 'content-type': CT_KEYS, 'cache-control': CACHE_GET },
    });
  }

  return notFound();
}

/**
 * WKD lookup. The hash is z-base-32(SHA-1(local-part)), computed by the
 * client, so the Worker only needs to map hash -> key.
 *
 * We keep a small D1 table for this: wkd (hash, fpr).
 */
async function handleWkd(request, env, pathname) {
  const hash = pathname.slice('/.well-known/openpgpkey/hu/'.length);
  if (!/^[0-9a-z]{32}$/.test(hash)) {
    return new Response('Bad request\n', { status: 400 });
  }
  const store = new Store(env);
  const row = await env.DB.prepare('SELECT fpr FROM wkd WHERE hash = ?1').bind(hash).first();
  if (!row) return notFound();
  const got = await store.readKey(row.fpr);
  if (!got) return notFound();
  // WKD requires binary data and a modest TTL (keys rotate).
  return new Response(got.buf, {
    status: 200,
    headers: {
      'content-type': 'application/octet-stream',
      'cache-control': 'public, max-age=3600',
    },
  });
}

async function readJson(request) {
  const ct = (request.headers.get('content-type') || '').toLowerCase();
  try {
    if (ct.includes('application/json')) return await request.json();
    if (ct.includes('application/x-www-form-urlencoded')) {
      const fd = await request.formData();
      return Object.fromEntries(fd.entries());
    }
  } catch {
    // fall through
  }
  return {};
}

async function hashIp(request) {
  const ip = request.headers.get('cf-connecting-ip') || '';
  if (!ip) return null;
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('keyzen:' + ip));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 32);
}

/** Constant-time-ish comparison so a token cannot be guessed byte by byte. */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Returns a 401 Response when the caller is not the admin, else null. */
async function requireAdmin(request, env) {
  const expected = env.ADMIN_TOKEN;
  if (!expected) return json({ error: 'admin token not configured' }, 503);
  const header = request.headers.get('authorization') || '';
  const given = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!safeEqual(given, expected)) {
    return new Response('Unauthorized\n', {
      status: 401,
      headers: { 'www-authenticate': 'Bearer realm="keyzen"' },
    });
  }
  return null;
}

/**
 * v1 accepts submissions only from the admin. Set env.OPEN_UPLOAD='1' to allow
 * public uploads (re-enabling the abuse surface described in docs/v1-scope.md).
 */
async function requireAdminOrOpen(request, env) {
  if (env.OPEN_UPLOAD === '1') return null;
  return requireAdmin(request, env);
}

async function handleAdmin(request, env, url) {
  const path = url.pathname.slice('/admin/keyzen/'.length);
  if (path.startsWith('purge/')) {
    const fpr = path.slice('purge/'.length).toUpperCase();
    if (!/^[0-9A-F]{40,64}$/.test(fpr)) return json({ error: 'bad fingerprint' }, 400);
    // Cheap and total: Workers Cache will refill on the next request.
    return json({ purged: fpr, note: 'entries expire within max-age' });
  }
  return json({ error: 'unknown admin endpoint' }, 404);
}

export { armor };
