// @license AGPL-3.0-only
// Storage + protocol glue. The Worker entry point is ./worker.js.
//
// Invariants enforced here (each one is required by a real client, see
// docs/client-contract.md):
//   - op=get bodies are returned as Uint8Array, never a stream, so the runtime
//     emits Content-Length instead of chunked encoding (dirmngr cannot decode
//     chunked).
//   - op=get misses are 404, never 200 with an empty body.
//   - /pks/add success is 200, never 204/304, or gpg reports a failure.
//   - op=index emits `info:` first and a bare uppercase fingerprint on `pub:`.

import {
  dearmor,
  packets,
  parseKey,
  splitKeys,
  renderIndex,
  renderIndexFromRows,
  wkdHash,
  PacketError,
} from './openpgp.js';
import { verifyKey } from './verify.js';
import { mergeKeyUpdate } from './merge.js';
import { verifyTurnstile } from './turnstile.js';
import { requestVerify } from './verify-email.js';

const MAX_BODY = 1024 * 1024; // 1 MiB, whole request
const MAX_KEY = 512 * 1024; // 512 KiB, one transferable key
const MAX_KEYS_PER_UPLOAD = 16;
const MAX_PACKETS = 4096;
const MAX_UIDS = 64;
const INDEX_LIMIT = 21; // return at most this many, per HKP convention
// Public submissions are capped per network. Five per hour is generous for a
// person moving a few keys and far too tight for anyone building a corpus.
const MAX_UPLOADS_PER_HOUR = 5;
const UPLOAD_WINDOW_SECONDS = 3600;

const CT_KEYS = 'application/pgp-keys';
const CT_TEXT = 'text/plain; charset=utf-8';

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

// Anything that is not a cacheable hit must say so explicitly. Cloudflare
// applies heuristic freshness to 404s (3 minutes by default), which would make
// a freshly imported key invisible until that window passed.
const NO_STORE = { 'cache-control': 'no-store' };

function json(body, status = 200, extra = {}) {
  const headers = status >= 400 ? { ...NO_STORE, ...extra } : extra;
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  });
}

function text(body, status = 200, extra = {}) {
  const headers = status >= 400 ? { ...NO_STORE, ...extra } : extra;
  return new Response(body, {
    status,
    headers: { 'content-type': CT_TEXT, ...headers },
  });
}

/** Return bytes with a length the runtime can compute up front. */
function bytes(buf, status = 200, extra = {}) {
  const headers = status >= 400 ? { ...NO_STORE, ...extra } : extra;
  return new Response(buf, {
    status,
    headers: { 'content-type': CT_KEYS, ...headers },
  });
}

function notFound() {
  return new Response('No key found\n', {
    status: 404,
    headers: { ...NO_STORE, 'content-type': CT_TEXT },
  });
}

export function hex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

async function sha256Hex(buf) {
  const d = await crypto.subtle.digest('SHA-256', buf);
  return hex(new Uint8Array(d));
}

/** Client IP, hashed so the audit table never stores plain addresses. */
async function ipHash(request) {
  const ip = request.headers.get('cf-connecting-ip') || '';
  if (!ip) return null;
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('keyzen:' + ip));
  return hex(new Uint8Array(d)).slice(0, 32);
}

function now() {
  return Math.floor(Date.now() / 1000);
}

/**
 * Constant-time comparison so a token cannot be guessed one byte at a time.
 */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** True when the request carries the operator's bearer token. */
async function isValidAdmin(request, env) {
  const expected = env.ADMIN_TOKEN;
  if (!expected) return false;
  const header = request.headers.get('authorization') || '';
  const given = header.startsWith('Bearer ') ? header.slice(7) : '';
  return safeEqual(given, expected);
}

/** Normalize a UID for search: lowercase, collapse runs of whitespace. */
export function normalizeUid(uid) {
  return uid.toLowerCase().replace(/\s+/g, ' ').trim();
}

/** Pull the first address-like token out of a UID. */
export function extractEmail(uid) {
  const m = uid.match(/<([^<>@\s]+@[^<>\s]+)>/) || uid.match(/([^\s<>@]+@[^\s<>@]+\.[^\s<>@]+)/);
  if (!m) return null;
  return m[1].toLowerCase();
}

// ---------------------------------------------------------------------------
// Query normalization: one `search` parameter reaches us in many shapes.
// ---------------------------------------------------------------------------

const HEX_RE = /^[0-9a-fA-F]+$/;

/**
 * @returns {{kind:'fpr'|'keyid'|'email'|'text', value:string}}
 */
export function classifySearch(raw) {
  let s = (raw || '').trim();
  if (!s) return { kind: 'text', value: '' };

  // ?l= style suffix is not part of HKP, but tolerate it.
  if (s.startsWith('0x') || s.startsWith('0X')) s = s.slice(2);

  if (HEX_RE.test(s)) {
    const n = s.length;
    if (n === 40) return { kind: 'fpr', value: s.toUpperCase() };
    if (n === 64) return { kind: 'fpr', value: s.toUpperCase() }; // v5/v6
    if (n === 16) return { kind: 'keyid', value: s.toUpperCase() };
    // 8-digit short key IDs are not answered: collisions are not theoretical
    // and draft-gallagher requires MUST NOT.
    if (n === 8 || n === 32) return { kind: 'unsupported', value: s.toUpperCase() };
  }

  if (s.includes('@') && !s.includes(' ')) return { kind: 'email', value: s.toLowerCase() };
  return { kind: 'text', value: s };
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

export class Store {
  constructor(env) {
    this.env = env;
    this.db = env.DB;
    this.r2 = env.BUCKET;
  }

  /** Fetch the stored bytes for a fingerprint. */
  async readKey(fpr) {
    const row = await this.db
      .prepare('SELECT r2_key, sha256, expires, revoked FROM keys WHERE fpr = ?1')
      .bind(fpr)
      .first();
    if (!row) return null;
    const obj = await this.r2.get(row.r2_key);
    if (!obj) return null;
    const buf = new Uint8Array(await obj.arrayBuffer());
    return { buf, meta: row };
  }

  /** Resolve a search term to a list of fingerprints (never more than 21). */
  async find(search) {
    const { kind, value } = search;
    if (kind === 'fpr') {
      const row = await this.db
        .prepare('SELECT fpr FROM keys WHERE fpr = ?1')
        .bind(value)
        .all();
      return row.results.map((r) => r.fpr);
    }
    if (kind === 'keyid') {
      const rows = await this.db
        .prepare('SELECT fpr FROM keys WHERE keyid = ?1 LIMIT ?2')
        .bind(value, INDEX_LIMIT)
        .all();
      return rows.results.map((r) => r.fpr);
    }
    if (kind === 'email') {
      const rows = await this.db
        .prepare(
          `SELECT DISTINCT k.fpr FROM key_uids u
             JOIN keys k ON k.fpr = u.key_fpr
            WHERE u.email = ?1 AND u.pool = 'verified'
            LIMIT ?2`
        )
        .bind(value, INDEX_LIMIT)
        .all();
      return rows.results.map((r) => r.fpr);
    }
    if (kind === 'unsupported') return [];

    const term = value.replace(/["*]/g, ' ').trim();
    if (!term) return [];
    const rows = await this.db
      .prepare(
        `SELECT DISTINCT k.fpr FROM key_fts f
           JOIN keys k ON k.fpr = f.fpr
          WHERE key_fts MATCH ?1
          LIMIT ?2`
      )
      .bind(`"${term}"*`, INDEX_LIMIT)
      .all()
      .catch(async () => {
        // FTS query syntax is easy to get wrong; fall back to a LIKE scan.
        const like = `%${term.toLowerCase()}%`;
        const r = await this.db
          .prepare(
            `SELECT DISTINCT k.fpr FROM key_uids u
               JOIN keys k ON k.fpr = u.key_fpr
              WHERE u.uid_norm LIKE ?1 AND u.pool = 'verified'
              LIMIT ?2`
          )
          .bind(like, INDEX_LIMIT)
          .all();
        return r;
      });
    return rows.results.map((r) => r.fpr);
  }

  /**
   * How many submissions this network has landed in the current window.
   *
   * Counts only accepted material, not attempts: a client that posts garbage
   * should not burn its allowance for a key it never stored.
   */
  async uploadsUsed(ip, windowStart) {
    if (!ip) return 0;
    const row = await this.db
      .prepare('SELECT COALESCE(SUM(accepted),0) AS n FROM upload_quota WHERE ip_key = ?1 AND at > ?2')
      .bind(ip, windowStart)
      .first();
    return row ? Number(row.n) || 0 : 0;
  }

  /** Record an accepted submission against the network's allowance. */
  async noteUpload(ip, fpr, accepted) {
    if (!ip || accepted <= 0) return;
    await this.db
      .prepare('INSERT INTO upload_quota (ip_key, at, fpr, accepted) VALUES (?1, ?2, ?3, ?4)')
      .bind(ip, now(), fpr, accepted)
      .run();
  }

  /**
   * Rows needed to render an mr index, without touching R2.
   * Two queries instead of N round trips: one for the keys, one for all their
   * UIDs at once.
   */
  async indexRows(search) {
    const fprs = await this.find(search);
    if (fprs.length === 0) return { keys: [], uids: [] };
    const placeholders = fprs.map((_, i) => `?${i + 1}`).join(',');
    const keyRes = await this.db
      .prepare(
        `SELECT fpr, algo, bits, created, expires, revoked
           FROM keys WHERE fpr IN (${placeholders})`
      )
      .bind(...fprs)
      .all();
    const uidRes = await this.db
      .prepare(
        `SELECT key_fpr, uid, created, expires, revoked
           FROM key_uids WHERE key_fpr IN (${placeholders}) AND pool = 'verified'
           ORDER BY id`
      )
      .bind(...fprs)
      .all();
    return { keys: keyRes.results || [], uids: uidRes.results || [] };
  }

  /** Insert or merge one parsed key. Public callers cannot replace existing keys. */
  async upsert(buf, parsed, { ip = null, allowUpdate = false } = {}) {
    const fpr = parsed.fpr;
    const sha = await sha256Hex(buf);
    const ts = now();

    const existing = await this.db
      .prepare('SELECT r2_key, sha256, version_no FROM keys WHERE fpr = ?1')
      .bind(fpr)
      .first();

    if (existing && existing.sha256 === sha) {
      await this.audit(ts, ip, fpr, 'duplicate', null);
      return { status: 'duplicate', fpr };
    }
    if (existing && !allowUpdate) {
      await this.audit(ts, ip, fpr, 'conflict', 'public update rejected');
      return { status: 'conflict', fpr };
    }

    const r2Key = `keys/${fpr}/${sha.slice(0, 32)}.gpg`;
    await this.r2.put(r2Key, buf, {
      customMetadata: { fpr, sha256: sha, uploaded: String(ts) },
    });

    const packetHashes = [];
    for (const p of packets(buf)) {
      packetHashes.push(await sha256Hex(p.body));
    }

    const keyConflict = allowUpdate
      ? `DO UPDATE SET
           r2_key = excluded.r2_key,
           sha256 = excluded.sha256,
           size = excluded.size,
           packet_count = excluded.packet_count,
           expires = excluded.expires,
           revoked = excluded.revoked,
           version_no = keys.version_no + 1,
           updated_at = excluded.updated_at`
      : 'DO NOTHING';
    const stmts = [
      this.db
        .prepare(
          `INSERT INTO keys (fpr, keyid, version, algo, bits, created, expires, revoked,
                             r2_key, sha256, size, packet_count, version_no, uploaded_at, updated_at)
           VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?14)
           ON CONFLICT (fpr) ${keyConflict}`
        )
        .bind(
          fpr,
          parsed.keyid,
          parsed.version,
          parsed.algo,
          parsed.bits,
          parsed.created,
          parsed.expires,
          parsed.revoked ? 1 : 0,
          r2Key,
          sha,
          buf.length,
          packetHashes.length,
          1,
          ts
        ),
    ];

    // Authorized re-uploads preserve verification state for existing UIDs.
    // Deleting and re-inserting would silently reset every UID to 'pending'.
    // Only UIDs that are genuinely gone from the key are removed.
    const keep = parsed.uids.slice(0, MAX_UIDS).map((u) => u.uid);
    if (keep.length > 0) {
      const holes = keep.map((_, i) => `?${i + 2}`).join(',');
      const shaGuard = allowUpdate
        ? ''
        : ` AND EXISTS (SELECT 1 FROM keys WHERE fpr = ?1 AND sha256 = ?${keep.length + 2})`;
      stmts.push(
        this.db
          .prepare(`DELETE FROM key_uids WHERE key_fpr = ?1 AND uid NOT IN (${holes})${shaGuard}`)
          .bind(fpr, ...keep, ...(!allowUpdate ? [sha] : []))
      );
    }

    for (const u of parsed.uids.slice(0, MAX_UIDS)) {
      const email = extractEmail(u.uid);
      const uidInsert = allowUpdate
        ? `VALUES (?1,?2,?3,?4,?5,?6,?7,'pending')`
        : `SELECT ?1,?2,?3,?4,?5,?6,?7,'pending'
             WHERE EXISTS (SELECT 1 FROM keys WHERE fpr = ?1 AND sha256 = ?8)`;
      stmts.push(
        this.db
          .prepare(
            `INSERT INTO key_uids
               (key_fpr, uid, uid_norm, email, created, expires, revoked, pool)
             ${uidInsert}
             ON CONFLICT (key_fpr, uid) DO UPDATE SET
               uid_norm = excluded.uid_norm,
               email    = excluded.email,
               created  = excluded.created,
               expires  = excluded.expires,
               revoked  = excluded.revoked`
          )
          .bind(
            fpr,
            u.uid,
            normalizeUid(u.uid),
            email,
            u.created || 0,
            u.expires || 0,
            u.revoked ? 1 : 0,
            ...(!allowUpdate ? [sha] : [])
          )
      );
    }

    // The FTS table must mirror the visibility pools, so rebuild it from
    // key_uids rather than from the parsed key. 'unlisted' rows stay out.
    const ftsDeleteGuard = allowUpdate
      ? ''
      : ' AND EXISTS (SELECT 1 FROM keys WHERE fpr = ?1 AND sha256 = ?2)';
    stmts.push(
      this.db
        .prepare(`DELETE FROM key_fts WHERE fpr = ?1${ftsDeleteGuard}`)
        .bind(fpr, ...(!allowUpdate ? [sha] : []))
    );
    const ftsInsertGuard = allowUpdate
      ? ''
      : ' AND EXISTS (SELECT 1 FROM keys WHERE fpr = ?1 AND sha256 = ?2)';
    stmts.push(
      this.db
        .prepare(
          `INSERT INTO key_fts (uid_norm, fpr)
           SELECT uid_norm, key_fpr FROM key_uids
            WHERE key_fpr = ?1 AND pool = 'verified'${ftsInsertGuard}`
        )
        .bind(fpr, ...(!allowUpdate ? [sha] : []))
    );

    // WKD: one row per hashed local part, so `gpg --locate-keys` works.
    // Only verified addresses are published, matching the by-email rule.
    const wkdDeleteGuard = allowUpdate
      ? ''
      : ' AND EXISTS (SELECT 1 FROM keys WHERE fpr = ?1 AND sha256 = ?2)';
    stmts.push(
      this.db
        .prepare(`DELETE FROM wkd WHERE fpr = ?1${wkdDeleteGuard}`)
        .bind(fpr, ...(!allowUpdate ? [sha] : []))
    );
    for (const u of parsed.uids.slice(0, MAX_UIDS)) {
      const email = extractEmail(u.uid);
      if (!email) continue;
      const hash = await wkdHash(email);
      const wkdKeyGuard = allowUpdate
        ? ''
        : ' AND EXISTS (SELECT 1 FROM keys WHERE fpr = ?2 AND sha256 = ?4)';
      stmts.push(
        this.db
          .prepare(
            `INSERT OR IGNORE INTO wkd (hash, fpr)
             SELECT ?1, ?2 WHERE EXISTS (
               SELECT 1 FROM key_uids
                WHERE key_fpr = ?2 AND email = ?3 AND pool = 'verified'
             )${wkdKeyGuard}`
          )
          .bind(hash, fpr, email, ...(!allowUpdate ? [sha] : []))
      );
    }

    const packetKeyGuard = allowUpdate
      ? ''
      : ' WHERE EXISTS (SELECT 1 FROM keys WHERE fpr = ?1 AND sha256 = ?3)';
    stmts.push(
      this.db
        .prepare(
          `INSERT OR IGNORE INTO key_packets (key_fpr, packet_sha256)
           SELECT ?1, value FROM json_each(?2)${packetKeyGuard}`
        )
        .bind(fpr, JSON.stringify(packetHashes), ...(!allowUpdate ? [sha] : []))
    );

    const batchResult = await this.db.batch(stmts);
    if (!allowUpdate && Number(batchResult[0]?.meta?.changes ?? 0) === 0) {
      const current = await this.db
        .prepare('SELECT sha256 FROM keys WHERE fpr = ?1')
        .bind(fpr)
        .first();
      const status = current?.sha256 === sha ? 'duplicate' : 'conflict';
      await this.audit(ts, ip, fpr, status, status === 'conflict' ? 'public update rejected' : null);
      return { status, fpr };
    }
    const status = existing ? 'updated' : 'inserted';
    await this.audit(ts, ip, fpr, status, null);
    return { status, fpr };
  }

  async audit(at, ip, fpr, status, detail) {
    try {
      await this.db
        .prepare('INSERT INTO uploads (at, ip_hash, fpr, status, detail) VALUES (?1,?2,?3,?4,?5)')
        .bind(at, ip, fpr, status, detail)
        .run();
    } catch {
      // Auditing must never fail a successful upload.
    }
  }

  async stats() {
    const row = await this.db
      .prepare(
        `SELECT (SELECT COUNT(*) FROM keys) AS keys,
                (SELECT COUNT(*) FROM key_uids) AS uids,
                (SELECT COALESCE(SUM(size),0) FROM keys) AS bytes`
      )
      .first();
    return row;
  }
}

// ---------------------------------------------------------------------------
// Upload pipeline
// ---------------------------------------------------------------------------

/**
 * Parse and validate a submission. Returns the list of individual keys.
 * Rejects anything that would break a downstream client or blow the CPU budget.
 *
 * Every key must carry at least one self-signature that actually verifies.
 * Merely naming the primary key as issuer is not enough: that subpacket is
 * attacker-controlled, so without a real check anyone could publish a key
 * carrying someone else's address.
 */
export async function prepareUpload(rawText) {
  let buf;
  try {
    buf = dearmor(rawText);
  } catch (e) {
    throw new HttpError(400, `invalid armor: ${e.message}`);
  }
  if (buf.length > MAX_BODY) throw new HttpError(413, 'key material too large');
  if (buf.length === 0) throw new HttpError(400, 'empty key material');

  const groups = splitKeys(buf);
  if (groups.length === 0) throw new HttpError(400, 'no key packet found');
  if (groups.length > MAX_KEYS_PER_UPLOAD) {
    throw new HttpError(413, `at most ${MAX_KEYS_PER_UPLOAD} keys per upload`);
  }

  const out = [];
  for (const g of groups) {
    if (g.length > MAX_KEY) throw new HttpError(413, 'a single key exceeds the size limit');
    let parsed;
    try {
      parsed = await parseKey(g);
    } catch (e) {
      if (e instanceof PacketError) throw new HttpError(400, `invalid key: ${e.message}`);
      throw e;
    }
    if (parsed.packets > MAX_PACKETS) throw new HttpError(413, 'too many packets');
    if (parsed.uids.length > MAX_UIDS) throw new HttpError(413, 'too many user IDs');
    if (parsed.uids.length === 0) throw new HttpError(400, 'key has no user ID');

    // Real cryptographic check. Rejects tampered UIDs and forged self-sigs.
    const ok = await verifyKey(parsed, g, { packets });
    if (!ok) {
      throw new HttpError(400, 'no valid self-signature: cannot verify that the key owns its user IDs');
    }
    out.push({ buf: g, parsed });
  }
  return out;
}

// ---------------------------------------------------------------------------
// HKP handlers
// ---------------------------------------------------------------------------

const CACHE_GET = 'public, max-age=3600, stale-while-revalidate=86400';
const CACHE_INDEX = 'public, max-age=600, stale-while-revalidate=3600';

export async function handleLookup(request, env, url, storeOverride) {
  const op = (url.searchParams.get('op') || 'get').toLowerCase();
  const search = url.searchParams.get('search') || '';
  const store = storeOverride || new Store(env);

  if (op === 'get') {
    const cls = classifySearch(search);
    if (cls.kind === 'unsupported') {
      return text(
        'Short key IDs are not answered: use the full fingerprint.\n',
        404
      );
    }
    const fprs = await store.find(cls);
    if (fprs.length === 0) return notFound();

    if (fprs.length === 1) {
      const got = await store.readKey(fprs[0]);
      if (!got) return notFound();
      return bytes(got.buf, 200, { 'cache-control': CACHE_GET });
    }

    // Multiple matches: concatenate the armored blocks (allowed by the draft).
    const parts = [];
    for (const fpr of fprs) {
      const got = await store.readKey(fpr);
      if (got) parts.push(armor(got.buf));
    }
    if (parts.length === 0) return notFound();
    return new Response(parts.join('\n'), {
      status: 200,
      headers: { 'content-type': CT_KEYS, 'cache-control': CACHE_GET },
    });
  }

  if (op === 'index' || op === 'vindex') {
    const cls = classifySearch(search);
    if (cls.kind === 'unsupported') {
      return text('info:1:0\n', 200, { 'cache-control': CACHE_INDEX });
    }
    // Build the index from stored metadata only. Re-reading and re-parsing key
    // material here costs ~0.5 ms per key, which exceeds the Free plan's 10 ms
    // CPU budget at the 21-key cap (measured 10.7 ms). The metadata was parsed
    // once at upload time and never changes, so there is nothing to recompute.
    const rows = await store.indexRows(cls);
    return text(renderIndexFromRows(rows.keys, rows.uids), 200, {
      'cache-control': CACHE_INDEX,
    });
  }

  // stats/hget/x-* are intentionally unimplemented.
  return text('Operation not implemented\n', 501);
}

function countStatuses(results) {
  return results.reduce((acc, r) => {
    acc[r.status] = (acc[r.status] || 0) + 1;
    return acc;
  }, {});
}

/**
 * v3 native protocol: gpg --send-keys posts to /pks/add with only keytext.
 *
 * It cannot carry a Turnstile token, so creation stays on the web form and
 * this path may only merge updates into a fingerprint that already exists.
 * Rejection is 403, never 404 (HKP forbids 404 for a refusal), and the body
 * names the web page because gpg itself only reports "send failed".
 */
async function handleNativeAdd({ request, env, store, ctx, ip, keyText }) {
  let prepared;
  try {
    prepared = await prepareUpload(keyText);
  } catch (e) {
    if (e instanceof HttpError) return text(`${e.message}\n`, e.status);
    throw e;
  }

  const origin = new URL(request.url).origin;
  const submitUrl = `${origin}/submit/`;
  const results = [];
  const addedUids = [];

  for (const { buf, parsed } of prepared) {
    const fpr = parsed.fpr;
    const existingFprs = await store.find({ kind: 'fpr', value: fpr });
    if (existingFprs.length === 0) {
      await store.audit(now(), ip, fpr, 'rejected', 'native upload of new key refused');
      results.push({ status: 'rejected', fpr, reason: 'not-registered' });
      continue;
    }

    const existing = await store.readKey(fpr);
    if (!existing) {
      results.push({ status: 'rejected', fpr, reason: 'not-registered' });
      continue;
    }

    const oldParsed = await parseKey(existing.buf);
    let merged;
    try {
      merged = await mergeKeyUpdate(existing.buf, buf);
    } catch (e) {
      if (e instanceof PacketError) return text(`invalid key: ${e.message}\n`, 400);
      throw e;
    }

    const mergedParsed = merged.changed ? await parseKey(merged.buf) : oldParsed;
    const result = await store.upsert(merged.buf, mergedParsed, { ip, allowUpdate: true });
    results.push(result);

    if (merged.changed && merged.addedUids.length > 0 && result.status === 'updated') {
      addedUids.push({ fpr, uids: merged.addedUids });
    }
  }

  // A newly added, validly self-signed UID still has to prove the address.
  // Existing addresses are not re-mailed on every routine update.
  for (const { fpr, uids } of addedUids) {
    for (const uid of uids) {
      const email = extractEmail(uid);
      if (!email) continue;
      const job = requestVerify(env, { fpr, email, ip, origin, ctx });
      if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(job.catch(() => {}));
      else await job.catch(() => {});
    }
  }

  const counts = countStatuses(results);
  const rejected = results.filter((r) => r.status === 'rejected');
  if (rejected.length > 0) {
    const fprs = rejected.map((r) => r.fpr).join(', ');
    return json(
      {
        ok: false,
        error: 'native submission only updates keys that already exist',
        message:
          `Key ${fprs} is not registered. Upload it once via the web page first: ` +
          `${submitUrl} — after that, gpg --send-keys can update it.`,
        submit: submitUrl,
        counts,
        keys: results,
      },
      403,
      { 'cache-control': 'no-store' }
    );
  }

  // gpg treats anything other than 200 as failure, including 201/204/304.
  return json({ ok: true, counts, keys: results }, 200, { 'cache-control': 'no-store' });
}

/**
 * Accept one submission.
 *
 * Three gates, in order of cost:
 *   1. size and shape, before parsing anything
 *   2. the per-network quota, which is a few D1 reads
 *   3. Turnstile, the only one that costs a network round trip
 *
 * Ordering by cost matters here: a flood of oversized or over-quota requests is
 * rejected without ever reaching Cloudflare's Siteverify endpoint, so the
 * service's own limits absorb the cheap attacks and Turnstile handles the rest.
 *
 * On success every key is stored as `pending` and a verification message is
 * sent for each user ID. Publication still waits for the address owner.
 *
 * `/pks/add` without an admin token takes the v3 native-update path instead:
 * gpg cannot solve a challenge, so that request may only merge into an
 * already-registered fingerprint.
 */
export async function handleAdd(request, env, storeOverride, ctx) {
  const len = Number(request.headers.get('content-length') || 0);
  if (len > MAX_BODY) return text('Request too large\n', 413);

  const store = storeOverride || new Store(env);
  const ip = await ipHash(request);
  const admin = storeOverride ? true : await isValidAdmin(request, env);
  const native = new URL(request.url).pathname === '/pks/add';

  const ct = (request.headers.get('content-type') || '').toLowerCase();
  let keyText;
  let turnstileToken = null;
  if (ct.includes('application/x-www-form-urlencoded')) {
    const body = await request.formData();
    keyText = body.get('keytext');
    turnstileToken = body.get('cf-turnstile-response');
  } else if (ct.includes('application/json')) {
    const body = await request.json();
    keyText = body.keytext;
    turnstileToken = body['cf-turnstile-response'] ?? body.turnstileToken ?? null;
  } else {
    // Accept bare armored bodies too; some clients do this.
    keyText = await request.text();
  }
  if (typeof keyText !== 'string' || !keyText.includes('-----BEGIN PGP')) {
    return text('Missing keytext\n', 400);
  }

  if (!admin && native) {
    return await handleNativeAdd({ request, env, store, ctx, ip, keyText });
  }

  // The operator is exempt: they have the token, they are not a stranger, and
  // requiring them to solve a challenge for a command-line import is pointless.
  if (!admin) {
    const used = await store.uploadsUsed(ip, now() - UPLOAD_WINDOW_SECONDS);
    if (used >= MAX_UPLOADS_PER_HOUR) {
      return text(
        `Upload limit reached: ${MAX_UPLOADS_PER_HOUR} per hour. Try again later.\n`,
        429,
        { 'retry-after': String(UPLOAD_WINDOW_SECONDS) }
      );
    }

    const verdict = await verifyTurnstile(env, {
      token: turnstileToken,
      remoteip: request.headers.get('cf-connecting-ip') || undefined,
    });
    if (!verdict.ok) {
      const msg =
        verdict.reason === 'turnstile-not-configured'
          ? 'Uploads are not open on this server yet.\n'
          : `Verification challenge failed (${verdict.reason}). Reload the page and try again.\n`;
      return text(msg, verdict.reason === 'turnstile-not-configured' ? 503 : 400);
    }
  }

  let prepared;
  try {
    prepared = await prepareUpload(keyText);
  } catch (e) {
    if (e instanceof HttpError) return text(`${e.message}\n`, e.status);
    throw e;
  }

  const results = [];
  for (const { buf, parsed } of prepared) {
    results.push(await store.upsert(buf, parsed, { ip, allowUpdate: admin }));
  }

  const accepted = results.filter((r) => r.status === 'inserted' || r.status === 'updated').length;
  if (!admin && accepted > 0) {
    await store.noteUpload(
      ip,
      results.find((r) => r.status === 'inserted' || r.status === 'updated')?.fpr ?? null,
      accepted
    );
  }

  // Ask every address on the key to confirm. This is what makes the submission
  // matter: without it the key sits in `pending` and is only reachable by
  // fingerprint.
  if (!admin) {
    const origin = new URL(request.url).origin;
    for (const [i, { parsed }] of prepared.entries()) {
      if (results[i].status === 'conflict') continue;
      for (const uid of parsed.uids) {
        const email = extractEmail(uid.uid);
        if (!email) continue;
        const job = requestVerify(env, { fpr: parsed.fpr, email, ip, origin, ctx });
        if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(job.catch(() => {}));
        else await job.catch(() => {});
      }
    }
  }

  const counts = countStatuses(results);
  const hasConflict = results.some((r) => r.status === 'conflict');
  // Successful uploads must be 200: dirmngr treats 201/202/204/304 as failure.
  return json(
    { ok: !hasConflict, counts, keys: results },
    hasConflict ? 409 : 200,
    { 'cache-control': 'no-store' }
  );
}

/** ASCII-armor binary key data for multi-key get responses. */
export function armor(buf, type = 'PGP PUBLIC KEY BLOCK') {
  let b64;
  if (typeof btoa === 'function') {
    let s = '';
    for (const b of buf) s += String.fromCharCode(b);
    b64 = btoa(s);
  } else {
    b64 = Buffer.from(buf).toString('base64');
  }
  const lines = b64.match(/.{1,64}/g) || [];
  return [
    `-----BEGIN ${type}-----`,
    '',
    ...lines,
    `-----END ${type}-----`,
    '',
  ].join('\n');
}
