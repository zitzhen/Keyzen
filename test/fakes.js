// @license AGPL-3.0-only
// In-memory stand-ins for D1 / R2 so the Worker can be exercised with plain
// `node --test`, and optionally end-to-end against a real `gpg` binary.

import { dearmor, packets, parseKey, splitKeys } from '../src/openpgp.js';
import { normalizeUid, extractEmail, prepareUpload } from '../src/store.js';

function norm(sql) {
  return sql.replace(/\s+/g, ' ').trim();
}

/** Minimal D1 shim: understands exactly the statements this project issues. */
export class FakeD1 {
  constructor() {
    this.keys = new Map(); // fpr -> row
    this.uids = []; // {key_fpr, uid, uid_norm, email, pool, created, expires, revoked}
    this.fts = []; // {uid_norm, fpr}
    this.uploadRows = [];
    this.packets = [];
    this.wkd = new Map();
    this.verifyTokens = [];
    this.verifyRequests = [];
    this.mailLog = [];
    this.uploadQuota = [];
  }

  prepare(sql) {
    const db = this;
    const text = norm(sql);
    return {
      _args: [],
      bind(...args) {
        this._args = args;
        return this;
      },
      async first() {
        return db.execFirst(text, this._args);
      },
      async all() {
        return { results: db.execAll(text, this._args) };
      },
      async run() {
        db.execRun(text, this._args);
        return { success: true };
      },
    };
  }

  async batch(stmts) {
    // Not transactional like real D1, but order-preserving.
    for (const s of stmts) await s.run();
    return stmts.map(() => ({ success: true }));
  }

  execFirst(text, a) {
    if (text.startsWith('SELECT r2_key, sha256, expires, revoked FROM keys WHERE fpr = ?1')) {
      const r = this.keys.get(a[0]);
      return r ? { r2_key: r.r2_key, sha256: r.sha256, expires: r.expires, revoked: r.revoked } : null;
    }
    if (text.startsWith('SELECT r2_key, sha256, version_no FROM keys WHERE fpr = ?1')) {
      const r = this.keys.get(a[0]);
      return r ? { r2_key: r.r2_key, sha256: r.sha256, version_no: r.version_no } : null;
    }
    if (text.startsWith('SELECT key_fpr, email, expires_at, used_at, attempts FROM verify_tokens')) {
      return this.verifyTokens.find((t) => t.token_hash === a[0]) || null;
    }
    if (text.startsWith('SELECT COALESCE(SUM(accepted),0) AS n FROM upload_quota')) {
      const hits = this.uploadQuota.filter((r) => r.ip_key === a[0] && r.at > a[1]);
      return { n: hits.reduce((n, r) => n + r.accepted, 0) };
    }
    if (text.startsWith('SELECT COUNT(*) AS n FROM verify_requests WHERE ip_hash = ?1')) {
      const hits = this.verifyRequests.filter((r) => r.ip_hash === a[0] && r.at > a[1]);
      return { n: hits.length };
    }
    if (text.startsWith('SELECT COUNT(*) AS n, MAX(at) AS last FROM verify_requests')) {
      const hits = this.verifyRequests.filter((r) => r.email === a[0] && r.at > a[1]);
      if (hits.length === 0) return { n: 0, last: null };
      return { n: hits.length, last: Math.max(...hits.map((r) => r.at)) };
    }
    if (text.startsWith('SELECT 1 AS ok FROM key_uids WHERE key_fpr = ?1 AND email = ?2')) {
      const hit = this.uids.some((u) => u.key_fpr === a[0] && u.email === a[1]);
      return hit ? { ok: 1 } : null;
    }
    if (text.startsWith('SELECT fpr FROM wkd WHERE hash = ?1')) {
      const r = this.keys.get(a[0]);
      void r;
      return this.wkd?.get(a[0]) ? { fpr: this.wkd.get(a[0]) } : null;
    }
    if (text.includes('AS keys,') || text.includes('AS keys')) {
      const bytes = [...this.keys.values()].reduce((n, k) => n + k.size, 0);
      return { keys: this.keys.size, uids: this.uids.length, bytes };
    }
    return null;
  }

  execAll(text, a) {
    if (text.startsWith('SELECT fpr, algo, bits, created, expires, revoked FROM keys WHERE fpr IN')) {
      const fprs = new Set(a);
      return [...this.keys.values()]
        .filter((k) => fprs.has(k.fpr))
        .map((k) => ({
          fpr: k.fpr, algo: k.algo, bits: k.bits,
          created: k.created, expires: k.expires, revoked: k.revoked,
        }));
    }
    if (text.startsWith('SELECT key_fpr, uid, created, expires, revoked FROM key_uids WHERE key_fpr IN')) {
      const fprs = new Set(a);
      return this.uids
        .filter((u) => fprs.has(u.key_fpr) && u.pool === 'verified')
        .map((u) => ({
          key_fpr: u.key_fpr, uid: u.uid,
          created: u.created, expires: u.expires, revoked: u.revoked,
        }));
    }
    if (text === 'SELECT fpr FROM keys WHERE fpr = ?1') {
      return this.keys.has(a[0]) ? [{ fpr: a[0] }] : [];
    }
    if (text.startsWith('SELECT fpr FROM keys WHERE keyid = ?1')) {
      return [...this.keys.values()]
        .filter((k) => k.keyid === a[0])
        .slice(0, a[1])
        .map((k) => ({ fpr: k.fpr }));
    }
    if (text.startsWith('SELECT DISTINCT k.fpr FROM key_uids u')) {
      const seen = new Set();
      const out = [];
      for (const u of this.uids) {
        // Mirrors `AND u.pool = 'verified'` in Store.find(): pending UIDs
        // must be as invisible here as they are in D1.
        if (u.pool !== 'verified') continue;
        if (text.includes('u.email = ?1')) {
          if (u.email !== a[0]) continue;
        } else if (text.includes('u.uid_norm LIKE ?1')) {
          const needle = String(a[0]).replace(/%/g, '');
          if (!u.uid_norm.includes(needle)) continue;
        } else continue;
        if (seen.has(u.key_fpr)) continue;
        seen.add(u.key_fpr);
        out.push({ fpr: u.key_fpr });
        if (out.length >= (a[1] || 21)) break;
      }
      return out;
    }
    if (text.includes('FROM key_fts f')) {
      const raw = String(a[0] || '');
      const term = raw.replace(/["*]/g, ' ').trim().toLowerCase();
      if (!term) return [];
      const out = [];
      const seen = new Set();
      for (const f of this.fts) {
        if (!f.uid_norm.includes(term)) continue;
        if (seen.has(f.fpr)) continue;
        seen.add(f.fpr);
        out.push({ fpr: f.fpr });
        if (out.length >= a[1]) break;
      }
      return out;
    }
    return [];
  }

  execRun(text, a) {
    if (text.startsWith('INSERT INTO keys')) {
      const [fpr, keyid, version, algo, bits, created, expires, revoked, r2_key, sha256, size, packet_count, version_no, ts] = a;
      const prev = this.keys.get(fpr);
      this.keys.set(fpr, {
        fpr, keyid, version, algo, bits, created, expires, revoked, r2_key, sha256, size,
        packet_count, version_no: prev ? prev.version_no + 1 : version_no,
        uploaded_at: prev ? prev.uploaded_at : ts, updated_at: ts,
      });
      return;
    }
    if (text.startsWith('INSERT INTO key_uids')) {
      const [key_fpr, uid, uid_norm, email, created, expires, revoked] = a;
      const existing = this.uids.find((u) => u.key_fpr === key_fpr && u.uid === uid);
      if (existing) {
        // ON CONFLICT DO UPDATE: metadata refreshed, pool preserved.
        Object.assign(existing, { uid_norm, email, created, expires, revoked });
      } else {
        this.uids.push({ key_fpr, uid, uid_norm, email, created, expires, revoked, pool: 'pending' });
      }
      return;
    }
    if (text.startsWith('DELETE FROM key_uids WHERE key_fpr = ?1 AND uid NOT IN')) {
      const keep = new Set(a.slice(1));
      this.uids = this.uids.filter((u) => u.key_fpr !== a[0] || keep.has(u.uid));
      return;
    }
    if (text.startsWith('DELETE FROM wkd WHERE fpr = ?1')) {
      this.wkd ??= new Map();
      for (const [h, f] of [...this.wkd]) if (f === a[0]) this.wkd.delete(h);
      return;
    }
    if (text.startsWith('INSERT OR IGNORE INTO wkd') && text.includes('VALUES')) {
      this.wkd ??= new Map();
      const [hash, fpr] = a;
      if (!this.wkd.has(hash)) this.wkd.set(hash, fpr);
      return;
    }
    if (text.startsWith('INSERT OR IGNORE INTO wkd') && text.includes('WHERE EXISTS')) {
      this.wkd ??= new Map();
      const [hash, fpr, email] = a;
      const verified = this.uids.some((u) => u.key_fpr === fpr && u.email === email && u.pool === 'verified');
      if (verified && !this.wkd.has(hash)) this.wkd.set(hash, fpr);
      return;
    }
    if (text.startsWith('DELETE FROM key_fts WHERE fpr = ?1')) {
      this.fts = this.fts.filter((f) => f.fpr !== a[0]);
      return;
    }
    if (text.startsWith('INSERT INTO key_fts') && text.includes('SELECT uid_norm')) {
      for (const u of this.uids) {
        if (u.key_fpr === a[0] && u.pool === 'verified') this.fts.push({ fpr: u.key_fpr, uid_norm: u.uid_norm });
      }
      return;
    }
    if (text.startsWith('INSERT OR IGNORE INTO key_packets')) {
      for (const h of JSON.parse(a[1])) this.packets.push({ key_fpr: a[0], packet_sha256: h });
      return;
    }
    if (text.startsWith('INSERT INTO uploads')) {
      this.uploadRows.push({ at: a[0], ip_hash: a[1], fpr: a[2], status: a[3], detail: a[4] });
      return;
    }
    if (text.startsWith('INSERT INTO verify_tokens')) {
      const [token_hash, key_fpr, email, created_at, expires_at] = a;
      this.verifyTokens.push({ token_hash, key_fpr, email, created_at, expires_at, used_at: null, attempts: 0 });
      return;
    }
    if (text.startsWith('INSERT INTO upload_quota')) {
      const [ip_key, at, fpr, accepted] = a;
      this.uploadQuota.push({ ip_key, at, fpr, accepted });
      return;
    }
    if (text.startsWith('INSERT INTO mail_log')) {
      const [at, to_addr, fpr, ok, error, smtp_host, smtp_port, duration_ms] = a;
      this.mailLog.push({ at, to_addr, fpr, ok, error, smtp_host, smtp_port, duration_ms });
      return;
    }
    if (text.startsWith('INSERT INTO verify_requests')) {
      this.verifyRequests.push({ at: a[0], email: a[1], ip_hash: a[2] });
      return;
    }
    if (text.startsWith('UPDATE verify_tokens SET used_at')) {
      const t = this.verifyTokens.find((x) => x.token_hash === a[1]);
      if (t) t.used_at = a[0];
      return;
    }
    if (text.startsWith("UPDATE key_uids SET pool = 'verified'")) {
      for (const u of this.uids) {
        if (u.key_fpr === a[0] && u.email === a[1]) u.pool = 'verified';
      }
      return;
    }
    if (text.startsWith('DELETE FROM verify_tokens')) return;
    if (text.startsWith('DELETE FROM verify_requests')) return;
    if (text.startsWith('INSERT OR REPLACE INTO wkd')) {
      this.wkd ??= new Map();
      this.wkd.set(a[0], a[1]);
      return;
    }
  }
}

/** Minimal R2 shim. */
export class FakeR2 {
  constructor() {
    this.objects = new Map();
  }
  async put(key, buf, opts) {
    this.objects.set(key, { buf: new Uint8Array(buf), meta: opts?.customMetadata });
    return { key };
  }
  async get(key) {
    const o = this.objects.get(key);
    if (!o) return null;
    return {
      async arrayBuffer() {
        return o.buf.buffer.slice(o.buf.byteOffset, o.buf.byteOffset + o.buf.byteLength);
      },
      customMetadata: o.meta,
    };
  }
}

export function fakeEnv(extra = {}) {
  const db = new FakeD1();
  const bucket = new FakeR2();
  const env = {
    DB: db,
    BUCKET: bucket,
    ADMIN_TOKEN: 'test-admin-token',
    SITE_NAME: 'Keyzen Test',
    ...extra,
  };
  return { env, db, bucket };
}

export const ADMIN = { authorization: 'Bearer test-admin-token' };

/**
 * Simulate a completed email verification for every UID of a key.
 *
 * v1 only publishes 'verified' UIDs, so any test that asserts on search
 * results must go through this step -- importing alone is not enough.
 */
export function publish(db, fpr) {
  for (const u of db.uids) {
    if (fpr && u.key_fpr !== fpr) continue;
    u.pool = 'verified';
  }
  db.fts = [];
  for (const u of db.uids) {
    if (u.pool === 'verified') db.fts.push({ fpr: u.key_fpr, uid_norm: u.uid_norm });
  }
}

/** Build a request the way dirmngr would. */
export function hkpRequest(path, { method = 'GET', body } = {}) {
  const headers = { pragma: 'no-cache', 'cache-control': 'no-cache', host: 'keys.test' };
  if (body !== undefined) headers['content-type'] = 'application/x-www-form-urlencoded';
  return new Request(`https://keys.test${path}`, { method, headers, body });
}

export { dearmor, packets, parseKey, splitKeys, normalizeUid, extractEmail, prepareUpload };
