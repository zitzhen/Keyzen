// @license AGPL-3.0-only
// Email verification: token issuance, redemption, and the `verified` pool.
//
// Design choices that matter on the Free plan:
//   - tokens live in D1, not KV (KV: 1,000 writes/day, eventually consistent)
//   - only SHA-256(token) is stored, so a DB leak yields no working links
//   - single use, short TTL, and a per-address issuance cap so this endpoint
//     cannot be used to mail-bomb a stranger

import { sendMail, verificationMail } from './mail.js';
import { wkdHash } from './openpgp.js';

const TOKEN_TTL_HOURS = 24;
const MAX_PER_EMAIL_PER_DAY = 3;
const RESEND_COOLDOWN_SECONDS = 300;
// Per-address limits alone are trivially bypassed by rotating addresses, which
// is exactly what an attacker does to burn the SMTP quota. The IP dimension is
// what actually bounds the damage, so it is enforced separately.
const MAX_PER_IP_PER_DAY = 20;
const MAX_PER_IP_PER_MINUTE = 3;

export function now() {
  return Math.floor(Date.now() / 1000);
}

function hex(buf) {
  let s = '';
  for (const b of new Uint8Array(buf)) s += b.toString(16).padStart(2, '0');
  return s;
}

async function sha256(text) {
  return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
}

/** 32 random bytes, base64url — unguessable and URL-safe. */
function newToken() {
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  let s = '';
  for (const b of raw) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Issue a token and queue the mail.
 *
 * @returns {Promise<{status:'queued'|'throttled'|'no-such-key', retryAfter?:number}>}
 */
export async function requestVerify(env, { fpr, email, ip, origin, ctx }) {
  const db = env.DB;
  const addr = email.toLowerCase();
  const ts = now();

  // The address must actually belong to a UID on this key, otherwise this
  // endpoint becomes an open relay for arbitrary mail.
  const uid = await db
    .prepare(`SELECT 1 AS ok FROM key_uids WHERE key_fpr = ?1 AND email = ?2 LIMIT 1`)
    .bind(fpr, addr)
    .first();
  if (!uid) return { status: 'no-such-key' };

  const recent = await db
    .prepare(`SELECT COUNT(*) AS n, MAX(at) AS last FROM verify_requests WHERE email = ?1 AND at > ?2`)
    .bind(addr, ts - 86400)
    .first();
  if (recent && recent.n >= MAX_PER_EMAIL_PER_DAY) return { status: 'throttled', retryAfter: 86400 };
  if (recent && recent.last && ts - recent.last < RESEND_COOLDOWN_SECONDS) {
    return { status: 'throttled', retryAfter: RESEND_COOLDOWN_SECONDS - (ts - recent.last) };
  }

  // Rotating the address must not multiply the mail volume.
  if (ip) {
    const perMinute = await db
      .prepare(`SELECT COUNT(*) AS n FROM verify_requests WHERE ip_hash = ?1 AND at > ?2`)
      .bind(ip, ts - 60)
      .first();
    if (perMinute && perMinute.n >= MAX_PER_IP_PER_MINUTE) {
      return { status: 'throttled', retryAfter: 60 };
    }
    const perDay = await db
      .prepare(`SELECT COUNT(*) AS n FROM verify_requests WHERE ip_hash = ?1 AND at > ?2`)
      .bind(ip, ts - 86400)
      .first();
    if (perDay && perDay.n >= MAX_PER_IP_PER_DAY) {
      return { status: 'throttled', retryAfter: 86400 };
    }
  }

  const token = newToken();
  const tokenHash = await sha256(token);

  await db.batch([
    db
      .prepare(
        `INSERT INTO verify_tokens (token_hash, key_fpr, email, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5)`
      )
      .bind(tokenHash, fpr, addr, ts, ts + TOKEN_TTL_HOURS * 3600),
    db
      .prepare(`INSERT INTO verify_requests (at, email, ip_hash) VALUES (?1, ?2, ?3)`)
      .bind(ts, addr, ip || null),
  ]);

  const link = `${origin}/vks/v1/verify/${token}`;
  const mail = verificationMail({
    to: addr,
    link,
    siteName: env.SITE_NAME || 'Keyzen',
    ttlHours: TOKEN_TTL_HOURS,
  });

  // Never let a slow relay hold the HTTP response open.
  const cfg = {
    host: env.SMTP_HOST,
    port: env.SMTP_PORT,
    user: env.SMTP_USER,
    pass: env.SMTP_PASS,
    from: env.MAIL_FROM,
  };

  const job = deliver(env, { cfg, mail, fpr, addr });
  if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(job);
  else await job;

  return { status: 'queued' };
}

/**
 * Send one message and record the outcome.
 *
 * Two things happen for every attempt: the mail is sent, and a row is written
 * to mail_log. The log write is the point -- without it, a failure only exists
 * in a console line that requires an authenticated log tail to read, which is
 * exactly the situation that made "I never got the email" undiagnosable.
 *
 * The log write never throws: losing an audit row must not turn a delivered
 * message into a reported failure.
 */
async function deliver(env, { cfg, mail, fpr, addr }) {
  const started = Date.now();
  let ok = 0;
  let error = null;
  try {
    await sendMail(cfg, mail);
    ok = 1;
  } catch (e) {
    error = (e && e.message) || String(e);
    console.error('verify mail failed:', error);
  }
  const duration = ok ? Date.now() - started : null;

  try {
    await env.DB.prepare(
      `INSERT INTO mail_log (at, to_addr, fpr, ok, error, smtp_host, smtp_port, duration_ms)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`
    )
      .bind(
        now(),
        addr,
        fpr,
        ok,
        error,
        cfg.host || null,
        Number.isFinite(Number(cfg.port)) ? Number(cfg.port) : null,
        duration
      )
      .run();
  } catch (logErr) {
    // A missing migration must not silently swallow the send result, so this
    // is logged separately from the delivery failure.
    console.error('mail_log write failed:', logErr && logErr.message);
  }

  return { ok: ok === 1, error };
}

/**
 * Consume a token. Returns the verified email on success.
 *
 * @returns {Promise<{ok:true,email:string,fpr:string}|{ok:false,reason:string}>}
 */
export async function redeemVerify(env, token, ctx) {
  const db = env.DB;
  const ts = now();
  const tokenHash = await sha256(token);

  const row = await db
    .prepare(
      `SELECT key_fpr, email, expires_at, used_at, attempts
         FROM verify_tokens WHERE token_hash = ?1`
    )
    .bind(tokenHash)
    .first();

  if (!row) return { ok: false, reason: 'not-found' };
  if (row.used_at) return { ok: false, reason: 'already-used' };
  if (row.expires_at < ts) return { ok: false, reason: 'expired' };
  if (row.attempts > 10) return { ok: false, reason: 'too-many-attempts' };

  const wkd = await wkdHash(row.email);

  await db.batch([
    db.prepare(`UPDATE verify_tokens SET used_at = ?1 WHERE token_hash = ?2`).bind(ts, tokenHash),
    // Promote every UID that carries this address on this key.
    db
      .prepare(`UPDATE key_uids SET pool = 'verified' WHERE key_fpr = ?1 AND email = ?2`)
      .bind(row.key_fpr, row.email),
    // `verified` UIDs must be findable by email, so make sure they are in FTS.
    db
      .prepare(
        `INSERT INTO key_fts (uid_norm, fpr)
         SELECT uid_norm, key_fpr FROM key_uids
          WHERE key_fpr = ?1 AND email = ?2 AND pool = 'verified'`
      )
      .bind(row.key_fpr, row.email),
    // WKD only publishes verified addresses, so the row appears here rather
    // than at upload time.
    db
      .prepare(`INSERT OR IGNORE INTO wkd (hash, fpr) VALUES (?1, ?2)`)
      .bind(wkd, row.key_fpr),
  ]);

  // The key just went from "not searchable" to "searchable", so any cached
  // op=index response is now stale. Purge by path prefix; Workers Cache is
  // per-entrypoint and this Worker has a single entrypoint.
  if (ctx && ctx.cache && typeof ctx.cache.purge === 'function') {
    await ctx.cache.purge({ pathPrefixes: ['/pks/lookup'] }).catch(() => {});
  }

  return { ok: true, email: row.email, fpr: row.key_fpr };
}

/** Cron/maintenance: drop expired tokens. Keep the table tiny. */
export async function purgeExpiredTokens(env) {
  const ts = now();
  await env.DB.prepare(`DELETE FROM verify_tokens WHERE expires_at < ?1`).bind(ts - 86400).run();
  await env.DB.prepare(`DELETE FROM verify_requests WHERE at < ?1`).bind(ts - 7 * 86400).run();
}
