// @license AGPL-3.0-only
// Browser-side helpers for the /search page.
//
// The page talks to the same `op=index&options=mr` endpoint gpg uses, so the
// web search and `gpg --search-keys` can never disagree about what is visible.
// This module is plain, dependency-free JavaScript so it can be inlined into
// the page and also imported directly by the node test suite.

const HEX_RE = /^[0-9a-fA-F]+$/;

/**
 * Classify a query the way the Worker's classifySearch() does, so the page can
 * explain an empty result instead of just saying "nothing found".
 *
 * Unlike the Worker, whitespace inside a hex string is dropped first: people
 * paste fingerprints in gpg's grouped "AAE9 8865 ..." form, and sending that
 * verbatim would turn a fingerprint lookup into a full-text search.
 *
 * @returns {{kind:'fpr'|'keyid'|'unsupported'|'email'|'text'|'empty', query:string}}
 */
export function classifyQuery(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return { kind: 'empty', query: '' };

  let hex = trimmed.replace(/\s+/g, '');
  if (hex.startsWith('0x') || hex.startsWith('0X')) hex = hex.slice(2);
  if (HEX_RE.test(hex)) {
    const n = hex.length;
    if (n === 40 || n === 64) return { kind: 'fpr', query: hex.toUpperCase() };
    if (n === 16) return { kind: 'keyid', query: hex.toUpperCase() };
    if (n === 8 || n === 32) return { kind: 'unsupported', query: hex.toUpperCase() };
  }

  if (trimmed.includes('@') && !trimmed.includes(' ')) {
    return { kind: 'email', query: trimmed.toLowerCase() };
  }
  return { kind: 'text', query: trimmed };
}

/** Reverse escapeUid(): %XX sequences are UTF-8 bytes, everything else ASCII. */
export function unescapeUid(s) {
  const bytes = [];
  const enc = new TextEncoder();
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '%' && /^[0-9a-fA-F]{2}$/.test(s.slice(i + 1, i + 3))) {
      bytes.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(...enc.encode(c));
    }
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}

const num = (s) => (s && /^\d+$/.test(s) ? Number(s) : null);

/**
 * Parse an mr index (draft-gallagher §7.3.1) into plain objects.
 *
 * The Worker only emits `uid:` lines for verified identities. A `pub:` line
 * with no `uid:` lines therefore means the key exists but none of its
 * identities has been confirmed; that is surfaced as `verified: false`.
 * Such keys only ever appear for fingerprint and key ID lookups, because
 * name and address search are backed by verified identities alone.
 */
export function parseMrIndex(body) {
  const keys = [];
  let current = null;
  for (const line of String(body || '').split('\n')) {
    const f = line.trim().split(':');
    if (f[0] === 'pub') {
      current = {
        fpr: (f[1] || '').toUpperCase(),
        algo: num(f[2]),
        bits: num(f[3]),
        created: num(f[4]),
        expires: num(f[5]),
        revoked: (f[6] || '').includes('r'),
        expired: (f[6] || '').includes('e'),
        uids: [],
        verified: false,
      };
      keys.push(current);
    } else if (f[0] === 'uid' && current) {
      current.uids.push({
        uid: unescapeUid(f[1] || ''),
        created: num(f[2]),
        expires: num(f[3]),
        revoked: (f[4] || '').includes('r'),
        expired: (f[4] || '').includes('e'),
      });
      current.verified = true;
    }
  }
  return keys;
}

const ALGOS = {
  1: 'RSA',
  2: 'RSA',
  3: 'RSA',
  16: 'Elgamal',
  17: 'DSA',
  18: 'ECDH',
  19: 'ECDSA',
  22: 'EdDSA',
  25: 'X25519',
  27: 'Ed25519',
  28: 'Ed448',
};

/** "RSA 4096", "EdDSA", or "algorithm 99" for something unrecognised. */
export function describeAlgo(algo, bits) {
  const name = ALGOS[algo] || `algorithm ${algo ?? '?'}`;
  return name.startsWith('RSA') || name === 'DSA' || name === 'Elgamal'
    ? `${name} ${bits || ''}`.trim()
    : name;
}

/** Group a fingerprint in fours, the way gpg prints it. */
export function groupFpr(fpr) {
  return fpr.replace(/(.{4})(?=.)/g, '$1 ');
}

/** Unix seconds to YYYY-MM-DD (UTC), or '' when absent. */
export function isoDate(secs) {
  return secs ? new Date(secs * 1000).toISOString().slice(0, 10) : '';
}
