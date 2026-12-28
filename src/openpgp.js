// @license AGPL-3.0-only
// Minimal OpenPGP packet reader: enough to build HKP index records without
// pulling a full crypto library into the Worker bundle.
//
// Design constraint: this must stay well under a few hundred microseconds for
// a 100 KiB key, because Workers Free gives 10 ms of CPU per request and a
// single /pks/add can carry several keys.

const ALGO = {
  1: 'RSA', 2: 'RSA', 3: 'RSA',
  16: 'ELG', 17: 'DSA', 18: 'ECDH', 19: 'ECDSA', 20: 'ELG',
  21: 'DH', 22: 'EdDSA', 23: 'AEDH', 24: 'AEDSA',
  25: 'X25519', 26: 'X448', 27: 'Ed25519', 28: 'Ed448',
};

// PKESK/self-sig packet types we care about.
const SIGTYPE_KEY_REVOKE = 0x20;
const SIGTYPE_SUBKEY_REVOKE = 0x28;
const SIGTYPE_UID_REVOKE = 0x30;
const SIGTYPE_DIRECT = 0x1f;
const SIGTYPE_CERT = [0x10, 0x11, 0x12, 0x13];

const SUBC_ISSUER_FPR = 33;
const SUBC_KEY_EXPIRE = 9;
const SUBC_SIG_EXPIRE = 3;

class PacketError extends Error {}

/** Decode a binary OpenPGP payload from ASCII armor (RFC 4880 §6.2).
 *  Concatenated armor blocks are decoded and joined, which is what a
 *  multi-key HKP response looks like once dearmored. */
export function dearmor(text) {
  const lines = String(text).split(/\r?\n/);
  const chunks = [];
  let body = [];
  let inside = false;
  let sawBegin = false;

  const flush = () => {
    if (body.length) {
      const joined = body.join('');
      const bin =
        typeof atob === 'function'
          ? atob(joined)
          : Buffer.from(joined, 'base64').toString('binary');
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      chunks.push(out);
    }
    body = [];
  };

  for (const raw of lines) {
    const line = raw.trim();
    if (line.startsWith('-----BEGIN')) {
      if (inside) flush();
      inside = true;
      sawBegin = true;
      continue;
    }
    if (line.startsWith('-----END')) {
      if (inside) flush();
      inside = false;
      continue;
    }
    if (!inside || line === '') continue;
    // Armor headers look like "Key: value"; the blank line already ends them.
    if (/^[A-Za-z][A-Za-z0-9-]*: /.test(line)) continue;
    if (line.startsWith('=')) continue; // CRC24 checksum line
    body.push(line);
  }

  if (!sawBegin) throw new PacketError('not armored');
  if (chunks.length === 0) throw new PacketError('empty armor');
  if (chunks.length === 1) return chunks[0];

  const total = chunks.reduce((n, c) => n + c.length, 0);
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.length;
  }
  return merged;
}

function utf8(bytes) {
  if (typeof TextDecoder === 'function') return new TextDecoder().decode(bytes);
  return Buffer.from(bytes).toString('utf8');
}

/** RFC 4880 §4.2.2 new-format body length. Returns [length, headerBytes]. */
function readNewLength(buf, i) {
  const o1 = buf[i];
  if (o1 === undefined) throw new PacketError('truncated length');
  if (o1 < 192) return [o1, 1];
  if (o1 < 224) {
    const o2 = buf[i + 1];
    if (o2 === undefined) throw new PacketError('truncated length');
    return [(o1 - 192) * 256 + o2 + 192, 2];
  }
  if (o1 === 255) {
    const n =
      ((buf[i + 1] << 24) | (buf[i + 2] << 16) | (buf[i + 3] << 8) | buf[i + 4]) >>> 0;
    return [n, 5];
  }
  // Partial body lengths (streaming): not valid for stored keys.
  throw new PacketError('partial body length not allowed');
}

function readOldLength(buf, i, lenType) {
  if (lenType === 0) return [buf[i], 1];
  if (lenType === 1) return [(buf[i] << 8) | buf[i + 1], 2];
  if (lenType === 2) {
    return [
      ((buf[i] << 24) | (buf[i + 1] << 16) | (buf[i + 2] << 8) | buf[i + 3]) >>> 0,
      4,
    ];
  }
  throw new PacketError('indeterminate length not allowed');
}

/**
 * Walk the packet stream, keeping each packet's original bytes as well as its
 * tag and body. The raw slice is what lets the v3 update merge preserve stored
 * packets byte for byte instead of re-encoding them.
 * @returns {Array<{tag:number, body:Uint8Array, raw:Uint8Array}>}
 */
export function packetRecords(buf) {
  const out = [];
  let i = 0;
  while (i < buf.length) {
    const hdr = buf[i];
    if (!(hdr & 0x80)) throw new PacketError(`bad packet header at ${i}`);
    let tag, len, hlen;
    if (hdr & 0x40) {
      tag = hdr & 0x3f;
      const [l, n] = readNewLength(buf, i + 1);
      len = l;
      hlen = 1 + n;
    } else {
      tag = (hdr >> 2) & 0x0f;
      const [l, n] = readOldLength(buf, i + 1, hdr & 0x03);
      len = l;
      hlen = 1 + n;
    }
    const start = i + hlen;
    const end = start + len;
    if (end > buf.length) throw new PacketError(`truncated packet tag=${tag} at ${i}`);
    out.push({ tag, body: buf.subarray(start, end), raw: buf.subarray(i, end) });
    i = end;
  }
  return out;
}

/**
 * Walk the packet stream.
 * @returns {Array<{tag:number, body:Uint8Array}>}
 */
export function packets(buf) {
  return packetRecords(buf).map(({ tag, body }) => ({ tag, body }));
}

/** RFC 9580 §5.5.2 / RFC 4880 §12.2 fingerprint for v4, SHA-256 framing for v5/v6. */
export async function fingerprint(keyBody, version) {
  const prefix = version >= 5 ? (version === 5 ? 0x9a : 0x9b) : 0x99;
  const framed = new Uint8Array(3 + keyBody.length);
  framed[0] = prefix;
  framed[1] = (keyBody.length >> 8) & 0xff;
  framed[2] = keyBody.length & 0xff;
  framed.set(keyBody, 3);
  const algo = version >= 5 ? 'SHA-256' : 'SHA-1';
  const digest = await crypto.subtle.digest(algo, framed);
  return toHex(new Uint8Array(digest)).toUpperCase();
}

export function toHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

function u32(b, i) {
  return ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
}

function u16(b, i) {
  return (b[i] << 8) | b[i + 1];
}

/** Read an MPI (RFC 4880 §3.2) and return its bit length plus the bytes consumed. */
function readMpi(b, i) {
  const bits = u16(b, i);
  const bytes = (bits + 7) >> 3;
  return { bits, next: i + 2 + bytes };
}

function mpiBits(b, i) {
  return u16(b, i);
}

/** Parse the public-key packet body (tag 6 or 14). */
function parsePublicKey(body) {
  const version = body[0];
  if (version !== 4 && version !== 5 && version !== 6) {
    throw new PacketError(`unsupported key version ${version}`);
  }
  const created = u32(body, 1);
  const algo = body[5];
  let offset = 6;
  let bits = 0;

  if (algo === 1 || algo === 2 || algo === 3) {
    bits = mpiBits(body, offset);
  } else if (algo === 16 || algo === 20) {
    bits = mpiBits(body, offset);
  } else if (algo === 17) {
    bits = mpiBits(body, offset);
  } else if (algo === 18 || algo === 19) {
    // ECDH/ECDSA: OID length + OID, then a point. Report the curve size.
    const oidLen = body[offset];
    const oid = body.subarray(offset + 1, offset + 1 + oidLen);
    bits = curveBits(oid);
  } else if (algo === 22) {
    const oidLen = body[offset];
    const oid = body.subarray(offset + 1, offset + 1 + oidLen);
    bits = curveBits(oid);
  } else if (algo === 25 || algo === 26 || algo === 27 || algo === 28) {
    // Modern native curves carry no MPI length.
    bits = { 25: 255, 26: 448, 27: 255, 28: 448 }[algo] ?? 0;
  } else {
    // Unknown algorithm: leave bits as 0 rather than guessing.
    bits = 0;
  }
  return { version, created, algo, algoName: ALGO[algo] ?? `algo${algo}`, bits };
}

// OID to nominal bit size.
//
// Two dialects are in circulation for the same curves. RFC 8410 registers
// 1.3.101.110-113 (2b0601040197550105xx), while GnuPG and libgcrypt emit the
// older 1.3.6.1.4.1.11591.15.1 (2b06010401da470f01) for Ed25519. Real keys use
// the libgcrypt form: a table with only the RFC OIDs reports bit size 0, and the
// index then advertises "0 bit" keys to clients.
const CURVES = {
  // NIST
  '2a8648ce3d030107': 256, // P-256
  '2b81040022': 384, // P-384
  '2b81040023': 521, // P-521
  // RFC 8410 names
  '2b060104019755010501': 255, // Ed25519 (RFC 8410)
  '2b060104019755010502': 448, // Ed448 (RFC 8410)
  '2b060104019755010506': 255, // X25519 (RFC 8410)
  '2b060104019755010507': 448, // X448 (RFC 8410)
  // libgcrypt aliases, which GnuPG actually emits
  '2b06010401da470f01': 255, // Ed25519 (libgcrypt 1.3.6.1.4.1.11591.15.1)
  '2b060104019755010508': 255, // X25519 (legacy)
  // Brainpool, used by some German deployments
  '2b2403030208010107': 256, // brainpoolP256r1
  '2b240303020801010b': 384, // brainpoolP384r1
  '2b240303020801010d': 512, // brainpoolP512r1
};

function curveBits(oid) {
  return CURVES[toHex(oid)] ?? 0;
}

/** Parse signature subpackets far enough to get expiry and issuer. */
function parseSignature(body) {
  const version = body[0];
  let hashedLen, hashedStart, unhashedLen, unhashedStart;
  let sigType, created = 0;
  if (version === 3) {
    // version | hashed-len | sig-type | created(4) | issuer(8) | pk-alg | hash-alg | left16
    sigType = body[2];
    created = u32(body, 3);
    hashedLen = 0;
    hashedStart = 0;
    unhashedLen = u16(body, 19);
    unhashedStart = 21;
  } else if (version === 4) {
    // version | sig-type | pk-alg | hash-alg | hashed-len(2) | hashed | unhashed-len(2) | unhashed
    sigType = body[1];
    hashedLen = u16(body, 4);
    hashedStart = 6;
    unhashedStart = hashedStart + hashedLen;
    unhashedLen = u16(body, unhashedStart);
    unhashedStart += 2;
  } else if (version === 5 || version === 6) {
    // Same layout as v4 but the hashed/unhashed lengths are 4 octets.
    sigType = body[1];
    hashedLen = u32(body, 4);
    hashedStart = 8;
    unhashedStart = hashedStart + hashedLen;
    unhashedLen = u32(body, unhashedStart);
    unhashedStart += 4;
  } else {
    return null;
  }

  const out = {
    version,
    sigType,
    created,
    keyExpire: 0,
    sigExpire: 0,
    issuerFpr: null,
    issuerKeyId: null,
  };

  // RFC 4880 §5.2.3.1: a subpacket's length covers the type octet and the
  // data, but not the length octets themselves.
  const readSubs = (start, len) => {
    let i = start;
    const end = Math.min(start + len, body.length);
    while (i < end) {
      const o1 = body[i];
      if (o1 === undefined) return;
      let size, hlen;
      if (o1 < 192) {
        size = o1;
        hlen = 1;
      } else if (o1 < 255) {
        const o2 = body[i + 1];
        if (o2 === undefined) return;
        size = (o1 - 192) * 256 + o2 + 192;
        hlen = 2;
      } else {
        if (i + 5 > end) return;
        size = u32(body, i + 1);
        hlen = 5;
      }
      const typeAt = i + hlen;
      if (typeAt >= end || size < 1) return;
      const type = body[typeAt];
      const dataStart = typeAt + 1;
      const dataLen = size - 1;
      if (dataStart + dataLen > end) return;
      const data = body.subarray(dataStart, dataStart + dataLen);
      const t = type & 0x7f;
      if (t === SUBC_CREATED_AT) out.created = u32(data, 0);
      else if (t === SUBC_KEY_EXPIRE) out.keyExpire = u32(data, 0);
      else if (t === SUBC_SIG_EXPIRE) out.sigExpire = u32(data, 0);
      else if (t === SUBC_ISSUER_FPR) {
        // first octet is the key version, then the fingerprint
        out.issuerFpr = toHex(data.subarray(1)).toUpperCase();
      } else if (t === SUBC_ISSUER_KEYID) out.issuerKeyId = toHex(data).toUpperCase();
      i = dataStart + dataLen;
    }
  };

  if (version !== 3) {
    readSubs(hashedStart, hashedLen);
    // Unhashed subpackets are attacker-controlled; use them only to fill gaps
    // in the issuer, never to override hashed metadata.
    const saved = { created: out.created, keyExpire: out.keyExpire };
    readSubs(unhashedStart, unhashedLen);
    out.created = saved.created;
    out.keyExpire = saved.keyExpire;
  }
  return out;
}

const SUBC_CREATED_AT = 2;
const SUBC_ISSUER_KEYID = 16;

/**
 * Parse one transferable public key (the first key packet plus everything up to
 * the next primary key packet).
 *
 * @param {Uint8Array} buf binary OpenPGP data for a single key
 * @returns {Promise<object>} normalized key record
 */
export async function parseKey(buf) {
  const pkts = packets(buf);
  const first = pkts[0];
  if (!first || first.tag !== 6) throw new PacketError('first packet is not a public key');

  const primary = parsePublicKey(first.body);
  const fpr = await fingerprint(first.body, primary.version);
  const key = {
    version: primary.version,
    fpr,
    keyid: fpr.slice(-16),
    algo: primary.algo,
    bits: primary.bits,
    created: primary.created,
    expires: 0,
    revoked: false,
    uids: [],
    subkeys: 0,
    packets: pkts.length,
    bytes: buf.length,
  };

  let currentUid = null;
  let keySigned = false;
  for (let i = 1; i < pkts.length; i++) {
    const { tag, body } = pkts[i];
    if (tag === 13) {
      // A user ID packet's body is the raw text; there is no length prefix.
      const raw = utf8(body);
      currentUid = { uid: raw, created: 0, expires: 0, revoked: false };
      key.uids.push(currentUid);
      continue;
    }
    if (tag === 14) {
      key.subkeys++;
      currentUid = null;
      continue;
    }
    if (tag !== 2) continue;
    const sig = parseSignature(body);
    if (!sig) continue;

    const selfSig =
      sig.sigType === SIGTYPE_DIRECT ||
      SIGTYPE_CERT.includes(sig.sigType) ||
      sig.sigType === SIGTYPE_KEY_REVOKE ||
      sig.sigType === SIGTYPE_SUBKEY_REVOKE ||
      sig.sigType === SIGTYPE_UID_REVOKE;
    if (!selfSig) continue;
    // Only trust signatures issued by the primary key itself.
    const issuer = sig.issuerFpr ? sig.issuerFpr.slice(-16) : sig.issuerKeyId;
    if (issuer && issuer.toUpperCase() !== key.keyid) continue;

    if (sig.sigType === SIGTYPE_KEY_REVOKE) key.revoked = true;
    if (sig.sigType === SIGTYPE_UID_REVOKE && currentUid) currentUid.revoked = true;
    if (sig.sigType === SIGTYPE_DIRECT && sig.keyExpire) {
      key.expires = sig.created + sig.keyExpire;
    }
    if (SIGTYPE_CERT.includes(sig.sigType) && currentUid) {
      currentUid.created = sig.created;
      if (sig.keyExpire) key.expires = sig.created + sig.keyExpire;
      keySigned = true;
    }
  }

  // A transferable public key must carry at least one self-certification.
  if (!keySigned) throw new PacketError('no self-signature found');
  return key;
}

/** Split a concatenated stream into individual transferable public keys. */
export function splitKeys(buf) {
  const pkts = packets(buf);
  const groups = [];
  let start = 0;
  let current = null;
  let cursor = 0;
  for (const { tag } of pkts) {
    const size = packetTotalSize(buf, cursor);
    if (tag === 6 && current !== null) {
      groups.push(buf.subarray(start, cursor));
      start = cursor;
    }
    if (tag === 6) current = cursor;
    cursor += size;
  }
  if (start < buf.length) groups.push(buf.subarray(start));
  return groups;
}

function packetTotalSize(buf, i) {
  const hdr = buf[i];
  if (hdr & 0x40) {
    const [len, n] = readNewLength(buf, i + 1);
    return 1 + n + len;
  }
  const [len, n] = readOldLength(buf, i + 1, hdr & 0x03);
  return 1 + n + len;
}

/** Percent-escape a UID for an mr `uid:` line (draft-gallagher §7.3.1). */
export function escapeUid(uid) {
  let out = '';
  const bytes = new TextEncoder().encode(uid);
  for (const b of bytes) {
    if (b === 0x25 || b === 0x3a || b < 0x20 || b > 0x7e) {
      out += '%' + b.toString(16).toUpperCase().padStart(2, '0');
    } else {
      out += String.fromCharCode(b);
    }
  }
  return out;
}

/**
 * Render the machine-readable index (draft-shaw §5.2 / draft-gallagher §7.3.1).
 * `info:` must be the first line; gpg rejects a document starting with '<'.
 */
export function renderIndex(keys, { now = Math.floor(Date.now() / 1000) } = {}) {
  const lines = [`info:1:${keys.length}`];
  for (const k of keys) lines.push(...indexLines(k, now));
  return lines.join('\n') + '\n';
}

function indexLines(k, now) {
  const flags = [];
  if (k.revoked) flags.push('r');
  if (k.expires && k.expires <= now) flags.push('e');
  const out = [
    [
      'pub',
      k.fpr,
      String(k.algo),
      String(k.bits),
      String(k.created),
      k.expires ? String(k.expires) : '',
      flags.join(''),
    ].join(':'),
  ];
  for (const u of k.uids) {
    if (!u.uid) continue;
    const uflags = u.revoked ? 'r' : u.expires && u.expires <= now ? 'e' : '';
    out.push(
      ['uid', escapeUid(u.uid), String(u.created || ''), u.expires ? String(u.expires) : '', uflags].join(
        ':'
      )
    );
  }
  return out;
}

/**
 * Build the mr index from metadata already stored in D1.
 *
 * This is the production path for op=index: re-reading every key from R2 and
 * re-parsing it costs ~0.5 ms per key, which blows the Free plan's 10 ms CPU
 * budget at the 21-key cap (measured: 10.7 ms). The parsed metadata was
 * captured at upload time, so serving the index needs no key material at all.
 *
 * @param {Array<{fpr,algo,bits,created,expires,revoked}>} keyRows
 * @param {Array<{key_fpr,uid,created,expires,revoked}>} uidRows
 */
export function renderIndexFromRows(keyRows, uidRows, { now = Math.floor(Date.now() / 1000) } = {}) {
  const byKey = new Map();
  for (const u of uidRows) {
    if (!byKey.has(u.key_fpr)) byKey.set(u.key_fpr, []);
    byKey.get(u.key_fpr).push(u);
  }
  const lines = [`info:1:${keyRows.length}`];
  for (const k of keyRows) {
    lines.push(...indexLines({ ...k, uids: byKey.get(k.fpr) || [] }, now));
  }
  return lines.join('\n') + '\n';
}

export { PacketError };

// ---------------------------------------------------------------------------
// WKD (draft-koch-openpgp-webkey-service)
// ---------------------------------------------------------------------------

const ZB32 = 'ybndrfg8ejkmcpqxot1uwisza345h769';

/** RFC 6189 z-base-32: 5 bits per character, no padding. */
export function zbase32(bytes) {
  let out = '';
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += ZB32[(acc >> bits) & 0x1f];
    }
  }
  if (bits > 0) out += ZB32[(acc << (5 - bits)) & 0x1f];
  return out;
}

/**
 * The WKD lookup hash for an address.
 *
 * Verified against the vector published in the draft:
 *   joe.doe  ->  iy9q119eutrkn8s1mk4r39qejnbu3n5q
 *
 * Only the local part is hashed, lowercased. The result is always 32 chars.
 */
export async function wkdHash(email) {
  const local = String(email).toLowerCase().split('@')[0];
  const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(local));
  return zbase32(new Uint8Array(digest));
}
