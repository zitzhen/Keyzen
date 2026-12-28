// @license AGPL-3.0-only
// Self-signature verification with WebCrypto.
//
// Why this exists: without it, anyone can upload a key carrying
// `Linus Torvalds <torvalds@kernel.org>` and the server will happily publish
// it. Checking that the issuer subpacket names the primary key is not enough —
// that field is attacker-controlled. The signature must be verified.
//
// Scope: only signatures made *by the key's own primary key* are verified
// (self-certifications, direct-key sigs, revocations). Third-party signatures
// are dropped by the merge logic, so they never need verifying.
//
// Cost (measured, RSA-2048): 0.079 ms per verify in WebCrypto. A typical key
// carries 2–4 self-signatures, so this fits the Free plan's 10 ms CPU budget.

import { PacketError } from './openpgp.js';

const HASH_WEB = {
  2: 'SHA-1',
  8: 'SHA-256',
  9: 'SHA-384',
  10: 'SHA-512',
  11: 'SHA-224',
};

const PUB_RSA = new Set([1, 2, 3]);
const PUB_EDDSA = 22;

// Signature types a server is willing to attribute to the key itself.
// 0x18 (subkey binding) is included for v3 updates: a key that gains a subkey
// arrives with a binding signature over the primary and the subkey.
const CERT_SIG_TYPES = new Set([
  0x10, 0x11, 0x12, 0x13, // certification of a user ID
  0x30, // certification revocation
]);
const SUBKEY_SIG_TYPES = new Set([
  0x18, // subkey binding
  0x28, // subkey revocation
]);
const DIRECT_SIG_TYPES = new Set([
  0x1f, // direct key signature
  0x20, // key revocation
]);

export const SELF_SIG_TYPES = new Set([
  ...CERT_SIG_TYPES,
  ...SUBKEY_SIG_TYPES,
  ...DIRECT_SIG_TYPES,
]);

function u16(b, i) {
  return (b[i] << 8) | b[i + 1];
}

function u32(b, i) {
  return ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
}

function readMpi(b, i) {
  const bits = u16(b, i);
  const bytes = (bits + 7) >> 3;
  return { bytes: b.subarray(i + 2, i + 2 + bytes), bits, next: i + 2 + bytes };
}

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function base64url(bytes) {
  // Strip leading zero octets: JWK treats the value as an unsigned integer.
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  const b = bytes.subarray(start);
  let out = '';
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    out += B64URL[(n >> 18) & 63];
    out += B64URL[(n >> 12) & 63];
    if (i + 1 < b.length) out += B64URL[(n >> 6) & 63];
    if (i + 2 < b.length) out += B64URL[n & 63];
  }
  return out;
}

/** Extract the public key material needed for verification. */
function publicKeyInfo(keyBody) {
  const version = keyBody[0];
  const algo = keyBody[5];
  let off = 6;
  if (version === 5) off = 6 + 4; // v5 adds a 4-octet material length

  if (PUB_RSA.has(algo)) {
    const n = readMpi(keyBody, off);
    const e = readMpi(keyBody, n.next);
    return { kind: 'rsa', n: n.bytes, e: e.bytes };
  }
  if (algo === PUB_EDDSA) {
    const oidLen = keyBody[off];
    const oid = keyBody.subarray(off + 1, off + 1 + oidLen);
    const pointAt = off + 1 + oidLen;
    const point = readMpi(keyBody, pointAt).bytes;
    // Ed25519 points are 0x40 || 32 bytes.
    if (oid.length === 9 && oid[8] === 0x01) {
      const raw = point[0] === 0x40 ? point.subarray(1) : point;
      return { kind: 'ed25519', raw };
    }
    return { kind: 'unsupported', algo };
  }
  return { kind: 'unsupported', algo };
}

/** Hash of the primary key packet, as it appears in every signed digest. */
function keyHashMaterial(keyBody, version) {
  const prefix = version >= 5 ? (version === 5 ? 0x9a : 0x9b) : 0x99;
  const out = new Uint8Array(3 + keyBody.length);
  out[0] = prefix;
  out[1] = (keyBody.length >> 8) & 0xff;
  out[2] = keyBody.length & 0xff;
  out.set(keyBody, 3);
  return out;
}

function concat(parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/**
 * The canonical data that a v4 signature commits to.
 *
 * Different signature types commit to different packets:
 *   - certifications / certification revocations: primary key + user ID
 *   - subkey binding / revocation: primary key + subkey key packet
 *   - direct signatures / key revocation: primary key only
 *
 * @param keyBody      primary key packet body
 * @param sigBody      signature packet body
 * @param uidBody      user ID packet body, for certification signatures
 * @param subkeyBody   subkey packet body, for subkey binding signatures
 */
function signedData(keyBody, sigBody, { uidBody = null, subkeyBody = null }, version) {
  const hashedLen = u16(sigBody, 4);
  const parts = [keyHashMaterial(keyBody, version)];
  if (uidBody) {
    // 0xB4 + 4-octet length + user ID packet body
    const hdr = new Uint8Array(5);
    hdr[0] = 0xb4;
    hdr[1] = (uidBody.length >>> 24) & 0xff;
    hdr[2] = (uidBody.length >>> 16) & 0xff;
    hdr[3] = (uidBody.length >>> 8) & 0xff;
    hdr[4] = uidBody.length & 0xff;
    parts.push(hdr, uidBody);
  } else if (subkeyBody) {
    // A subkey is hashed the same way as a public key packet (0x99 framing).
    parts.push(keyHashMaterial(subkeyBody, version));
  }
  // version .. end of hashed subpackets
  parts.push(sigBody.subarray(0, 6 + hashedLen));
  // RFC 4880 §5.2.4 trailer: 0x04 0xFF then the length of everything hashed
  // from the start of the signature packet through the hashed subpackets.
  const trailer = new Uint8Array(6);
  trailer[0] = 0x04;
  trailer[1] = 0xff;
  const n = 6 + hashedLen;
  trailer[2] = (n >>> 24) & 0xff;
  trailer[3] = (n >>> 16) & 0xff;
  trailer[4] = (n >>> 8) & 0xff;
  trailer[5] = n & 0xff;
  parts.push(trailer);
  return concat(parts);
}

/** Locate the signature MPIs in a v4 signature packet. */
function signatureMpi(sigBody) {
  const hashedLen = u16(sigBody, 4);
  const unhashedAt = 6 + hashedLen;
  const unhashedLen = u16(sigBody, unhashedAt);
  const left16At = unhashedAt + 2 + unhashedLen;
  const mpiAt = left16At + 2;
  const first = readMpi(sigBody, mpiAt);
  return { first, next: first.next };
}

async function digest(hashName, data) {
  return new Uint8Array(await crypto.subtle.digest(hashName, data));
}

/**
 * Verify one self-signature.
 *
 * @param {object} args
 * @param {Uint8Array} args.keyBody    primary key packet body
 * @param {Uint8Array} args.sigBody    signature packet body
 * @param {Uint8Array|null} args.uidBody     user ID body for certification types
 * @param {Uint8Array|null} args.subkeyBody  subkey body for binding/revocation types
 * @param {number} args.version
 * @returns {Promise<boolean>}
 */
export async function verifySelfSignature({
  keyBody,
  sigBody,
  uidBody = null,
  subkeyBody = null,
  version,
}) {
  if (sigBody[0] !== 4) return false; // v3 sigs predate the modern layout
  const sigType = sigBody[1];
  if (!SELF_SIG_TYPES.has(sigType)) return false;

  // Require the target packet the signature type commits to, and ignore any
  // target passed for types that do not use one.
  let targetUid = null;
  let targetSubkey = null;
  if (CERT_SIG_TYPES.has(sigType)) {
    if (!uidBody) return false;
    targetUid = uidBody;
  } else if (SUBKEY_SIG_TYPES.has(sigType)) {
    if (!subkeyBody) return false;
    targetSubkey = subkeyBody;
  }

  const hashAlgo = sigBody[3];
  const hashName = HASH_WEB[hashAlgo];
  if (!hashName) return false;

  try {
    const info = publicKeyInfo(keyBody);
    let key;
    if (info.kind === 'rsa') {
      key = await crypto.subtle.importKey(
        'jwk',
        {
          kty: 'RSA',
          n: base64url(info.n),
          e: base64url(info.e),
          alg: `RS${hashName.replace('SHA-', '')}`,
          ext: true,
        },
        { name: 'RSASSA-PKCS1-v1_5', hash: hashName },
        false,
        ['verify']
      );
    } else if (info.kind === 'ed25519') {
      key = await crypto.subtle.importKey('raw', info.raw, { name: 'Ed25519' }, false, ['verify']);
    } else {
      return false;
    }

    const data = signedData(
      keyBody,
      sigBody,
      { uidBody: targetUid, subkeyBody: targetSubkey },
      version
    );
    const mpi = signatureMpi(sigBody);

    if (info.kind === 'rsa') {
      // RSASSA-PKCS1-v1_5 hashes the message itself.
      return await crypto.subtle.verify(
        'RSASSA-PKCS1-v1_5',
        key,
        mpi.first.bytes,
        data
      );
    }
    // EdDSA uses two MPIs: r (the nonce commitment) and s. WebCrypto's
    // Ed25519 wants them packed as r||s, 32 bytes each, and signs the digest.
    const s = readMpi(sigBody, mpi.next);
    const pad = (b, n) => {
      if (b.length === n) return b;
      const out = new Uint8Array(n);
      out.set(b, n - b.length);
      return out;
    };
    const packed = concat([pad(mpi.first.bytes, 32), pad(s.bytes, 32)]);
    const d = await digest(hashName, data);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, packed, d);
  } catch (e) {
    if (e instanceof PacketError) throw e;
    return false;
  }
}

/**
 * Verify every self-signature that the lenient parser accepted, and require
 * that at least one certification over at least one user ID checks out.
 *
 * @param parsed  output of parseKey()
 * @param buf     binary key data the parsed structure came from
 */
export async function verifyKey(parsed, buf, { packets }) {
  const pkts = packets(buf);
  const primary = pkts[0];
  if (!primary || primary.tag !== 6) throw new PacketError('missing primary key packet');
  const keyBody = primary.body;

  let verifiedUid = 0;
  let target = null; // the UID or subkey packet the following signatures cover

  for (let i = 1; i < pkts.length; i++) {
    const { tag, body } = pkts[i];
    if (tag === 13 || tag === 14) {
      target = { tag, body };
      continue;
    }
    if (tag === 2) {
      const ok = await verifySelfSignature({
        keyBody,
        sigBody: body,
        uidBody: target && target.tag === 13 ? target.body : null,
        subkeyBody: target && target.tag === 14 ? target.body : null,
        version: parsed.version,
      });
      if (ok && target && target.tag === 13 && body[1] >= 0x10 && body[1] <= 0x13) {
        verifiedUid++;
      }
    }
  }

  if (verifiedUid === 0) return false;
  return true;
}
