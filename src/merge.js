// @license AGPL-3.0-only
// v3 native-update merge.
//
// gpg --send-keys sends a complete transferable public key, but an anonymous
// uploader must never be able to replace what is stored: dropping a verified
// UID or rewriting a packet would let anyone damage someone else's key. The
// merge therefore treats the stored key as authoritative and only adds packets
// the key's own primary key has signed:
//
//   - the stored packet stream is always preserved, byte for byte
//   - a new UID is accepted only with a valid certification by the primary key
//   - a new subkey is accepted only with a valid binding signature
//   - a new signature on an existing UID/subkey is accepted only if it
//     verifies over that exact packet
//   - third-party and unsigned packets are ignored
//
// The output is normalized to the RFC 4880 transferable-key order: primary,
// direct signatures, user IDs, subkeys. If nothing new verified, the caller
// gets the stored bytes back and can treat the request as an idempotent
// duplicate.

import { packetRecords, PacketError } from './openpgp.js';
import { verifySelfSignature } from './verify.js';

const CERT_SIG_TYPES = new Set([0x10, 0x11, 0x12, 0x13, 0x30]);
const CERT_WITH_SIGNED_UID = new Set([0x10, 0x11, 0x12, 0x13]);
const SUBKEY_SIG_TYPES = new Set([0x18, 0x28]);
const DIRECT_SIG_TYPES = new Set([0x1f, 0x20]);

async function sha256Hex(bytes) {
  const d = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function u8concat(parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** Partition one key into the sections a transferable public key is made of. */
function sections(buf) {
  const recs = packetRecords(buf);
  if (recs.length === 0 || recs[0].tag !== 6) {
    throw new PacketError('first packet is not a public key');
  }
  const out = { primary: recs[0], direct: [], uids: [], subkeys: [], extras: [] };
  let current = null;
  for (const p of recs.slice(1)) {
    if (p.tag === 13) {
      current = { packet: p, sigs: [] };
      out.uids.push(current);
    } else if (p.tag === 14) {
      current = { packet: p, sigs: [] };
      out.subkeys.push(current);
    } else if (p.tag === 2) {
      (current ? current.sigs : out.direct).push(p);
    } else {
      // Unknown/unsupported packet from the stored copy: keep it, but never
      // accept new ones from an anonymous update.
      out.extras.push(p);
    }
  }
  return out;
}

function serialize(sec) {
  const parts = [sec.primary.raw];
  for (const p of sec.direct) parts.push(p.raw);
  for (const u of sec.uids) {
    parts.push(u.packet.raw);
    for (const s of u.sigs) parts.push(s.raw);
  }
  for (const k of sec.subkeys) {
    parts.push(k.packet.raw);
    for (const s of k.sigs) parts.push(s.raw);
  }
  for (const e of sec.extras) parts.push(e.raw);
  return u8concat(parts);
}

async function annotate(sec) {
  const all = [sec.primary, ...sec.direct, ...sec.extras];
  for (const u of sec.uids) all.push(u.packet, ...u.sigs);
  for (const k of sec.subkeys) all.push(k.packet, ...k.sigs);
  for (const p of all) p.h = await sha256Hex(p.body);
}

/**
 * Merge an incoming upload into the stored key.
 *
 * @param {Uint8Array} storedBuf
 * @param {Uint8Array} incomingBuf
 * @returns {Promise<{buf:Uint8Array, changed:boolean, addedUids:string[]}>}
 */
export async function mergeKeyUpdate(storedBuf, incomingBuf) {
  const stored = sections(storedBuf);
  const incoming = sections(incomingBuf);

  // Same fingerprint is checked by the caller; this guards the structure as
  // well: the primary packet itself may never be swapped.
  if (!bytesEqual(stored.primary.body, incoming.primary.body)) {
    throw new PacketError('update belongs to a different primary key');
  }

  await annotate(stored);
  await annotate(incoming);
  const version = stored.primary.body[0];
  const keyBody = stored.primary.body;

  const known = new Set();
  for (const p of stored.direct) known.add(p.h);
  const uidMap = new Map();
  for (const u of stored.uids) {
    known.add(u.packet.h);
    for (const s of u.sigs) known.add(s.h);
    uidMap.set(u.packet.h, u);
  }
  const subkeyMap = new Map();
  for (const k of stored.subkeys) {
    known.add(k.packet.h);
    for (const s of k.sigs) known.add(s.h);
    subkeyMap.set(k.packet.h, k);
  }
  for (const e of stored.extras) known.add(e.h);

  let changed = false;
  const addedUids = [];

  const verifies = (sig, target) =>
    verifySelfSignature({
      keyBody,
      sigBody: sig.body,
      uidBody: target && target.kind === 'uid' ? target.body : null,
      subkeyBody: target && target.kind === 'subkey' ? target.body : null,
      version,
    });

  // Direct signatures: key revocation (0x20) and direct key signatures (0x1f).
  for (const sig of incoming.direct) {
    if (known.has(sig.h)) continue;
    if (!DIRECT_SIG_TYPES.has(sig.body[1])) continue;
    if (!(await verifies(sig, null))) continue;
    stored.direct.push(sig);
    known.add(sig.h);
    changed = true;
  }

  // User IDs. A new UID without a valid primary-key certification is dropped:
  // otherwise anyone could attach a stranger's address to an existing key and
  // then verify it into search.
  for (const inc of incoming.uids) {
    const existing = uidMap.get(inc.packet.h);
    if (existing) {
      for (const sig of inc.sigs) {
        if (known.has(sig.h)) continue;
        if (!CERT_SIG_TYPES.has(sig.body[1])) continue;
        if (!(await verifies(sig, { kind: 'uid', body: existing.packet.body }))) continue;
        existing.sigs.push(sig);
        known.add(sig.h);
        changed = true;
      }
      continue;
    }

    const validSigs = [];
    for (const sig of inc.sigs) {
      if (!CERT_SIG_TYPES.has(sig.body[1])) continue;
      if (!(await verifies(sig, { kind: 'uid', body: inc.packet.body }))) continue;
      validSigs.push(sig);
    }
    if (!validSigs.some((s) => CERT_WITH_SIGNED_UID.has(s.body[1]))) continue;

    const section = { packet: inc.packet, sigs: validSigs };
    stored.uids.push(section);
    uidMap.set(inc.packet.h, section);
    known.add(inc.packet.h);
    for (const s of validSigs) known.add(s.h);
    addedUids.push(new TextDecoder().decode(inc.packet.body));
    changed = true;
  }

  // Subkeys. A new subkey needs a valid binding signature (0x18); bindings
  // and revocations on an existing subkey are re-verified against it.
  for (const inc of incoming.subkeys) {
    const existing = subkeyMap.get(inc.packet.h);
    if (existing) {
      for (const sig of inc.sigs) {
        if (known.has(sig.h)) continue;
        if (!SUBKEY_SIG_TYPES.has(sig.body[1])) continue;
        if (!(await verifies(sig, { kind: 'subkey', body: existing.packet.body }))) continue;
        existing.sigs.push(sig);
        known.add(sig.h);
        changed = true;
      }
      continue;
    }

    const validSigs = [];
    for (const sig of inc.sigs) {
      if (!SUBKEY_SIG_TYPES.has(sig.body[1])) continue;
      if (!(await verifies(sig, { kind: 'subkey', body: inc.packet.body }))) continue;
      validSigs.push(sig);
    }
    if (!validSigs.some((s) => s.body[1] === 0x18)) continue;

    const section = { packet: inc.packet, sigs: validSigs };
    stored.subkeys.push(section);
    subkeyMap.set(inc.packet.h, section);
    known.add(inc.packet.h);
    for (const s of validSigs) known.add(s.h);
    changed = true;
  }

  if (!changed) return { buf: storedBuf, changed: false, addedUids: [] };
  return { buf: serialize(stored), changed: true, addedUids };
}

