import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import {
  dearmor,
  packets,
  parseKey,
  splitKeys,
  escapeUid,
  renderIndex,
  fingerprint,
} from '../src/openpgp.js';

const fixture = (name) =>
  readFileSync(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)));

const ED = fixture('ed25519.asc').toString();
const RSA2 = fixture('rsa2uids.asc').toString();

test('dearmor rejects non-armored input', () => {
  assert.throws(() => dearmor('hello'), /not armored/);
});

test('dearmor handles CRLF and armor headers', () => {
  const crlf = ED.replace(/\n/g, '\r\n');
  assert.deepEqual([...dearmor(crlf)], [...dearmor(ED)]);
});

test('dearmor strips armor headers and the CRC24 line', () => {
  // Build an armor block by hand so the checksum line is unambiguous.
  const bin = fixture('ed25519.gpg');
  const b64 = Buffer.from(bin).toString('base64').replace(/(.{64})/g, '$1\n');
  const armored = [
    '-----BEGIN PGP PUBLIC KEY BLOCK-----',
    'Comment: synthetic',
    '',
    b64.trim(),
    '=abcd',
    '-----END PGP PUBLIC KEY BLOCK-----',
  ].join('\n');
  const back = dearmor(armored);
  assert.deepEqual([...back], [...bin]);
  assert.equal(packets(back)[0].tag, 6);
});

test('packets walks the whole stream without losing bytes', () => {
  const buf = dearmor(RSA2);
  const pkts = packets(buf);
  assert.ok(pkts.length >= 4, `expected several packets, got ${pkts.length}`);
  const total = pkts.reduce((n, p) => n + p.body.length, 0);
  assert.ok(total <= buf.length);
  for (const p of pkts) assert.ok(p.tag > 0 && p.tag < 64);
});

test('parseKey derives a v4 fingerprint matching gpg', async () => {
  const expected = fixture('ed25519.fpr').toString().trim();
  const key = await parseKey(dearmor(ED));
  assert.equal(key.fpr, expected);
  assert.equal(key.keyid, expected.slice(-16));
  assert.equal(key.version, 4);
  assert.equal(key.uids.length, 1);
  assert.match(key.uids[0].uid, /Keyzen Test/);
});

test('fingerprint is SHA-1 over the 0x99 framing for v4', async () => {
  const buf = dearmor(ED);
  const [first] = packets(buf);
  const fpr = await fingerprint(first.body, 4);
  assert.equal(fpr.length, 40);
  assert.equal(fpr, fixture('ed25519.fpr').toString().trim());
});

test('parseKey keeps every uid in upload order', async () => {
  const key = await parseKey(dearmor(RSA2));
  assert.equal(key.uids.length, 2);
  const uids = key.uids.map((u) => u.uid).join('|');
  assert.match(uids, /rsa2@keyzen\.example/);
  assert.match(uids, /rsa@keyzen\.example/);
  assert.equal(key.algo, 1);
  assert.equal(key.bits, 2048);
  assert.ok(key.expires > 0, 'expiry from the self-signature');
});

test('parseKey rejects a stream whose first packet is not a public key', async () => {
  const pkts = packets(dearmor(ED));
  const sigOnly = pkts.filter((p) => p.tag === 2);
  assert.ok(sigOnly.length > 0);
  const raw = new Uint8Array([0xc2, 0x03, 0x04, 0x11, 0x00]);
  await assert.rejects(() => parseKey(raw), /first packet is not a public key/);
});

test('splitKeys separates two concatenated keys', () => {
  const a = fixture('ed25519.gpg');
  const joined = new Uint8Array(a.length * 2);
  joined.set(a, 0);
  joined.set(a, a.length);
  const groups = splitKeys(joined);
  assert.equal(groups.length, 2);
  assert.equal(groups[0].length, a.length);
});

test('escapeUid percent-escapes colon, percent and non-ASCII', () => {
  assert.equal(escapeUid('A:B'), 'A%3AB');
  assert.equal(escapeUid('100%'), '100%25');
  assert.equal(escapeUid('中'), '%E4%B8%AD');
  assert.equal(escapeUid('plain <a@b.c>'), 'plain <a@b.c>');
});

test('renderIndex emits info first and no 0x prefix', async () => {
  const key = await parseKey(dearmor(ED));
  const out = renderIndex([key]);
  const lines = out.trim().split('\n');
  assert.equal(lines[0], 'info:1:1');
  const pub = lines[1].split(':');
  assert.equal(pub[0], 'pub');
  assert.equal(pub[1], key.fpr);
  assert.ok(!pub[1].startsWith('0x'));
  assert.equal(pub[1], pub[1].toUpperCase());
  assert.equal(pub[2], String(key.algo));
  assert.equal(pub[3], String(key.bits));
  assert.ok(/^\d+$/.test(pub[4]));
  assert.equal(lines[2].split(':')[0], 'uid');
});

test('renderIndex marks expired keys with the e flag', async () => {
  const key = await parseKey(dearmor(RSA2));
  const far = renderIndex([key], { now: key.expires + 1 });
  const pub = far.trim().split('\n')[1].split(':');
  assert.equal(pub[6], 'e');
  const near = renderIndex([key], { now: key.created });
  assert.equal(near.trim().split('\n')[1].split(':')[6], '');
});

test('renderIndex escapes uid separators', async () => {
  const key = await parseKey(dearmor(ED));
  key.uids = [{ uid: 'Weird: Name% <x@y.z>', created: key.created, expires: 0, revoked: false }];
  const out = renderIndex([key]);
  const uidLine = out.split('\n')[2];
  assert.ok(!uidLine.includes('Weird: Name'));
  assert.ok(uidLine.includes('Weird%3A Name%25'));
});

// ---------------------------------------------------------------------------
// Curve bit sizes.
//
// GnuPG emits the libgcrypt OID for Ed25519 (1.3.6.1.4.1.11591.15.1), not the
// RFC 8410 one. A table with only the RFC OIDs reports 0 bits, and the index
// then advertises "0 bit" keys, which is what real gpg-generated keys produced
// before this was fixed.
// ---------------------------------------------------------------------------

test('Ed25519 reports a bit size, not 0', async () => {
  const key = await parseKey(dearmor(ED));
  assert.equal(key.algo, 22, 'EdDSA');
  assert.equal(key.bits, 255, 'Ed25519 must report its curve size');
  assert.ok(key.bits > 0, 'a zero bit size would be rendered into the index');
});

test('the index never advertises a zero-bit key', async () => {
  const key = await parseKey(dearmor(ED));
  const pub = renderIndex([key]).trim().split('\n')[1].split(':');
  assert.equal(pub[2], '22');
  assert.equal(pub[3], '255');
  assert.notEqual(pub[3], '0');
});
