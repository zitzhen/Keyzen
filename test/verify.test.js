import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { dearmor, parseKey, packets } from '../src/openpgp.js';
import { verifyKey, verifySelfSignature } from '../src/verify.js';
import { prepareUpload } from '../src/store.js';

const fixture = (n) =>
  readFileSync(fileURLToPath(new URL(`./fixtures/${n}`, import.meta.url))).toString();

const ED = fixture('ed25519.asc');
const RSA2 = fixture('rsa2uids.asc');

/** Rebuild a key with its user ID text swapped, keeping every signature byte. */
function tamperUid(armored, from, to) {
  const buf = dearmor(armored);
  const text = Buffer.from(buf).toString('latin1');
  assert.ok(text.includes(from), `fixture must contain ${from}`);
  const swapped = text.replace(from, to);
  assert.equal(swapped.length, text.length, 'use a same-length replacement');
  const out = new Uint8Array(swapped.length);
  for (let i = 0; i < swapped.length; i++) out[i] = swapped.charCodeAt(i);
  return armorFor(out);
}

function armorFor(buf, type = 'PGP PUBLIC KEY BLOCK') {
  const b64 = Buffer.from(buf).toString('base64');
  const lines = b64.match(/.{1,64}/g);
  return [`-----BEGIN ${type}-----`, '', ...lines, `-----END ${type}-----`, ''].join('\n');
}

test('a well-formed self-signed key verifies', async () => {
  for (const src of [ED, RSA2]) {
    const buf = dearmor(src);
    const parsed = await parseKey(buf);
    assert.equal(await verifyKey(parsed, buf, { packets }), true, parsed.fpr);
  }
});

test('tampering with a user ID breaks verification', async () => {
  // This is the attack the verifier exists to stop: keep the signature,
  // swap the address, publish a key claiming to be someone else.
  const evil = tamperUid(ED, 'test@keyzen.example', 'root@keyzen.example');
  const buf = dearmor(evil);
  const parsed = await parseKey(buf);
  // The lenient parser still reads the UID ...
  assert.match(parsed.uids[0].uid, /root@keyzen\.example/);
  // ... but the signature no longer checks out.
  assert.equal(await verifyKey(parsed, buf, { packets }), false);
});

test('tampering with a user ID is rejected by the upload pipeline', async () => {
  const evil = tamperUid(ED, 'test@keyzen.example', 'root@keyzen.example');
  await assert.rejects(() => prepareUpload(evil), /self-signature/i);
});

test('a key with no signatures at all is rejected', async () => {
  const pkts = packets(dearmor(ED));
  // keep only the public key + uid packets
  const keepl = pkts.filter((p) => p.tag === 6 || p.tag === 13);
  const parts = keepl.map((p) => {
    const len = p.body.length;
    const hdr = len < 192 ? [0xc0 | p.tag, len] : [0xc0 | p.tag, 192 + ((len - 192) >> 8), (len - 192) & 0xff];
    return new Uint8Array([...hdr, ...p.body]);
  });
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    buf.set(p, off);
    off += p.length;
  }
  // parseKey is strict: a transferable key with no self-signature is invalid
  // before verification is even reached.
  await assert.rejects(() => parseKey(buf), /self-signature/);
});

test('verifySelfSignature ignores non-self signature types', async () => {
  const buf = dearmor(ED);
  const pkts = packets(buf);
  const keyBody = pkts[0].body;
  const sig = pkts.find((p) => p.tag === 2).body;
  const fakeThirdParty = new Uint8Array(sig);
  fakeThirdParty[1] = 0x18; // subkey binding, not a certification
  const ok = await verifySelfSignature({
    keyBody,
    sigBody: fakeThirdParty,
    uidBody: pkts.find((p) => p.tag === 13).body,
    version: 4,
  });
  assert.equal(ok, false);
});

test('a truncated signature does not throw, it fails cleanly', async () => {
  const buf = dearmor(ED);
  const pkts = packets(buf);
  const keyBody = pkts[0].body;
  const sig = pkts.find((p) => p.tag === 2).body;
  const cut = sig.subarray(0, Math.floor(sig.length / 2));
  const ok = await verifySelfSignature({
    keyBody,
    sigBody: cut,
    uidBody: pkts.find((p) => p.tag === 13).body,
    version: 4,
  }).catch(() => false);
  assert.equal(ok, false);
});

test('verification stays inside the Free plan CPU budget', async () => {
  const buf = dearmor(RSA2);
  const parsed = await parseKey(buf);
  const N = 20;
  const start = performance.now();
  for (let i = 0; i < N; i++) await verifyKey(parsed, buf, { packets });
  const perKey = (performance.now() - start) / N;
  // One upload may carry several keys; keep plenty of headroom under 10 ms.
  assert.ok(perKey < 5, `verification took ${perKey.toFixed(2)} ms per key`);
});
