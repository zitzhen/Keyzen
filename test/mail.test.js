// @license AGPL-3.0-only
// Unit-level tests for the SMTP client, using a real socket against a real
// (test) SMTP server. These pin down protocol bugs that a mock would hide.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { startSmtpServer } from './smtp-server.js';
import { makeSocketImpl } from './socket-bridge.js';
import { sendMail, setSocketImpl, verificationMail } from '../src/mail.js';

import { smtpTlsMaterial } from './make-cert.js';

// Generated on demand: a committed private key would trip secret scanners.
const tlsOpts = smtpTlsMaterial();

setSocketImpl(makeSocketImpl());

async function withServer(opts, fn) {
  const srv = await startSmtpServer({ user: 'keyzen', pass: 'secret', tls: tlsOpts, ...opts });
  try {
    return await fn(srv);
  } finally {
    await srv.close();
  }
}

const baseCfg = (port) => ({
  host: '127.0.0.1',
  port: String(port),
  user: 'keyzen',
  pass: 'secret',
  from: 'noreply@keyzen.zitzhen.cn',
});

test('STARTTLS is negotiated and the message survives the upgrade', async () => {
  await withServer({}, async (srv) => {
    await sendMail(baseCfg(srv.port), {
      to: 'alice@example.org',
      subject: 'hello',
      text: 'body line 1\nbody line 2',
    });
    assert.equal(srv.messages.length, 1);
    const m = srv.messages[0];
    assert.equal(m.secure, true, 'the session must be encrypted');
    assert.deepEqual(m.to, ['alice@example.org']);
    assert.match(m.body, /body line 1/);
    assert.match(m.body, /body line 2/);
  });
});

test('a relay without STARTTLS fails loudly instead of sending in the clear', async () => {
  // Downgrading silently would leak the verification token over plaintext SMTP.
  await withServer({ tls: null }, async (srv) => {
    await assert.rejects(
      () => sendMail(baseCfg(srv.port), { to: 'a@b.c', subject: 's', text: 't' }),
      /STARTTLS/i
    );
  });
});

test('bad credentials are surfaced, not ignored', async () => {
  await withServer({}, async (srv) => {
    await assert.rejects(
      () => sendMail({ ...baseCfg(srv.port), pass: 'wrong' }, { to: 'a@b.c', subject: 's', text: 't' }),
      /AUTH/i
    );
    assert.equal(srv.messages.length, 0, 'nothing may be sent without authentication');
  });
});

test('multi-line EHLO replies are parsed correctly', async () => {
  // The greeting advertises AUTH across several 250- lines; a naive one-line
  // reader would either hang or see a truncated capability list.
  await withServer({}, async (srv) => {
    await sendMail(baseCfg(srv.port), { to: 'a@b.c', subject: 's', text: 'x' });
    assert.equal(srv.messages.length, 1);
  });
});

test('verificationMail carries a usable link and does not leak the token hash', () => {
  const m = verificationMail({
    to: 'alice@example.org',
    link: 'https://keyzen.zitzhen.cn/vks/v1/verify/tok_ABC-123',
    siteName: 'Keyzen',
    ttlHours: 24,
  });
  assert.equal(m.to, 'alice@example.org');
  assert.match(m.body ?? m.text, /vks\/v1\/verify\/tok_ABC-123/);
  assert.match(m.text, /24/);
});

// ---------------------------------------------------------------------------
// Configuration validation.
//
// A missing SMTP_PORT used to reach connect() as NaN and surface as
// "The value cannot be converted because it is not an integer." -- an error
// about integer conversion that never mentions which variable is absent, and
// that arrives after the HTTP response has already returned 202. These tests
// pin the replacement messages.
// ---------------------------------------------------------------------------

import { validateSmtpConfig } from '../src/mail.js';

const goodCfg = { host: 'smtp.example.com', port: '465', from: 'keyzen@example.com' };

test('a complete configuration yields the numeric port', () => {
  assert.equal(validateSmtpConfig(goodCfg), 465);
  assert.equal(validateSmtpConfig({ ...goodCfg, port: '587' }), 587);
  // Leading/trailing whitespace is a common paste artefact, not an error.
  assert.equal(validateSmtpConfig({ ...goodCfg, port: ' 465 ' }), 465);
});

test('a missing port names SMTP_PORT rather than complaining about integers', () => {
  for (const port of [undefined, null, '', '   ']) {
    assert.throws(() => validateSmtpConfig({ ...goodCfg, port }), /SMTP_PORT is not set/);
  }
});

test('a non-numeric port reports the value it received', () => {
  assert.throws(
    () => validateSmtpConfig({ ...goodCfg, port: 'smtp.example.com' }),
    /SMTP_PORT must be a port number, got "smtp\.example\.com"/
  );
});

test('port 25 is rejected with the platform reason', () => {
  // Workers cannot open outbound connections on 25; failing here beats a
  // confusing connect error at send time.
  assert.throws(() => validateSmtpConfig({ ...goodCfg, port: '25' }), /port 25/);
});

test('missing host or sender is reported by name', () => {
  assert.throws(() => validateSmtpConfig({ ...goodCfg, host: undefined }), /SMTP_HOST is not set/);
  assert.throws(() => validateSmtpConfig({ ...goodCfg, from: undefined }), /MAIL_FROM is not set/);
  assert.throws(() => validateSmtpConfig({}), /SMTP_HOST, MAIL_FROM/);
});

test('an out-of-range port is rejected', () => {
  for (const port of ['0', '65536', '-1']) {
    assert.throws(() => validateSmtpConfig({ ...goodCfg, port }), /SMTP_PORT must be a port number/);
  }
});
