// @license AGPL-3.0-only
// Generate a throwaway self-signed certificate for the STARTTLS test server.
//
// The certificate is created at test time rather than committed: a private key
// in the repository, even one that protects nothing, trips secret scanners and
// invites copy-paste into real deployments.
//
// Node exposes no X.509 generation API, so this shells out to openssl. When
// openssl is missing the STARTTLS tests skip instead of failing.

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

let cached = null;

export function opensslAvailable() {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

/** @returns {{key: Buffer, cert: Buffer} | null} */
export function smtpTlsMaterial() {
  if (cached) return cached;
  if (!opensslAvailable()) return null;

  const dir = mkdtempSync(join(tmpdir(), 'keyzen-tls-'));
  const keyPath = join(dir, 'key.pem');
  const certPath = join(dir, 'cert.pem');

  execFileSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', keyPath, '-out', certPath,
      '-days', '1',
      '-subj', '/CN=127.0.0.1',
      '-addext', 'subjectAltName=IP:127.0.0.1',
    ],
    { stdio: 'ignore' }
  );

  cached = { key: readFileSync(keyPath), cert: readFileSync(certPath) };
  return cached;
}
