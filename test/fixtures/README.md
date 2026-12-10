Test fixtures for the Keyzen test suite.

## OpenPGP keys

| File | Purpose |
|---|---|
| `ed25519.asc` / `ed25519.fpr` | A minimal Ed25519 signing key (armored) and its fingerprint |
| `ed25519.gpg` | The same key in binary form, for packet-level tests |
| `rsa2uids.asc` / `rsa2uids.fpr` | An RSA 2048 key carrying two user IDs and a two-year expiry |

These keys are generated for tests only. The secret keys were discarded; they
exist purely so the parser, verifier, and HKP wire format can be exercised
against real OpenPGP packets rather than synthetic byte arrays.

## SMTP certificate

`smtp-key.pem` and `smtp-cert.pem` are a self-signed certificate for `127.0.0.1`,
used by `test/smtp-server.js` to exercise the STARTTLS upgrade path in
`src/mail.js`. They are **not** secrets in any meaningful sense: the test client
disables certificate verification for this connection, and the private key
protects nothing.

Do not reuse these files outside the test suite.
