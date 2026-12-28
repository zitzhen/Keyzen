# Keyzen

An OpenPGP keyserver that runs entirely on Cloudflare's edge. It speaks **HKPS**
(HKP over HTTPS) on port 443, so `gpg` needs no special configuration and no
non-standard port has to survive a firewall.

The whole service is one Worker backed by D1 and R2. There is no server to
operate, patch, or keep awake.

| Interface | Client | Purpose |
|---|---|---|
| `hkps://keyzen.zitzhen.cn` | `gpg --keyserver` | `--recv-keys`, `--search-keys`, `--send-keys` (updates only) |
| `/vks/v1/*` | scripts, web clients | direct lookup by fingerprint, key ID, or address |
| `/.well-known/openpgpkey/*` | `gpg --locate-keys` | WKD discovery |

## Status

Version 3. New keys are registered once through the [web submission
page](src/site/pages/submit/index.astro) behind Turnstile; after that,
`gpg --send-keys` may merge signed updates (new UIDs, subkeys, revocations)
into the existing fingerprint over the native `POST /pks/add` protocol. The
native path cannot create a new key: an unregistered fingerprint is refused
with `403` and a readable pointer to the web page. Only packets verifiable
against the key's own primary key are merged; stored packets are never removed
or replaced by a public update. See [docs/roadmap.md](docs/roadmap.md) for the
v1 → v2 → v3 reasoning.

## Why HKPS and not HKP

HKP's conventional port is 11371, which Cloudflare does not proxy — so a naive
"run a keyserver on Workers" plan dies at the port. The premise turned out to be
wrong in a useful way:

- HKP is **not** confined to 11371. `hkp://host:80` is valid and dirmngr accepts
  it; Cloudflare proxies 80 as well.
- The real reason to prefer HKPS is transport integrity plus the fact that 443
  is proxied everywhere.

What actually makes this work is that dirmngr is a strict, quirky client. Its
requirements are documented in [docs/client-contract.md](docs/client-contract.md)
and each one is backed by an experiment, not a guess. The two that shape the
architecture most:

- dirmngr has **no chunked decoder**, so `op=get` bodies must be length-delimited.
- `/pks/add` must answer **200**; 201, 204 and 304 are all reported as failures.

## What is verified, not assumed

`npm test` runs 122 tests, including real protocols end to end:

| Test | What it proves |
|---|---|
| `test/e2e.test.js` | A real `gpg` binary talks to the Worker: `--recv-keys`, `--search-keys`, and the native `--send-keys` request shape (update existing only) |
| `test/v3-native.test.js` | Native updates merge verified self-signatures, preserve stored packets, and refuse new fingerprints with 403 |
| `test/flow.test.js` | The whole journey: import → real SMTP delivery → click the link in the message → the key becomes searchable → WKD resolves |
| `test/mail.test.js` | Real SMTP conversation: STARTTLS upgrade, multi-line EHLO, auth failure, refusal to downgrade to plaintext |

The SMTP tests are not mocked. `src/mail.js` completes an actual
EHLO → STARTTLS → AUTH → MAIL → RCPT → DATA exchange against a protocol-correct
test server, and the captured message is parsed to extract the verification link.

## Layout

```
src/                  Worker (deployed code)
  worker.js           routing: HKP, VKS, WKD, admin
  store.js            storage and HKP handlers
  openpgp.js          packet parser, fingerprinting, mr index, WKD hash
  verify.js           self-signature verification via WebCrypto
  merge.js            v3 native update merge (additive, signature-verified)
  verify-email.js     token issue and redemption
  mail.js             SMTP client
src/site/             Astro sources (build-time only)
  pages/              index, docs, policy, search, verify
test/                 node --test suite
migrations/           D1 schema
docs/                 design and operations documentation
scripts/              CI helpers
```

The Worker and the site live side by side but never import each other: the site
is static output, the Worker is deployed code.

## Requirements

- Node 22 or newer
- `gpg` on `PATH` for the end-to-end tests (they skip cleanly without it)
- `openssl` for the STARTTLS test certificate (also skips without it)
- Docker is not required

## Quick start

```bash
npm install

npm test              # full suite, including the real gpg and SMTP journeys
npm run build         # static site into ./dist
npm run check         # test + build + output guards
npx wrangler dev      # Worker plus assets on a local port
```

Deployment, secrets, and the TLS settings that must be changed from their
defaults are in [docs/deploy.md](docs/deploy.md).

## Design notes worth knowing before reading the code

**The index never reads key material.** `op=index` is served from D1 metadata
captured at import time. Re-reading and re-parsing keys costs about 0.5 ms each,
which blows the Free plan's 10 ms CPU budget at the 21-result cap — measured at
10.7 ms before the change, 0.14 ms after.

**Only verified identities are searchable.** A key that was imported but never
confirmed stays out of full-text search, out of `by-email`, and out of WKD. It
remains retrievable by fingerprint, which is essential: a key must be fetchable
before anyone can verify it.

**Third-party signatures are dropped on merge.** Verifying and storing arbitrary
third-party signatures reintroduces the certificate-flooding attack class that
made SKS-era servers unusable. Native updates only add packets signed by the
key's own primary key, and each new signature is cryptographically verified
rather than trusted by its issuer field.

## Known gaps

1. **v4 signatures only.** RFC 9580 v5/v6 keys parse but fail verification.
2. **Admin re-import replaces; native updates merge.** Public `POST /pks/add`
   merges additively, but an operator-authenticated upload still replaces the
   stored key. `key_packets` records packet hashes for dedupe; the native merge
   compares packets directly.
3. **The admin purge endpoint is a stub.** It echoes its argument; verification
   itself does issue a real `ctx.cache.purge()`.
4. **WKD covers `@keyzen.zitzhen.cn` only.** This follows from the protocol:
   WKD derives the URL from the address's domain.

## Documentation

| Document | Contents |
|---|---|
| [v1 specification](docs/v1-spec.md) | Publication states, routes, cache policy, bugs found during implementation |
| [Client contract](docs/client-contract.md) | Measured dirmngr behaviour: request shapes, response formats, status codes, TLS, WKD hashing |
| [Roadmap](docs/roadmap.md) | v1 → v2 → v3, and why the three stages need different defences |
| [Architecture](docs/architecture.md) | Components, data model, read and write paths |
| [Deployment](docs/deploy.md) | Resources, secrets, TLS, caching, post-deploy checks |
| [Self-hosting with Docker](docs/docker.md) | Running Keyzen in Docker behind Nginx or Caddy with SQLite and local disk |
| [Feasibility](docs/feasibility.md) | The hard constraints, the CPU budget, what fails and why |
| [v1 scope decisions](docs/v1-scope.md) | How three constraints overturned earlier assumptions |

## License

AGPL-3.0-only. See [LICENSE](LICENSE).
