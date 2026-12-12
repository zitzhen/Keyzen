# Architecture Design

## 1. In One Sentence

**R2 stores immutable key package bytes, D1 stores the searchable index and version numbers,
the Worker handles protocol translation, Workers Cache absorbs hot reads, and the admin token
locks down writes.**

A public key server is essentially "reads vastly outnumber writes, and writes are almost purely
appends." This division of labor puts each layer where it excels: R2 owns bytes (cheap, unlimited,
no single-object limit), D1 owns "what must be queryable", Cache owns "the same key is looked
up ten thousand times a day".

> **The v1 write path is admin import, not public upload.** So the read path can be optimized
> around "keys rarely change" (`max-age` natural expiry, no precise purge), while the anti-abuse
> pressure on the write path is essentially zero. See [v1 scope](v1-scope.md) for the impact of
> the three new constraints.

## 2. Components and Data Flow

```
        gpg --keyserver hkps://keys.example.com
                    │  TLS 1.2+ / HTTP/1.0
                    ▼
        ┌───────────────────────────┐
        │  Cloudflare Edge          │
        │  Cache Rules (GET only)   │
        └───────────┬───────────────┘
                    │ miss
                    ▼
        ┌───────────────────────────────────────┐
        │  keyzen Worker (single-file routing)  │
        │  ├─ HKP: get / index / add            │
        │  ├─ VKS: by-fingerprint / upload ...  │
        │  ├─ WKD: /.well-known/openpgpkey/*    │
        │  └─ Parser: packet scan + WebCrypto   │
        └──┬──────────────┬──────────────┬──────┘
           │              │              │
           ▼              ▼              ▼
        ┌──────┐      ┌──────┐      ┌────────┐
        │index │      │bytes │      │config  │
        │ver.  │      │immut.│      │denylist│
        └──────┘      └──────┘      └────────┘
```

### Why R2 Stores the Bytes

- D1 has a 2 MB per-row limit and a 500 MB per-database limit (free tier); R2 allows 5 TiB per
  object with 10 GB free.
- Keys grow longer over time (added uids / subkeys / third-party signatures). R2 writes a new
  versioned object and D1 updates the pointer, which is copy-on-write by construction, so there is
  no "half-modified in place" bad state.
- R2 egress is free, and it can be accelerated directly by the Cache API's `cache.put()`.

### Why D1 Stores the Index

- We need to **search by uid text** (`--search-keys zitzhen`) and look up exactly by keyid /
  fingerprint. KV only supports exact keys and cannot do either.
- D1 supports **FTS5**, so full-text search is pushed down directly instead of being scanned
  linearly inside the Worker.
- D1's `batch()` is a transaction, which makes "check the version number + increment the version
  number" atomic.

### KV Does Only Two Things

1. Runtime configuration (whether uploads are open, the index entry limit, announcement text).
2. The ban list (fingerprints / IP ranges / abuse markers).

KV is eventually consistent (up to 60 s across colos) and allows 1000 writes/day; it **never
touches primary data**.

## 3. Data Model

### R2 Layout (immutable)

```
keys/<fpr>/<content-hash>.gpg     # binary transferable public key
keys/<fpr>/latest.json            # {"hash": "...", "version": N}  for debugging only
```

`content-hash` = the hex of the first 16 bytes of the SHA-256 of the normalized key. Objects are
only ever added and never modified, so they can be given an arbitrarily long TTL and cached by any
CDN.

### D1 Tables (`migrations/0001_init.sql`)

Core idea: **`keys` stores "the current version pointer + the searchable fields", and
`key_packets` stores the packet fingerprints used for deduplication.**

| Table | Purpose |
|---|---|
| `keys` | One row per key: `fpr` primary key, `keyid`, algorithm/bit length, creation/expiry time, revocation bit, `version`, `r2_key`, `sha256`, size, packet count |
| `key_uids` | One row per uid: `key_fpr`, `uid` (raw text), `uid_norm` (lowercased and whitespace-stripped, used for exact matching), `email` (the extracted address), `pool` (`open`/`verified`/`unlisted`) |
| `key_packet_hashes` | Deduplication and incremental merge: unique `key_fpr` + `packet_sha256` |
| `key_fts` | FTS5 virtual table, a full-text index over `key_uids.uid_norm` |
| `uploads` | Audit: time, ip hash, and the resulting `inserted/updated/duplicate/invalid` |
| `rate` | (optional) sliding-window counters, a backstop for the free tier |

A non-unique index is built on `keyid`: several keys may share the trailing 64 bits (rare but it
happens), and returning several keys is better than returning the wrong one.

### Key Queries

```sql
-- exact fingerprint (hot path, must go through the primary key)
SELECT fpr, r2_key FROM keys WHERE fpr = ?1;

-- exact keyid (may match multiple rows)
SELECT fpr, r2_key FROM keys WHERE keyid = ?1 LIMIT 21;

-- exact email
SELECT k.fpr, k.r2_key FROM key_uids u JOIN keys k ON k.fpr = u.key_fpr
WHERE u.email = ?1 AND u.pool != 'unlisted' LIMIT 21;

-- text search (FTS5, prefix query)
SELECT k.fpr, k.r2_key FROM key_fts f JOIN keys k ON k.fpr = f.fpr
WHERE key_fts MATCH ?1 || '*' LIMIT 21;
```

## 4. Read Path

### `op=get` / `by-fingerprint`

```
1. Parse search → normalize into one of three: fpr / keyid / email
2. Check the Cache API: key = /_k/<r2_key> (immutable URL, very high hit rate)
3. miss → D1 lookup of r2_key → R2 get → cache.put(immutable)
4. Respond: Content-Type: application/pgp-keys, **fixed-length body**
```

Three details that must be honored (otherwise dirmngr fails outright, see
[client contract](client-contract.md)):

- **Do not return a `ReadableStream`**. dirmngr has no chunked decoder, so the runtime must be
  allowed to compute `Content-Length`. Returning a `Uint8Array` or a string is enough.
- A miss is a **404**, not a 200 with an empty body.
- `Content-Type: application/pgp-keys`.

### `op=index`

```
1. Parse as above, query D1 for at most 21 entries
2. Use the in-house parser to read each r2_key into {fpr, algo, bits, created, expires, flags, uids}
   (measured: packet scanning a 68 KB key takes 0.014 ms; 10 of them is still only 0.14 ms)
3. renderIndex() emits the info:/pub:/uid: lines, text/plain
```

The `pub:` line must emit the **full fingerprint in uppercase with no `0x`** — dirmngr
concatenates it verbatim into `search=0x<fingerprint>` and sends another `op=get` (measured).

More than 21 hits → return only the first 21 and state 21 truthfully in the `info:` count.
Do not implement `vindex` (returns 501) or `stats` (returns 501).

### Cache Strategy

| Path | Cache-Control | Notes |
|---|---|---|
| `/_k/<content-hash>` | `public, max-age=31536000, immutable` | content-addressed, never changes |
| `/pks/lookup?op=get` | `public, max-age=3600, stale-while-revalidate=86400` | cached for 1 h |
| `/pks/lookup?op=index` | `public, max-age=600, stale-while-revalidate=3600` | search results change somewhat faster |
| `/pks/add` | `no-store` | POST only, inherently uncacheable |
| `/vks/v1/by-*` | same as get | |

Behavior verified: when the client sends `Cache-Control: no-cache` (dirmngr sends it every time)
it does **not** punch through the Cloudflare edge cache — measurement showed that a resource with a HIT
status still returns `cf-cache-status: HIT` while carrying that header. So "gpg always sends
no-cache" does not affect our caching.

> **You must use `max-age`, not `s-maxage`**: this project enables Workers Cache
> (`cache.enabled: true`, see [v1 scope](v1-scope.md) §3.3), which is the Worker's **own**
> cache layer. It **does not read the zone's cache rules** and only honors `max-age` on the
> response. `s-maxage` has no effect at this layer, and it additionally implies
> `proxy-revalidate`, which turns off `stale-while-revalidate`.

## 5. Write Path

`POST /pks/add` (form-urlencoded, `keytext`) and `POST /vks/v1/upload` (JSON, `keytext`)
share a single pipeline:

```
1. Anti-abuse gate
   ├─ Admin token (v1: the write entry point is not open to the public)
   └─ CF Rate Limiting Rule (free tier allows only 1: /pks/add, 10-second window)
2. Size/count gate: body ≤ 1 MiB, key ≤ 512 KiB, packets ≤ 4096, uids ≤ 64
3. Parse: dearmor → packets → parseKey (in-house, not openpgp.js)
4. Verify signatures (WebCrypto, each self-signature one by one): do real cryptographic
   verification, not just a look at the issuer field.
   Both RSA (RSASSA-PKCS1-v1_5) and Ed25519 (verify against the digest after packing r||s)
   are supported. At least one UID self-signature must verify, otherwise 400.
5. Merge (see 5.1)
6. Persist: R2 put the new object → D1 batch updates the pointer + version (CAS)
7. Invalidate: purge the cache prefix for that fpr
8. Return 200 (**must be 200**)
```

### 5.1 Merge Semantics

A key is a **packet stream**, not a file. A second upload of the same key usually just adds a few
signature packets.

```
incoming := the parsed packet sequence
stored   := the current object on R2 (if any)
merged   := dedupe(stored ∪ incoming)     // by packet SHA-256
if merged == stored:
    return 200 + {"inserted":0,"duplicate":1}   // idempotent
else:
    normalized ordering: primary packet → direct signatures → each uid (uid packet + its
    self-signatures/revocations) → each subkey (subkey packet + binding signature)
    write the new R2 object, update D1
```

**Only self-signatures are accepted** (`0x10–0x13`, `0x1F`, `0x20`, `0x28`, `0x30`), and they must
**verify successfully**. Third-party signatures are **discarded** by default.

> Why real verification is mandatory: the `issuer` subpacket is an attacker-controlled field.
> Comparing only the issuer against the keyid is equivalent to letting anyone attach
> `<torvalds@kernel.org>` to a key they made up themselves. `test/verify.test.js` contains a test
> that specifically constructs a key with "signature preserved, UID text replaced" and asserts
> that it is rejected. This one cut removes the most severe attack surface of the SKS era
> (certificate flooding / poisoning). The cost is that this server does not offer WoT
> accumulation, but modern keyservers (including keys.openpgp.org) don't do that either.

When third-party signatures are needed, use the separate endpoint `POST /vks/v1/third-party`,
which is off by default (KV switch).

### 5.2 Concurrency

Two different keys being uploaded will not conflict. Concurrent uploads of the same key use
optimistic locking:

```sql
-- executed atomically within one batch
UPDATE keys SET version = version + 1, r2_key = ?1, sha256 = ?2
WHERE fpr = ?3 AND version = ?4;
```

`changes == 0` → someone got there first → re-read and re-merge (retry at most 3 times).
No Durable Object is needed.

### 5.3 Why Not a Durable Object

A DO can provide strict serialization, but it adds a billing dimension and has a soft limit of
1000 req/s per object. D1's CAS already guarantees that writes to the same key are serialized,
and the hot path is **reads**, not writes. Keep DO for "strict cross-colo rate limiting", the one
thing we might need later.

## 6. UID and Privacy Model

Three pools, semantically aligned with keys.openpgp.org but **without mandatory verification**:

| Pool | Who can look it up | How to enter |
|---|---|---|
| `open` | by fpr / keyid / **email** | enters on upload (default) |
| `verified` | same as above + matchable by `by-email` | email verification passed (needs the ability to send mail, disabled in the MVP) |
| `unlisted` | **only by fpr / keyid** | the user marks it explicitly |

Text search in `op=index` searches only `open` + `verified`. `unlisted` uids do not appear in the
FTS table, but they still appear in the key packet returned by `op=get` (those are bytes the user
uploaded themselves and should not be tampered with).

## 7. WKD (a Nearly Free Layer)

WKD is a **purely static** HTTPS path that does not conflict with our dynamic routes, as long as
it is on the same domain:

```
https://keys.example.com/.well-known/openpgpkey/hu/<hash>     ← binary key
https://keys.example.com/.well-known/openpgpkey/policy        ← policy file
```

`<hash>` = `z-base-32(SHA-1(lowercase(local-part)))`, a fixed 32 characters.
Recomputation against the published vector confirms it: `joe.doe` →
`iy9q119eutrkn8s1mk4r39qejnbu3n5q`, identical to the object published on keys.openpgp.org.
Clients query this layer by default (`--auto-key-locate` defaults to `local,wkd`), and
`gpg --locate-keys` works out of the box.

The implementation is just one more route in the same Worker: look up the `verified` pool (or
configure it to use the `open` pool) and, on a hit, return the **binary** (not armored) key as
`application/octet-stream`. Note that WKD has a 256 KiB client-side cap
(`MAX_WKD_RESULT_LENGTH`); anything over it is rejected.

## 8. Anti-Abuse

| Layer | Mechanism | Free-tier feasibility |
|---|---|---|
| Application | admin bearer token (the only write entry point in v1) | pure code |
| Edge | Rate Limiting Rule: `/pks/add` 10 s / IP (only needed when `OPEN_UPLOAD=1`) | free tier has only 1 rule and a 10 s window |
| Application | accept only self-signatures + packet count cap | pure code |
| Application | 512 KiB per key / 1 MiB per request | pure code |
| Data | audit the `uploads` table by IP hash, anomalies automatically go into the KV denylist | pure code |
| Ops | daily cron scans for abnormal growth (Cron free tier: 5 per account) | pure code |

**v1 has decided not to open public uploads** (see [v1 scope](v1-scope.md)), so this whole section
is inactive: both `/pks/add` and `/vks/v1/upload` require
`Authorization: Bearer <ADMIN_TOKEN>`. `gpg --send-keys` cannot attach that header, so it is
rejected with 401 — this is a deliberate trade-off.

If uploads are opened later, enable the layered scheme described here:
- Edge Rate Limiting Rule (free tier: 1 rule slot, 10-second window)
- Application-layer Turnstile (web form) + size/packet caps (already present)
- `OPEN_UPLOAD=1` environment variable for a one-switch transition; the code already supports it

## 9. Deployment Shape

```
repository                     Cloudflare
├── src/worker.js     ───────  Workers (route: keys.example.com/*)
├── src/openpgp.js    ───────  ↑
├── migrations/       ───────  D1 schema (wrangler d1 migrations apply)
├── wrangler.jsonc    ───────  bindings for D1 / R2 / KV / Assets
├── src/site/         ───────  Astro sources for Workers Static Assets
└── test/             ───────  node --test (local, runs without wrangler)
```

`src/site/public/` holds the brand assets (favicons, the lockup, the link
preview). They are committed rather than fetched at build time; the artwork they
were generated from lives in the separate `keyzen-icon` repository, and
`scripts/make-site-icons.mjs` regenerates them from a checkout of it.

Choosing **Workers + Static Assets** over Pages: the same Worker needs both dynamic routes and a
static homepage. Pages Functions could do it too, but a Workers Custom Domain will
**automatically issue** a certificate covering that hostname, and `wrangler dev` can run just one
side.

CI (GitHub Actions):
`npm test` → `wrangler deploy --dry-run` → `wrangler d1 migrations apply` → `wrangler deploy`.

## 10. Cost

| Stage | Configuration | Monthly cost |
|---|---|---|
| Trial run | Workers Free + D1 Free + R2 Free | **$0** |
| Public operation | Workers Paid | **$5** (includes 10M requests, 30M CPU-ms, 2.5B D1 row reads) |
| With domain verification | + Email Service (included in Paid) | $0 (within 3000 emails/month) |

The cost of the domain itself is not included.

## 11. Milestones

1. **M1 read-only**: `op=get` + `op=index` + manual import of a few keys (admin endpoint).
   Acceptance: `gpg --keyserver hkps://… --recv-keys` and `--search-keys` both pass.
2. **M2 upload**: `/pks/add` + merge + dedupe + rate limiting. Acceptance: `--send-keys` on one machine, then `--recv-keys` on another.
3. **M3 index quality**: FTS5 search, the `unlisted` pool, VKS REST.
4. **M4 WKD** and the homepage.
5. **M5 ops**: audit cron, KV switches, backup to a second R2 region.

M1 alone can validate "does this architecture work", so it is recommended to build only M1 first
and then decide whether to continue.

## 12. Known Boundaries (write these into the README so they are not misunderstood)

- Not a WoT keyserver: no third-party signatures, no PGP web-of-trust accumulation.
- No SKS `hget` (digest index) or `vindex`; both return 501.
- 32-bit short keyids **return no results** (draft-gallagher requires MUST NOT); returns 404 + an explanation.
- `by-email` covers only the `open` pool by default; before email verification is implemented,
  anyone can determine the "existence" of the corresponding key for any email address. This is the
  main divergence from keys.openpgp.org.
