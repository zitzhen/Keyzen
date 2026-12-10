# Feasibility Assessment: Can This Be Built?

**Conclusion: yes, it can be built.** But two premises need correcting first, otherwise the
design that follows will go off track.

1. **HKP is not limited to running on 11371.** `hkp://host:80` is legal and dirmngr supports it
   (measured: `gpg --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys` succeeds), and
   Cloudflare also proxies port 80. The real reasons for choosing HKPS are: 443 is always proxied,
   TLS provides transport integrity, and enterprise networks almost never block it. The port
   itself was never an obstacle.
2. **The Cloudflare edge works for hkps.** A local `dirmngr 2.4.8` was used to send
   `hkps://host:443` to a Cloudflare-fronted domain: the TLS handshake completed, the HTTP request
   reached the edge, and a 404 came back (the 404 was because our test target has no
   `/pks/lookup`, not a transport failure). In other words the obstacle is not in Cloudflare's
   TLS/HTTP layer; all of the difficulty lies in the precision required by the HKP protocol layer.

What follows are the **genuine hard constraints**, confirmed by measurement and source code. Each
each one fails hard when unmet.

## 1. Hard Constraint List

| # | Constraint | Evidence | Consequence |
|---|---|---|---|
| 1 | dirmngr speaks only **HTTP/1.0**, sends no `User-Agent`, and requests carry `Pragma: no-cache` + `Cache-Control: no-cache` | [gnupg `dirmngr/http.c` `mk_std_request`](https://github.com/gpg/gnupg/blob/master/dirmngr/http.c); local packet capture | the server must accept 1.0. Cloudflare downgrades 1.0 to 1.1 and replies with `Connection: close` + `Content-Length` (measured); the behavior is predictable |
| 2 | **the `op=get` response body must not be chunked**: dirmngr has no chunked decoder | measured: a chunked response of an armored key → `read_block: read error: invalid packet` | the Worker **must not return a `ReadableStream`**; it must return a fixed-length string / `Uint8Array` so the runtime computes `Content-Length` |
| 3 | a successful `op=get` must use `Content-Type: application/pgp-keys` | draft-shaw §5.1, draft-gallagher §7.3 (MUST) | some clients refuse to parse with the wrong type |
| 4 | a miss must be a **404**, never 200 + empty body | measured: 404 → `No data` (a normal "not found"); 200 with an empty body → `no valid OpenPGP data found` | it is a semantic error, and a 200 can be cached by CF as "this key does not exist" |
| 5 | `/pks/add` **must return 200** | measured: 200 succeeds; 304 / 403 / 500 are all reported by gpg as "send failed: no data" | success cannot be expressed as 201/202/204/304. Even "already exists" must be a 200 with an explanatory body |
| 6 | the `/pks/add` request body is `application/x-www-form-urlencoded` with the single field `keytext` (the URL-encoded armored key) | the captured request: `keytext=%2D%2D%2D%2D%2D...`, `Content-Length: 1113`; multiple keys are split into **multiple** POSTs | do not parse it as JSON, and do not expect multipart |
| 7 | the first field of an `op=index` `pub:` line is concatenated **verbatim** by the client into `0x<field>` and used as `search` for the subsequent `op=get` | measured: `pub:<16 hex>` → `search=0x<16 hex>`; `pub:<40 hex>` → `search=0x<40 hex>` | emit the **full v4 fingerprint in uppercase with no `0x` prefix**, otherwise falling back to the 64-bit keyid carries collision risk |
| 8 | the response **must not begin with `<`**; the `info:` line must be first (its absence is tolerable) | measured: `text/plain` + `info:1:1` parses correctly; an HTML wrapper → `unsupported encoding` | don't build a "human-readable index", or only do it when not `mr` |
| 9 | `uid:` must %-escape `:`, `%`, and every non-7-bit byte | measured: `Test%%3A Probe %E4%B8%AD` decodes correctly to `Test: Probe 中` | not escaping truncates the line, and Chinese comes out as mojibake |
| 10 | the free tier allows only **10 ms of Worker CPU per request** | [Workers limits](https://developers.cloudflare.com/workers/platform/limits/) | see the measured performance budget below; openpgp.js is **too expensive** within this budget |

### Performance Budget (measured locally on one machine, for relative comparison only)

| Operation | Time | Notes |
|---|---|---|
| **dearmor + parseKey, 93 KB armored key** | **1.28 ms** | the full flow (base64 decode + packet split + read uid/expiry/fingerprint); this is the real hot path |
| packet scan only, 68 KB | 0.014 ms | excludes base64 decoding |
| `openpgp.js` `readKey()`, 68 KB | **4.4–7 ms** | first-run JIT warmup already excluded |
| `openpgp.js` parse + verify self-signature | 5.4 ms | single key |
| WebCrypto RSA-2048 signature verification | **0.079 ms** | assembling the hash + verifying ourselves |
| WebCrypto Ed25519 signature verification | 0.202 ms | |
| WebCrypto `importKey` | 0.073 ms | |
| SHA-1 fingerprint computation (including the wrapper) | < 0.01 ms | algorithm correctness verified against 3 real keys |

A single `/pks/add` may carry multiple keys. With openpgp.js, **2 keys already hit the 10 ms
limit**; with the in-house parser one 93 KB key takes only 1.28 ms, and adding per-item WebCrypto
verification still stays within budget. That is why this project does not adopt `openpgp.js` (the
free-tier route) — the paid route ($5/month, 30 s CPU by default) can be switched back to at any
time.

## 2. Are the Free Tiers Enough?

Estimated on Workers Free + D1 Free + R2 Free: a public key server for one individual / small team.

| Resource | Free quota | Conversion |
|---|---|---|
| Workers requests | **100,000/day** | this is the first bottleneck. 1 `--recv-keys` = 1 GET; `--search-keys` adds another |
| Workers CPU | 10 ms/request | the in-house parser path is OK; cap single uploads at 256 KB |
| D1 row reads | 5,000,000/day | 2–3 rows per query → about 1.6M queries/day |
| D1 row writes | **100,000/day** | uploads are the only write path — sufficient, and inherently rate-limiting |
| D1 storage | 5 GB (500 MB per database) | the average key is 5–20 KB, so 500 MB is about 20,000–50,000 keys |
| R2 storage | 10 GB | far above the D1 cap; it can serve as the sole source of truth |
| R2 Class A/B | 1,000,000 / 10,000,000 per month | reads far outnumber writes; Class B is the bottleneck but a large one |
| KV writes | **1000/day** | too few; **cannot** be used as storage for the upload path |
| Cache API | free, 512 MB per object, 50 calls per request | the first choice for hot-path caching |

**Conclusion**: the purely free tier can support a usable server (tens of thousands of queries per
day); for long-term public operation, the $5/month Workers Paid is the dividing line (30 s CPU,
unlimited requests, D1 quota ×500).

## 3. Where It Will Fail

Ordered by "most likely to blow up first":

1. **Abuse and poisoning.** An open `/pks/add` is free storage. The SKS-era
   [certificate flooding / poisoning](https://arxiv.org/abs/1906.00965)
   worked by "allowing arbitrary third-party signatures" to inflate a key to tens of MB. **This
   design accepts only self-signatures and requires that they verify** (third-party signatures are
   discarded outright), which avoids this class of attack at the root.
   Note: comparing only the issuer field **is not verification** — it is attacker-controlled, so
   real cryptographic validation is required; otherwise anyone's UID can be forged.
2. **D1 write throughput.** Each D1 database queues single-threaded, so throughput ≈ 1 / query
   duration; bursty uploads will hit `overloaded`. The two-phase approach of writing to R2 first and
   committing the index to D1 afterwards can mitigate this, but it is still not suitable for being
   hammered.
3. **Cache consistency.** Keys get updated (new uid, new subkey, revocation). Use "version number +
   immutable URL" instead of "guessing with a TTL"; see the architecture document.
4. **CPU overrun.** Large keys (>500 KB) + many signatures will exceed 10 ms. Size/count caps are
   mandatory.
5. **Email verification requires sending mail.** keys.openpgp.org's "uid is only public after email
   verification" needs outbound mail: the Cloudflare Email Service free tier **can only send to
   verified addresses**; sending to arbitrary recipients requires $5/month (3000 emails/month). So
   the MVP skips email verification and instead uses "an open uid pool + an optional verified pool".
6. **TLS configuration trap.** Cloudflare's default minimum TLS version is **1.0**, and the free-tier
   Universal SSL docs say only ECDSA is offered. Measured: this zone serves both an ECDSA (WE1) and
   an RSA (WR1) certificate, but **do not bet on it**: explicitly set Minimum TLS to 1.2, and
   verify both directions with `gnutls-cli` and `gpg` before going live.

## 4. The Parts Worth Building

- The HKP/HKPS protocol surface is **small** (two GETs + one POST), so the implementation is far
  smaller than an apt repository.
- Existing experience applies directly: R2 + static publishing (ZGS's `aws s3 sync`), and the Pages
  frontend (the collection/build separation of packages.apt.zitzhen.cn).
- The real work is in the **data model and merge semantics** (a key is an ever-growing packet
  stream, not a file) and in **anti-abuse**. The design document gives actionable plans for both.

## 5. Shapes Not Recommended

- **Purely static (Pages/R2 public bucket)**: `op=index` needs uid search, which static hosting
  cannot do. But **already-published keys can be made static with immutable URLs**, which is the
  cache layer in this design.
- **KV as the primary store**: 25 MB per value, 1000 writes/day, eventually consistent. Only
  suitable for a denylist / configuration.
- **D1 alone for blob storage**: 2 MB per-row cap and no streaming reads, so large keys will
  stall.

## 6. Decision points

| Question | Options | Recommendation |
|---|---|---|
| Domain | a subdomain or the root domain | the hostname users' addresses will use, since WKD is scoped to the email domain |
| Free tier or $5/month | run free first, upgrade on overage | start free. Do **not** set `limits.cpu_ms`: the Free plan rejects a Worker that declares one (error 100328) |
| Namespace | globally unique (like keys.openpgp.org) or multi-tenant | globally unique |
| Upload policy | open / Turnstile required / email verification required | Turnstile + self-signatures only |
| Third-party signatures | unsupported / separate API | separate API in the MVP, off by default |
| WKD | none / only for this domain | for this domain (near-zero cost, see the architecture document) |
