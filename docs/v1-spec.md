# v1 technical details (finalized)

- **Domain**: `keyzen.zitzhen.cn` (web pages + native protocol share the same hostname)
- **Write entry point**: admin token only
- **Publishing rule**: **only `verified` enters the index**; admin imports are not exempt either
- **Search**: fuzzy on name/email + exact on fingerprint/keyid
- **SMTP**: third-party relay, port 465 (implicit TLS)

---

## 1. Publication states

| Pool | Meaning | `get` by fingerprint/keyid | In FTS | `by-email` | WKD |
|---|---|---|---|---|---|
| `pending` | stored, email ownership not proven | ✅ | ❌ | ❌ | ❌ |
| `verified` | verified | ✅ | ✅ | ✅ | ✅ |
| `unlisted` | verified but requested to stay out of search | ✅ | ❌ | ❌ | ❌ |

**Key change from the migration**: `open` has been renamed to `pending`.
"open" was misleading under the new semantics — it does not mean "openly visible", it means "awaiting
verification".

### 1.1 Invariants that must hold (verified)

```
An unverified key can still be fetched by fingerprint.
```

This is not optional. Otherwise `gpg --recv-keys <fingerprint>` would fail, while v3 also requires
"only accept keys that already exist" — the two combined would make a freshly imported key impossible to
retrieve, and the whole flow would contradict itself.

Verified behavior:

| Request | When unverified |
|---|---|
| `op=get&search=0x<40-digit fingerprint>` | **200** (fetchable) |
| `op=get&search=0x<16-digit keyid>` | **200** (fetchable) |
| `op=index&search=<name>` | `info:1:0` (not published) |

### 1.2 State transitions

```
Admin import ──> pending
                  │
                  ├─ user clicks verification email ──> verified ──> enters FTS / WKD / by-email
                  │
                  └─ user requests hiding ──> unlisted (still fetchable by fingerprint)
```

Re-importing (adding a UID / swapping a subkey) **does not reset the existing pool**
(`ON CONFLICT DO UPDATE` only updates metadata).
New UIDs are `pending`.

---

## 2. Route table (final v1 form)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET/HEAD | `/pks/lookup?op=get\|index` | none | HKP core |
| POST | `/pks/add` | **admin** | 401 when rejected |
| GET | `/vks/v1/by-fingerprint/<fpr>` | none | not restricted by pool |
| GET | `/vks/v1/by-keyid/<keyid>` | none | not restricted by pool |
| GET | `/vks/v1/by-email/<addr>` | none | **verified only** |
| POST | `/vks/v1/upload` | **admin** | form or JSON |
| POST | `/vks/v1/request-verify` | none | `{fpr, email}` |
| GET | `/vks/v1/verify/<token>` | none | single use, 24h |
| GET | `/.well-known/openpgpkey/policy` | none | static |
| GET/HEAD | `/.well-known/openpgpkey/hu/<hash>` | none | **verified only** |
| GET | `/vks/v1/stats` | **admin** | for operations |
| GET | `/admin/keyzen/purge/<fpr>` | **admin** | precise cache invalidation |
| * | everything else | none | static assets |

`failed` semantics are uniform: miss **404**, unsupported **501**, auth failure **401**.

---

## 3. WKD and the deployment domain

The hostname `keyzen.zitzhen.cn` means only **half** of WKD is usable.

The WKD lookup address is determined by **the domain part of the email**, not by the service domain:

| Email | GnuPG tries advanced first | then direct |
|---|---|---|
| `alice@keyzen.zitzhen.cn` | `openpgpkey.keyzen.zitzhen.cn/...` | **`keyzen.zitzhen.cn/.well-known/openpgpkey/hu/<hash>`** ✅ |

Conclusion:

- **Addresses at `@keyzen.zitzhen.cn`**: the direct method lands exactly on our hostname, so **this works in v1**.
- **Addresses at other domains** (e.g. `@gmail.com`): WKD looks up `gmail.com`, **nothing to do with us**.
- The advanced method requires deploying an additional `openpgpkey.keyzen.zitzhen.cn` subdomain; **v1 does not**.

So the v1 WKD promise should be stated plainly: **it only works for addresses at `@keyzen.zitzhen.cn`**.
This is not a defect; it is determined by the scope of the WKD protocol.

> Covering `@zitzhen.cn` addresses would require deploying direct WKD on `zitzhen.cn`,
> which is another hostname (`zitzhen.cn/.well-known/openpgpkey/hu/...`), and belongs to v2+.

### 3.1 The `policy` file

It is currently `protocol-version: 1`. v1 suggests adding a line declaring the submission address:

```
protocol-version: 1
submission-address: keyzen-admin@keyzen.zitzhen.cn
```

`submission-address` tells clients "who to email to submit a new key". Because v1 does not accept public
uploads, this field points exactly at the admin. **Note**: the file must be either 0 bytes or valid text,
and must not be cached for too long (clients use it to decide whether WKD is supported).

---

## 4. The full upload and verification flow

```
① Admin import
   curl -X POST https://keyzen.zitzhen.cn/vks/v1/upload \
     -H "Authorization: Bearer $ADMIN_TOKEN" \
     -H 'content-type: application/x-www-form-urlencoded' \
     --data-urlencode keytext@alice.asc
   └─> parse, verify signatures, write R2, write D1 (pool=pending)
   └─> returns {"ok":true,"counts":{"inserted":1},"keys":[...]}

② Admin (or user) requests verification
   curl -X POST https://keyzen.zitzhen.cn/vks/v1/request-verify \
     -H 'content-type: application/json' \
     -d '{"fpr":"<fingerprint>","email":"alice@keyzen.zitzhen.cn"}'
   └─> check that the address really is a UID of this key (otherwise 404, preventing an open relay)
   └─> rate limit per email 3/24h + per IP 3/min, 20/day
   └─> write the token (storing only its SHA-256), send mail via ctx.waitUntil()
   └─> returns 202

③ User clicks the link in the email
   GET /vks/v1/verify/<token>
   └─> check unused and unexpired
   └─> key_uids.pool = 'verified'
   └─> rebuild FTS (verified only)
   └─> insert the wkd row
   └─> returns 200 text

④ After that
   gpg --search-keys alice   → found
   gpg --locate-keys alice@keyzen.zitzhen.cn → WKD hit
```

### 4.1 Why an import is not automatically verified

You chose "admins must also go through email verification". This means **the import itself produces no
searchable data**. The upside is a clean model and no migration needed when v2 ships; the cost is that
every import needs a manual verification trigger afterwards.

If that proves tedious, an **admin-only** `?trust=1` parameter could set `verified` directly
(not recommended as a routine, but useful for debugging / bulk imports). Whether to add it is an open item
in §8.

---

## 5. Caching strategy (corrected for Workers Cache)

| Path | Cache-Control | Reason |
|---|---|---|
| `op=get` hit | `public, max-age=3600, stale-while-revalidate=86400` | keys change slowly |
| `op=get` miss (404) | `no-store` | **"does not exist" must not be cached** |
| `op=index` | `public, max-age=600, stale-while-revalidate=3600` | search results change a bit faster |
| `/vks/v1/by-*` | same as get | |
| WKD key | `public, max-age=3600` | the spec suggests a short TTL |
| `policy` | `public, max-age=86400` | almost never changes |
| upload / verify | `no-store` | |

**404 must not be cached** — this is an easy rule to miss. Cloudflare caches 404 by default for 3 minutes,
so an explicit `no-store` is required; otherwise a key a user just imported cannot be found for 3 minutes.

### 5.1 Precise invalidation

`ctx.cache.purge({ pathPrefixes: ['/pks/lookup'] })` works.
After verification succeeds (the key goes from unsearchable to searchable) it should be called once;
otherwise `op=index` keeps returning the old result for up to 600 seconds.

The verified API supports both the `pathPrefixes` and `tags` modes, and `purgeEverything` can only be used
on its own.

---

## 6. Index and CPU budget (hard constraint of the free tier)

| Operation | Measured | Limit |
|---|---|---|
| `op=get` (including the R2 read) | ~0.2 ms CPU | 10 ms |
| `op=index` (21 keys, pure D1 metadata) | **0.144 ms** | 10 ms |
| importing a 93 KB key (parse + signature verification) | ~2 ms | 10 ms |

`op=index` **never reads R2**. This is already written into the implementation and guarded by a regression
test.

Each `op=index` performs **2 D1 queries** (keys + uids), not N+1.

---

## 7. Operational notes

| Item | Value |
|---|---|
| Cron | daily `17 4 * * *` to clean up expired tokens (the free tier allows 5) |
| Audit | the `uploads` table records the IP hash + outcome |
| Backup | `wrangler d1 export` pulled locally on a schedule; R2 objects themselves are immutable |
| Monitoring | `wrangler tail` to catch 401/5xx |

---

## 8. Decided

| # | Question | Decision |
|---|---|---|
| 1 | Should admin imports support `?trust=1` to skip verification? | **No.** Imports are always `pending` and must go through email verification |
| 2 | The `policy`'s `submission-address` | `keyzen-admin@keyzen.zitzhen.cn` (placeholder, replace before deployment) |
| 3 | End-to-end automated testing | **Yes**, `test/flow.test.js` is implemented |
| 4 | Domain | `keyzen.zitzhen.cn` (web pages + native protocol on the same domain) |

Because the "no trust backdoor" option was chosen, the v1 operating flow is fixed:

```
import → trigger request-verify at least once per key → user clicks the link → only then is it searchable
```

With many keys to import in bulk, this flow feels clumsy. The mitigation is to **write a local script**
that walks the fingerprints and emails and calls `request-verify` for each, rather than opening a backdoor
on the server — that way the "only publish verified keys" promise always holds.

---

## 9. Not yet implemented (beyond v1)

| Item | Impact | Suggested timing |
|---|---|---|
| `op=stats` | currently returns 501; most clients never call it | can be skipped |
| A user-facing entry point for `unlisted` | only admins can change it by hand in the DB | v2 |
| advanced WKD (the `openpgpkey.` subdomain) | `--locate-keys` makes one extra fallback | v2 |
| v5/v6 key signature verification | RFC 9580 keys will be rejected | when there is demand |
| incremental merge (`key_packets`) | a re-import is a full overwrite | as scale grows |

---

## 10. Bugs found during implementation (all fixed)

This section records the problems that surfaced while actually writing the code, since they directly
determine whether the thing is usable at all.

### 9.1 The return value of `startTls()` was discarded — fatal

```js
// wrong: the new socket returned is thrown away, the old socket keeps being used
socket.startTls();
active = session;
session.reader = socket.readable.getReader();  // throws "ReadableStream is locked"

// right: startTls() returns a brand-new socket, both old streams are invalidated
secureSocket = socket.startTls();
active = new SmtpSession(secureSocket);
```

Impact: **any 587 (STARTTLS) relay would simply crash**. 465 (implicit TLS) does not take this path, so
testing only against 465 would never reveal it. With a 465 relay this bug never triggers, but it must
still be fixed — otherwise switching providers blows up.

### 9.2 `writer.write()` was not awaited

Writes are asynchronous. Reading the reply without awaiting may read the response to the previous command.
Changed to `await this.writer.write(...)`.

### 9.3 The SMTP test server re-sent the 220 greeting after STARTTLS

Per RFC 3207, after STARTTLS the client sends EHLO again and **the server no longer sends the 220 banner**.
My first implementation got this wrong, so the real client hung waiting for a greeting that would never
arrive. This bug only surfaces when "conversing over the real protocol" — a mock returning fixed strings
would never find it.

### 9.4 404 responses cached by the CDN

Cloudflare applies **heuristic caching (3 minutes by default)** to 404s without `Cache-Control`.
Consequence: a freshly imported key would keep hitting the cached "does not exist" during that window.
Changed to an explicit `cache-control: no-store` on all 4xx.

### 9.5 `op=index` read R2 row by row (fixed in the previous round)

21 keys needed 10.67 ms > the free tier's 10 ms. Switching to pure D1 metadata brought it to 0.144 ms.

### 9.6 Re-upload wiped the verification state (fixed in the previous round)

`DELETE`+`INSERT` reset `pool`. Changed to `ON CONFLICT DO UPDATE` to preserve `pool`.

---

## 11. Test coverage

`npm test` = **73 items**, of which those that really exercise the protocol are:

| Test file | Coverage |
|---|---|
| `test/e2e.test.js` | real `gpg` against the Worker: `--recv-keys` / `--search-keys` / `--send-keys` rejected |
| `test/flow.test.js` | **the full journey**: import → real SMTP delivery → parse the link from the email → click it → searchable → WKD hit → token not reusable |
| `test/mail.test.js` | the real SMTP protocol: STARTTLS, multi-line EHLO, auth failure, refusing to downgrade when there is no TLS |
| `test/verify-email.test.js` | pool transitions, IP/email rate limiting, WKD publishing timing |
| `test/verify.test.js` | signature verification (including rejecting a forgery that changes the UID but keeps the signature) |

`test/flow.test.js` is the only test that can prove "the product works": it does not mock email,
but starts a real TCP SMTP server so that `src/mail.js` genuinely completes the full
EHLO → STARTTLS → AUTH → MAIL → RCPT → DATA conversation.
