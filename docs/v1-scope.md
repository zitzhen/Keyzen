# v1 decision record: three changes to one

Version 1 of the design was re-derived from three constraints that emerged during review. Two of them **overturn earlier assumptions**, so this record marks explicitly which conclusions are void.

| Constraint | Impact on the earlier design |
|---|---|
| Third-party SMTP available | The `verified` email pool goes from "impossible" to "doable", but **the free tier has a hidden cost** (see §2) |
| v1 does not open free upload | **The biggest risk disappears**, but it also **overturns the premise of the entire caching/rate-limiting design** (see §1) |
| The account is on the free tier | 10 ms CPU becomes a hard ceiling, and **one real overage was found and fixed** (see §3) |

---

## 1. "No free upload" changes more than the security model

An earlier revision listed "open `/pks/add` getting flooded" as the top risk and designed Turnstile plus edge rate limiting
+ daily audit around it. Since v1 does not open it, **most of that can be deleted** — but more importantly, it overturns a
more fundamental assumption:

### 1.1 What the previous round got wrong

An earlier revision argued that "a public key server is fundamentally read-heavy, far more reads than writes" and on that basis made the Cache API the core of the hot path.
That judgment holds in a world with **open upload**, but this deployment serves "a small set of curated keys":

- The total number of keys is small (tens to hundreds) and they **almost never change**
- Read requests concentrate on **very few** keys (people only look up the few they actually need to verify a signature against)
- Cache hit rate is inversely proportional to how often keys change

In other words: **the value of caching is unchanged, but the complexity of cache invalidation (purge) drops sharply**.
No free upload means keys change only during "admin operations", so a **crude but deterministic** invalidation strategy is acceptable
(see §1.3); the "version number + immutable URL + precise purge" scheme from the earlier design is unnecessary.

### 1.2 What must still be kept

Do not delete the following just because "upload is not open" — they cost nearly nothing, and once removed they do not come back:

- **Self-signature validation** (already implemented). Even for operator-imported keys, validation is the only way to prevent
  "importing a tampered file". Manual import makes mistakes too.
- **Size / packet-count caps.** An imported key can equally carry a 500 KB pile of third-party signatures.
- **The `unlisted` pool**. Some people want a key to be findable by fingerprint without being findable by email.

### 1.3 The simplified invalidation strategy

With upload closed, keys change only during admin operations. Therefore:

| Scenario | Previous design | What v1 can simplify to |
|---|---|---|
| Key update | Version number + immutable URL + precise purge | **`Cache-Control: max-age=300`**, wait 5 minutes for natural expiry |
| Emergency revocation | Purge API | `wrangler deploy` to flip a KV switch, or an admin URL that purges that prefix |

Cost: up to 5 minutes of inconsistency after a key update. For a public key server that is **entirely acceptable** —
a public key is inherently a "slow variable". This removes the entire block of version-number logic and purge integration.

> The **upload path still records the version number**, because it will be needed once uploads open. Keep the schema; leave the logic unused for now.

---

## 2. Third-party SMTP: doable, but the free tier has a real trap

Good news: `connect()` TCP sockets **are available on the free tier**; only **port 25 is hard-blocked**
([Workers TCP sockets](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/)).
As long as the third-party SMTP relay offers **465 (SMTPS, implicit TLS) or 587 (STARTTLS)**, a direct connection works.

```
connect({hostname: 'smtp.yours.com', port: 465}, {secureTransport: 'on'})
// or 587 + {secureTransport: 'starttls'} then socket.startTls()
```

### 2.1 The trap is elsewhere: CPU time

Sending mail is not done synchronously inside `fetch`; it goes through **`ctx.waitUntil()`**. But mind two numbers:

- `waitUntil()` only keeps running for **at most 30 seconds of wall-clock time** after the response is sent
- **The CPU time limit is not relaxed by waitUntil** (still 10 ms per request on the free tier)

An SMTP session is pure I/O waiting with very low CPU consumption (the TLS handshake is performed by the runtime and does not count against the
CPU budget), so **sending mail itself will not exceed the CPU limit**. The real risk is awaiting the send inside `fetch`
before returning the response, the user waits several seconds, and a failure drags down the upload result.

**The right approach**: the upload endpoint returns `202` immediately and hands the send to `ctx.waitUntil()`;
verification status is checked by polling or a separate endpoint.

### 2.2 The quota question for sending on the free tier

The third-party SMTP quota is set by the provider and is unrelated to Cloudflare, so the free tier has **no**
"3000 emails/month" limit from the earlier discussion — that figure belongs to Cloudflare Email Service. This is good news.

But there are still limits unique to the free tier:

| Limit | Value | Impact |
|---|---|---|
| Cron Triggers | **5 per account** | Enough for a job that cleans up expired tokens, but spend them sparingly |
| Subrequests | **50 per request** | A single batch validation cannot handle too much |
| Concurrent outbound connections | 6 | Concurrent sending is capped by this |

### 2.3 Email verification flow (adapted to the free tier)

```
1. POST /vks/v1/request-verify  →  write to the D1 tokens table, return 202
2. ctx.waitUntil(sendMail())    →  send via SMTP (465/587)
3. The user clicks the link → GET /vks/v1/verify/<token>
4. Check that the token is unexpired and unused → set that UID's pool to 'verified'
```

Store tokens in D1 (the free tier allows 100,000 row writes/day, ample), **not** in KV (which allows only 1000 writes/day).
Generate tokens with `crypto.getRandomValues(32)` and store only the SHA-256, never the plaintext.

---

## 3. The free tier: one real overage, already fixed

**This is the most important finding of this round.**

The previous round's `op=index` implementation was: get up to 21 fingerprints → read each from R2 → `parseKey` each one.
Measured on this path:

| Metric | Measured value | Free-tier limit |
|---|---|---|
| `parseKey` on a single key | 0.508 ms | — |
| **21 keys (the index cap)** | **10.67 ms** | **10 ms** |
| `renderIndexFromRows` after the fix (21 keys / 42 uids) | **0.144 ms** | 10 ms |

In other words: **the previous round's implementation would exceed the limit with a 1102 error 100% of the time when returning a full page of search results**.
This does not show up in unit tests (Node has no CPU limit); in production it only manifests as
"searching a common word returns 500".

### 3.1 How it was fixed

Every field the index needs (fpr / algo / bits / created / expires / revoked / uid)
**is already parsed and stored in D1 at import time**. Parsing it again on read is pure waste.

Changed to: `op=index` queries only the D1 metadata table plus the `key_uids` table and **never touches R2**.
Two numeric queries (not N+1), render time 0.144 ms, **74 times faster** than before.

Corresponding code: `renderIndexFromRows()` (`src/openpgp.js`) + `Store.indexRows()` (`src/store.js`).

### 3.2 The free-tier budget account (corrected)

| Resource | Free quota | Actual usage of this project |
|---|---|---|
| Workers requests | 100,000/day | **Consumed only on a cache miss** (see below) |
| Worker CPU | 10 ms/request | get ≈ 0.2 ms, index ≈ 0.2 ms, upload ≈ 2 ms |
| D1 row reads | 5,000,000/day | 2 queries for index; 1 for get |
| D1 row writes | **100,000/day** | Only import/verification, a few times a day |
| D1 per database | **500 MB** | 10,000 keys ≈ 30 MB, sufficient |
| R2 | 10 GB / 1M A / 10M B | Key bytes live here; read counts are far below the limits |
| KV writes | **1000/day** | Flags only, untouched |

**The real bottleneck of the free tier is 100,000 requests/day**, and there is a solution for that:

### 3.3 Using Workers Cache to stop requests before the Worker

[Workers Cache](https://developers.cloudflare.com/workers/cache/) (the documentation states no plan requirement)
checks the cache **before the Worker executes**. On a hit:

- The Worker **does not execute** → **no CPU consumption**
- But the request **is still billed at the standard rate** (on the free tier it counts toward the 100,000/day)

So it saves CPU and D1 reads, but **does not save requests**. The correct expectation for the free tier is:
it makes the 10 ms CPU limit no longer a problem, but 100,000 requests/day remains the ceiling.

For the "small set of curated keys" scenario, 100,000 requests/day (≈ 3 million/month) **is entirely sufficient**.

Configuration:

```jsonc
// wrangler.jsonc
"cache": { "enabled": true }
```

**Key gotcha** ([limitations doc](https://developers.cloudflare.com/workers/cache/limitations/)):
a Worker response is cached only if it carries `Cache-Control: public, max-age=N`.
An earlier revision used `s-maxage` — **under Workers Cache this must become `max-age`**,
because this is the Worker's own cache layer and does not go through the zone's cache rules. This has been corrected.

---

## 4. Recommended v1 scope

Given the three constraints, v1 should be cut down to:

### Do

| Module | Reason |
|---|---|
| HKP `op=get` / `op=index` | Core, already working |
| Admin import (`wrangler d1 execute` or a protected API) | Replaces "free upload" |
| VKS `by-fingerprint` / `by-keyid` | Modern clients need it |
| Self-signature validation | Already implemented, keep at zero cost |
| Email verification + `verified` pool | You have SMTP; this is the core differentiator |
| WKD | Very low cost, `gpg --locate-keys` benefits directly |

### Do not do (v1)

| Module | Reason |
|---|---|
| Free `/pks/add` | You have already ruled it out |
| Turnstile | Not needed without open upload |
| Edge Rate Limiting Rule | Same as above; saves the free tier's only slot |
| Version numbers / precise purge | The simplification in §1.3 is sufficient |
| Durable Object rate limiting | No open write path |
| Third-party signatures | Keep "self-signatures only" |

**After the cut, v1 uses only 1 Worker + 1 D1 + 1 R2**, and KV need not even be created.

---

## 5. Decisions still open at that point

1. **How does the admin import keys?** Three options:
   - `wrangler d1 execute --file=keys.sql` (simplest, but key bytes must be exported to R2 by hand)
   - An `/admin` page protected by Cloudflare Access (requires Access; free for up to 50 users)
   - A `POST /vks/v1/upload` guarded by `ADMIN_TOKEN` (lightest, but the token must be guarded carefully)

   The third option was chosen: one secret plus one header check, under 10 lines of code.

2. **Which port does the SMTP use?** Both 465 and 587 work, but 587 requires `starttls` and one extra round trip.
   If the provider only offers port 25, **this route is a dead end** and a different provider is required.

3. **By default, should `by-email` work only on the `verified` pool?** keys.openpgp.org's approach is
   "no verification, no public email". You could choose to be more permissive (the `open` pool is also searchable by email),
   but then email verification loses its meaning.

---

## 6. Correction log

The places in this document that overturn the previous round's conclusions, listed explicitly to avoid confusion:

| Earlier claim | Current position |
|---|---|
| "Open upload is the top risk; it needs Turnstile + edge rate limiting" | **No longer needed** once upload is closed |
| "`s-maxage` + `stale-while-revalidate`" | Under Workers Cache, use **`max-age`** |
| "op=index reads and parses each entry from R2" | **Changed to pure D1 metadata**, otherwise it exceeds CPU |
| "Store configuration in KV" | v1 **can skip KV entirely** |
| "A Durable Object is needed for strict rate limiting" | No open write path, **not needed** |
