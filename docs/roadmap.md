# Three-phase roadmap: v1 → v2 → v3

The three-stage decomposition is sound: make read-only solid first, then open browser uploads, and only then open the native protocol.
But **the defenses available at the three stages are not symmetric**, and that is the first thing worth thinking through in this entire plan.

In one sentence:

> **v2 can use a CAPTCHA to prove "this is a human"; v3 cannot, because `gpg --send-keys` sends nothing but bytes.**

> **Status: v3 Option A is implemented.** The native protocol updates an existing
> fingerprint and refuses new ones with `403`; see Option A in §3.3 for the shipped rules.

---

## 0. The essential difference between the three stages

| | v1 admin import | v2 web upload | v3 native protocol |
|---|---|---|---|
| Write entry point | `Bearer ADMIN_TOKEN` | Browser form | `POST /pks/add` |
| Can it verify "human"? | Not needed | **Yes** (Turnstile) | **No** |
| Can it require an email? | Not needed | Yes (verification can be enforced first) | No (gpg cannot interact) |
| Cost of being flooded | None | Medium (CAPTCHA in place) | **High (pure machine flooding)** |
| Main risk | None | Accidental upload / privacy | **Storage poisoning + email abuse** |
| Current stage | | | **v3 (Option A)** |

**Key conclusion: v3 cannot simply flip the switch that v2 turns on.** It needs an entirely different set of
mechanisms that v2 does not need at all (see §3). This is the most important judgment in this document.

---

## 1. v1: admin import (current state)

Done:

- HKP `op=get` / `op=index`, VKS lookup routes
- Self-signature cryptographic validation (RSA + Ed25519)
- Admin token gate (required by both `/pks/add` and `/vks/v1/upload`)
- Email verification (token stored in D1, hash only, rate limiting on both email and IP)
- SMTP over 465/587
- WKD hashing and publication (verified addresses only)
- Workers Cache (a hit does not execute the Worker)

What v1 still needs (by priority):

| Item | Description | Status |
|---|---|---|
| WKD table writes | Insert a `z-base-32(SHA-1(local))` row on import, and publish verified addresses only | ✅ Done |
| IP rate limiting for `request-verify` | The key to making address switching ineffective | ✅ Done |
| Live SMTP test | Verify the handshake and delivery once with a real 465 mailbox | ⬜ Operator task |
| UI entry point for `unlisted` | Let a key owner request that a UID be hidden | ⬜ v2 |

---

## 2. v2: web upload

This is the stage that is hardest to get wrong and easiest to get right, because a browser gives full control over the request.

### 2.1 Recommended v2 flow

```
1. The user pastes an armored key into the page
2. The frontend does a local pre-check (size, BEGIN marker) — a UX nicety only, never trusted
3. Submit: keytext + Turnstile token
4. Worker:
   a. Validate Turnstile via Siteverify (server-side validation is mandatory)
   b. Parse + verify the self-signature (already implemented)
   c. On write, pool is always 'pending', and it does not enter FTS
   d. Send a verification email for every UID
5. The user clicks the email link → that UID becomes 'verified' → only then does it enter FTS
```

**Core design: a v2 key is findable by fingerprint, but not searchable by email or name until verification passes.**

Rationale: v2 is the only stage where email verification can be enforced cheaply. If v2 allowed
"unverified keys still enter the index", email verification would never reach sufficient coverage, and
`by-email` lookups would fill up with garbage.

Cost: in UX terms, the user has to wait for a verification email after uploading. This matches the established
behavior of keys.openpgp.org.

### 2.1.1 Status

Implemented on `feat/v2-web-upload`. The decisions taken while building it:

| Question | Decision |
|---|---|
| Verification mail after upload | sent automatically, one per user ID |
| Upload budget | five per network per hour, counting accepted material only |
| Same address on several keys | allowed; there is no unique constraint on email |

Pool naming: the document above says `open`, but the code has used **`pending`**
since the pool model was tightened. `verified` is the only state that is indexed.

### 2.2 Concrete defenses

| Mechanism | Configuration | Feasible on the free tier |
|---|---|---|
| Turnstile | Free, unlimited challenges, 20 widgets | ✅ |
| Server-side Siteverify | `POST challenges.cloudflare.com/turnstile/v0/siteverify` | ✅ |
| Token expires in 5 minutes, single use | Stated in the docs | ✅ |
| Per-IP daily upload cap | Counter stored in D1 | ✅ (100,000 row writes/day) |
| Size cap | 512 KiB per key / 1 MiB per request (existing) | ✅ |

Three properties of Turnstile matter here ([official docs](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/)):

1. **A frontend widget on its own accomplishes nothing.** The token can be forged, so Siteverify must be called from the server.
2. The token expires after **5 minutes**, so a user who sits on the page too long will fail — the UI has to offer a way to re-challenge.
3. The token is **single-use**, but reuse detection is eventually consistent (propagation across colos is delayed).
   Concurrent submissions of the same token can both succeed with small probability, so **Turnstile must not be the only line of defense**;
   per-IP counting is still required.

### 2.3 The hidden cost of v2: email volume

If v2 allowed "upload 5 UIDs and we send 5 verification emails", a single script (even with a CAPTCHA)
could exhaust the third-party SMTP quota within hours. Required limits:

- **At most 20 emails per IP per day** (not just per email address)
- **Send for at most 3 UIDs per key**
- 5-minute cooldown per address (already implemented in `src/verify-email.js`)

> ✅ This gap has been closed: `request-verify` now rate limits by **email** (3 per day, 5-minute cooldown)
> and by **IP** (3 per minute, 20 per day), with regression tests covering "switching addresses does not help".
> The IP is stored in `verify_requests.ip_hash` (a SHA-256 prefix, never the plaintext address).

---

## 3. v3: the native protocol (highest risk)

### 3.1 Why v3 cannot copy v2

The request sent by `gpg --send-keys` contains only:

```
POST /pks/add
Content-Type: application/x-www-form-urlencoded
Pragma: no-cache
Cache-Control: no-cache

keytext=<urlencoded armor>
```

**No User-Agent, no Referer, no custom headers, no Cookie** (confirmed by measurement).
It cannot even carry a Turnstile token. Therefore:

| What v2 has | Does v3 have it |
|---|---|
| Browser fingerprint / Turnstile | ❌ |
| A mandatory email-verification gate | ❌ (gpg does not read email) |
| Ability to distinguish "human" from "script" | ❌ |

**The only control left is the IP dimension**, and a Cloudflare free-tier Rate Limiting Rule
provides **one rule, a 10-second window, and IP-only counting**.

### 3.2 The real v3 risk: not traffic, but storage

Many people assume "a public key cannot be that big". In fact
[certificate flooding](https://arxiv.org/abs/1906.00965) from the SKS era inflated keys to tens of MB.
Because only self-signatures are accepted, that path is already closed.

The real v3 risk becomes **poisoning by volume**:

```
for i in {1..100000}; do
  gpg --quick-gen-key "Common Name <x$i@example.com>" ed25519 sign never
  gpg --keyserver hkps://your.host --send-keys ...
done
```

- Each key is tiny (~400 bytes), but 100,000 of them can occupy every common search term
- The D1 free tier gives **500 MB per database** and **100,000 row writes/day**
- In other words: **the index can be filled up in a single day**, and that volume lands exactly on the free tier's row-write limit

### 3.3 Suggested v3 shape (pick one of three)

#### Option A: allow "supplement" but not "create" (recommended, implemented)

```
Behavior of POST /pks/add:
  - If fpr already exists → merge (updates allowed)
  - If fpr does not exist → reject with "please upload via the web page first"
```

Rationale: the value of the v3 protocol is **letting existing keys be updated** (adding subkeys, adding signatures, revoking),
not "letting unknown machines push new keys into the database". This distinction costs almost nothing and blocks
most of the poisoning.

User path: upload once on the web page (passing the CAPTCHA) → afterwards update freely with `gpg --send-keys`.

**Implementation details (v3):**

- Public `POST /pks/add` takes no Turnstile token and no quota slot; it only
  accepts fingerprints already in `keys`. A new fingerprint returns `403` with
  a body naming `<origin>/submit/` (never `404`), and writes an audit row
  `rejected`. An admin bearer token still creates keys as before.
- Updates are **additive merges** (`src/merge.js`): stored packets are preserved
  byte for byte, and incoming packets are added only when cryptographically
  verified against the stored primary key. New UIDs need a valid certification,
  new subkeys need a valid binding signature (`0x18`), and new signatures on
  existing UIDs/subkeys (including revocations) are verified over that exact
  packet. Unsigned or third-party packets are dropped, so an anonymous caller
  cannot drop a verified UID, roll a key back, or attach an address to someone
  else's key.
- Nothing new that verifies → `200` with `counts.duplicate = 1` (gpg's
  idempotent retry). New valid UID → `200` with `counts.updated = 1`; the new
  UID starts `pending` and gets the normal verification mail, while existing
  verified UIDs keep their pool.
- `/vks/v1/upload` (the web form) is unchanged: Turnstile + quota, creation
  only, conflicting public replacement still `409`.

#### Option B: fully open + strict quotas

```
- At most 3 new keys per IP /24 per day
- All new keys default to pool='pending' and do not enter FTS
- Daily cron scan: > N submissions from the same /24 → block that whole range
```

This needs two extra tables and one cron. Feasible on the free tier, but the operational burden is clearly higher than Option A.

#### Option C: v3 read-only

`POST /pks/add` always returns 501. `gpg --send-keys` fails explicitly.

This is no different from "v1 does not open upload", but at least it is honest at the protocol level (501 rather than 401).
If users can reach the operator directly, this option is the least work.

### 3.4 Protocol details v3 still has to get right

Even with Option A, these must be correct (all confirmed by measurement):

- **Success must return 200**. 201/202/204/304 are all reported by gpg as failures.
- A single `--send-keys` with multiple keys is split into **multiple** POSTs, each of which must be handled independently.
- On rejection return **403 or 501**, never 404 (the spec explicitly forbids codes that could be misread).
  But note: gpg just reports "send failed" for any non-200, and the user never sees the error code detail,
  so **the web page must provide a readable failure reason**; otherwise the user only ever sees the word "failed".

---

## 4. Migration cost between stages

Good news: **the existing schema does not need to change**.

| Field | v1 | v2 | v3 |
|---|---|---|---|
| `key_uids.pool` | `open` | `open` → `verified` | Same as v2 |
| `key_fts` | All | Verified only | Same as v2 |
| `verify_tokens` | Present | Put to use | Put to use |

The only semantic change is: **from v2 on, the `open` pool no longer enters FTS**.
So when v2 ships, a one-time cleanup is required to remove all historical `pending` UIDs from FTS (or downgrade them).

```sql
-- v2 migration script (to be run at that time)
DELETE FROM key_fts WHERE fpr IN (
  SELECT key_fpr FROM key_uids WHERE pool = 'pending'
);
```

This is **destructive**: names that were searchable during v1 will no longer be searchable after v2 unless the email is verified.
Evaluate this before shipping v2, or give admin-imported keys an exemption flag.

---

## 5. Two bugs fixed during implementation (they affect all three stages)

This round of review turned up two problems that would directly break the roadmap; both are fixed and covered by regression tests:

### Bug 1: re-uploading wiped verification state

`upsert()` used to be `DELETE FROM key_uids` followed by a fresh `INSERT ... 'pending'`.
Consequence: **every time a user updated a key (adding a UID, changing a subkey), all verified email addresses fell back to `open`.**

That is fatal for v2/v3 — updating a key is routine, and losing verification on each update means verification is meaningless.

Fix: switched to `INSERT ... ON CONFLICT (key_fpr, uid) DO UPDATE`, which
updates metadata only (`uid_norm`/`email`/`created`/`expires`/`revoked`) and **preserves `pool`**;
only UIDs that genuinely disappeared from the key are deleted.

### Bug 2: the FTS index bypassed the privacy pool

`key_fts` used to be populated row by row from "the UIDs that were parsed", **ignoring `pool` entirely**.
Consequence: `unlisted` UIDs could still be found through full-text search, making the privacy switch useless.

Fix: FTS is now rebuilt from `key_uids` with the condition `pool != 'unlisted'`.

Regression tests (`test/verify-email.test.js`):
- Re-uploading the same key → `verified` is preserved
- Adding a UID → the old one stays `verified`, the new one is `open`
- `unlisted` UIDs appear neither in FTS nor in `op=index` results

---

## 6. Suggested order of execution

| Order | Item | Reason |
|---|---|---|
| 1 | Wrap up v1: WKD writes + live SMTP test | You can finish this right now |
| 2 | ~~Add IP rate limiting to `request-verify`~~ | ✅ Done |
| 3 | Ship v2 (Turnstile + enforced email verification) | Controllable |
| 4 | Watch real traffic for 1–2 months | Decides which v3 option to take |
| 5 | ~~Implement v3 as Option A~~ | ✅ Done |

**Do not skip step 4**. Whether v3 should be fully open, and what the quotas should be, depends on the real
key growth rate and source distribution during v2 — quotas picked by gut feeling are usually either too loose or too tight.

---

## 7. Open decision

**From v2 on, should the `open` pool leave FTS?**

| Choice | Consequence |
|---|---|
| **Leave (recommended)** | Email verification becomes meaningful; but names searchable during v1 will no longer be found |
| Keep | Continuous UX; but `by-email` lookups get filled with unverified addresses |

For a smooth transition of v1 data, "admin-imported" keys can be tagged with a
`trusted` flag (one new column) so they are exempt from verification. That is a middle path.
