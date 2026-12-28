# Deployment

Version 1 deploys as a single Worker serving both the static site and the API on
one hostname. WKD forces that arrangement: the lookup URL is derived from the
address's domain, so `/.well-known/openpgpkey/` must live wherever
`@keyzen.zitzhen.cn` mailboxes point.

## Prerequisites

- A Cloudflare account. The Free plan is sufficient to start.
- `keyzen.zitzhen.cn` delegated to Cloudflare DNS.
- Node 22 or newer.
- A third-party SMTP relay offering **465** (implicit TLS) or **587** (STARTTLS).
  Workers cannot open outbound connections on port 25, so a relay that only
  accepts plaintext submission on 25 will not work.

## 1. Create the resources

```bash
npx wrangler d1 create keyzen
# copy the database_id into wrangler.jsonc

npx wrangler r2 bucket create keyzen-keys

npx wrangler kv namespace create CONFIG
# copy the id into wrangler.jsonc
```

KV is only used for runtime switches. It is not on the read or write path.

## 2. Apply the schema

```bash
npx wrangler d1 migrations apply keyzen --remote
```

Migrations run in order (`0001_init.sql`, `0002_verify.sql`). Use `--local`
instead of `--remote` for local development.

## 3. Set the secrets

```bash
# The only write credential in v1. Use at least 32 random bytes.
openssl rand -base64 36 | npx wrangler secret put ADMIN_TOKEN

# The relay. Port must be 465 or 587.
npx wrangler secret put SMTP_HOST
npx wrangler secret put SMTP_PORT
npx wrangler secret put SMTP_USER
npx wrangler secret put SMTP_PASS
```

Never put `ADMIN_TOKEN` into `vars` in `wrangler.jsonc`. That file is committed,
and a token there would be in the repository forever.

Then replace the placeholder addresses in `wrangler.jsonc`:

| Variable | Replace with |
|---|---|
| `MAIL_FROM` | an address your relay is allowed to send as |
| `WKD_POLICY` `submission-address` | a mailbox you actually read |

## 4. Build and deploy

```bash
npm run check        # tests + build + output guards
npx wrangler deploy --dry-run    # confirm bindings and bundle size
npx wrangler deploy
```

The Worker serves `./dist` through the `ASSETS` binding. Requests matching
`/pks/*`, `/vks/*`, `/.well-known/openpgpkey/*` or `/admin/*` invoke the Worker;
everything else is served straight from the asset store without invoking it.

## 5. TLS settings that must change

In **SSL/TLS → Edge Certificates**:

| Setting | Value | Why |
|---|---|---|
| Minimum TLS Version | **TLS 1.2** | The Cloudflare default is 1.0. dirmngr's GnuTLS `NORMAL` profile requires 1.2, and there is no reason to accept less |
| Always Use HTTPS | on | Keeps a plaintext path from existing |
| TLS 1.3 | leave default (on) | Harmless; dirmngr sends no ALPN |

Verify, in order of importance:

```bash
# 1. the protocol floor
curl -sv https://keyzen.zitzhen.cn/ --tls-max 1.1 2>&1 | grep -iE 'alert|error'

# 2. the real client
gpg --keyserver hkps://keyzen.zitzhen.cn --recv-keys 0x<fingerprint>

# 3. confirm TLS and port 443 are actually in use
gpg --verbose --keyserver hkps://keyzen.zitzhen.cn --recv-keys 0x<fingerprint> 2>&1 \
  | grep 'data source'
```

## 6. Caching

**Workers Cache is off on purpose** (`cache.enabled: false` in
`wrangler.jsonc`).

It would skip Worker execution on a hit, which sounds ideal, but the pricing
documentation is explicit that enabling it bills *every* request at the standard
rate — including static asset requests that are otherwise free. On the Free plan
each landing-page view would consume one of the 100,000 daily requests available
for key lookups.

Requests, not CPU, are the binding constraint: `op=get` and `op=index` each cost
roughly 0.2 ms. The cache is a net loss until CPU becomes the bottleneck.

Caching therefore relies on response headers, which the Worker already sets:

| Path | Header |
|---|---|
| `op=get` hit | `public, max-age=3600, stale-while-revalidate=86400` |
| `op=index` | `public, max-age=600, stale-while-revalidate=3600` |
| any `4xx` | `no-store` |
| upload, verify | `no-store` |

The `no-store` on errors is load-bearing. Cloudflare applies heuristic freshness
to a `404` for about three minutes, which would make a freshly imported key
invisible until that window expired.

Do not use `s-maxage`. If Workers Cache is ever enabled it reads `max-age`; and
`s-maxage` implies `proxy-revalidate`, which disables `stale-while-revalidate`.

## 7. Rate limiting

The web form is protected by server-side Turnstile plus a five-per-network-per-hour
accepted-key quota. The native `POST /pks/add` path used by `gpg --send-keys`
cannot carry a token, so it is update-only and merges only verified
self-signatures; that blocks storage poisoning without a challenge. It is still
worth putting the Free plan's single Rate Limiting Rule on the native path to
bound repeated audit/DB writes:

| Field | Value |
|---|---|
| Match | `http.request.uri.path eq "/pks/add"` |
| Count | per IP, 5 per 10 seconds |
| Action | Block, 429 |

`request-verify` self-limits: three messages per address per day, a five-minute
cooldown per address, three per minute and twenty per day per network address.
It also refuses any address that is not already a user ID on the key, so it
cannot be used to mail a stranger.

## 8. Post-deploy checks

```bash
HOST=keyzen.zitzhen.cn

# reachability and error semantics
curl -sI "https://$HOST/pks/lookup?op=get&search=0xdeadbeef" | head -1   # 404
curl -s  "https://$HOST/pks/lookup?op=index&options=mr&search=nobody"    # info:1:0
curl -s -o /dev/null -w '%{http_code}\n' "https://$HOST/pks/lookup?op=stats"  # 501

# real client
gpg --keyserver "hkps://$HOST" --recv-keys 0x<your fingerprint>     # succeeds
gpg --keyserver "hkps://$HOST" --search-keys you@$HOST              # lists you
gpg --keyserver "hkps://$HOST" --send-keys 0x<your fingerprint>     # 403 until registered via /submit/, then merges updates

# authorization
curl -s -o /dev/null -w '%{http_code}\n' "https://$HOST/vks/v1/stats"  # 401
curl -s -X POST "https://$HOST/pks/add" -H 'content-type: application/x-www-form-urlencoded' \
  --data 'keytext=-----BEGIN PGP' | head -c 120                          # 403, points at /submit/

# responses must be length-delimited, never chunked
curl -sI "https://$HOST/pks/lookup?op=get&search=0x<fpr>" | grep -i content-length
```

## 9. Importing a key

```bash
gpg --armor --export <fingerprint> > /tmp/mykey.asc

curl -fsS -X POST https://keyzen.zitzhen.cn/vks/v1/upload \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode keytext@/tmp/mykey.asc

rm -f /tmp/mykey.asc
```

The key is now **pending**: retrievable by fingerprint, absent from search.
Publish it by confirming the address:

```bash
curl -fsS -X POST https://keyzen.zitzhen.cn/vks/v1/request-verify \
  -H 'content-type: application/json' \
  -d '{"fpr":"<fingerprint>","email":"you@keyzen.zitzhen.cn"}'
```

The owner clicks the link in the message, and the identity becomes searchable.

There is deliberately no way for the operator to skip this step. If you need to
import many keys, script the loop over `request-verify` instead of adding a
server-side bypass: it keeps the guarantee that nothing is published unverified.

## 10. Moving to the Paid plan

Nothing in v1 requires it. The Paid plan would raise CPU to 30 seconds, grow D1
to 10 GB per database, and allow public uploads with Durable Object based rate
limiting.

> **Do not set `limits.cpu_ms` while on the Free plan.** The deploy is rejected
> with `CPU limits are not supported for the Free plan` (error 100328), and the
> failure happens after the build succeeds, so it looks like a code problem. The
> setting belongs only to paid accounts, and even there it restates a ceiling
> rather than changing what the code can do.

Email verification already works on the Free plan, because messages go through
your own relay and do not consume Cloudflare's email quota.

## 11. Operations

| Task | Command |
|---|---|
| Follow logs | `npx wrangler tail` |
| Inspect uploads | `npx wrangler d1 execute keyzen --remote --command "SELECT * FROM uploads ORDER BY at DESC LIMIT 20"` |
| **Inspect mail delivery** | see below |
| Back up the index | `npx wrangler d1 export keyzen --remote --output backup.sql` |
| Sweep tokens now | the daily cron runs at 04:17 UTC; trigger manually with `wrangler dev --test-scheduled` |

R2 objects are content-addressed and immutable, so they never need rewriting;
only D1 needs a backup strategy.

### Diagnosing "I never got the verification email"

Every send attempt writes a row to `mail_log`, whether it succeeded or not. This
exists because the HTTP layer cannot tell the difference: `POST
/vks/v1/request-verify` returns `202 queued` the moment the request is accepted,
and delivery happens afterwards inside `ctx.waitUntil()`.

```bash
npx wrangler d1 execute keyzen --remote --command \
  "SELECT datetime(at,'unixepoch') AS t, to_addr, ok, error, smtp_host, smtp_port
     FROM mail_log ORDER BY at DESC LIMIT 20"
```

Reading the result:

| `ok` | `error` | Meaning |
|---|---|---|
| 1 | NULL | Accepted by the relay. If the message is still missing, the problem is downstream: spam folder, SPF/DKIM/DMARC, or the recipient refusing it |
| 0 | `SMTP is not configured: ...` | A variable is missing; the message names it |
| 0 | `SMTP_PORT must be a port number, ...` | The port has a non-numeric value |
| 0 | `... returned 535` | Credentials rejected |
| 0 | `STARTTLS returned 502` | The relay does not offer STARTTLS on that port |
| 0 | `cannot connect` | Wrong host, or the network path is blocked |

For one address:

```bash
npx wrangler d1 execute keyzen --remote --command \
  "SELECT datetime(at,'unixepoch') AS t, ok, error FROM mail_log
    WHERE to_addr = 'you@example.org' ORDER BY at DESC LIMIT 10"
```

The table has no foreign key to `keys`, so the history survives a key being
re-imported or removed.
