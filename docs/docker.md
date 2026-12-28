# Self-Hosting with Docker

Keyzen can run either on Cloudflare Workers (`wrangler deploy`) or on your own
server inside Docker. Both targets share the exact same protocol core
(`src/worker.js`, `src/store.js`, `src/openpgp.js`, `src/verify.js`,
`src/verify-email.js`, `src/turnstile.js`, `src/mail.js`).

Inside Docker, `src/node/server.js` runs a lightweight Node 22 HTTP server with
zero third-party runtime dependencies:

- **Database**: local SQLite (`node:sqlite`, WAL mode + FTS5) at `/data/keyzen.db`,
  with `migrations/*.sql` applied automatically on startup.
- **Key storage**: local filesystem directory at `/data/keys/`.
- **Static site**: built Astro output (`./dist`) served with optional runtime
  substitution for your hostname, admin email, site name, and Turnstile site key.
- **Turnstile**: Cloudflare Turnstile remains active for public key uploads.
- **SMTP**: outbound implicit TLS (465) or STARTTLS (587) via `node:net`/`node:tls`.
- **Maintenance**: expired verification tokens are swept daily inside the process.

Your host's HTTP server (Nginx, Caddy, etc.) handles HTTPS on port 443 and
reverse-proxies requests to the container's loopback HTTP port (`127.0.0.1:8080`).

---

## 1. Prerequisites

- Docker and Docker Compose on your server.
- A domain pointing to your server (for example `keys.example.com`), with HTTPS
  (TLS 1.2 or newer) configured on your host reverse proxy.
- A Cloudflare Turnstile widget whose allowed hostnames include your domain
  (provides `TURNSTILE_SITEKEY` and `TURNSTILE_SECRET`).
- An SMTP relay supporting port **465** (implicit TLS) or **587** (STARTTLS)
  for email verification links.

---

## 2. Configure and start

```bash
cp .env.docker.example .env.docker
```

Edit `.env.docker` and set at least:

| Variable | Required | Description |
| --- | --- | --- |
| `SITE_HOST` | Recommended | Public hostname (e.g. `keys.example.com`). Used for canonical URLs, CLI examples, WKD policy, and verification links. |
| `SITE_ORIGIN` | Optional | Full origin override (defaults to `https://${SITE_HOST}`). |
| `SITE_NAME` | Optional | Display name in page titles and emails (default `Keyzen`). |
| `ADMIN_EMAIL` | Optional | Contact address on `/policy/` and default WKD policy (default `keyzen-admin@${SITE_HOST}`). |
| `WKD_POLICY` | Optional | Custom `/.well-known/openpgpkey/policy` body (`\n` expands to newlines). |
| `TRUST_PROXY` | Default `true` | Trust `CF-Connecting-IP`, `X-Real-IP`, `X-Forwarded-For`, and `X-Forwarded-Proto`/`X-Forwarded-Host` from your reverse proxy. |
| `ADMIN_TOKEN` | Recommended | Bearer token for updating existing keys, admin uploads, and `/vks/v1/stats`. Generate with `openssl rand -base64 36`. |
| `TURNSTILE_SITEKEY` | For public uploads | Cloudflare Turnstile site key for your domain (injected into `/submit/` at runtime, no rebuild required). |
| `TURNSTILE_SECRET` | For public uploads | Matching Turnstile secret key. If unset, public uploads return `503` while admin uploads continue to work. |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` / `MAIL_FROM` | For email verification | Outbound SMTP relay credentials (`SMTP_PORT` must be `465` or `587`). |
| `KEYZEN_PORT` | Optional | Loopback host port mapped to container port `8080` in `docker-compose.yml` (default `8080`). |

Public web uploads may create a new fingerprint or repeat identical key bytes. A
changed web upload for an existing fingerprint returns `409 Conflict`; updating an
existing key requires the admin bearer token or the native `gpg --send-keys` path
(`POST /pks/add`), which merges only cryptographically verified self-signatures and
refuses unregistered fingerprints with `403`.

Build and start the container:

```bash
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:8080/healthz   # expects: ok
```

> **Tip:** You can build one generic image (`docker build -t keyzen:latest .`)
> and deploy it to any domain solely by changing environment variables in
> `.env.docker`. Optional build args (`PUBLIC_SITE_HOST`,
> `PUBLIC_TURNSTILE_SITEKEY`, etc.) are also supported if you prefer baking
> defaults directly into `./dist`.

---

## 3. Reverse proxy configuration

> **Critical GnuPG / `dirmngr` requirement:** `dirmngr` speaks HTTP/1.0 and has
> **no chunked transfer decoder**. Keyzen's Node server always sends fixed-length
> `Content-Length` responses, so your reverse proxy must **not** re-encode
> `/pks/` or `/.well-known/openpgpkey/` responses with on-the-fly gzip/brotli
> chunked encoding. TLS must also be **TLS 1.2 or newer**.

### Nginx

```nginx
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name keys.example.com;

    ssl_certificate     /etc/letsencrypt/live/keys.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/keys.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    client_max_body_size 2m;

    # Common reverse-proxy headers
    proxy_http_version 1.1;
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host  $host;

    # HKP & WKD: keep fixed Content-Length (disable gzip so Nginx never chunks)
    location ~ ^/(pks|vks|\.well-known/openpgpkey)/ {
        gzip off;
        proxy_buffering on;
        proxy_pass http://127.0.0.1:8080;
    }

    # Static site and all other routes
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
```

### Caddy

```caddyfile
keys.example.com {
    tls {
        protocols tls1.2 tls1.3
    }

    request_body {
        max_size 2MB
    }

    # Do not enable `encode gzip` on /pks/* or /.well-known/openpgpkey/*
    # so fixed Content-Length headers from Keyzen are preserved for dirmngr.
    reverse_proxy 127.0.0.1:8080
}
```

---

## 4. Verification after deployment

```bash
HOST=keys.example.com

# 1. Health & static pages show your domain
curl -fsS "https://$HOST/" | grep "$HOST"
curl -fsS "https://$HOST/submit/" | grep 'data-sitekey='

# 2. HKP semantics and fixed Content-Length (must NOT show transfer-encoding: chunked)
curl -sI "https://$HOST/pks/lookup?op=get&search=0xdeadbeef" | head -1   # 404
curl -s  "https://$HOST/pks/lookup?op=index&options=mr&search=nobody"    # info:1:0

# 3. Real GnuPG client test (after uploading a key)
gpg --keyserver "hkps://$HOST" --recv-keys 0x<fingerprint>
curl -sI "https://$HOST/pks/lookup?op=get&search=0x<fingerprint>" | grep -iE 'content-length|transfer-encoding'
```

---

## 5. Backups and operations

All persistent state lives inside the single `/data` volume:

- `/data/keyzen.db` (plus `-wal`/`-shm` while running): SQLite index, UID
  verification states, verification tokens, rate-limit tables, and `mail_log`.
- `/data/keys/`: immutable content-addressed OpenPGP key blobs.

Inspect recent mail delivery attempts from the host:

```bash
docker compose exec keyzen node -e '
  const { DatabaseSync } = require("node:sqlite");
  const db = new DatabaseSync("/data/keyzen.db", { readOnly: true });
  console.table(db.prepare("SELECT datetime(at,\"unixepoch\") AS t, to_addr, ok, error, smtp_host, smtp_port FROM mail_log ORDER BY at DESC LIMIT 20").all());
'
```

Safe hot backup of the SQLite database (using SQLite's online backup or `VACUUM INTO`):

```bash
docker compose exec keyzen node -e '
  const { DatabaseSync } = require("node:sqlite");
  const db = new DatabaseSync("/data/keyzen.db");
  db.exec("VACUUM INTO \"/data/keyzen-backup.db\"");
'
```
