# Client contract (measured)

Every conclusion in this document comes from **GnuPG 2.4.8 / dirmngr 2.4.8**, obtained by starting a mock
server on the local machine, pointing the real `gpg` at it, and cross-verifying by capturing packets /
observing output / reading the source. Anything marked "measured" is reproducible.

Reproduction method (local, no internet needed): start an HTTP service on 127.0.0.1 that returns a fixed
`info:/pub:/uid:` block and an armored key, then run
`gpg --keyserver hkp://127.0.0.1:PORT --recv-keys …`.

## 1. Request shapes

| gpg command | HTTP request |
|---|---|
| `--recv-keys <long keyid>` | `GET /pks/lookup?op=get&options=mr&search=0x<16 hex>` |
| `--recv-keys <fingerprint>` | `GET /pks/lookup?op=get&options=mr&search=0x<40 hex>` |
| `--recv-keys <email>` | Rejected ("不是一个用户标识" / "not a user ID"), no request is sent |
| `--search-keys <text>` | `GET /pks/lookup?op=index&options=mr&fingerprint=on&search=<text>` |
| `--locate-keys <email>` (AKL=keyserver) | `GET /pks/lookup?op=get&options=mr&search=<email>&exact=on` |
| `--send-keys <key>` | `POST /pks/add` with `Content-Type: application/x-www-form-urlencoded`, body = `keytext=<urlencoded armor>` |

Fixed request headers (measured):

```
Host: <host>              # carries :port when the port is not the default
Pragma: no-cache
Cache-Control: no-cache
Content-Type: application/x-www-form-urlencoded   # POST only
Content-Length: <n>                                # POST only
```

It sends **no `User-Agent`**, **no `Accept`**, **no `Accept-Encoding`**.
The request line is `HTTP/1.0`. Source: `mk_std_request` in `dirmngr/http.c`,
and the URL construction at `dirmngr/ks-engine-hkp.c:1577` and `:1743`.

A `--send-keys` with multiple keys is split into **multiple** POSTs (measured: 2 keys → 2 requests).

## 1.1 How Cloudflare actually handles HTTP/1.0 (measured)

Sending `GET / HTTP/1.0` to a Cloudflare edge over a raw socket (without `Accept-Encoding`):

| Target | Response |
|---|---|
| `apt.zitzhen.cn` (R2 public bucket + Workers) | `HTTP/1.1 200` + `Connection: close` + **`Content-Length`** |
| `developers.cloudflare.com` | Same as above, with `Content-Length` |
| `speed.cloudflare.com` (dynamic Worker) | `Content-Length: 500000`, **no** `Transfer-Encoding` |
| `curl --http1.0` to any CF site | `http_version=1.1`, body complete |

Conclusion: **Cloudflare does not use chunked encoding for HTTP/1.0 clients**; it automatically rewrites
to `Connection: close` + `Content-Length`. This is the key reason the route works at all —
dirmngr has no chunked decoder, and the edge avoids it on our behalf.

But that guarantee **covers the edge only**. If a Worker returns a `ReadableStream`, the edge may choose to
stream it through; returning a fixed-length `Uint8Array` carries no such risk. That is why this project also
insists on fixed-length responses at the application layer instead of relying on the edge's fallback.

## 2. Response requirements the server must satisfy

### `op=get`

| Case | Must return | Basis |
|---|---|---|
| hit | `200` + `Content-Type: application/pgp-keys` + armored key, **fixed-length body** | measured; draft-shaw §5.1 |
| miss | `404` | measured: 404 → `无数据 (no data)`; 200 with empty body → `找不到有效的 OpenPGP 数据 (no valid OpenPGP data found)` |
| unsupported `op` | `501` | draft-shaw §3.1.2.4 |

- **Must not be chunked**. dirmngr has no chunked decoder; a chunked armored key measured →
  `read_block: read error: 无效的数据包 (invalid packet)`. A Worker that returns a string / `Uint8Array`
  lets the runtime compute `Content-Length`; returning a `ReadableStream` becomes chunked.
- On a miss, **do not** return 200 + empty body: the semantics are wrong, and the CDN caches it as
  "does not exist".

### `op=index` (`options=mr`)

Format (TEXT, `Content-Type: text/plain`):

```
info:<version>:<count>
pub:<keyid or fingerprint>:<algo>:<keylen>:<creationdate>:<expirationdate>:<flags>
uid:<escaped uid>:<creationdate>:<expirationdate>:<flags>
```

Sample that passed measurement:

```
info:1:1
pub:AAE98865004BFFE0A072780B889E5F36A6F9E910:1:2048:1796837031:1859909031:
uid:Test Probe <probe@example.com>:1796837031:1859909031:
```

Constraints:

- `info:` **must be the first line**; a missing one is tolerated, but when present the version must be `1`
  (otherwise `invalid keyserver protocol (us 1!=handler N)`).
- Dates are **Unix seconds**, in decimal.
- The first field of `pub:` carries **no `0x`**, is uppercase, and is best given as the full 40-character
  fingerprint. Measured: give 16 characters → the subsequent `op=get` uses `search=0x<16 hex>`;
  give 40 → `search=0x<40 hex>`.
- The text of `uid:` must %-escape `:`, `%`, and every non-7-bit byte.
  Measured: `Test%3A Probe %E4%B8%AD` displays correctly as `Test: Probe 中`.
- Empty fields are legal (written as consecutive `:`).
- The response **must not start with `<`**: measured, HTML wrapping → `不支持的编码 (unsupported encoding)`.
- `flags` character set: `r` revoked, `d` disabled, `e` expired, in any order, may be empty.

### `/pks/add`

| Server returns | gpg displays |
|---|---|
| **200** | silent success (the normal case) |
| 201 / 202 / 204 | `发送至公钥服务器失败：无数据 (sending to keyserver failed: no data)` |
| 304 | same as above (**304 must not be used to mean "already exists"**) |
| 403 / 500 | same as above |

Measured conclusion: **success must be 200**. To express "already exists", say it in the 200 body
(gpg does not read the body; the web form does).

v3 adds one server-side rule on this endpoint: an unregistered fingerprint is refused with `403`
(never `404`) and a plain body pointing at `/submit/`. An existing fingerprint is merged and
answers `200`, including an idempotent duplicate. gpg hides the body behind "send failed", which is
why the submission and docs pages spell out the web-first rule.

## 3. Redirects

- Only **301 / 302 / 307** are followed; 303 and 308 are **not followed**.
- `MAX_REDIRECTS = 2`; beyond that it reports `too many redirections`.
- Cross-host is **allowed** by default (`allow_downgrade` + `same_host_p` is enforced only when the
  `restrict_redir` compatibility switch is on). In my measurement the cross-host redirect was rejected
  because `127.0.0.1 → localhost` triggered a host-identity difference; **do not rely on** cross-origin
  redirects — by design, have `/pks/lookup` answer in place.
- An https → http downgrade was blocked in measurement by `HTTP_FLAG_FORCE_TLS` (it still connected over TLS).

## 4. TLS

- The priority string is GnuTLS `NORMAL`, currently with a minimum of TLS 1.2; a server offering only
  TLS 1.0/1.1 gives `Error in protocol version (alert 70)`.
- SNI is sent (`gnutls_server_name_set`); the system CA store is trusted; `hkp-cacert`
  (written in `dirmngr.conf`, **not** a gpg option) can add private CAs.
- **The hostname must contain a `.`**: `hkps://localhost` reports `TLS verification of peer failed:
  hostname missing`. For testing use a name such as `127.0.0.1.nip.io`, not `localhost`.
- No ALPN is sent, and HTTP/2 / HTTP/3 are not used (on TLS those are ALPN-negotiated; dirmngr sends no
  ALPN, so in practice the plaintext request is HTTP/1.1 or 1.0).

**Measured against Cloudflare**: `hkps://<domain on a CF edge>:443` → the TLS handshake succeeds,
the HTTP request reaches the edge, and a 404 comes back (my test domain has no `/pks/lookup`).
The log shows `https://[2606:4700:...]:443/pks/lookup?op=get&...`, with no TLS failure records.
So the Cloudflare edge certificate chain is **usable** by dirmngr.

## 5. Ports and SRV

- `hkps` / `https` → default **443**; `hkp` / `http` → default **11371**.
- If a port is written explicitly, SRV is not queried; only when it is absent are
  `_pgpkey-https._tcp.<host>` / `_pgpkey-http._tcp.<host>` queried (note: not WKD's `_openpgpkey._https`).
- **Non-443 ports work perfectly well**; no rejection logic exists. Measured: the mock service on 9031 was
  connected normally via `hkps://localhost:9031` (the protocol only becomes the issue after TLS passes).
- So "HKP must be 11371" is **false**. I also measured `hkp://host:80` successfully.

## 6. Response size

- `op=get` has no size limit (`es_fopenmem(0, ...)` is unbounded).
- **WKD** has `MAX_WKD_RESULT_LENGTH = 256 KiB` (`g10/call-dirmngr.c:47`); exceeding it reports
  `GPG_ERR_TOO_LARGE`.
- `uid:` lines are truncated to `screen_columns - 10` (in `parse_keyrec`); this affects display only, not
  parsing.

## 7. WKD

URL:

```
https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/<hash>?l=<localpart>
  ↓ if and only if openpgpkey.<domain> does not exist
https://<domain>/.well-known/openpgpkey/hu/<hash>?l=<localpart>
```

- `<hash>` = `z-base-32(SHA-1(lowercase(local-part)))`, **a fixed 32 characters**, not truncated.
  z-base-32 alphabet: `ybndrfg8ejkmcpqxot1uwisza345h769`.
- I recomputed it independently in Python and verified it against real vectors:
  `joe.doe` → `iy9q119eutrkn8s1mk4r39qejnbu3n5q`, matching the object published on keys.openpgp.org.
- The whole mailbox is lowercased (`ascii_strlwr`), but only the part before `@` is hashed.
- The response is **binary** (not armored), `application/octet-stream`; `HEAD` must be supported.
- The `policy` file must exist (0 bytes is fine).
- GnuPG defaults to `--auto-key-locate local,wkd`, so `gpg --locate-keys` uses WKD out of the box.

## 8. What we do **not** support (explicit 501 / 404)

| Request | Returns | Reason |
|---|---|---|
| `op=vindex` | `501` | deprecated; draft-gallagher suggests treating it as a synonym for index; we provide no signature lists |
| `op=stats` | `501` | deprecated |
| `op=hget` / `x-hget` | `501` | SKS digest index |
| 32-bit short keyid query | `404` | draft-gallagher requires MUST NOT return results |
| `op=index` matching > 21 entries | the first 21 | the `info:` count truthfully says 21 |
