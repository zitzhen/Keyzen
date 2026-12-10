#!/usr/bin/env bash
# @license AGPL-3.0-only
#
# Import keys into a deployed Keyzen instance.
#
# Usage:
#   ADMIN_TOKEN=... scripts/import-keys.sh <fingerprint>...
#   ADMIN_TOKEN=... scripts/import-keys.sh --file key.asc
#
# Environment:
#   ADMIN_TOKEN   required; the same value set with `wrangler secret put`
#   KEYZEN_HOST   optional; defaults to keyzen.zitzhen.cn
#
# Exits non-zero on the first failure. Importing is idempotent, so re-running
# after a partial failure is safe.

set -euo pipefail

HOST="${KEYZEN_HOST:-keyzen.zitzhen.cn}"
BASE="https://${HOST}"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ -n "${ADMIN_TOKEN:-}" ] || die "ADMIN_TOKEN is not set"

# Warn early rather than after a confusing 401 mid-run.
probe=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 \
  -X POST "${BASE}/vks/v1/upload" \
  -H 'content-type: application/x-www-form-urlencoded' --data 'keytext=x')
case "$probe" in
  503) die "the server has no ADMIN_TOKEN configured (503). Run: wrangler secret put ADMIN_TOKEN" ;;
  401) : ;; # expected: we sent no token
  *)   echo "warning: probe returned $probe, expected 401" >&2 ;;
esac

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

import_one() {
  local file="$1" label="$2"
  local resp code
  resp=$(curl -s --max-time 60 -w '\n%{http_code}' \
    -X POST "${BASE}/vks/v1/upload" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}" \
    -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode "keytext@${file}")
  code=$(printf '%s' "$resp" | tail -n1)
  local body
  body=$(printf '%s' "$resp" | sed '$d')
  if [ "$code" != "200" ]; then
    printf 'FAIL  %s  (%s)  %s\n' "$label" "$code" "$body" >&2
    return 1
  fi
  printf 'ok    %s  %s\n' "$label" "$body"
}

[ $# -gt 0 ] || die "no fingerprints or --file given"

count=0
while [ $# -gt 0 ]; do
  case "$1" in
    --file)
      file="$2"; shift 2
      [ -f "$file" ] || die "no such file: $file"
      import_one "$file" "$(basename "$file")"
      count=$((count+1))
      ;;
    *)
      fpr="$1"; shift
      out="${tmpdir}/${fpr}.asc"
      gpg --armor --export "$fpr" > "$out" 2>/dev/null || die "no local key: $fpr"
      [ -s "$out" ] || die "export produced nothing for $fpr"
      import_one "$out" "$fpr"
      count=$((count+1))
      ;;
  esac
done

printf '\n%d key(s) imported.\n' "$count"
cat <<'NOTE'

Each key is now pending: retrievable by fingerprint, absent from search.
Publish an identity by confirming its address:

  curl -X POST https://HOST/vks/v1/request-verify \
    -H 'content-type: application/json' \
    -d '{"fpr":"<fingerprint>","email":"<address on the key>"}'
NOTE
