#!/bin/sh
# Use a dedicated Chrome profile and trust only the demo's current leaf keys.
set -eu
cd "$(dirname "$0")/.."
case "${1:-daily}" in
  daily|rootuser) account=${1:-daily} ;;
  *) echo "Usage: demo/open.sh [daily|rootuser]" >&2; exit 2 ;;
esac
pins=$(docker compose exec -T elevator bash -euo pipefail -c '
  for host in id.localhost elevator.localhost; do
    openssl s_client -connect "$host:8443" -servername "$host" -verify_hostname "$host" \
      -verify_return_error -CAfile /config/root.crt </dev/null 2>/dev/null |
      openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER |
      openssl dgst -sha256 -binary | openssl base64 -A
    echo
  done | paste -sd, -
')
if [ "${2:-}" = --pins ]; then printf '%s\n' "$pins"; exit; fi
if [ -z "${CHROME:-}" ]; then
  case "$(uname)" in
    Darwin) CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" ;;
    *) CHROME=google-chrome ;;
  esac
fi
command -v "$CHROME" >/dev/null || { echo "Set CHROME to your Chrome or Chromium executable." >&2; exit 1; }
link=$(docker compose exec -T pocket-id ./pocket-id one-time-access-token "$account" |
  grep -Eo 'https://id\.localhost:8443/[^[:space:]]+')
printf '%s\n' "Sign in and register a demo passkey, then visit https://elevator.localhost:8443 in the same profile."
exec "$CHROME" --user-data-dir="$HOME/.cache/pocket-id-elevator-demo/$account" \
  --no-first-run --no-default-browser-check --ignore-certificate-errors-spki-list="$pins" "$link"
