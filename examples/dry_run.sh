#!/usr/bin/env bash
# Offline walkthrough: keygen, pairing URL, and dry-run previews. No network calls, no tokens needed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI=(python3 "$ROOT/scripts/tesla_fleet.py")
WORK="$(mktemp -d "${TMPDIR:-/tmp}/tesla-fleet-example.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# Never let example runs pick up real credentials or a proxy.
unset TESLA_ACCESS_TOKEN TESLA_PARTNER_TOKEN TESLA_CLIENT_ID TESLA_CLIENT_SECRET TESLA_COMMAND_PROXY TESLA_REGION

VIN="5YJ3E1EA7KF000316"
DOMAIN="tesla-keys.example.com"

echo "== keygen =="
"${CLI[@]}" keygen --out-dir "$WORK/keys"
ls -l "$WORK/keys" | awk '{print $1, $NF}'

echo "== pair-url =="
"${CLI[@]}" pair-url --domain "$DOMAIN"

echo "== register (dry run) =="
"${CLI[@]}" register --domain "$DOMAIN" --region na

echo "== control commands (dry run, nothing sent) =="
"${CLI[@]}" unlock --vin "$VIN"
"${CLI[@]}" climate-on --vin "$VIN" --region eu
"${CLI[@]}" set-temp --vin "$VIN" --driver-c 21 --passenger-c 21
"${CLI[@]}" set-charge-limit --vin "$VIN" --percent 80

echo "== invalid input is rejected =="
if "${CLI[@]}" set-charge-limit --vin "$VIN" --percent 20 2>"$WORK/err"; then
  echo "expected validation failure" >&2
  exit 1
fi
cat "$WORK/err"

echo "dry run complete: no HTTP requests were sent"
