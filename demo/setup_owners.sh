#!/usr/bin/env bash
# Create the owner account on n8n-b and n8n-c.
# n8n-a is left untouched on purpose: its owner setup stays pending.
#
# Required environment variables (values are never written to files):
#   ROLLCALL_N8N_B_EMAIL, ROLLCALL_N8N_B_PASSWORD
#   ROLLCALL_N8N_C_EMAIL, ROLLCALL_N8N_C_PASSWORD
#
# Usage: bash demo/setup_owners.sh
# Set ROLLCALL_DEMO_HOST to wait on a LAN host instead of 127.0.0.1.

set -euo pipefail

HOST="${ROLLCALL_DEMO_HOST:-127.0.0.1}"
# Strip an optional scheme or port from the override; this script only needs a host.
HOST="${HOST#http://}"
HOST="${HOST#https://}"
HOST="${HOST%%/*}"
HOST="${HOST%%:*}"

for name in ROLLCALL_N8N_B_EMAIL ROLLCALL_N8N_B_PASSWORD ROLLCALL_N8N_C_EMAIL ROLLCALL_N8N_C_PASSWORD; do
  if [ -z "${!name:-}" ]; then
    echo "error: $name is not set. Export ROLLCALL_N8N_B_EMAIL, ROLLCALL_N8N_B_PASSWORD," >&2
    echo "       ROLLCALL_N8N_C_EMAIL and ROLLCALL_N8N_C_PASSWORD before running." >&2
    exit 1
  fi
done

wait_for_settings() {
  local label="$1" port="$2" url="http://${HOST}:${2}/rest/settings"
  local attempt
  for attempt in $(seq 1 60); do
    if curl -fsS -o /dev/null --max-time 3 "$url" 2>/dev/null; then
      echo "$label is up ($url)"
      return 0
    fi
    sleep 2
  done
  echo "error: $label did not answer $url after 120 s" >&2
  return 1
}

create_owner() {
  local label="$1" port="$2" email="$3" password="$4"
  local url="http://${HOST}:${port}/rest/owner/setup"
  local status
  # Build the JSON in Python using env vars so the password never shows up in argv.
  status="$(
    PAYLOAD_EMAIL="$email" PAYLOAD_PASSWORD="$password" python3 -c \
      'import json, os; print(json.dumps({"email": os.environ["PAYLOAD_EMAIL"], "firstName": "Rollcall", "lastName": "Owner", "password": os.environ["PAYLOAD_PASSWORD"]}))' \
      | curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
          -H 'Content-Type: application/json' --data-binary @- "$url"
  )"
  if [ "$status" = "200" ]; then
    echo "$label: owner account created"
  elif [ "$status" = "400" ] || [ "$status" = "409" ]; then
    # n8n answers 400 when the owner already exists (e.g. a reused volume).
    echo "$label: owner already set up (HTTP $status)"
  else
    echo "error: $label owner setup failed with HTTP $status ($url)" >&2
    return 1
  fi
}

wait_for_settings n8n-b 5672
wait_for_settings n8n-c 5673

create_owner n8n-b 5672 "$ROLLCALL_N8N_B_EMAIL" "$ROLLCALL_N8N_B_PASSWORD"
create_owner n8n-c 5673 "$ROLLCALL_N8N_C_EMAIL" "$ROLLCALL_N8N_C_PASSWORD"

echo "done. n8n-a intentionally has no owner (owner setup pending)."
