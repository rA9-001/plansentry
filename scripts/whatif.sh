#!/usr/bin/env bash
# Runs `az deployment ... what-if` for a Bicep/ARM template and writes the JSON result.
# Env: TEMPLATE_FILE (required), PARAMS_FILE, RESOURCE_GROUP (empty = subscription scope),
#      LOCATION (required for subscription scope), OUT (output path).
set -eo pipefail

: "${TEMPLATE_FILE:?TEMPLATE_FILE is required}"
: "${OUT:?OUT is required}"
params=()
if [ -n "${PARAMS_FILE:-}" ]; then params=(--parameters "$PARAMS_FILE"); fi

if [ -n "${RESOURCE_GROUP:-}" ]; then
  az deployment group what-if --resource-group "$RESOURCE_GROUP" --template-file "$TEMPLATE_FILE" \
    "${params[@]}" --no-pretty-print --only-show-errors > "$OUT"
else
  : "${LOCATION:?LOCATION is required for a subscription-scope deployment (or set RESOURCE_GROUP)}"
  az deployment sub what-if --location "$LOCATION" --template-file "$TEMPLATE_FILE" \
    "${params[@]}" --no-pretty-print --only-show-errors > "$OUT"
fi
echo "what-if result written to $OUT"
