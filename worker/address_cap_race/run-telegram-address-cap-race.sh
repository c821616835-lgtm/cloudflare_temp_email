#!/bin/sh
# Runs the Telegram address-cap race tests.
# The tests fail while a Telegram user can exceed TG_MAX_ADDRESS.
set -eu
cd "$(dirname "$0")/.."
ESBUILD="$(find node_modules/.pnpm -path '*/esbuild/bin/esbuild' -type f | head -1)"
if [ -z "$ESBUILD" ]; then
  echo "esbuild binary not found. Run pnpm install in worker/ first." >&2
  exit 1
fi
OUT="${TMPDIR:-/tmp}"
"$ESBUILD" address_cap_race/telegram_address_cap_actor.ts \
  --bundle --platform=node --format=cjs \
  --outfile="$OUT/telegram_address_cap_actor.cjs"
"$ESBUILD" address_cap_race/telegram_address_cap_race.test.ts \
  --bundle --platform=node --format=cjs \
  --outfile="$OUT/telegram_address_cap_race.test.cjs"
ACTOR_PATH="$OUT/telegram_address_cap_actor.cjs" \
  node "$OUT/telegram_address_cap_race.test.cjs"
