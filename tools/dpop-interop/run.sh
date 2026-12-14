#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
if [[ -z "${AGENTGATEWAY_BIN:-}" ]]; then
  (
    cd ../..
    cargo build --locked -p agentgateway-app
  )
  target=$(cargo metadata --format-version 1 --no-deps | node -pe 'JSON.parse(require("fs").readFileSync(0)).target_directory')
  export AGENTGATEWAY_BIN="$target/debug/agentgateway"
fi
npm ci --ignore-scripts --no-audit --no-fund
./node_modules/.bin/playwright install chromium --only-shell
npm test
