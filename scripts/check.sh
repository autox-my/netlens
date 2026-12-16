#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Checking req claims..."
req canon --fail-on-flag

echo "==> Checking DESIGN.md machine-literal parity..."
node "$ROOT_DIR/scripts/gen-design-docs.mjs" --check
node --test "$ROOT_DIR/scripts/gen-design-docs.test.mjs"

echo "==> Running backend pytest with >=70% coverage..."
PYTEST_BIN="pytest"
if [[ -x "$ROOT_DIR/backend/.venv/bin/pytest" ]]; then
  PYTEST_BIN="$ROOT_DIR/backend/.venv/bin/pytest"
fi
(cd "$ROOT_DIR/backend" && "$PYTEST_BIN" --cov=netlens --cov-fail-under=70)

echo "==> Building frontend..."
(cd "$ROOT_DIR/frontend" && npm run build)

echo "verdict: GREEN"
