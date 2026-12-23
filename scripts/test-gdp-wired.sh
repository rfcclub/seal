#!/usr/bin/env bash
# Verifies the isolated gdp-wired@0.73.0 + typescript@5.9.3 install with both
# a proven positive fixture (exit 0) and a broken negative control (exit 1).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

GDP_BIN="$REPO_ROOT/tools/gdp/node_modules/.bin"
if [ ! -x "$GDP_BIN/gdp-wired" ]; then
  echo "ERROR: $GDP_BIN/gdp-wired not found. Run: npm ci --prefix tools/gdp --ignore-scripts" >&2
  exit 1
fi
export PATH="$GDP_BIN:$PATH"

VALID="tests/fixtures/gdp/valid-charge.ts"
BROKEN="tests/fixtures/gdp/broken-charge.ts"

echo "==> Positive fixture: $VALID (expect exit 0, proven)"
valid_out="$(gdp-wired check --no-propose "$VALID" 2>&1)" || {
  echo "$valid_out"
  echo "ERROR: positive fixture failed" >&2
  exit 1
}
echo "$valid_out"
if ! grep -q "1 of 1 stated laws proven" <<<"$valid_out"; then
  echo "ERROR: positive fixture did not prove its stated law" >&2
  exit 1
fi

echo "==> Negative fixture: $BROKEN (expect exit 1, broken)"
set +e
broken_out="$(gdp-wired check --no-propose "$BROKEN" 2>&1)"
broken_rc=$?
set -e
echo "$broken_out"
if [ "$broken_rc" -ne 1 ]; then
  echo "ERROR: negative fixture exited $broken_rc (expected 1)" >&2
  exit 1
fi
if ! grep -q "1 broken" <<<"$broken_out"; then
  echo "ERROR: negative fixture was not reported as broken" >&2
  exit 1
fi

echo "gdp-wired isolated self-test passed."
