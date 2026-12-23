#!/usr/bin/env bash
# Guard: a type marked ZeroizeOnDrop has a Drop, and no wipe is a plain store the compiler may
# delete. See scripts/ci_guard_secret_wipes.py for the shapes.
#
# Usage:
#   bash scripts/ci-guard-secret-wipes.sh              # check the tree (self-test runs first)
#   bash scripts/ci-guard-secret-wipes.sh --self-test
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT"

# Probe by RUNNING each candidate: on Windows a `python3` App Execution Alias sits on PATH and
# satisfies `command -v` while refusing to execute.
PY_BIN=""
for candidate in python3 python py; do
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c "import sys" >/dev/null 2>&1; then
    PY_BIN="$candidate"
    break
  fi
done
if [[ -z "$PY_BIN" ]]; then
  echo "ci-guard-secret-wipes: a working python3 interpreter is required" >&2
  exit 1
fi

if [[ "${1:-}" == "--self-test" ]]; then
  exec "$PY_BIN" scripts/ci_guard_secret_wipes.py --self-test
fi
exec "$PY_BIN" scripts/ci_guard_secret_wipes.py .
