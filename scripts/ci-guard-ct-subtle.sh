#!/usr/bin/env bash
# Guard: secret-dependent compares and selects in lib-q-ml-kem, lib-q-ml-dsa, lib-q-hpke,
# lib-q-threshold-kem-lattice and lib-q-maul go through `subtle`, not a hand-rolled mask idiom.
# See scripts/ci_guard_ct_subtle.py for the shapes, the reviewed allowlist and the anchors.
#
# Usage:
#   bash scripts/ci-guard-ct-subtle.sh              # check the tree (self-test runs first)
#   bash scripts/ci-guard-ct-subtle.sh --self-test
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
  echo "ci-guard-ct-subtle: a working python3 interpreter is required" >&2
  exit 1
fi

if [[ "${1:-}" == "--self-test" ]]; then
  exec "$PY_BIN" scripts/ci_guard_ct_subtle.py --self-test
fi
"$PY_BIN" scripts/ci_guard_ct_subtle.py --self-test
"$PY_BIN" scripts/ci_guard_ct_subtle.py "$ROOT"
