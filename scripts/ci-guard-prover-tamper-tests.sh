#!/usr/bin/env bash
# Guard: every public `prove*` function has a test showing its proof is rejected once a public input
# changes. See scripts/ci_guard_prover_tamper_tests.py for the rule and its limits.
#
# Usage:
#   bash scripts/ci-guard-prover-tamper-tests.sh [REPO_ROOT]
#   bash scripts/ci-guard-prover-tamper-tests.sh --self-test

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_ARG="${1:-$(git rev-parse --show-toplevel)}"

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
  echo "ci-guard-prover-tamper-tests: a working python3 interpreter is required" >&2
  exit 1
fi

PYTHONDONTWRITEBYTECODE=1 "$PY_BIN" "$SCRIPT_DIR/ci_guard_prover_tamper_tests.py" "$ROOT_ARG"
