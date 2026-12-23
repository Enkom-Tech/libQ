#!/usr/bin/env bash
# RUSTC_WRAPPER for coverage runs: only $COVERAGE_ONLY_PACKAGE is compiled with
# `-C instrument-coverage`; every other crate has the flag removed.
#
# tarpaulin instruments the whole dependency graph, then `--include-files` throws away every line
# outside the measured crate. For a crate whose tests spend their time inside dependencies (STARK
# proving under lib-q-zkp) those discarded counters are the whole cost. The measured crate keeps
# its counters, including its generics instantiated in its own test binaries.

rustc=$1
shift
if [[ "${CARGO_PKG_NAME:-}" == "${COVERAGE_ONLY_PACKAGE:?}" ]]; then
  exec "$rustc" "$@"
fi

args=()
while (($#)); do
  if [[ "$1" == -Cinstrument-coverage* ]]; then
    :
  elif [[ "$1" == -C && "${2:-}" == instrument-coverage* ]]; then
    shift
  else
    args+=("$1")
  fi
  shift
done
exec "$rustc" "${args[@]}"
