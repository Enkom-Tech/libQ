#!/usr/bin/env python3
"""Self-test for `bench_shards_lib.py`: the two ways its bench discovery can go blind.

1. Feature resolution. `expand_enabled_features()` decides statically whether a [[bench]]'s
   required-features are on. It must match cargo, which keeps a package's `default` features
   unless `--no-default-features` is given. Dropping them made lib-q-hpke's performance_security
   bench look absent for shard features "std", although `cargo bench --features std` builds it.

2. The cargo fallback. When the static check finds nothing, `criterion_bench_names()` parses
   "Executable benches" lines out of `cargo bench --no-run`. ci.yml sets CARGO_TERM_COLOR=always,
   which puts ANSI codes inside that marker. The fallback must run cargo without colour, or it
   finds no benches on CI and still works on a developer machine.

Case 2 builds lib-q-hpke's bench, so run it after validate-bench-shards.sh, which has already
compiled it. Exit 0 = all cases pass, 1 = a case failed.

Run: python scripts/selftest_bench_shards_lib.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_shards_lib as lib  # noqa: E402

HPKE_MANIFEST = lib.REPO_ROOT / "lib-q-hpke" / "Cargo.toml"
HPKE_BENCH = "performance_security"

FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'}: {name}{': ' + detail if detail and not ok else ''}")
    if not ok:
        FAILURES.append(name)


def case_feature_resolution() -> None:
    data = {
        "features": {
            "default": ["alloc", "extra"],
            "std": ["alloc", "dep:serde", "other-crate/std"],
            "alloc": [],
            "extra": [],
            "opt": [],
        }
    }
    got = lib.expand_enabled_features(data, "std,opt")
    check("named features keep defaults", got == {"std", "opt", "alloc", "extra"}, repr(got))

    got = lib.expand_enabled_features(data, "")
    check("no named features gives defaults", got == {"alloc", "extra"}, repr(got))

    got = lib.expand_enabled_features(data, "std", default_features=False)
    check("--no-default-features drops defaults", got == {"std", "alloc"}, repr(got))

    # The real case: the hpke shard names only "std"; cargo still builds the bench.
    _, hpke = lib._load_package_manifest("lib-q-hpke", HPKE_MANIFEST)
    rows = [r for r in hpke.get("bench", []) if r.get("name") == HPKE_BENCH]
    check("lib-q-hpke declares the bench", len(rows) == 1)
    if rows:
        required = set(rows[0].get("required-features", []))
        enabled = lib.expand_enabled_features(hpke, "std")
        check(
            "lib-q-hpke features 'std' satisfy the bench's required-features",
            required <= enabled,
            f"missing {sorted(required - enabled)}",
        )


def case_fallback_under_colour() -> None:
    saved_expand = lib.expand_enabled_features
    saved_colour = os.environ.get("CARGO_TERM_COLOR")
    # Force the static check to find nothing, so discovery goes through cargo.
    lib.expand_enabled_features = lambda data, features, **_: set()
    os.environ["CARGO_TERM_COLOR"] = "always"
    try:
        names = lib.criterion_bench_names("lib-q-hpke", features="std", manifest_path=HPKE_MANIFEST)
    finally:
        lib.expand_enabled_features = saved_expand
        if saved_colour is None:
            os.environ.pop("CARGO_TERM_COLOR", None)
        else:
            os.environ["CARGO_TERM_COLOR"] = saved_colour
    check(
        "cargo fallback finds the bench with CARGO_TERM_COLOR=always",
        HPKE_BENCH in names,
        f"got {names!r}",
    )


def main() -> int:
    case_feature_resolution()
    case_fallback_under_colour()
    if FAILURES:
        print(f"selftest_bench_shards_lib: {len(FAILURES)} case(s) FAILED", file=sys.stderr)
        return 1
    print("selftest_bench_shards_lib: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
