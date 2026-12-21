#!/usr/bin/env python3
"""Keep README version/MSRV strings in sync with the workspace Cargo.toml.

The workspace root `Cargo.toml` (`[workspace.package]`) is the single source of
truth. crates.io renders READMEs as static markdown, so they can't read the
manifest at render time; instead we regenerate/validate the handful of version-
and MSRV-bearing strings from it.

Rewrites, in every README.md (excluding vendored / reference / node_modules /
target trees):

  * lib-q dependency pins        lib-q-foo = "0.0.5"                 -> workspace version
                                 lib-q-foo = { version = "0.0.5" }  -> workspace version
                                 (any MAJOR.MINOR.PATCH[-pre], e.g. 0.1.0-rc.1)
  * Rust-version badge           rustc-1.85+                         -> rustc-<msrv>+
  * MSRV prose                   Rust **1.85**                       -> Rust **<msrv>**
                                 1.85 or higher                      -> <msrv> or higher
                                 lines mentioning MSRV: bare 1.NN    -> <msrv>

Usage:
  python scripts/sync-readme-versions.py --check       # non-zero exit on drift (CI)
  python scripts/sync-readme-versions.py --fix         # rewrite in place
  python scripts/sync-readme-versions.py --self-test   # run transform() on fixed cases only

--check and --fix run the self-test first, and refuse if it fails. Without it, a regressed pin
regex would pass --check on any tree whose READMEs are already at the workspace version (a
narrower pattern simply matches nothing), and it would only show up at the next bump, when --fix
leaves stale pins behind.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
# "pkg" is where wasm-pack writes its generated package, including a README.md copied from the
# crate. It is gitignored (`**/pkg/` in .gitignore), so CI never sees it on a fresh checkout -- but
# a developer who has run a wasm build locally and then runs this check gets up to 5 spurious
# "out of sync" failures for files that are build output and are not in the repo. "pkg-build" was
# already excluded; "pkg" is the directory wasm-pack actually uses.
EXCLUDE_PARTS = {"reference", "node_modules", "target", "vendor", "pkg-build", "pkg"}


def read_workspace_meta() -> tuple[str, str]:
    """Return (version, msrv_minor) from [workspace.package] in the root Cargo.toml."""
    text = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
    block = re.search(r"\[workspace\.package\](.*?)(?:\n\[|\Z)", text, re.DOTALL)
    if not block:
        sys.exit("could not find [workspace.package] in Cargo.toml")
    body = block.group(1)
    version = re.search(r'^\s*version\s*=\s*"([^"]+)"', body, re.MULTILINE)
    rustver = re.search(r'^\s*rust-version\s*=\s*"([^"]+)"', body, re.MULTILINE)
    if not version or not rustver:
        sys.exit("workspace.package must set both version and rust-version")
    # MSRV is displayed as major.minor (1.96.0 -> 1.96) in badges/prose.
    msrv_full = rustver.group(1)
    msrv_minor = ".".join(msrv_full.split(".")[:2])
    return version.group(1), msrv_minor


def transform(text: str, version: str, msrv: str) -> str:
    # lib-q dependency pins: capture the prefix up to the opening quote, swap the whole
    # semver (MAJOR.MINOR.PATCH plus any pre-release such as -rc.1), not just a 0.0.x.
    text = re.sub(
        r'(lib-q[\w-]*\s*=\s*(?:\{[^}\n]*?version\s*=\s*)?")\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(")',
        lambda m: f"{m.group(1)}{version}{m.group(2)}",
        text,
    )
    # Rust-version badge (shields.io): rustc-1.85 -> rustc-<msrv>
    text = re.sub(r"rustc-1\.\d+(\.\d+)?", f"rustc-{msrv}", text)
    # Prose: **1.85** in a "Rust **x**" phrase
    text = re.sub(r"(Rust\s*\*\*)1\.\d+(\*\*)", lambda m: f"{m.group(1)}{msrv}{m.group(2)}", text)
    # Prose: "1.85 or higher"
    text = re.sub(r"1\.\d+(\.\d+)?( or higher)", lambda m: f"{msrv}{m.group(2)}", text)
    # Any line that talks about MSRV: normalise a bare 1.NN token on it.
    def fix_msrv_line(line: str) -> str:
        if "MSRV" in line:
            return re.sub(r"1\.\d+(\.\d+)?", msrv, line)
        return line
    text = "\n".join(fix_msrv_line(l) for l in text.split("\n"))
    return text


# (input, expected) pairs for transform(text, SELF_TEST_VERSION, SELF_TEST_MSRV). Each pin case
# kills one way of narrowing or loosening the pin regex: 0.0.x only, no pre-release, a mandatory
# pre-release, single-digit segments, a pre-release without dots, MAJOR.MINOR only, and a
# pre-release not introduced by "-".
SELF_TEST_VERSION = "0.1.0"
SELF_TEST_MSRV = "1.96"
SELF_TEST_CASES = [
    # Pins that must be rewritten to the workspace version.
    ('lib-q-ml-kem = "0.0.12"', 'lib-q-ml-kem = "0.1.0"'),
    ('lib-q = "10.20.30"', 'lib-q = "0.1.0"'),
    ('lib-q-ml-dsa = "0.1.0-rc.1"', 'lib-q-ml-dsa = "0.1.0"'),
    ('lib-q-sig = "0.1.0-alpha.beta-2"', 'lib-q-sig = "0.1.0"'),
    ('lib-q-kem = { version = "0.0.5", features = ["std"] }',
     'lib-q-kem = { version = "0.1.0", features = ["std"] }'),
    ('lib-q-core = { path = "../lib-q-core", version = "0.1.0-rc.1" }',
     'lib-q-core = { path = "../lib-q-core", version = "0.1.0" }'),
    ('lib-q-a = "0.0.12"\nlib-q-b = { version = "0.1.0-rc.1" }',
     'lib-q-a = "0.1.0"\nlib-q-b = { version = "0.1.0" }'),
    # Strings that are not a lib-q MAJOR.MINOR.PATCH[-pre] pin and must be left alone.
    ('lib-q-foo = "0.1.0.4"', 'lib-q-foo = "0.1.0.4"'),
    ('lib-q-foo = "0.1.0rc1"', 'lib-q-foo = "0.1.0rc1"'),
    ('lib-q-foo = "0.1"', 'lib-q-foo = "0.1"'),
    ('serde = "1.0.200"', 'serde = "1.0.200"'),
    ('lib-q-foo = "0.1.0"', 'lib-q-foo = "0.1.0"'),
    # MSRV strings.
    ("![rust](https://img.shields.io/badge/rustc-1.85+-blue)",
     "![rust](https://img.shields.io/badge/rustc-1.96+-blue)"),
    ("Requires Rust **1.85**.", "Requires Rust **1.96**."),
    ("Rust 1.85.0 or higher", "Rust 1.96 or higher"),
    ("MSRV: 1.90", "MSRV: 1.96"),
]


def self_test() -> list[str]:
    """Run transform() on SELF_TEST_CASES; return one message per failing case."""
    failures = []
    for given, want in SELF_TEST_CASES:
        got = transform(given, SELF_TEST_VERSION, SELF_TEST_MSRV)
        if got != want:
            failures.append(f"transform({given!r}) -> {got!r}, expected {want!r}")
    return failures


def iter_readmes() -> list[pathlib.Path]:
    out = []
    for p in REPO_ROOT.rglob("README.md"):
        rel = p.relative_to(REPO_ROOT)
        if EXCLUDE_PARTS & set(rel.parts):
            continue
        out.append(p)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="exit non-zero if any README is out of sync")
    mode.add_argument("--fix", action="store_true", help="rewrite READMEs in place")
    mode.add_argument("--self-test", action="store_true", help="check transform() on fixed cases")
    args = ap.parse_args()

    failures = self_test()
    for f in failures:
        print(f"  - self-test: {f}", file=sys.stderr)
    if failures:
        print(f"sync-readme-versions: SELF-TEST FAILED ({len(failures)} case(s))", file=sys.stderr)
        return 1
    if args.self_test:
        print(f"sync-readme-versions: self-test OK ({len(SELF_TEST_CASES)} cases)")
        return 0

    version, msrv = read_workspace_meta()
    drift: list[pathlib.Path] = []
    for path in iter_readmes():
        original = path.read_text(encoding="utf-8")
        updated = transform(original, version, msrv)
        if updated != original:
            drift.append(path.relative_to(REPO_ROOT))
            if args.fix:
                path.write_text(updated, encoding="utf-8", newline="\n")

    if not drift:
        print(f"READMEs in sync (version {version}, MSRV {msrv}).")
        return 0
    if args.fix:
        print(f"Synced {len(drift)} README(s) to version {version}, MSRV {msrv}:")
        for d in drift:
            print(f"  {d.as_posix()}")
        return 0
    print(f"{len(drift)} README(s) out of sync with version {version} / MSRV {msrv}:", file=sys.stderr)
    for d in drift:
        print(f"  {d.as_posix()}", file=sys.stderr)
    print("Run: python scripts/sync-readme-versions.py --fix", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
