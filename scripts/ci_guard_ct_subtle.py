#!/usr/bin/env python3
"""Guard: secret-dependent comparisons and selects in the listed crates go through `subtle`.

A hand-written constant-time compare (`diff |= x ^ y; diff == 0`) or mask select
(`(a & mask) | (b & !mask)`, `0u8.wrapping_sub(choice)`) has no optimisation barrier: nothing stops
the compiler from turning it into an early exit or a branch. `subtle`'s `Choice` passes every
result through one. ML-KEM decapsulation once used such a compare in its default build, before it
moved to `subtle`; this guard keeps the hand-rolled shapes from coming back in the crates that the
constant-time audit covered.

Two checks:
  1. Forbidden shapes: no hand-rolled compare/select idiom in SCANNED_DIRS (outside comments),
     except the reviewed ALLOWLIST entries below.
  2. Required anchors: the ML-KEM decapsulation compare and select call the shared `subtle`-based
     `crate::ct` module, and that module imports `subtle`.

Usage:
  python3 scripts/ci_guard_ct_subtle.py [ROOT]
  python3 scripts/ci_guard_ct_subtle.py --self-test
"""

from __future__ import annotations

import pathlib
import re
import sys
import tempfile

SCANNED_DIRS = (
    "lib-q-ml-kem/src",
    "lib-q-ml-dsa/src",
    "lib-q-hpke/src",
    "lib-q-threshold-kem-lattice/src",
    "lib-q-maul/src",
)

FORBIDDEN = (
    (re.compile(r"\|=\s*[^;]*\^"), "XOR-fold compare (`acc |= x ^ y`): use subtle::ConstantTimeEq"),
    (re.compile(r"\b0u(8|16|32|64)\.wrapping_sub\("), "mask from 0.wrapping_sub(choice): use subtle::Choice"),
    (re.compile(r"&\s*!\s*mask\b"), "mask select (`b & !mask`): use subtle::ConditionallySelectable"),
    (re.compile(r"\.fold\(\s*0x[Ff]{2}"), "mask fold (`fold(0xFF, ...)`): use subtle::ConstantTimeEq"),
    (re.compile(r"\bif\s+\w+\s*\{\s*0x[Ff]+\s*\}\s*else"), "branch building a mask from a bool: use subtle::Choice"),
)

# (path, stripped source line) -> reason. Each entry was reviewed; add one only with a reason.
ALLOWLIST = {
    (
        "lib-q-threshold-kem-lattice/src/kem.rs",
        "(((x as u64) & mask) | ((y as u64) & !mask)) as i64",
    ): "sampler/sorting-network select, ~50-90M calls per encapsulate; a subtle Choice per call "
    "adds a volatile read each. Not a ciphertext/tag compare. Migrate only with a benchmark.",
    (
        "lib-q-threshold-kem-lattice/src/kem.rs",
        "(x & mask) | (y & !mask)",
    ): "same sampler/sorting-network select over u64 (see above).",
}

REQUIRED = (
    ("lib-q-ml-kem/src/kem.rs", "crate::ct::ciphertexts_equal_ct("),
    ("lib-q-ml-kem/src/kem.rs", "crate::ct::select_shared_key_bytes_ct("),
    ("lib-q-ml-kem/src/ct.rs", "use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};"),
    ("lib-q-threshold-kem-lattice/src/kem.rs", "use subtle::{Choice, ConstantTimeEq};"),
    ("lib-q-hpke/src/security/constant_time.rs", "use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};"),
)


def code_part(line: str) -> str:
    """The line without a trailing `//` comment (good enough for these shapes)."""
    stripped = line.strip()
    if stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*"):
        return ""
    idx = line.find("//")
    return line if idx < 0 else line[:idx]


def scan(root: pathlib.Path) -> list[str]:
    problems: list[str] = []
    for rel_dir in SCANNED_DIRS:
        base = root / rel_dir
        if not base.is_dir():
            problems.append(f"{rel_dir}: scanned directory is missing (update SCANNED_DIRS)")
            continue
        for path in sorted(base.rglob("*.rs")):
            rel = path.relative_to(root).as_posix()
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                code = code_part(line)
                if not code.strip():
                    continue
                for pattern, why in FORBIDDEN:
                    if pattern.search(code) and (rel, line.strip()) not in ALLOWLIST:
                        problems.append(f"{rel}:{lineno}: {why}\n    {line.strip()}")
    for rel, needle in REQUIRED:
        path = root / rel
        if not path.is_file() or needle not in path.read_text(encoding="utf-8"):
            problems.append(f"{rel}: required anchor missing: {needle}")
    return problems


def _clean_fixture(root: pathlib.Path) -> None:
    """A tree with every scanned directory and every required anchor, and nothing forbidden."""
    for rel_dir in SCANNED_DIRS:
        (root / rel_dir).mkdir(parents=True, exist_ok=True)
    by_file: dict[str, list[str]] = {}
    for rel, needle in REQUIRED:
        by_file.setdefault(rel, []).append(needle)
    for rel, needles in by_file.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("".join(n + "\n" for n in needles), encoding="utf-8")


# The files the self-test expects an anchor in, written out a second time on purpose: an entry
# dropped from REQUIRED then fails the self-test instead of silently narrowing the guard.
ANCHORED_FILES = {
    "lib-q-ml-kem/src/kem.rs": 2,
    "lib-q-ml-kem/src/ct.rs": 1,
    "lib-q-threshold-kem-lattice/src/kem.rs": 1,
    "lib-q-hpke/src/security/constant_time.rs": 1,
}


def self_test() -> int:
    def fail(msg: str) -> int:
        print(f"self-test: {msg}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        _clean_fixture(root)
        if scan(root):
            return fail("clean fixture flagged")
        anchors_per_file: dict[str, int] = {}
        for rel, _needle in REQUIRED:
            anchors_per_file[rel] = anchors_per_file.get(rel, 0) + 1
        if anchors_per_file != ANCHORED_FILES:
            return fail(f"REQUIRED anchors per file are {anchors_per_file}, expected {ANCHORED_FILES}")

        # 1. Every forbidden shape is found, once, wherever a scanned crate holds it. A comment
        #    on its own line never counts; a trailing comment does not hide the code before it.
        planted = [
            "    diff |= x ^ y;",
            "    let mask = 0u8.wrapping_sub(choice);",
            "    let mask = 0u16.wrapping_sub(choice);",
            "    let mask = 0u32.wrapping_sub(choice);",
            "    let mask = 0u64.wrapping_sub(choice);",
            "    (a & mask) | (b & !mask)",
            "    .fold(0xFF, |x, y| x & y);",
            "    let mask = if condition { 0xFF } else { 0x00 };",
        ]
        cases = 0
        for rel_dir in SCANNED_DIRS:
            bad = root / rel_dir / "bad.rs"
            for line in planted:
                for suffix in ("", " // trailing comment"):
                    bad.write_text(
                        f"{line}{suffix}\n// diff |= x ^ y; (comment, must not count)\n"
                        "    /// let mask = 0u8.wrapping_sub(choice);\n"
                        "     * (a & mask) | (b & !mask)\n",
                        encoding="utf-8",
                    )
                    got = scan(root)
                    if len(got) != 1 or f"{rel_dir}/bad.rs:1:" not in got[0]:
                        return fail(f"planted {line.strip()!r}{suffix!r} in {rel_dir} gave {got}")
                    cases += 1
            bad.unlink()

        # 2. The allowlist exempts its exact (file, line) pairs and nothing else: another
        #    forbidden line in an allowlisted file, or an allowlisted line in another file, fails.
        for (rel, allowed_line), _reason in ALLOWLIST.items():
            target = root / rel
            original = target.read_text(encoding="utf-8")
            target.write_text(original + f"    {allowed_line}\n", encoding="utf-8")
            if scan(root):
                return fail(f"allowlisted line flagged in {rel}: {allowed_line}")
            target.write_text(original + "    (p & mask) | (q & !mask)\n", encoding="utf-8")
            if len(scan(root)) != 1:
                return fail(f"a non-allowlisted select in {rel} was exempted with the file")
            target.write_text(original, encoding="utf-8")
            elsewhere = root / "lib-q-hpke/src/elsewhere.rs"
            elsewhere.write_text(f"    {allowed_line}\n", encoding="utf-8")
            if len(scan(root)) != 1:
                return fail(f"allowlisted line was exempted outside {rel}: {allowed_line}")
            elsewhere.unlink()

        # 3. Each required anchor is reported on its own: when its text is gone from the file,
        #    and when the file itself is gone.
        for rel, needle in REQUIRED:
            target = root / rel
            original = target.read_text(encoding="utf-8")
            target.write_text(original.replace(needle + "\n", ""), encoding="utf-8")
            got = scan(root)
            if got != [f"{rel}: required anchor missing: {needle}"]:
                return fail(f"anchor text removed from {rel} gave {got}")
            target.write_text(original, encoding="utf-8")
        for rel in sorted({rel for rel, _ in REQUIRED}):
            target = root / rel
            original = target.read_text(encoding="utf-8")
            target.unlink()
            expected = [f"{r}: required anchor missing: {n}" for r, n in REQUIRED if r == rel]
            got = scan(root)
            if got != expected:
                return fail(f"anchor file {rel} deleted gave {got}")
            target.write_text(original, encoding="utf-8")

        # 4. A scanned crate that is missing is itself a finding.
        gone = root / SCANNED_DIRS[-1]
        if any(gone.iterdir()):
            return fail(f"fixture error: {SCANNED_DIRS[-1]} is expected to be empty")
        gone.rmdir()
        if len(scan(root)) != 1:
            return fail("missing scanned directory not reported")
        gone.mkdir()

        if scan(root):
            return fail("fixture not clean after the cases")
    print(
        f"ci-guard-ct-subtle: self-test OK ({cases} planted cases, {len(ALLOWLIST)} allowlist "
        f"entries, {len(REQUIRED)} anchors)"
    )
    return 0


def main(argv: list[str]) -> int:
    if argv[1:] == ["--self-test"]:
        return self_test()
    root = pathlib.Path(argv[1] if len(argv) > 1 else ".").resolve()
    problems = scan(root)
    if problems:
        print("ci-guard-ct-subtle: hand-rolled constant-time compare/select found:", file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        return 1
    print(f"ci-guard-ct-subtle: OK -- {len(SCANNED_DIRS)} crates use subtle for compare/select "
          f"({len(ALLOWLIST)} reviewed allowlist entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
