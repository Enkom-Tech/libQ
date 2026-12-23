#!/usr/bin/env python3
"""Fail on secrets that only look wiped.

Two shapes, both found in this repository before 0.1.0:

1. ``impl ZeroizeOnDrop for T {}`` with no ``impl Drop for T`` in the same file: the marker wipes
   nothing. A wrapper whose fields wipe themselves says so with a ``wiped-by-fields`` comment
   above the marker.
2. A wipe written as a plain store (``.fill(0)``, ``= [0; N]``, ``= T::zero()``), which the
   compiler may delete. Checked in ``Drop`` bodies, in functions named like a wipe and in blocks
   behind ``#[cfg(feature = "zeroize")]``. A helper that keeps its stores alive with
   ``black_box`` (for types without ``Zeroize``) passes.

This is a text check, not a proof: a wipe that is missing altogether is not found.

Usage: ci_guard_secret_wipes.py [--self-test] [REPO_ROOT]
"""

import pathlib
import re
import sys

NOISE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'', re.S)
MARKER = re.compile(r"\bZeroizeOnDrop\s+for\s+(\$?\w+)")
WIPE_SCOPE = re.compile(
    r"\bDrop\s+for\b"
    r"|\bfn\s+\w*(?:zeroize|wipe|scrub|clear_ring|uninstantiate)\w*"
    r'|#\[cfg\((?:all\()?[^\]]*?(?<!not\()feature\s*=\s*"zeroize"[^\]]*\]\s*(?=\{)'
)
PLAIN_STORE = re.compile(
    r"\.fill\(\s*(?:0|false|Default)"
    r"|(?<![=!<>])=\s*\[\s*(?:0|false)"
    r"|(?<![=!<>])=\s*(?:[\w:<>]*::(?:zero\(\)|ZERO\b|default\(\)))"
    r"|\*\s*\w+\s*=\s*(?:0|false)\b"
)


def blank(match):
    """Comments and literals, kept in size so that offsets and line numbers stay valid."""
    text = match.group(0)
    if text.startswith('"') and text == '"zeroize"':
        return text
    return re.sub(r"[^\n]", " ", text)


def block(code, start):
    """The `{ ... }` that opens at or after `start`, as (offset, text); None for a declaration."""
    opening = code.find("{", start)
    if opening < 0 or ";" in code[start:opening].split("]")[-1]:
        return None
    depth = 0
    for end in range(opening, len(code)):
        depth += {"{": 1, "}": -1}.get(code[end], 0)
        if depth == 0:
            return opening, code[opening : end + 1]
    return None


def check(source):
    """Yield (line, message) for one file."""
    code = NOISE.sub(blank, source)
    lines = source.split("\n")

    def line_of(offset):
        return code.count("\n", 0, offset) + 1

    for marker in MARKER.finditer(code):
        name = re.escape(marker.group(1))
        line = line_of(marker.start())
        if re.search(rf"\bDrop\s+for\s+{name}(?!\w)", code):
            continue
        if any("wiped-by-fields" in text for text in lines[max(0, line - 5) : line]):
            continue
        yield line, f"`{marker.group(1)}` is marked ZeroizeOnDrop but has no Drop"

    seen = set()
    for scope in WIPE_SCOPE.finditer(code):
        found = block(code, scope.end())
        if not found or "black_box" in found[1]:
            continue
        offset, body = found
        for store in PLAIN_STORE.finditer(body):
            statement = body[: store.start()]
            statement = statement[max(statement.rfind(c) for c in ";{}") + 1 :]
            line = line_of(offset + store.start())
            if re.search(r"\blet\b", statement) or line in seen:
                continue
            seen.add(line)
            yield line, "wipe by plain store (use `zeroize`): " + lines[line - 1].strip()


def self_test():
    bad = [
        "impl ZeroizeOnDrop for Key {}",
        "impl Drop for Key { fn drop(&mut self) { self.k.fill(0); } }",
        "impl<const N: usize> Drop for Key<N> { fn drop(&mut self) { self.k = [0; N]; } }",
        'fn f() { #[cfg(feature = "zeroize")] { for e in s.iter_mut() { *e = R::zero(); } } }',
    ]
    good = [
        "impl Drop for Key { fn drop(&mut self) { self.k.zeroize(); self.len = 0; } }\n"
        "impl ZeroizeOnDrop for Key {}",
        "// wiped-by-fields: `core`\nimpl ZeroizeOnDrop for Wrapper {}",
        "fn scrub(c: &mut [F]) { for x in c.iter_mut() { *x = F::default(); } black_box(c); }",
        'fn f() { #[cfg(not(feature = "zeroize"))] { self.k = [0; 32]; } }',
        "impl Drop for Key { fn drop(&mut self) { let zero = [0u8; 4]; self.send(zero); } }",
    ]
    for source in bad:
        assert list(check(source)), f"not caught: {source}"
    for source in good:
        assert not list(check(source)), f"wrongly caught: {source}"


def main():
    args = [a for a in sys.argv[1:] if a != "--self-test"]
    self_test()
    if "--self-test" in sys.argv:
        print("ci-guard-secret-wipes: self-test passed")
        return 0
    root = pathlib.Path(args[0] if args else ".")
    files = [p for p in root.glob("lib-q*/**/*.rs") if "src" in p.parts and "target" not in p.parts]
    if not files:
        print(f"ci-guard-secret-wipes: no sources under {root}", file=sys.stderr)
        return 1
    failures = [
        f"{path.relative_to(root).as_posix()}:{line}: {message}"
        for path in sorted(files)
        for line, message in check(path.read_text(encoding="utf-8"))
    ]
    for failure in failures:
        print(failure, file=sys.stderr)
    print(f"ci-guard-secret-wipes: {len(files)} files, {len(failures)} finding(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
