#!/usr/bin/env bash
# Guard: every tool a CI job installs must be pinned to an exact version.
#
# WHY THIS EXISTS
# ================
# `tool: cargo-tarpaulin` (no version) resolves to @latest at job run time. That makes the build
# depend on a third party's release schedule: a tool release can turn CI red with no change on our
# side, and -- worse for a coverage job -- can silently change what a number MEANS. Measured in this
# repo: cargo-tarpaulin 0.35.2 and 0.37.0 disagree by up to 44 coverage points on the same crate.
# A floor tuned against one version is not a floor against the other.
#
# THIS IS NOT HYPOTHETICAL. The `Test Coverage (nightly)` job broke on 2026-08-06 with
# `parser failure: Nom(Satisfy)` on unchanged source. Three eliminations (stable passed; an
# unchanged Aug-5 commit re-run now failed; tarpaulin logged the same 0.37.0 both sides) put the
# only moving variable in the toolchain -- see the coverage-nightly pin. The nightly toolchain is the half we
# cannot pin away forever, but the tool half we can, and two jobs in
# security-critical-coverage.yml were still installing tarpaulin unpinned at that time.
#
# The same holds for `cargo install <tool>`, with or without `--locked`: `--locked` fixes the
# tool's DEPENDENCIES to its own Cargo.lock, it does not choose which release of the tool is
# built. Eleven composite actions installed cargo-audit that way, and two more installed
# cargo-valgrind and cargo-hack with no flag at all, while this guard read only the workflow
# files and only install-action `tool:` keys. That is the gap the rust-test action's tarpaulin
# floated through.
#
# WHAT IT CHECKS
# ===============
# In every CI definition file -- .github/workflows/*.yml, the composite actions at
# .github/actions/*/action.yml, and .forgejo/workflows/*.yml:
#   1. each `tool:` entry of a taiki-e/install-action step carries `@X.Y.Z`. Comma-separated tool
#      lists are checked per entry. `@latest` and a partial `@0.37` are not pins: both resolve at
#      job run time.
#   2. each `cargo install` names an exact version, as `--version X.Y.Z` or `<crate>@X.Y.Z`.
#      A requirement (`--version ^1.2`, `--version 1.2`) is not exact. `--path` installs our own
#      source and is exempt; `--git` needs `--rev` with a full commit SHA, not a branch or tag.
#
# WHAT IT DELIBERATELY DOES NOT DO
# =================================
# It does not require the SAME version everywhere, and it does not judge whether a pin is current.
# Both are real concerns and neither is this guard's job -- a stale pin is visible and arguable, an
# absent pin is invisible. It also does not check actions themselves (those are already SHA-pinned
# by a separate convention) or tools installed by other means (apt-get, npm, rustup, a download).
# And it reads the install COMMAND, not the runner: a step that skips the install when the tool
# is already on PATH (`command -v wasm-pack`) runs whatever version the runner image carries.
# It does not follow calls into scripts/. Keep installs in those scripts pinned explicitly.
#
# Usage:
#   bash scripts/ci-guard-pinned-ci-tools.sh [REPO_ROOT]
#   bash scripts/ci-guard-pinned-ci-tools.sh --self-test

set -uo pipefail

# MAJOR.MINOR.PATCH, optionally with a pre-release or build suffix or cargo's `=` operator.
EXACT_VERSION='^=?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$'

# `cargo install`, optionally with a `+toolchain`; group 4 is everything after it on the line.
CARGO_INSTALL='(^|[^[:alnum:]_-])cargo([[:space:]]+\+[^[:space:]]+)?[[:space:]]+install([[:space:]]+(.*))?$'

# Stop at shell command separators, including a background `&`, but not redirect operators.
CARGO_COMMAND_ARGS='^([^&;|)]|[<>]&|&>)*'

# `cargo install` flags that consume the next word, so that word is not mistaken for a crate.
CARGO_INSTALL_VALUE_FLAGS=' --version --vers --git --branch --tag --rev --path --root --registry --index --features -F --profile --target --target-dir --bin --example --jobs -j --config -Z --color --message-format '

ci_files() { # ci_files <repo-root> -> every CI definition file this guard reads, one per line
  local root="$1" f
  shopt -s nullglob
  for f in "$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml \
           "$root"/.github/actions/*/action.yml "$root"/.github/actions/*/action.yaml \
           "$root"/.forgejo/workflows/*.yml "$root"/.forgejo/workflows/*.yaml; do
    printf '%s\n' "$f"
  done
  shopt -u nullglob
}

has_exact_version() { # has_exact_version <name[@version]> -> true when the suffix is an exact version
  [[ "$1" == *@* && "${1#*@}" =~ $EXACT_VERSION ]]
}

trim() { # trim <text> -> text without leading/trailing whitespace
  printf '%s' "$1" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

install_action_tools() { # install_action_tools <file> -> "<lineno>:<tool>" per installed tool
  local f="$1" line lineno tools tool
  # Only `tool:` keys that belong to an install-action step. Rather than parse YAML, take every
  # `tool:` line in a file that uses install-action -- no other action in this repo uses that key.
  grep -q 'taiki-e/install-action' "$f" || return 0
  while IFS=: read -r lineno line; do
    tools="$(trim "$(printf '%s' "${line#*tool:}" | sed -e 's/#.*$//')")"
    # a comma-separated list installs several tools; each needs its own pin
    while [[ -n "$tools" ]]; do
      tool="$(trim "${tools%%,*}")"
      [[ "$tools" == *,* ]] && tools="${tools#*,}" || tools=""
      [[ -n "$tool" ]] && printf '%s:%s\n' "$lineno" "$tool"
    done
  done < <(grep -n '^[[:space:]]*tool:' "$f")
}

cargo_install_commands() { # cargo_install_commands <file> -> "<lineno>:<arguments>" per `cargo install`
  local f="$1" raw line="" rest args n=0 start=0
  grep -q 'cargo' "$f" || return 0
  # Comments are dropped first (a `#` that starts the line or follows whitespace), so prose about
  # `cargo install` is not read as a command. A trailing backslash joins the next line, and the
  # finding is reported at the line the command starts on.
  while IFS= read -r raw || [[ -n "$raw" ]]; do
    n=$((n + 1))
    [[ -z "$line" ]] && start=$n
    raw="${raw%$'\r'}"
    if [[ "$raw" == *\\ ]]; then line+="${raw%\\} "; continue; fi
    line+="$raw"; rest="$line"; line=""
    [[ "$rest" == *cargo*install* ]] || continue
    # Several commands can share a line; each `cargo install` ends at the next shell separator.
    while [[ "$rest" =~ $CARGO_INSTALL ]]; do
      rest="${BASH_REMATCH[4]}"
      [[ "$rest" =~ $CARGO_COMMAND_ARGS ]]
      args="${BASH_REMATCH[0]}"
      printf '%s:%s\n' "$start" "$(trim "$args")"
    done
  done < <(sed -e 's/^#.*$//' -e 's/[[:space:]]#.*$//' "$f")
}

cargo_install_problem() { # cargo_install_problem <arguments> -> why it floats; nothing when pinned
  local -a words=() crates=()
  local word value flag="" version="" versioned=0 path=0 git=0 rev=""
  read -ra words <<< "$1"
  for word in ${words[@]+"${words[@]}"}; do
    word="${word//[\"\']/}"
    if [[ -n "$flag" ]]; then value="$word"; word="$flag"; flag=""
    elif [[ "$word" == --*=* ]]; then value="${word#*=}"; word="${word%%=*}"
    elif [[ "$CARGO_INSTALL_VALUE_FLAGS" == *" $word "* ]]; then flag="$word"; continue
    elif [[ "$word" == -* ]]; then continue
    else crates+=("$word"); continue
    fi
    case "$word" in
      --version|--vers) version="$value"; versioned=1 ;;
      --path) path=1 ;;
      --git) git=1 ;;
      --rev) rev="$value" ;;
    esac
  done

  if [[ $path -eq 1 ]]; then
    return 0
  elif [[ $git -eq 1 ]]; then
    [[ "$rev" =~ ^[[:xdigit:]]{40}$ ]] || echo "needs --rev with a full 40-hex commit SHA"
  elif [[ $versioned -eq 1 ]]; then
    [[ "$version" =~ $EXACT_VERSION ]] \
      || echo "'--version $version' is a requirement, not an exact X.Y.Z, so cargo builds the newest match"
  elif [[ ${#crates[@]} -eq 0 ]]; then
    echo "names no version, so cargo builds the newest release"
  else
    for word in "${crates[@]}"; do
      has_exact_version "$word" && continue
      echo "names no exact version for '$word', so cargo builds the newest release"
      break
    done
  fi
}

check_tree() { # check_tree <repo-root> -> findings on stdout; counts in $FOUND, $CHECKED, $FILES
  local root="$1" f rel lineno tool args problem
  FOUND=0 CHECKED=0 FILES=0
  while IFS= read -r f; do
    rel="${f#"$root"/}"
    FILES=$((FILES + 1))
    while IFS=: read -r lineno tool; do
      CHECKED=$((CHECKED + 1))
      has_exact_version "$tool" && continue
      echo "  FAIL: $rel:$lineno installs '$tool' without an exact version (resolved at job run time)."
      echo "        Pin it: 'tool: ${tool%%@*}@<X.Y.Z>'. A tool that moves under us can turn CI red"
      echo "        with no change on our side -- and for a measurement tool it can change what"
      echo "        the number MEANS, not just whether the job passes."
      FOUND=$((FOUND + 1))
    done < <(install_action_tools "$f")
    while IFS=: read -r lineno args; do
      CHECKED=$((CHECKED + 1))
      problem="$(cargo_install_problem "$args")"
      [[ -z "$problem" ]] && continue
      echo "  FAIL: $rel:$lineno 'cargo install $args' $problem."
      echo "        Pin it: 'cargo install <crate> --locked --version <X.Y.Z>'. --locked alone fixes"
      echo "        the tool's dependencies, not which release of the tool is built."
      FOUND=$((FOUND + 1))
    done < <(cargo_install_commands "$f")
  done < <(ci_files "$root")
}

self_test() {
  # Prove the guard fires on every floating form it claims to catch, in every tree it claims to
  # read, and stays quiet on the pinned forms. Without this, a broken guard and a healthy repo
  # look identical -- both print OK.
  local tmp; tmp="$(mktemp -d)"
  local problems=0 cases=0

  expect() { # expect <findings> <file under the fixture root> <file body> <what the case proves>
    local root="$tmp/$cases"; cases=$((cases + 1))
    mkdir -p "$(dirname "$root/$2")"
    printf '%b' "$3" > "$root/$2"
    check_tree "$root" >/dev/null
    [[ $FOUND -eq $1 ]] || { echo "  - $4 (expected $1, got $FOUND)"; problems=1; }
  }
  local step='jobs:\n  a:\n    steps:\n      - uses: taiki-e/install-action@abc\n        with:\n'
  local run='runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: |\n        '
  local action=.github/actions/x/action.yml

  expect 0 .github/workflows/w.yml "$step          tool: cargo-tarpaulin@0.37.0\n" \
    "a pinned tool must NOT fire"
  expect 1 .github/workflows/w.yml "$step          tool: cargo-tarpaulin\n" \
    "an unpinned tool MUST fire"
  # a comma-separated list where only one entry is pinned
  expect 1 .github/workflows/w.yml "$step          tool: cargo-deny@0.16.1,cargo-audit\n" \
    "a partly-pinned list must fire exactly once"
  expect 2 .github/workflows/w.yml "$step          tool: cargo-deny@latest,cargo-tarpaulin@0.37\n" \
    "@latest and a partial version are not exact and MUST each fire"

  # The trees beyond .github/workflows: a composite action and the forge's own workflows.
  expect 1 "$action" "$step          tool: cargo-tarpaulin\n" \
    "an unpinned tool in a composite action MUST fire"
  expect 1 .github/actions/x/action.yaml "${run}cargo install cargo-hack\n" \
    "an unpinned cargo install in an action.yaml MUST fire"
  expect 1 .forgejo/workflows/pr.yml "jobs:\n  a:\n    steps:\n      - run: cargo install cargo-audit\n" \
    "an unpinned cargo install under .forgejo/workflows MUST fire"

  # `cargo install`: the floating forms.
  expect 1 "$action" "${run}cargo install cargo-hack\n" \
    "cargo install with no version MUST fire"
  expect 1 "$action" "${run}cargo install cargo-audit --locked\n" \
    "cargo install --locked with no version MUST fire"
  expect 1 .github/workflows/w.yml "jobs:\n  a:\n    steps:\n      - run: cargo install cargo-fuzz\n" \
    "a one-line 'run: cargo install' in a workflow MUST fire"
  expect 1 "$action" "${run}cargo +nightly install cargo-fuzz\n" \
    "cargo +toolchain install with no version MUST fire"
  expect 2 "$action" "${run}cargo install a --version ^1.2.3\n        cargo install b --version 1.2\n" \
    "a version requirement and a partial version MUST each fire"
  expect 1 "$action" "${run}cargo install a --version 1.0.0 && cargo install b --locked\n" \
    "the unpinned one of two installs on a line MUST fire, once"
  expect 1 "$action" "${run}cargo install cargo-audit --locked && cargo audit --version 1.0.0\n" \
    "a --version that belongs to a later command must NOT pin the install"
  expect 1 "$action" "${run}cargo install cargo-audit --locked & echo --version 1.0.0\n" \
    "a background install must NOT inherit the next command's version"
  expect 1 "$action" "${run}cargo install a@1.0.0 b\n" \
    "one unversioned crate of two MUST fire"
  expect 1 "$action" "${run}cargo install --git https://example.invalid/tool\n" \
    "cargo install --git without --rev MUST fire"
  expect 1 "$action" "${run}cargo install --git https://example.invalid/tool --rev main\n" \
    "a branch name used as a revision MUST fire"
  expect 1 "$action" "${run}cargo install --git https://example.invalid/tool --rev=0123abc\n" \
    "a short git revision MUST fire"

  # `cargo install`: the pinned forms.
  expect 0 "$action" "${run}cargo install cargo-audit --locked --version 0.23.0\n" \
    "cargo install --version X.Y.Z must NOT fire"
  expect 0 "$action" "${run}cargo install --version=0.23.0 cargo-audit\n" \
    "cargo install --version=X.Y.Z must NOT fire"
  expect 0 "$action" "${run}cargo install wasm-pack@0.15.1 --locked\n" \
    "cargo install crate@X.Y.Z must NOT fire"
  expect 0 "$action" "${run}"'cargo install cargo-audit \\\n          --locked --version 0.23.0\n' \
    "a --version on a continuation line must NOT fire"
  expect 0 "$action" "${run}cargo install --path tools/x --locked\n" \
    "cargo install --path must NOT fire"
  expect 0 "$action" "${run}cargo install --git https://example.invalid/tool --rev 0123456789abcdef0123456789abcdef01234567\n" \
    "a full git commit ID must NOT fire"
  expect 0 "$action" "${run}cargo install cargo-audit 2>&1 --version 0.23.0\n" \
    "a file descriptor redirection must NOT terminate an install"
  expect 0 "$action" "${run}# cargo install cargo-hack\n        echo ok # then cargo install x\n" \
    "cargo install inside a comment must NOT fire"

  rm -rf "$tmp"
  if [[ $problems -ne 0 ]]; then
    echo "SELF-TEST FAILED -- the pinned-CI-tools guard is not detecting what it claims."
    return 1
  fi
  return 0
}

if [[ "${1:-}" == "--self-test" ]]; then
  if self_test; then echo "ci-guard-pinned-ci-tools: self-test OK"; exit 0; else exit 1; fi
fi

ROOT="${1:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}"
WF="$ROOT/.github/workflows"
[[ -d "$WF" ]] || { echo "ci-guard-pinned-ci-tools: missing $WF" >&2; exit 1; }

# Re-prove detection before trusting a clean result: a clean tree is the normal state here.
if ! self_test; then exit 1; fi

check_tree "$ROOT"
if [[ $FOUND -ne 0 ]]; then
  echo "ci-guard-pinned-ci-tools: $FOUND unpinned tool install(s) across $FILES CI file(s)"
  exit 1
fi
echo "ci-guard-pinned-ci-tools: OK -- $CHECKED tool install(s), each pinned to an exact version, across $FILES CI file(s)"
