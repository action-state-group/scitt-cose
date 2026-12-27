#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The local check before a push.
#
#   scripts/check.sh          the lints, and the tests of what changed since
#                             ASG_CHECK_BASE (default: the merge base with
#                             origin/main), uncommitted and untracked files
#                             included, on Python 3.12. Pull request CI runs
#                             the rest; .asg-local-check names the jobs.
#   scripts/check.sh --full   what CI runs on pull requests and main: every job
#                             in .github/workflows/ci.yml, hostname-lint.yml,
#                             leak-lint.yml, and neutrality.yml's scanner
#                             self-test and dependency check.
#   scripts/check.sh --plan   print what the first form would run, run nothing.
#
# Not run: neutrality.yml's scan itself, which needs the NEUTRALITY_TERMS
# repository secret, and dco.yml's sign-off check. Needs uv (it provides Python
# 3.9 and 3.12), Go, the current stable Rust with clippy, as CI uses (`rustup
# update stable` if older), and an origin/main ref (a clone has one).
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"

mode="${1:-}"
case "$mode" in
  "" | --full | --plan) ;;
  *) echo "usage: scripts/check.sh [--full | --plan]" >&2; exit 2 ;;
esac
[ $# -le 1 ] || { echo "usage: scripts/check.sh [--full | --plan]" >&2; exit 2; }

# changed_files: every path that differs from the base, and every untracked one.
# A git failure ends the run: it must not look like "nothing changed".
changed_files() {
  local base
  if [ -n "${ASG_CHECK_BASE:-}" ]; then
    base="$(git rev-parse --verify -q "$ASG_CHECK_BASE^{commit}")" && git merge-base --is-ancestor "$base" HEAD || {
      echo "check.sh: ASG_CHECK_BASE=$ASG_CHECK_BASE is not a commit HEAD descends from" >&2
      return 1
    }
  else
    base="$(git merge-base HEAD origin/main)" || {
      echo "check.sh: no merge base with origin/main; run git fetch origin" >&2
      return 1
    }
  fi
  git -c core.quotePath=false diff --name-only --no-renames "$base" -- || return 1
  git -c core.quotePath=false ls-files --others --exclude-standard || return 1
}

# Which steps run (space separated), and the Python test files when not all.
steps=" " tests=()
add() { local s; for s in "$@"; do case "$steps" in *" $s "*) ;; *) steps="$steps$s " ;; esac; done; }
add_test() {
  local t have
  for t in "$@"; do
    for have in ${tests[@]+"${tests[@]}"}; do [ "$have" != "$t" ] || continue 2; done
    tests+=("$t")
  done
}
want() { case "$steps" in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

# select_steps: reads changed paths on stdin. A path no rule names runs the
# whole Python suite.
select_steps() {
  local path
  while IFS= read -r path; do
    case "$path" in
      "") ;;
      scitt_cose/*) add pytest oracle fuzz vectors ;;
      pyproject.toml) add pytest oracle vectors ;;
      test-vectors/*) add pytest go rust fuzz vectors ;;
      # The Go and Rust tests read some of these too.
      tests/fixtures/*) add pytest go rust vectors ;;
      tests/fuzz/*) add pytest fuzz ;;
      # Which test files the sdist carries is itself tested.
      tests/test_*.py)
        add_test tests/test_packaging.py
        if [ -f "$path" ]; then add_test "$path"; fi
        case "$path" in tests/test_thirdparty_cose.py) add oracle ;; esac
        ;;
      scitt-cose-go-verify/*)
        add go fuzz
        add_test tests/test_crosslang_go.py tests/test_cose_sign1_mldsa.py tests/test_differential_fuzz.py
        ;;
      rust/*) add rust; add_test tests/test_crosslang_rust.py ;;
      scripts/differential_fuzz.py | scripts/fuzz_signed.py) add fuzz; add_test tests/test_differential_fuzz.py ;;
      # The generators are run by hand; the lints read them.
      scripts/*.py) ;;
      scripts/*.sh | .asg-local-check) add_test tests/test_ci_gates.py ;;
      .github/*) add release_tests; add_test tests/test_ci_gates.py ;;
      # These tests read the documents, and README.md is the package's own page.
      docs/*.md | *.md) add_test tests/test_cli_and_status.py tests/test_packaging.py ;;
      *) add pytest ;;
    esac
  done
}

pythons=3.12
if [ "$mode" = --full ]; then
  pythons="3.9 3.12"
  add pytest release_tests oracle go rust fuzz vectors
else
  changed="$(changed_files)"
  select_steps <<<"$changed"
fi
add lints
if want pytest; then tests=(); fi
echo "check.sh: python $pythons; steps:$steps"
if [ ${#tests[@]} -ne 0 ]; then printf 'check.sh: test file %s\n' "${tests[@]}"; fi
[ "$mode" != --plan ] || exit 0

tmp="$(mktemp -d)"

# Per-step wall times, printed on exit so a slow check shows where it spent
# its time (#200). `timed <name> <command...>` runs the command and records it.
timings=()
timed() {
  local name="$1" start=$SECONDS rc=0
  shift
  "$@" || rc=$?
  timings+=("$(printf '%5ds  %s' $((SECONDS - start)) "$name")")
  return "$rc"
}
# step <name> marks the start of a section; the previous one is recorded.
cur=""; cur_start=0
step() {
  if [ -n "$cur" ]; then timings+=("$(printf '%5ds  %s' $((SECONDS - cur_start)) "$cur")"); fi
  cur="$1"; cur_start=$SECONDS
}
report() {
  step ""
  rm -rf "$tmp"
  if ((${#timings[@]})); then
    echo "check.sh step times (total ${SECONDS}s):" >&2
    printf '  %s\n' "${timings[@]}" >&2
  fi
}
trap report EXIT

# ci.yml test: on Python 3.12, and with --full on 3.9 too.
for py in $pythons; do
  step "setup $py"
  uv venv -q -p "$py" "$tmp/test-$py"
  VIRTUAL_ENV="$tmp/test-$py" uv pip install -q -e ".[dev,serve]"
  step ""
  if want pytest || [ ${#tests[@]} -ne 0 ]; then
    SCITT_REQUIRE_GO=1 SCITT_REQUIRE_RUST=1 timed "pytest $py" "$tmp/test-$py/bin/python" -m pytest -q -n auto --durations=15 ${tests[@]+"${tests[@]}"}
  fi
  timed "ruff $py" "$tmp/test-$py/bin/python" -m ruff check .
  if want release_tests; then timed "pytest .github $py" "$tmp/test-$py/bin/python" -m pytest -q .github/test_release.py .github/test_leak_lint.py .github/test_hostname_lint.py .github/test_consumer_suite.py; fi
done

runtime_venv() {
  [ ! -d "$tmp/runtime" ] || return 0
  uv venv -q -p 3.12 "$tmp/runtime"
  VIRTUAL_ENV="$tmp/runtime" uv pip install -q --reinstall-package scitt-cose .
}

if want oracle; then
step "oracle"
# ci.yml third-party-oracle.
uv venv -q -p 3.12 "$tmp/oracle"
VIRTUAL_ENV="$tmp/oracle" uv pip install -q -e ".[dev]" "cbor2<6"
SCITT_REQUIRE_PYCOSE=1 "$tmp/oracle/bin/python" -m pytest tests/test_thirdparty_cose.py -q -rs
fi

if want go; then
step "go-verifier"
# ci.yml go-verifier.
# The ML-DSA tests must take the branch this toolchain can: verify on Go 1.27
# or later, "not checked" before it. CI also runs the Go 1.21 floor.
if go version | grep -Eq 'go1\.(2[7-9]|[3-9][0-9])'; then mldsa_go=verify; else mldsa_go=not-checked; fi
(cd scitt-cose-go-verify && go vet ./... && go build -o "$tmp/gv-build" ./... && SCITT_MLDSA_GO=$mldsa_go go test ./...)
fi

if want rust; then
step "rust-verifier"
# ci.yml rust-verifier.
(cd rust && cargo build --locked && cargo test --locked && cargo clippy --locked --all-targets -- -D warnings)
fi

if want fuzz; then
step "fuzz"
# ci.yml fuzz.
runtime_venv
(cd scitt-cose-go-verify && go build -o "$tmp/gv" .)
"$tmp/runtime/bin/python" scripts/differential_fuzz.py \
  --go-binary "$tmp/gv" \
  --iterations 600 --seed 20250612 \
  --write-findings "$tmp/fuzz-findings"
fi

if want vectors; then
step "vectors"
# ci.yml vectors.
runtime_venv
(cd test-vectors && shasum -a 256 -c SHA256SUMS)
(cd test-vectors/receipt-v1 && shasum -a 256 -c SHA256SUMS)
(cd tests/fixtures/mldsa && shasum -a 256 -c SHA256SUMS)
(cd "$tmp" && "$tmp/runtime/bin/python" -m scitt_cose.vectors "$root/test-vectors")
(cd scitt-cose-go-verify && go test ./... -run TestVectors -v)
(cd rust && cargo test --locked -p scitt-cose-receipt --test vectors)
fi

step "neutrality and lints"
runtime_venv
# ci.yml neutrality-gate.
scripts/neutrality_gate.sh .

# hostname-lint.yml, leak-lint.yml, neutrality.yml scanner self-test.
"$tmp/runtime/bin/python" .github/hostname_lint.py .
"$tmp/runtime/bin/python" .github/leak_lint.py .
"$tmp/runtime/bin/python" .github/neutrality_scan.py --self-test

# neutrality.yml dependency check, judged with this tree's own allowlist
# (--permit head), so an allowlist change that drops a repository or a mapping
# the manifests still use fails before it merges. The merge base with
# origin/main supplies the --base allowlist; only a merge base from before the
# check existed has none, and then this tree's file stands in.
deps_list=.github/neutrality-dependencies.json
merge_base="$(git merge-base HEAD origin/main)"
if git cat-file -e "$merge_base:$deps_list" 2>/dev/null; then
  git show "$merge_base:$deps_list" > "$tmp/base-deps.json"
# A here-string, not a pipe: under pipefail, grep -q stopping at the first
# match could fail the writer and so the test.
elif grep -q -- '--deps' <<<"$(git show "$merge_base:.github/neutrality_scan.py")"; then
  echo "check.sh: $deps_list is missing at the merge base $merge_base" >&2
  exit 1
else
  cp "$deps_list" "$tmp/base-deps.json"
fi
"$tmp/runtime/bin/python" .github/neutrality_scan.py --deps . \
  --base "$tmp/base-deps.json" --head "$deps_list" --permit head
