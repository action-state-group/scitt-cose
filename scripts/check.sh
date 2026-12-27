#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs locally what CI runs on pull requests and main: every job in
# .github/workflows/ci.yml, hostname-lint.yml, leak-lint.yml, and
# neutrality.yml's scanner self-test and dependency check. Not run:
# neutrality.yml's scan itself, which needs the NEUTRALITY_TERMS repository
# secret, and dco.yml's sign-off check. Needs uv (it provides Python 3.9 and
# 3.12), Go, the current stable Rust with clippy, as CI uses (`rustup update
# stable` if older), and an origin/main ref (a clone has one).
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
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

# ci.yml test, on Python 3.9 and 3.12.
for py in 3.9 3.12; do
  step "setup $py"
  uv venv -q -p "$py" "$tmp/test-$py"
  VIRTUAL_ENV="$tmp/test-$py" uv pip install -q -e ".[dev,serve]"
  step ""
  SCITT_REQUIRE_GO=1 SCITT_REQUIRE_RUST=1 timed "pytest $py" "$tmp/test-$py/bin/python" -m pytest -q -n auto --durations=15
  timed "ruff $py" "$tmp/test-$py/bin/python" -m ruff check .
  timed "pytest .github $py" "$tmp/test-$py/bin/python" -m pytest -q .github/test_release.py .github/test_leak_lint.py .github/test_hostname_lint.py .github/test_consumer_suite.py
done

step "oracle"
# ci.yml third-party-oracle.
uv venv -q -p 3.12 "$tmp/oracle"
VIRTUAL_ENV="$tmp/oracle" uv pip install -q -e ".[dev]" "cbor2<6"
SCITT_REQUIRE_PYCOSE=1 "$tmp/oracle/bin/python" -m pytest tests/test_thirdparty_cose.py -q -rs

step "go-verifier"
# ci.yml go-verifier.
# The ML-DSA tests must take the branch this toolchain can: verify on Go 1.27
# or later, "not checked" before it. CI also runs the Go 1.21 floor.
if go version | grep -Eq 'go1\.(2[7-9]|[3-9][0-9])'; then mldsa_go=verify; else mldsa_go=not-checked; fi
(cd scitt-cose-go-verify && go vet ./... && go build -o "$tmp/gv-build" ./... && SCITT_MLDSA_GO=$mldsa_go go test ./...)

step "rust-verifier"
# ci.yml rust-verifier.
(cd rust && cargo build --locked && cargo test --locked && cargo clippy --locked --all-targets -- -D warnings)

step "fuzz"
# ci.yml fuzz.
uv venv -q -p 3.12 "$tmp/runtime"
VIRTUAL_ENV="$tmp/runtime" uv pip install -q --reinstall-package scitt-cose .
(cd scitt-cose-go-verify && go build -o "$tmp/gv" .)
"$tmp/runtime/bin/python" scripts/differential_fuzz.py \
  --go-binary "$tmp/gv" \
  --iterations 600 --seed 20250612 \
  --write-findings "$tmp/fuzz-findings"

step "vectors"
# ci.yml vectors.
(cd test-vectors && shasum -a 256 -c SHA256SUMS)
(cd test-vectors/receipt-v1 && shasum -a 256 -c SHA256SUMS)
(cd tests/fixtures/mldsa && shasum -a 256 -c SHA256SUMS)
(cd "$tmp" && "$tmp/runtime/bin/python" -m scitt_cose.vectors "$root/test-vectors")
(cd scitt-cose-go-verify && go test ./... -run TestVectors -v)
(cd rust && cargo test --locked -p scitt-cose-receipt --test vectors)

step "neutrality and lints"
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
