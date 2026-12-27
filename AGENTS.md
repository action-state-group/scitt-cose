# AGENTS.md

How to build, test and change this repository, for coding agents and new
contributors. The scope rules (review gates), the DCO and what a pull request
needs are in [CONTRIBUTING.md](CONTRIBUTING.md); read it before changing
library code. Releases follow [RELEASING.md](RELEASING.md).

## Prerequisites

- Python 3.9 or later. CI runs 3.9 and 3.12, and code must stay 3.9
  compatible. The neutrality scanner's self-test and dependency check need
  3.11 or later.
- [uv](https://docs.astral.sh/uv/), for `scripts/check.sh` (it provides
  Python 3.9 and 3.12).
- Go: `scitt-cose-go-verify/go.mod` sets the minimum; CI uses the current
  stable release.
- Rust: the current stable release with clippy and rustfmt, as CI uses
  (`rustup update stable` if yours is older).
- Node 22 or later: the JavaScript harness tests run when `node` is on
  `PATH` and skip otherwise, and the viewer's dependencies need 22.
- [Bun](https://bun.sh/) 1.3.12, only to rebuild the viewer bundles. It
  rebuilds the committed bundles byte for byte; other Bun versions (1.2.x,
  1.4.x) change the bundler's helper code, so `git diff viewer/dist` would show
  changes you did not make.

## Check everything

Before every push, run:

```bash
scripts/check.sh
```

It runs the lints and the tests of what your branch changes against
`origin/main`, or only since the commit `ASG_CHECK_BASE` names, when it is set
to one your branch descends from; `--plan` prints the choice and runs nothing.
Pull request CI runs the rest; `.asg-local-check` names the jobs.

`scripts/check.sh --full` runs what CI runs on pull requests and main (about
225 s on an Apple-silicon Mac), except the neutrality content scan, which needs a
repository secret, the DCO check (below), and the Go 1.21 floor test of CI's
`go-verifier` job. Its dependency allowlist check permits what the branch
permits, while CI on a pull request needs the base branch to permit it too.
It needs uv, Go (1.27 or later to cover the ML-DSA verify path), Rust and an
`origin/main` ref.

## Each tree and its tests

### Python package (`scitt_cose/`, `tests/`)

`scitt_cose/` is the published package. Its only runtime dependencies are
`cbor2` and `cryptography`, and a test enforces this.

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev,serve]"
.venv/bin/python -m pytest -q
SCITT_REQUIRE_GO=1 SCITT_REQUIRE_RUST=1 .venv/bin/python -m pytest -q
.venv/bin/python -m ruff check .
```

The Go and Rust cross-language tests skip when `go` or `cargo` is missing;
`SCITT_REQUIRE_GO=1` and `SCITT_REQUIRE_RUST=1` turn those skips into
failures, as CI does. A few skips are expected on a plain checkout: the
pycose oracle (below), the end-to-end tests that need a sibling checkout of
the archived `capsule-ledger` repository, and the live tests that need `AAC_LIVE_CAPSULE_ID`
or the `requests` package. The third-party COSE oracle (pycose) needs `cbor2<6`, so
run it in its own environment:

```bash
python3 -m venv .venv-oracle
.venv-oracle/bin/pip install -e ".[dev]" "cbor2<6"
SCITT_REQUIRE_PYCOSE=1 .venv-oracle/bin/python -m pytest tests/test_thirdparty_cose.py -q -rs
```

### Go verifier (`scitt-cose-go-verify/`)

An independent cross-verifier; the Python tests build it when `go` is on
`PATH`.

```bash
(cd scitt-cose-go-verify && go vet ./... && go test ./...)
```

### Rust workspace (`rust/`)

`rust/Cargo.toml` is the workspace, each crate is `rust/<crate>/`, and all
crates share `rust/Cargo.lock`. Today it holds one crate, `rust/scitt-cose/`
(published as `scitt-cose-receipt`).

```bash
(cd rust && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked)
```

### Viewer (`viewer/`)

The browser bundles in `viewer/dist/` are committed and served by a hosted
verifier (`hosted_profiles/`). After changing `viewer/src/` or the dependencies in `viewer/package.json`, rebuild them and
check they carry no Node built-ins:

```bash
(cd viewer && npm ci && npm run check)
```

### Test vectors (`test-vectors/`)

Published vectors are append-only and pinned by `SHA256SUMS` files; CI fails
on any byte change without a matching checksum update. Add vectors with the
generator scripts in `scripts/`; never edit a published one.

```bash
(cd test-vectors && shasum -a 256 -c SHA256SUMS)
(cd test-vectors/receipt-v1 && shasum -a 256 -c SHA256SUMS)
.venv/bin/python -m scitt_cose.vectors test-vectors
```

### Interop artifacts (`interop/`)

Recorded cross-implementation results. `interop/ccf/` is checked by
`tests/test_ccf_interop.py`. `interop/vcp/run_interop.py`, run from the
repository root as `.venv/bin/python interop/vcp/run_interop.py`, rewrites the
files in `interop/vcp/`; commit them only when the change is intended.

## Specifications

This library implements the SCITT Architecture,
[RFC 9943](https://www.rfc-editor.org/rfc/rfc9943), and COSE Receipts,
[RFC 9942](https://www.rfc-editor.org/rfc/rfc9942), with the RFC 9162 SHA-256
verifiable data structure. Never cite an unassigned RFC number; a test scans
source and docs for it. [docs/verification-trust-model.md](docs/verification-trust-model.md)
says what a verified receipt does and does not establish.

## Checks on every pull request

- **Neutrality.** CI scans every tracked file for reserved terms from a
  repository secret, so that scan does not run locally. Its self-test and the
  dependency check do: `scripts/check.sh` runs both, and the self-test alone
  is `python3 .github/neutrality_scan.py --self-test`. The dependency check
  fails on a dependency on another action-state-group repository that
  [.github/neutrality-dependencies.json](.github/neutrality-dependencies.json)
  does not allow, and on an allowlist change that drops or re-points a
  mapping the manifests still use, which `scripts/check.sh` finds by
  comparing the allowlist with the one at your merge base with `origin/main`.
  It reads every manifest string outside project metadata, scripts and tool
  settings included, so an action-state-group reference there must name an
  allowed repository as a `github.com/action-state-group/<repository>` URL,
  `github:action-state-group/<repository>` or
  `action-state-group/<repository>`, or be an `@action-state-group/` package
  name the allowlist maps to one; any other mention of the organisation in a
  manifest fails.
  A pull request is checked against its base commit's list as well as its
  own, so adding such a dependency takes a separate pull request that adds
  the repository to that file first. `scripts/neutrality_gate.sh .` is a
  separate CI check for downstream code references.
- **Leak and hostname lints.** `python3 .github/leak_lint.py .` and
  `python3 .github/hostname_lint.py .`; their own tests are
  `.github/test_leak_lint.py` and `.github/test_hostname_lint.py`.
- **DCO.** Every commit carries a sign-off (`git commit -s`). The check reads
  every commit in `<base>..<head>`, so it needs both ends and the history
  between them. Before pushing a branch made from `origin/main`:

  ```bash
  scripts/dco_check.sh origin/main HEAD
  ```

## Making changes

- Keep the library profile-agnostic: statement payloads stay opaque bytes,
  and there is no transparency-service (write) code.
- Commits use conventional commit messages and a DCO sign-off. Do not add AI
  attribution trailers.
- Record user-visible changes under `## [Unreleased]` in
  [CHANGELOG.md](CHANGELOG.md); this repository has no changelog fragments.
- One top-level directory per language other than the root Python package: Go
  in `scitt-cose-go-verify/`, Rust in `rust/`. Add a Rust crate as another
  workspace member under `rust/<crate>/`, never at `rust/` itself or outside
  it. A maintainer pushes a Rust crate's tag and a workflow publishes it, not
  through `.github/releases.json`: see [RELEASING.md](RELEASING.md), The Rust
  crate.
- `hosted_profiles/`, `viewer/`, `demo/` and `interop/` are not part of the
  package.
- The package releases under `v<version>` tags, created by the Release · Tag
  workflow when a version bump merges, never by hand. Do not rename
  `.github/workflows/release.yml`: the PyPI trusted publisher names it.
  `.github/release.py` is a copy shared with the other action-state-group
  repositories; change it in all of them together.
