<!-- SPDX-License-Identifier: Apache-2.0 -->
# Releasing

`scitt-cose` publishes the Python distribution on PyPI through the flow below,
and the Rust crate `scitt-cose-receipt` on crates.io from its own tag (see
[The Rust crate](#the-rust-crate)). A Python release
is a merged version bump: you choose the bump, review it as a pull request,
and merging it tags and publishes. The package is listed in
[`.github/releases.json`](.github/releases.json), which
[`.github/release.py`](.github/release.py) reads.

| Package | Manifest | Tag | Publisher | Environment |
|---|---|---|---|---|
| `python` | `pyproject.toml` | `v<version>` | `release.yml` | `pypi` (tag rule `v[0-9]*`) |

Other tags in this repository (`rust-scitt-cose-v*`, `vectors-*`) belong to
other artifacts and never publish to PyPI.

## The Rust crate

`scitt-cose-receipt` (`rust/scitt-cose`) is published to crates.io by
[Release · Publish Rust](.github/workflows/publish-rust.yml) and is not in
`.github/releases.json`. Raise `version` in `rust/scitt-cose/Cargo.toml` and
`rust/Cargo.lock` in a pull request with a CHANGELOG entry. After it merges,
check that the package builds from that commit, then tag it on `main` (the
workflow packages only after the tag exists, and a release tag never moves):

```bash
(cd rust && cargo publish --locked --dry-run -p scitt-cose-receipt)
git tag -a rust-scitt-cose-v<version> -m "scitt-cose-receipt <version>" <commit>
git push origin rust-scitt-cose-v<version>
```

The workflow refuses a tag that is not on `main` or does not name the version
in `Cargo.toml`, and a version already on crates.io. It runs the crate's tests
and a publish dry run, then waits for a required reviewer of the `crates-io`
environment before it publishes. Authentication is crates.io Trusted Publishing
(repository `action-state-group/scitt-cose`, workflow `publish-rust.yml`,
environment `crates-io`): no token is stored.

Never delete or move a release tag. If a run fails, make sure it has ended and
read crates.io for the version. A transient failure with nothing published is
re-run; a defect in the tagged commit is fixed on `main` and released as a new
version.

## Cutting a release

1. **Prepare.** Run [Release · Prepare](https://github.com/action-state-group/scitt-cose/actions/workflows/prepare-release.yml)
   on `main`, choosing `patch`, `minor` or `major`. It raises the version in
   `pyproject.toml`, commits the bump with a sign-off, and pushes
   `release/python-v<version>`.
2. **Review.** Open the pull request from the link in the run summary. Open it
   yourself: a pull request opened by the workflow would not start CI. Add the
   CHANGELOG entry on the same branch if it is not in yet.
3. **Run the consumers against the candidate.** CI does this: the
   [Consumer suites](.github/workflows/consumer-suites.yml) workflow runs on a
   pull request that changes `pyproject.toml`. For each repository below it
   takes `main` and runs the suite twice, with the newest release on PyPI and
   with the pull request's code. Merge only when every job passed: a test that
   fails only with the candidate holds the release.

   | Repository | Package |
   |---|---|
   | `agent-action-capsule` | `./python` |
   | `capsule-anchor` | `.` |
   | `capsule-evidence` | `./python` |
   | `checkpointed-local-log` | `./python` |

   These depend on `scitt-cose` with no upper bound, so their users and CI
   get a new release as soon as PyPI has it. Check the organization for other
   dependents and add them here and to the workflow's matrix.
4. **Merge.** [Release · Tag](https://github.com/action-state-group/scitt-cose/actions/workflows/tag-release.yml)
   runs on the merge. When the version changed it creates `v<version>` and its
   GitHub Release on the merge commit and dispatches `release.yml` on that tag.
5. **Publish.** `release.yml` checks that the tag is `v` plus the
   `pyproject.toml` version and that the commit is on `main`, then uploads
   through OIDC trusted publishing from the `pypi` environment. Confirm the run
   and the new version at <https://pypi.org/project/scitt-cose/>.

Bumping the version by hand in any pull request releases it the same way when
it merges.

If a publish fails after the tag exists:

- **A transient or configuration failure** (PyPI outage, trusted publisher or
  environment settings): fix it and re-run the failed `release.yml` run.
- **A defect in the code or the workflow:** a re-run uses the tagged commit
  again, so a fix merged to `main` does not reach it. Release the fix as a new
  version.
- **Release · Tag failed before dispatching** (no `release.yml` run exists):
  re-run the Release · Tag run. It accepts a tag and GitHub Release it already
  created on the same commit and dispatches `release.yml` again.

## Safeguards

- **Guard.** `release.py check` refuses another artifact's tag, a version that
  differs from `pyproject.toml`, and a commit that is not on `main`.
- **Environment.** `pypi` accepts deployments only from `v[0-9]*` tags.
- **Tags.** The `release tags` ruleset lets only admins move or delete tags.

## Deploy the hosted verifier

`.github/workflows/deploy.yml` deploys the Cloud Run service `scitt-verifier` (verify.agentactioncapsule.org) from a release tag. It never runs on push.

1. Actions > deploy > Run workflow, from `main`, with the tag (`v0.5.0`).
2. `resolve` turns the tag into a commit, refuses one that is not on `main`, and prints the commit in the run summary.
3. The `deploy` job waits in the `production` environment until Steven approves. His approve click is the gate.
4. It checks out exactly that commit (and stops if the tag moved meanwhile), confirms the `--source .` upload still contains `viewer/dist/*.js` (see the gitignore incident in capsule-anchor `deploy/DEPLOY.md`), and deploys with `gcloud run deploy scitt-verifier --source . --labels git-sha=<12 chars>`.
5. It fails unless the latest revision carries the commit label and takes all traffic (move a rollback-pinned service with `update-traffic --to-latest` first) and `/health` says `"ok": true`.

Until `deploy.yml` is set up, the maintainers redeploy reviewed `main` by hand: they check the candidate revision first, record the rollback revision before any traffic moves, and Steven's approval applies to the workflow.

**One-time setup, by a `fluxxom` Owner.** Run `deploy/wif-setup.sh` (it prints the commands), then `deploy/wif-setup.sh --apply`, then set the two repository variables it prints. Create the `production` environment with Steven as required reviewer, accepting the `main` branch only (runs start from `main`), with "Allow administrators to bypass" off, or an admin can skip his click. Until the variables exist the job is skipped. The first dispatch is the check of the role set.

## PyPI configuration

The PyPI trusted publisher for `scitt-cose` names owner `action-state-group`,
repository `scitt-cose`, workflow `release.yml` and environment `pypi`.
Renaming `release.yml` breaks publishing until a PyPI project owner adds a
publisher for the new name. No API token is stored in this repository.
