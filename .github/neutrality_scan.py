#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Neutrality gate — fail the build if reserved vocabulary appears in this repo.

This repository is a neutral public surface. A small set of concepts is
reserved and must not appear here. The reserved list is deliberately NOT stored
in this repository — a public gate that enumerated the terms would itself
disclose them. Instead the list is supplied at run time via the
``NEUTRALITY_TERMS`` repository secret, and this script is pure matching logic
parameterized by that secret.

Fail-closed: if the secret is absent/empty the gate errors (exit 2) rather than
passing silently — a missing list must never read as "clean".

Secret schema (JSON):
    {"substring": [...], "word": [...], "allow_phrases": [...]}
  - substring   : matched case-insensitively anywhere
  - word        : matched case-insensitively at word boundaries (low-collision
                  short names that must not false-positive inside other words)
  - allow_phrases: already-public sentences that legitimately carry a token; a
                  match is exempt ONLY when it falls inside the span of such a
                  phrase on the same line — not every occurrence of the token on
                  the line (two-occurrence fix: track spans, not just presence).

Reading: only regular files inside the scanned root are read. A path whose
own name or any parent directory is a symbolic link, or that resolves outside
the root, is skipped and never opened. The root is untrusted content on a fork
run, and a link could otherwise point the scanner at a file outside it.

Output redaction: matched terms are printed only when ``NEUTRALITY_REVEAL`` is
set to a truthy value (``1``, ``true``, ``yes``, ``on``). Otherwise, ``false``
included, a failing run prints one constant verdict: no term, path, line or
count. Opt in on a local run only. CI never does: the workflow pins it to
``"false"`` on every event, because the Actions log is public and GitHub masks
only the whole ``NEUTRALITY_TERMS`` value, not each term this script parses out
of it. Under GitHub Actions (``GITHUB_ACTIONS=true``) the opt-in is refused
outright, so a pull request that changes the pin in its own workflow copy still
gets only the verdict. For the detail behind a red CI run, run this scanner
locally with ``NEUTRALITY_REVEAL=1`` and the term list in
``NEUTRALITY_TERMS``, in the layout the LOG REDACTION note in
``.github/workflows/neutrality.yml`` gives: for a pull request, the base
commit's copy of this script on the PR head checked out separately; for a push
or dispatch run, the triggering commit's own copy on that commit. Never run a
pull request's own copy with a real term list.

Usage: python .github/neutrality_scan.py [ROOT=.]
       python .github/neutrality_scan.py --self-test
Exit 0 = clean; 1 = reserved vocabulary found (file:line only with
NEUTRALITY_REVEAL truthy, on a local run); 2 = misconfig.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SCAN_SUFFIXES = (
    ".html", ".py", ".go", ".rs", ".md", ".rst", ".txt", ".xml", ".toml",
    ".cfg", ".yml", ".yaml", ".json",
)

#: The whole output of a failing scan without the reveal opt-in, which is every
#: CI run. It is constant so the public log carries nothing that varies with the
#: scanned content.
CI_VERDICT = (
    "neutrality: content check failed. Details are withheld in CI; to see them, "
    "run the trusted scanner locally with NEUTRALITY_REVEAL=1 and the term list "
    "in NEUTRALITY_TERMS, as the LOG REDACTION note in "
    ".github/workflows/neutrality.yml says (for a pull request, the base "
    "commit's scanner over the head; never the pull request's own scanner)."
)

#: The workflow that runs this scanner in CI, checked by the self-test. In CI
#: this is the trusted base checkout's copy, next to the scanner that runs.
WORKFLOW_PATH = Path(__file__).resolve().parent / "workflows" / "neutrality.yml"


def _load_config() -> tuple[re.Pattern[str], tuple[str, ...]]:
    raw = os.environ.get("NEUTRALITY_TERMS", "").strip()
    if not raw:
        print(
            "error: NEUTRALITY_TERMS secret is empty or unset. The neutrality "
            "gate is fail-closed — configure the repository secret. (On fork PRs "
            "secrets are withheld by design; run this gate on same-repo PRs.)",
            file=sys.stderr,
        )
        raise SystemExit(2)
    try:
        cfg = json.loads(raw)
        if isinstance(cfg, str):
            # Some secret-setting paths double-encode the JSON (the secret's
            # raw value is a JSON string literal containing the real object).
            # One extra decode recovers the intended dict; anything else past
            # that is a genuine config error, not a shape we paper over.
            cfg = json.loads(cfg)
    except json.JSONDecodeError as exc:
        print(f"error: NEUTRALITY_TERMS is not valid JSON: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if not isinstance(cfg, dict):
        print(
            f"error: NEUTRALITY_TERMS must decode to a JSON object, got {type(cfg).__name__}.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    substring = tuple(cfg.get("substring", ()))
    word = tuple(cfg.get("word", ()))
    allow = tuple(p.lower() for p in cfg.get("allow_phrases", ()))
    if not substring and not word:
        print("error: NEUTRALITY_TERMS carries no terms.", file=sys.stderr)
        raise SystemExit(2)
    parts = [re.escape(t) for t in substring]
    parts += [r"\b" + re.escape(t) + r"\b" for t in word]
    return re.compile("|".join(parts), re.IGNORECASE), allow


def _line_offenders(line: str, pattern: re.Pattern[str], allow: tuple[str, ...]) -> list[str]:
    """Return reserved-vocabulary hits in *line* that are NOT inside an allow-phrase span.

    Each allow-phrase match creates a character span [start, end) over the
    lowercased line.  A vocabulary hit is exempt only when its entire span falls
    inside one of those allow-phrase spans.  Two occurrences of the same term on
    one line are therefore handled correctly: one inside a phrase → exempt, one
    outside → flagged.
    """
    line_lower = line.lower()

    # Collect all allow-phrase spans (case-insensitive, over lowercased line).
    allow_spans: list[tuple[int, int]] = []
    for phrase in allow:
        start = 0
        while True:
            pos = line_lower.find(phrase, start)
            if pos < 0:
                break
            allow_spans.append((pos, pos + len(phrase)))
            start = pos + 1  # allow overlapping phrase matches

    hits: list[str] = []
    for m in pattern.finditer(line):
        ms, me = m.start(), m.end()
        # Exempt only if this hit's span is fully contained within an allow span.
        if any(s <= ms and me <= e for s, e in allow_spans):
            continue
        hits.append(m.group(0))
    return hits


_MARKDOWN_SOURCE_COMMENT_RE = re.compile(
    r"<!--\s*##markdown-source:.*?-->", re.DOTALL
)


def _strip_generated_comments(text: str) -> str:
    """Strip kramdown-rfc's compressed+base64 markdown-source echo.

    xml2rfc/kramdown-rfc embeds the original .md source, gzip+base64
    encoded, in a ``<!-- ##markdown-source: ... -->`` comment for
    round-trip tooling. That blob is opaque binary data reflected through
    base64's limited alphabet, so it can coincidentally spell a reserved
    substring nowhere present in the actual .md source, which is scanned
    directly and is already the authoritative text. Strip the blob before
    matching so the gate can't fire on its own compression noise.
    """
    return _MARKDOWN_SOURCE_COMMENT_RE.sub("", text)


def _git_tracked_files(root: Path) -> list[Path] | None:
    """Every tracked path, exactly. ``-z`` separates names with NUL and never
    quotes them: without it, a name holding a non-ASCII character, a newline
    or a quote comes back quoted, names no file, and would be skipped."""
    r = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True)
    if r.returncode != 0:
        return None
    return [root / os.fsdecode(f) for f in r.stdout.split(b"\0") if f]


def _read_regular_file(root: Path, path: Path) -> str | None:
    """The text of *path* when it is safe to read, else ``None``.

    Safe means: no component from *root* down to *path* is a symbolic link, the
    resolved path is inside the resolved *root*, and it is a regular file. The
    file is opened without following a link at its last component, and checked
    again after opening, so a link swapped in after the checks is not followed
    either.
    """
    try:
        rel = path.relative_to(root)
    except ValueError:
        return None
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            return None
    try:
        if not path.resolve().is_relative_to(root.resolve()):
            return None
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _reveal_matches() -> bool:
    """Whether matched terms may be printed verbatim.

    Redaction is the DEFAULT, and the caller must opt in. The reserved list is
    withheld from this repository precisely so that it is not public; echoing a
    matched term back into a build log republishes the very thing the gate
    exists to protect. A pull request run is public and its workflow file is
    editable by the PR, so an outsider with the secret in reach could recover
    the list one term at a time by submitting a wordlist and reading the output. Actions' log
    masking does not help here: it masks the whole ``NEUTRALITY_TERMS`` JSON
    payload, not the individual terms this script parses out and re-emits.

    Redaction of the term alone is not sufficient. ``path:line`` on a fork run
    describes content the SUBMITTER wrote, so a stranger can submit one candidate
    per line and read the reserved list out of the line numbers in the public log
    — a faster oracle than the per-term one it replaced. So an untrusted run emits
    the verdict and NOTHING that varies with the input: no path, no line, no count.
    That leaves one bit per pull request, which is irreducible for any gate that
    reports a verdict to an untrusted contributor, and is visible to a human each
    time.

    The same holds for push and dispatch runs on main: their Actions log is
    public too, so CI never opts in. The workflow pins ``NEUTRALITY_REVEAL`` to
    ``"false"`` on every event, and the self-test checks that pin. Under GitHub
    Actions (``GITHUB_ACTIONS=true``) the opt-in is refused outright as well: a
    pull request runs its own copy of the workflow but the base commit's
    scanner, and the self-test reads the base commit's workflow, so a pull
    request that changed the pin back would otherwise print terms in its own
    public run. The pin stays as a second safeguard. The only intended opt-in is
    a maintainer's local run of the trusted scanner with the term list supplied
    locally (for a pull request, the base commit's scanner over the head checked
    out separately, never the pull request's own scanner), never a rerun on
    another CI event.

    THIS FUNCTION IS THE SCANNER'S SECURITY BOUNDARY. ``NEUTRALITY_REVEAL`` reads
    as a convenience toggle and is not one. What the scanner itself guarantees
    is narrow: the trusted scanner refuses the opt-in whenever its own process
    sees ``GITHUB_ACTIONS=true``. Which scanner runs, and with what
    environment, is the workflow's to keep right (its LOG REDACTION and trust
    notes); review a workflow change with that in mind.
    """
    if os.environ.get("GITHUB_ACTIONS", "").strip().lower() == "true":
        return False
    return os.environ.get("NEUTRALITY_REVEAL", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def scan(
    root: Path,
    pattern: re.Pattern[str],
    allow: tuple[str, ...],
    reveal: bool | None = None,
) -> list[str]:
    if reveal is None:
        reveal = _reveal_matches()
    tracked = _git_tracked_files(root)
    candidates: list[Path] = tracked if tracked is not None else sorted(root.rglob("*"))
    offenders: list[str] = []
    for path in candidates:
        path = Path(path)
        if path.suffix.lower() not in SCAN_SUFFIXES or ".git/" in str(path):
            continue
        text = _read_regular_file(root, path)
        if text is None:
            continue
        text = _strip_generated_comments(text)
        for i, line in enumerate(text.splitlines(), 1):
            hits = _line_offenders(line, pattern, allow)
            if not hits:
                continue
            rel = path.relative_to(root)
            if reveal:
                offenders.extend(f"{rel}:{i}: {tok!r}" for tok in hits)
            else:
                n = len(hits)
                offenders.append(
                    f"{rel}:{i}: {n} reserved term{'' if n == 1 else 's'} (redacted)"
                )
    return offenders


#: The two workflow lines allowed to invoke this scanner, in this repository's
#: CI layout (the trusted copy under ``base/``): the self-test, and the one scan
#: over content. Any other non-comment line naming the scanner, a second scan in
#: a ``run: |`` block say, fails the workflow-pin check.
_SELF_TEST_RUN_RE = re.compile(
    r"\s*run:\s*python3?\s+base/\.github/neutrality_scan\.py\s+--self-test\s*$"
)
_SCAN_RUN_RE = re.compile(
    r'\s*run:\s*python3?\s+base/\.github/neutrality_scan\.py\s+"\$SCAN_ROOT"\s*$'
)
#: The dependency check's one invocation: the base scanner, the base allowlist
#: as --base. It runs with no secret; _check_workflow_deps_step() checks it.
_DEPS_RUN_RE = re.compile(
    r'\s*run:\s*python3?\s+base/\.github/neutrality_scan\.py\s+--deps\s+"\$DEPS_ROOT"'
    r'\s+--base\s+base/\.github/neutrality-dependencies\.json'
    r'\s+--head\s+"\$DEPS_ROOT/\.github/neutrality-dependencies\.json"'
    r'\s+--permit\s+"\$PERMIT"\s*$'
)
#: On a pull request both lists decide; on push and dispatch the commit's own.
_DEPS_PERMIT_LINE = "PERMIT: ${{ github.event_name == 'pull_request' && 'both' || 'head' }}"


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _significant(line: str) -> bool:
    return bool(line.strip()) and not line.lstrip().startswith("#")


def _check_workflow_reveal_pin(workflow: Path) -> list[str]:
    """Problems with the reveal pin in *workflow*; empty when it is correct.

    Correct means: ``NEUTRALITY_REVEAL`` appears exactly once in the file, with
    the literal value ``"false"``, as a key of the block ``env:`` mapping of the
    one step whose ``run:`` invokes this scanner over content; and no other
    non-comment line names the scanner except the self-test's ``run:``. A line
    scan rather than a YAML parse, since the CI job installs no YAML library;
    requiring the key inside that step's block ``env:`` keeps a pin under
    another step, the self-test step or an inline mapping from passing.
    """
    try:
        lines = workflow.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [f"workflow-pin check: cannot read {workflow}: {exc}"]
    key_lines = [i for i, line in enumerate(lines)
                 if re.search(r"\bNEUTRALITY_REVEAL\b", line.split("#", 1)[0])]
    if len(key_lines) != 1:
        return [(f"workflow-pin check: expected NEUTRALITY_REVEAL exactly once in "
                 f"{workflow.name}, found {len(key_lines)}")]
    idx = key_lines[0]
    m = re.match(r"(\s*)NEUTRALITY_REVEAL\s*:(.*)$", lines[idx])
    if not m:
        return ["workflow-pin check: NEUTRALITY_REVEAL is not a block mapping key"]
    value = m.group(2).split(" #", 1)[0].strip()
    if value != '"false"':
        return [(f"workflow-pin check: NEUTRALITY_REVEAL must be the literal "
                 f'"false", found {value!r}')]
    key_indent = len(m.group(1))
    # Walk up to the owning mapping: the nearest shallower line must be the
    # step's block `env:`, and the nearest line above that, shallower than it or
    # opening a list item, must open the step that holds the scan.
    env_idx = next((j for j in range(idx - 1, -1, -1) if _significant(lines[j])
                    and _indent(lines[j]) < key_indent), None)
    if env_idx is None or lines[env_idx].strip() != "env:":
        return ["workflow-pin check: NEUTRALITY_REVEAL is not under a block env: mapping"]
    env_indent = _indent(lines[env_idx])
    step_idx = next((j for j in range(env_idx - 1, -1, -1) if _significant(lines[j])
                     and (_indent(lines[j]) < env_indent
                          or lines[j].lstrip().startswith("- "))), None)
    step_end = next((j for j in range(env_idx + 1, len(lines)) if _significant(lines[j])
                     and _indent(lines[j]) < env_indent), len(lines))
    mentions = [j for j, line in enumerate(lines)
                if _significant(line) and "neutrality_scan.py" in line
                and not _SELF_TEST_RUN_RE.match(line) and not _DEPS_RUN_RE.match(line)]
    scan_runs = [j for j in mentions if _SCAN_RUN_RE.match(lines[j])]
    if len(scan_runs) != len(mentions):
        return [("workflow-pin check: a line other than the self-test and the scan "
                 "step's run: invokes or names the scanner")]
    if len(scan_runs) != 1:
        return [(f"workflow-pin check: expected exactly one step whose run: invokes "
                 f"the scan, found {len(scan_runs)}")]
    if not (step_idx is not None and lines[step_idx].lstrip().startswith("- ")
            and _indent(lines[step_idx]) < env_indent
            and step_idx < scan_runs[0] < step_end
            and _indent(lines[scan_runs[0]]) == env_indent):
        return [("workflow-pin check: NEUTRALITY_REVEAL is not in the env: of the "
                 "step that runs the scan")]
    return []


# ---------------------------------------------------------------------------
# Dependency allowlist (--deps)
# ---------------------------------------------------------------------------
#
# The content scan above keeps reserved words out of this repository. The
# dependency check keeps its dependencies on other action-state-group
# repositories to the ones .github/neutrality-dependencies.json lists. It needs
# no secret and prints what it finds: package names in public manifests are
# not reserved content.
#
# Trust boundary. On a pull request the workflow runs the BASE commit's copy of
# this script, passes the base allowlist as --base and the head's as --head,
# and reads the head's manifests as data. Permission (is the repository
# allowed?) needs both lists (--permit both): the base list, so a pull request
# cannot add a dependency by editing a manifest and the allowlist together (the
# allowlist change merges first, in its own pull request), and the head list,
# so an allowlist change cannot drop a repository the manifests still use.
# Ownership (is this an action-state-group package at all?) uses the union of
# both maps, so dropping a map entry never turns a used package into a
# third-party one, and the mapping guard refuses dropping or re-pointing an
# entry the manifests still use. scripts/check.sh runs the head's own copy on a
# working tree with --permit head, its merge base's allowlist as --base.
#
# Scope: the declarations in go.mod, Cargo.toml, pyproject.toml and
# package.json. Lockfiles (package-lock.json, Cargo.lock, go.sum) and vendored
# archives are not read: they record how the declared dependencies resolve,
# which review checks.

ORG = "action-state-group"
DEPS_FILE = Path(".github") / "neutrality-dependencies.json"
REGISTRIES = ("npm", "pypi", "crates")
MANIFEST_NAMES = ("go.mod", "Cargo.toml", "pyproject.toml", "package.json")
_REPO_NAME_RE = re.compile(r"[A-Za-z0-9._-]+")
_ALLOWLIST_KEYS = {"_comment", "allowed_repositories", "packages"}

# npm's `github:org/repo` and bare `org/repo` shorthands, and git's
# scp-like `git@github.com:org/repo`.
_ORG_SHORTHAND_RE = re.compile(
    r"^(?:github:)?" + ORG + r"/([A-Za-z0-9._-]+?)(?:\.git)?(?:[/#]|$)", re.IGNORECASE
)
_SCP_RE = re.compile(r"^(?:[^@/:]+@)?github\.com:([^/]+)/([^/#?]+)", re.IGNORECASE)
_GO_ORG_PREFIX = f"github.com/{ORG}/"


def _strip_git(name: str) -> str:
    return name[:-4] if name.lower().endswith(".git") else name


def _source_repo(source: str) -> str | None:
    """The organisation repository a source names, or None. A URL counts only
    when its host is github.com (any scheme, user or port) and its first path
    segment is the organisation; a mirror that merely contains that text in its
    path does not."""
    from urllib.parse import urlsplit

    source = source.strip()
    m = _ORG_SHORTHAND_RE.match(source)
    if m:
        return m.group(1).lower()
    m = _SCP_RE.match(source)
    if m and "://" not in source:
        return _strip_git(m.group(2)).lower() if m.group(1).lower() == ORG else None
    if "://" not in source:
        return None
    url = source.split("+", 1)[1] if re.match(r"^[a-z]+\+[a-z]+://", source, re.I) else source
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    segments = [seg for seg in parts.path.split("/") if seg]
    if host in ("github.com", "www.github.com") and len(segments) >= 2 \
            and segments[0].lower() == ORG.lower():
        return _strip_git(segments[1]).lower()
    return None
_PEP508_RE = re.compile(
    r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*"
    r"(?:@\s*([^\s;]+))?"
)


class DepsError(Exception):
    """A configuration error: the check cannot run (exit 2)."""


def _normalize(registry: str, name: str) -> str:
    """The registry's own comparison form of a package name."""
    name = name.strip().lower()
    if registry == "pypi":
        return re.sub(r"[-_.]+", "-", name)  # PEP 503
    if registry == "crates":
        return name.replace("_", "-")  # crates.io treats - and _ alike
    return name


def load_allowlist(path: Path) -> dict:
    """Read and validate an allowlist file; raise DepsError when it is unusable.

    Returns ``{"allowed": set of repository names, "packages": {registry:
    {normalized package name: repository}}}``, repository names lowercased
    (GitHub compares them without case).
    """
    path = Path(path)
    if path.is_symlink():
        raise DepsError(f"the allowlist {path} is a symbolic link, not a regular file")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DepsError(f"cannot read the allowlist {path}: {exc.strerror or exc}") from exc
    try:
        cfg = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DepsError(f"the allowlist {path} is not valid JSON: {exc}") from exc
    if not isinstance(cfg, dict):
        raise DepsError(f"the allowlist {path} must be a JSON object")
    unknown = set(cfg) - _ALLOWLIST_KEYS
    if unknown:
        raise DepsError(f"the allowlist {path} has unknown keys: {sorted(unknown)}")

    def repo(value: object, where: str) -> str:
        if not isinstance(value, str) or not _REPO_NAME_RE.fullmatch(value):
            raise DepsError(f"the allowlist {path}: {where} is not a repository name: {value!r}")
        return value.lower()

    allowed_raw = cfg.get("allowed_repositories")
    if not isinstance(allowed_raw, list):
        raise DepsError(f"the allowlist {path} needs an allowed_repositories list")
    allowed = [repo(v, "allowed_repositories entry") for v in allowed_raw]
    if len(set(allowed)) != len(allowed):
        raise DepsError(f"the allowlist {path} repeats a repository in allowed_repositories")

    packages_raw = cfg.get("packages")
    if not isinstance(packages_raw, dict) or set(packages_raw) != set(REGISTRIES):
        raise DepsError(
            f"the allowlist {path} needs a packages object with exactly the keys "
            f"{list(REGISTRIES)}"
        )
    packages: dict[str, dict[str, str]] = {}
    for registry in REGISTRIES:
        table = packages_raw[registry]
        if not isinstance(table, dict):
            raise DepsError(f"the allowlist {path}: packages.{registry} must be an object")
        packages[registry] = {}
        for name, target in table.items():
            key = _normalize(registry, name)
            if not key or key in packages[registry]:
                raise DepsError(
                    f"the allowlist {path}: packages.{registry} has an empty or "
                    f"repeated name: {name!r}"
                )
            packages[registry][key] = repo(target, f"packages.{registry}[{name!r}]")
    return {"allowed": set(allowed), "packages": packages}


class _Dep:
    """One dependency declaration: where it is, its registry and resolved name,
    and its source when the declaration gives one."""

    __slots__ = ("where", "registry", "name", "source")

    def __init__(self, where: str, registry: str, name: str, source: str = "") -> None:
        self.where, self.registry, self.name, self.source = where, registry, name, source


def _toml_loads(text: str, where: str) -> dict:
    try:
        import tomllib
    except ImportError as exc:  # Python < 3.11
        raise DepsError(
            "the dependency check needs Python 3.11 or later (tomllib); CI and "
            "scripts/check.sh run it on 3.12"
        ) from exc
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise DepsError(f"{where} is not valid TOML: {exc}") from exc


def _go_deps(text: str, where: str) -> list[_Dep]:
    """``require`` and both sides of ``replace``; the ``module`` line is the
    project's own name and is not a dependency."""
    deps: list[_Dep] = []
    block = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if block:
            if line == ")":
                block = None
                continue
            directive, rest = block, line
        else:
            # Go separates tokens with any whitespace, a tab included, and
            # "(" is a token of its own: "require(" opens a block.
            m = re.match(r"([A-Za-z]+)\s*(.*)$", line)
            directive, rest = (m.group(1), m.group(2).strip()) if m else (line, "")
            if rest == "(":
                block = directive
                continue
        loc = f"{where}:{lineno}"
        if directive == "require":
            deps.append(_Dep(loc, "go", rest.split()[0].strip('"`')))
        elif directive == "replace":
            left, _, right = rest.partition("=>")
            for side in (left, right):
                parts = side.split()
                if parts:
                    deps.append(_Dep(loc, "go", parts[0].strip('"`')))
    return deps


_CARGO_DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies",
                     "dev_dependencies", "build_dependencies")


def _cargo_table_deps(table: object, where: str, section: str) -> list[_Dep]:
    deps: list[_Dep] = []
    if not isinstance(table, dict):
        return deps
    for key, spec in table.items():
        name, source = key, ""
        if isinstance(spec, dict) and spec.get("workspace") is True:
            # Inherited from [workspace.dependencies], which is read from the
            # workspace's own Cargo.toml; the key here may be its alias.
            continue
        if isinstance(spec, dict):
            name = spec.get("package", key)
            source = str(spec.get("git", "") or spec.get("registry-index", ""))
        deps.append(_Dep(f"{where} [{section}] {key}", "crates", str(name), source))
    return deps


def _cargo_deps(text: str, where: str) -> list[_Dep]:
    """Every dependency table, its target-specific forms, workspace
    dependencies, ``[patch.<source>]`` and ``[replace]``; key, ``package``
    rename and ``git`` source. ``[package]`` metadata is not a dependency."""
    doc = _toml_loads(text, where)
    deps: list[_Dep] = []
    for section in _CARGO_DEP_TABLES:
        deps += _cargo_table_deps(doc.get(section), where, section)
        for target, tdoc in (doc.get("target") or {}).items():
            if isinstance(tdoc, dict):
                deps += _cargo_table_deps(tdoc.get(section), where, f"target.{target}.{section}")
    deps += _cargo_table_deps((doc.get("workspace") or {}).get("dependencies"), where,
                              "workspace.dependencies")
    for source, table in (doc.get("patch") or {}).items():
        patched = _cargo_table_deps(table, where, f"patch.{source}")
        for dep in patched:
            dep.source = dep.source or source
        deps += patched
    for pkgid, spec in (doc.get("replace") or {}).items():
        # A [replace] key is a package id spec: "name@version", the older
        # "name:version", or "[kind+]url#name@version" (or "url#version", the
        # name then being the URL's last path segment). Both the replaced
        # package, with its source, and the replacement are dependencies.
        url, sep, frag = pkgid.rpartition("#")
        if sep:
            name = re.split(r"[@:]", frag, maxsplit=1)[0]
            if not name or name[0].isdigit():
                from urllib.parse import urlsplit

                path = urlsplit(url.split("+", 1)[-1] if "+" in url.split("://", 1)[0] else url).path
                name = _strip_git(path.rstrip("/").rsplit("/", 1)[-1])
        else:
            url, name = "", re.split(r"[:@]", pkgid, maxsplit=1)[0]
        deps.append(_Dep(f"{where} [replace] {pkgid}", "crates", name, url))
        deps += _cargo_table_deps({name: spec}, where, "replace")
    return deps


def _pep508(req: object, where: str) -> _Dep:
    if not isinstance(req, str):
        raise DepsError(f"{where}: a requirement is not a string: {req!r}")
    m = _PEP508_RE.match(req)
    if not m:
        raise DepsError(f"{where}: cannot read the requirement {req!r}")
    return _Dep(f"{where} {m.group(1)}", "pypi", m.group(1), m.group(2) or "")


def _pyproject_deps(text: str, where: str) -> list[_Dep]:
    """``[build-system].requires``, ``[project].dependencies`` and
    ``optional-dependencies``, ``[dependency-groups]``, ``[tool.uv.sources]``
    and Poetry's dependency tables. ``[project].name`` and ``urls`` are
    metadata, not dependencies."""
    doc = _toml_loads(text, where)
    deps: list[_Dep] = []
    for req in (doc.get("build-system") or {}).get("requires") or []:
        deps.append(_pep508(req, f"{where} [build-system]"))
    project = doc.get("project") or {}
    for req in project.get("dependencies") or []:
        deps.append(_pep508(req, f"{where} [project]"))
    for extra, reqs in (project.get("optional-dependencies") or {}).items():
        for req in reqs or []:
            deps.append(_pep508(req, f"{where} [project.optional-dependencies.{extra}]"))
    for group, reqs in (doc.get("dependency-groups") or {}).items():
        for req in reqs or []:
            if isinstance(req, dict):  # {include-group = "..."} names a group, not a package
                continue
            deps.append(_pep508(req, f"{where} [dependency-groups.{group}]"))
    tool = doc.get("tool") or {}
    for name, spec in ((tool.get("uv") or {}).get("sources") or {}).items():
        deps += _sourced(name, spec, f"{where} [tool.uv.sources] {name}")
    poetry = tool.get("poetry") or {}
    tables = [("dependencies", poetry.get("dependencies")),
              ("dev-dependencies", poetry.get("dev-dependencies"))]
    tables += [(f"group.{g}.dependencies", (gdoc or {}).get("dependencies"))
               for g, gdoc in (poetry.get("group") or {}).items() if isinstance(gdoc, dict)]
    for section, table in tables:
        for name, spec in (table or {}).items():
            if name.lower() == "python":
                continue
            deps += _sourced(name, spec, f"{where} [tool.poetry.{section}] {name}")
    return deps


def _sourced(name: str, spec: object, where: str) -> list[_Dep]:
    """One PyPI name whose spec is a table or a list of tables (uv sources and
    Poetry constraints both allow a list), each with an optional git or url."""
    specs = spec if isinstance(spec, list) else [spec]
    return [_Dep(where, "pypi", name,
                 str(s.get("git", "") or s.get("url", "")) if isinstance(s, dict) else "")
            for s in specs]


_NPM_DEP_SECTIONS = ("dependencies", "devDependencies", "peerDependencies",
                     "optionalDependencies", "resolutions")
_NPM_KEY_RE = re.compile(r"^(@[^/@]+/[^@/]+|[^@/]+)")


def _selector_target(key: str, chains: bool = False) -> str:
    """The package a selector key names, without its ``@version``: the last
    package of a Yarn ``a/**/@scope/b`` path, or with *chains* of a pnpm
    ``a>b`` chain. An npm override key may hold a range such as ``@>=1``, so
    only pnpm keys split on ``>``."""
    last = key.split(">")[-1].strip() if chains else key.strip()
    segments = [seg for seg in last.split("/") if seg and seg != "**"]
    if len(segments) >= 2 and segments[-2].startswith("@"):
        last = f"{segments[-2]}/{segments[-1]}"
    elif segments:
        last = segments[-1]
    m = _NPM_KEY_RE.match(last)
    return m.group(1) if m else last


def _npm_dep(key: str, spec: object, where: str, chains: bool = False) -> _Dep:
    """One package.json entry. An ``npm:`` spec is an alias: the package is
    the alias target, whatever the key says. Any other spec is the source."""
    name = _selector_target(key, chains)
    source = spec if isinstance(spec, str) else ""
    if source.startswith("npm:"):
        target = source[4:]
        tm = _NPM_KEY_RE.match(target)
        name, source = (tm.group(1) if tm else target), ""
    return _Dep(f"{where} {key}", "npm", name, source)


def _npm_overrides(table: object, where: str, chains: bool = False) -> list[_Dep]:
    deps: list[_Dep] = []
    if not isinstance(table, dict):
        return deps
    for key, spec in table.items():
        if key == ".":
            continue
        if isinstance(spec, dict):
            deps.append(_npm_dep(key, spec.get(".", ""), where, chains))
            deps += _npm_overrides(spec, where, chains)
        else:
            deps.append(_npm_dep(key, spec, where, chains))
    return deps


def _npm_deps(text: str, where: str) -> list[_Dep]:
    """Every dependency section, ``bundleDependencies``, ``overrides`` (nested)
    and ``pnpm.overrides``. ``name`` and ``repository`` are metadata."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise DepsError(f"{where} is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise DepsError(f"{where} is not a JSON object")
    deps: list[_Dep] = []
    for section in _NPM_DEP_SECTIONS:
        for key, spec in (doc.get(section) or {}).items():
            deps.append(_npm_dep(key, spec, f"{where} [{section}]"))
    for section in ("bundleDependencies", "bundledDependencies"):
        names = doc.get(section)
        if isinstance(names, list):
            deps += [_npm_dep(n, "", f"{where} [{section}]") for n in names if isinstance(n, str)]
    deps += _npm_overrides(doc.get("overrides"), f"{where} [overrides]")
    deps += _npm_overrides((doc.get("pnpm") or {}).get("overrides"), f"{where} [pnpm.overrides]",
                           chains=True)
    return deps


_PARSERS = {"go.mod": _go_deps, "Cargo.toml": _cargo_deps,
            "pyproject.toml": _pyproject_deps, "package.json": _npm_deps}


# A second, syntax-independent pass over the same manifests. The parsers above
# know each format's dependency forms; a form they miss must not let an
# organisation dependency through. So every string in a manifest outside its
# project metadata (keys and values, at any depth; every go.mod line but
# `module`) is searched for the organisation's name, and each occurrence must be
# a reference this check can judge: a GitHub repository path or shorthand, or
# an @action-state-group/ npm name. Any other occurrence fails.
_METADATA_KEYS = {
    # Top-level keys that describe the project itself, never a dependency.
    "Cargo.toml": {"package", "lib", "bin", "example", "test", "bench", "badges",
                   "profile", "lints", "features", "cargo-features"},
    "pyproject.toml": set(),
    "package.json": {"name", "version", "description", "keywords", "homepage", "bugs",
                     "license", "author", "contributors", "maintainers", "funding",
                     "repository", "private", "publishConfig", "files", "main",
                     "module", "browser", "types", "typings", "exports", "type",
                     "engines", "os", "cpu", "directories", "man"},
}
_PROJECT_METADATA = {"name", "version", "description", "readme", "license",
                     "license-files", "authors", "maintainers", "keywords",
                     "classifiers", "urls", "requires-python", "dynamic",
                     "scripts", "gui-scripts", "entry-points"}
_POETRY_METADATA = {"name", "version", "description", "readme", "license", "authors",
                    "maintainers", "homepage", "repository", "documentation",
                    "keywords", "classifiers", "urls", "packages", "include",
                    "exclude", "scripts", "plugins"}
_REF_RE = re.compile(
    r"github\.com(?::\d+)?[/:]" + ORG + r"/([A-Za-z0-9._-]+)"      # URL or scp form
    r"|(?:^|[\s\"'=$:])(?:github:)?" + ORG + r"/([A-Za-z0-9._-]+)"  # npm shorthand
    r"|@" + ORG + r"/([A-Za-z0-9._-]+)",                             # npm scope
    re.IGNORECASE,
)


def _is_npm_alias(spec: object) -> bool:
    """Whether *spec* is an npm alias the parser resolves by its target: a
    string ``npm:...``, or an override object whose ``"."`` entry is one."""
    if isinstance(spec, dict):
        spec = spec.get(".")
    return isinstance(spec, str) and spec.startswith("npm:")


def _strings(value: object, aliases: bool = False) -> list[str]:
    """Every key and string value in a parsed manifest value, at any depth.
    With *aliases* (package.json dependency and override tables only), the
    key of an npm alias (``"key": "npm:target"``) is left out: it is only a
    local name, and the parser judges the alias by its target."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [x for k, v in value.items()
                for x in ([] if aliases and _is_npm_alias(v) else [str(k)])
                + _strings(v, aliases)]
    if isinstance(value, list):
        return [x for v in value for x in _strings(v, aliases)]
    return []


def _manifest_strings(kind: str, text: str, where: str) -> list[str]:
    """The strings of a manifest outside its project metadata."""
    if kind == "go.mod":
        return [line for line in text.splitlines()
                if not re.match(r"\s*module[\s(]", line.split("//", 1)[0])]
    if kind == "package.json":
        doc = {k: v for k, v in json.loads(text).items() if k not in _METADATA_KEYS[kind]}
        tables = [doc.pop(k) for k in (*_NPM_DEP_SECTIONS, "overrides") if k in doc]
        pnpm = doc.pop("pnpm", None)
        if isinstance(pnpm, dict):
            pnpm = dict(pnpm)
            tables.append(pnpm.pop("overrides", None))
            doc["pnpm"] = pnpm
        return _strings(tables, aliases=True) + _strings(doc)
    doc = _toml_loads(text, where)
    if kind == "Cargo.toml":
        doc = dict(doc)
        workspace = dict(doc.pop("workspace", None) or {})
        workspace.pop("package", None)
        workspace.pop("metadata", None)
        workspace.pop("lints", None)
        keep = {k: v for k, v in doc.items() if k not in _METADATA_KEYS[kind]}
        return _strings(keep) + _strings(workspace)
    # pyproject.toml
    doc = dict(doc)
    project = {k: v for k, v in (doc.pop("project", None) or {}).items()
               if k not in _PROJECT_METADATA}
    tool = dict(doc.pop("tool", None) or {})
    poetry = {k: v for k, v in (tool.pop("poetry", None) or {}).items()
              if k not in _POETRY_METADATA}
    return _strings(doc) + _strings(project) + _strings(tool) + _strings(poetry)


def _org_references(kind: str, text: str, where: str) -> list[_Dep]:
    """Each occurrence of the organisation's name outside project metadata, as
    a dependency the check can judge; an occurrence in no known form becomes an
    ``unrecognised`` entry, which fails."""
    refs: list[_Dep] = []
    for string in _manifest_strings(kind, text, where):
        found = 0
        for m in _REF_RE.finditer(string):
            found += 1
            repo = m.group(1) or m.group(2)
            if repo:
                refs.append(_Dep(where, "go", _GO_ORG_PREFIX + _strip_git(repo)))
            else:
                refs.append(_Dep(where, "npm", f"@{ORG}/{m.group(3)}"))
        if string.lower().count(ORG.lower()) > found:
            refs.append(_Dep(where, "unrecognised", string))
    return refs


def collect_dependencies(root: Path) -> list[_Dep]:
    """Every dependency declared by a tracked manifest under *root*, read with
    the same no-links rule as the content scan."""
    root = Path(root)
    tracked = _git_tracked_files(root)
    candidates = tracked if tracked is not None else sorted(root.rglob("*"))
    deps: list[_Dep] = []
    for path in candidates:
        path = Path(path)
        if path.name not in _PARSERS or ".git" in path.relative_to(root).parts:
            continue
        rel = str(path.relative_to(root))
        text = _read_regular_file(root, path)
        if text is None:
            # The content scan skips such a file; here a skipped manifest would
            # hide its dependencies, so it stops the check instead.
            raise DepsError(f"{rel}: cannot read this manifest (a symbolic link, "
                            f"not a regular file, or unreadable)")
        deps += _PARSERS[path.name](text, rel)
        deps += _org_references(path.name, text, rel)
    return deps


def _org_repos(dep: _Dep, maps: list[dict]) -> set[str]:
    """The organisation's repositories *dep* belongs to; empty for a
    third-party package. ``"?"`` marks an organisation package whose repository
    no map names."""
    if dep.registry == "unrecognised":
        return {"!"}
    repos: set[str] = set()
    from_source = _source_repo(dep.source)
    if from_source:
        repos.add(from_source)
    if dep.registry == "go":
        if dep.name.lower().startswith(_GO_ORG_PREFIX.lower()):
            repos.add(dep.name[len(_GO_ORG_PREFIX):].split("/", 1)[0].lower())
        return repos
    name = _normalize(dep.registry, dep.name)
    mapped = {m["packages"][dep.registry][name] for m in maps
              if name in m["packages"][dep.registry]}
    repos |= mapped
    # An organisation-scoped npm name must be mapped, whatever its source says.
    if not mapped and dep.registry == "npm" and name.startswith(f"@{ORG}/"):
        repos.add("?")
    return repos


def check_dependencies(root: Path, base: dict, head: dict, permit: str) -> list[str]:
    """Problems with *root*'s dependencies; empty when every action-state-group
    dependency is allowed.

    *base* and *head* are loaded allowlists. Ownership uses both maps.
    Permission uses the list *permit* names: ``"base"``, ``"head"``, or
    ``"both"``, which allows only a repository both lists allow (a pull
    request: the trusted list must allow it, and so must the list it merges).
    A name the manifests use that *base* maps must keep that mapping in *head*.
    """
    if permit == "both":
        allowed = base["allowed"] & head["allowed"]
    else:
        allowed = (base if permit == "base" else head)["allowed"]
    problems: list[str] = []
    guarded: set[tuple[str, str]] = set()
    for dep in collect_dependencies(root):
        for repo in sorted(_org_repos(dep, [base, head])):
            if repo == "!":
                problems.append(
                    f"{dep.where}: {dep.name!r} names {ORG} in a form this check "
                    f"cannot judge; write it as a github.com/{ORG}/<repository> URL "
                    f"or an @{ORG}/ package name"
                )
            elif repo == "?":
                problems.append(
                    f"{dep.where}: {dep.name} is an {ORG} package that "
                    f"{DEPS_FILE} does not map to a repository"
                )
            elif repo not in allowed:
                problems.append(
                    f"{dep.where}: {dep.name} belongs to {ORG}/{repo}, which "
                    f"{DEPS_FILE} does not allow (allowed_repositories, "
                    f"{'base and head lists' if permit == 'both' else permit + ' list'})"
                )
        if dep.registry not in REGISTRIES:
            continue
        name = _normalize(dep.registry, dep.name)
        was = base["packages"][dep.registry].get(name)
        if was is not None and (dep.registry, name) not in guarded:
            guarded.add((dep.registry, name))
            now = head["packages"][dep.registry].get(name)
            if now != was:
                change = "removes" if now is None else f"re-points to {now}"
                problems.append(
                    f"{dep.where}: the allowlist change {change} the mapping of "
                    f"{dep.name} ({dep.registry} -> {was}), which the manifests still use"
                )
    return problems


def _printable(text: str) -> str:
    """*text* with control characters escaped. Paths and keys come from the
    pull request; a newline in one could otherwise start a line that the
    Actions runner reads as a workflow command."""
    return re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group()):02x}", text)


def _deps_main(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="neutrality_scan.py --deps")
    parser.add_argument("--deps", required=True, metavar="ROOT", type=Path)
    parser.add_argument("--base", required=True, type=Path,
                        help="the trusted base allowlist")
    parser.add_argument("--head", required=True, type=Path,
                        help="the allowlist of the tree being checked")
    parser.add_argument("--permit", required=True, choices=("base", "head", "both"),
                        help="whose allowed_repositories decides permission")
    args = parser.parse_args(argv)
    try:
        base = load_allowlist(args.base)
        head = load_allowlist(args.head)
        problems = check_dependencies(args.deps, base, head, args.permit)
    except DepsError as exc:
        print(f"dependency check: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    if problems:
        print(f"DEPENDENCY CHECK FAILED ({len(problems)}):")
        for p in problems:
            print(f"  {_printable(p)}")
        print(f"\nAdding a dependency on another {ORG} repository takes a separate "
              f"pull request that adds it to {DEPS_FILE} first.")
        return 1
    lists = "base and head lists" if args.permit == "both" else f"{args.permit} list"
    print(f"OK: every {ORG} dependency is allowed by {DEPS_FILE} ({lists}).")
    return 0


def _deps_self_tests(errors: list[str]) -> None:
    """The dependency check on synthetic manifests and allowlists."""
    try:
        import tomllib  # noqa: F401
    except ImportError:
        errors.append("dependency self-test: needs Python 3.11 or later (tomllib)")
        return

    allow = {
        "allowed_repositories": ["agent-action-capsule", "checkpointed-local-log"],
        "packages": {
            "npm": {"@action-state-group/agent-action-capsule": "agent-action-capsule",
                    "@action-state-group/cll": "checkpointed-local-log",
                    "@action-state-group/capsule-viewer": "capsule-viewer",
                    "@action-state-group/capsule-emit": "capsule-emit"},
            "pypi": {"checkpointed-local-log": "checkpointed-local-log",
                     "capsule-emit": "capsule-emit", "capsule-engine": "capsule-engine"},
            "crates": {"checkpointed-local-log": "checkpointed-local-log",
                       "capsule-emit": "capsule-emit"},
        },
    }
    # Manifests using only allowed organisation packages, third-party packages,
    # and metadata that names the organisation (which is not a dependency).
    clean = {
        "go.mod": ("module github.com/action-state-group/not-a-dependency\n\ngo 1.21\n\n"
                   "require (\n\tgithub.com/action-state-group/checkpointed-local-log/go v0.4.0\n"
                   "\tgithub.com/stretchr/testify v1.9.0 // indirect\n)\n"),
        "Cargo.toml": ('[package]\nname = "demo"\nrepository = "https://github.com/action-state-group/x"\n\n'
                       '[dependencies]\nserde = "1"\ncll = "0.1"\n'
                       'clog = { package = "checkpointed-local-log", version = "0.6" }\n'),
        "pyproject.toml": ('[project]\nname = "demo"\ndependencies = ["pycose>=1.1", '
                           '"checkpointed_local_log>=0.9"]\n'
                           '[project.urls]\nSource = "https://github.com/action-state-group/x"\n'),
        "package.json": json.dumps({
            "name": "@action-state-group/not-a-dependency",
            "repository": "github:action-state-group/x",
            "dependencies": {"cborg": "6.1.2", "cll": "1.0.0",
                             "@action-state-group/cll": "file:vendor/cll.tgz"},
            "overrides": {"@action-state-group/cll": "$@action-state-group/cll"},
        }),
    }

    same = object()

    def run(manifests: dict, base: object = allow, head: object = same,
            permit: str = "head", raw: dict | None = None) -> tuple[int, str]:
        """Exit status and output of the CLI on a tree of *manifests*."""
        with tempfile.TemporaryDirectory() as td:
            troot = Path(td) / "tree"
            troot.mkdir()
            for name, text in manifests.items():
                (troot / name).parent.mkdir(parents=True, exist_ok=True)
                (troot / name).write_text(text, encoding="utf-8")
            files = {}
            for label, value in (("base", base), ("head", allow if head is same else head)):
                path = Path(td) / f"{label}.json"
                if value is not None:
                    text = value if isinstance(value, str) else json.dumps(value)
                    path.write_text(text, encoding="utf-8")
                files[label] = path
            env = {"PATH": os.environ.get("PATH", os.defpath)}
            r = subprocess.run(
                [sys.executable, "-I", str(Path(__file__).resolve()), "--deps", str(troot),
                 "--base", str(files["base"]), "--head", str(files["head"]),
                 "--permit", permit],
                env=env, capture_output=True, text=True, check=False,
            )
            return r.returncode, r.stdout + r.stderr

    def expect(label: str, result: tuple[int, str], code: int, needle: str = "") -> None:
        status, out = result
        if status != code or needle not in out:
            errors.append(f"dependency test {label}: expected exit {code}"
                          f"{' with ' + repr(needle) if needle else ''}, got {status}: {out!r}")

    def edit(allowed: list | None = None, drop: tuple = (), point: tuple = ()) -> dict:
        """A copy of *allow* with *allowed* as its list, the (registry, name)
        pairs in *drop* unmapped and the (registry, name, repo) in *point* set."""
        new = json.loads(json.dumps(allow))
        if allowed is not None:
            new["allowed_repositories"] = allowed
        for registry, name in drop:
            del new["packages"][registry][name]
        for registry, name, repo in point:
            new["packages"][registry][name] = repo
        return new

    expect("clean manifests", run(clean), 0, "OK")

    # This repository's own manifests pass with its own allowlist.
    repo_root = Path(__file__).resolve().parent.parent
    own = repo_root / DEPS_FILE
    try:
        own_list = load_allowlist(own)
        own_problems = check_dependencies(repo_root, own_list, own_list, "head")
    except DepsError as exc:
        own_problems = [str(exc)]
    if own_problems:
        errors.append(f"dependency test this repository: {own_problems!r}")

    # An unlisted organisation dependency fails in each manifest kind.
    unlisted = {
        "go.mod": "module demo\n\nrequire github.com/action-state-group/capsule-cli v0.1.0\n",
        "Cargo.toml": '[dependencies]\ncapsule-emit = "0.1"\n',
        "pyproject.toml": '[project]\nname = "demo"\ndependencies = ["capsule-engine>=0.1"]\n',
        "package.json": json.dumps({"dependencies": {"@action-state-group/capsule-viewer": "1"}}),
    }
    unlisted_repo = {"go.mod": "capsule-cli", "Cargo.toml": "capsule-emit",
                     "pyproject.toml": "capsule-engine", "package.json": "capsule-viewer"}
    for name, text in unlisted.items():
        expect(f"unlisted in {name}", run({name: text}), 1,
               f"belongs to {ORG}/{unlisted_repo[name]}, which")
    # A replace directive and a target-specific table are dependencies too.
    expect("go replace", run({"go.mod": "module demo\n\nreplace example.com/x => "
                                        "github.com/action-state-group/capsule-cli v0.1.0\n"}),
           1, "capsule-cli")
    expect("cargo target table", run({"Cargo.toml": "[target.'cfg(unix)'.dev-dependencies]\n"
                                                    'capsule-emit = "0.1"\n'}), 1, "capsule-emit")
    # A renamed alias is judged by the package it resolves to.
    emit_allowed = edit(allowed=["agent-action-capsule", "checkpointed-local-log", "capsule-emit"])
    rename = {"Cargo.toml": '[dependencies]\nx = { package = "capsule-emit", version = "0.1" }\n'}
    alias = {"package.json": json.dumps(
        {"dependencies": {"x": "npm:@action-state-group/capsule-emit@1"}})}
    for label, tree in (("cargo rename", rename), ("npm alias", alias)):
        expect(label, run(tree), 1, f"belongs to {ORG}/capsule-emit, which")
        expect(f"{label} when allowed", run(tree, base=emit_allowed, head=emit_allowed), 0, "OK")
    expect("npm override alias", run({"package.json": json.dumps(
        {"overrides": {"cborg": {"x": "npm:@action-state-group/capsule-emit@1"}}})}),
        1, "capsule-emit")
    # A source URL names the repository whatever the package is called.
    expect("pep508 url", run({"pyproject.toml": '[project]\nname = "d"\ndependencies = '
                              '["thing @ git+https://github.com/action-state-group/capsule-cli@abc"]\n'}),
           1, "capsule-cli")
    expect("npm github shorthand", run({"package.json": json.dumps(
        {"devDependencies": {"thing": "github:action-state-group/capsule-cli#abc"}})}),
        1, "capsule-cli")
    expect("cargo git", run({"Cargo.toml": '[dependencies]\nthing = { git = '
                                           '"https://github.com/action-state-group/capsule-cli" }\n'}),
           1, "capsule-cli")
    # A known organisation bare name that is not allowed fails; third-party
    # bare names, including one the organisation uses elsewhere, pass.
    expect("known bare name", run({"pyproject.toml": '[project]\nname = "d"\n'
                                   'dependencies = ["Capsule_Emit>=0.1"]\n'}), 1, "capsule-emit")
    expect("third-party bare names", run({
        "pyproject.toml": '[project]\nname = "d"\ndependencies = ["pycose>=1.1"]\n',
        "Cargo.toml": '[dependencies]\nserde = "1"\ncll = "0.1"\n'}), 0, "OK")
    # Less common declaration forms: Cargo [replace], uv sources, an override
    # key with a version selector and a nested "." entry, a quoted Go path; a
    # dependency group's include-group entry is not a package.
    expect("cargo replace", run({"Cargo.toml": '[replace]\n"capsule-emit:0.1.0" = '
                                               '{ git = "https://example.com/x" }\n'}),
           1, "capsule-emit")
    expect("uv source", run({"pyproject.toml": '[project]\nname = "d"\ndependencies = ["thing"]\n'
                                               '[tool.uv.sources]\nthing = { git = '
                                               '"https://github.com/action-state-group/capsule-cli" }\n'}),
           1, "capsule-cli")
    expect("override selector", run({"package.json": json.dumps(
        {"overrides": {"@action-state-group/capsule-emit@1.0.0": "2"}})}), 1, "capsule-emit")
    expect("override nested dot", run({"package.json": json.dumps(
        {"overrides": {"cborg": {".": "6", "@action-state-group/capsule-emit": "2"}}})}),
        1, "capsule-emit")
    expect("go quoted path", run({"go.mod": 'module demo\n\nrequire (\n\t"github.com/action-state-group/'
                                            'capsule-cli" v0.1.0\n)\n'}), 1, "capsule-cli")
    expect("include-group", run({"pyproject.toml": '[dependency-groups]\ntest = ["pycose"]\n'
                                                   'all = [{include-group = "test"}, "serde-json"]\n'}),
           0, "OK")
    # Round-one review cases: a tab after a Go directive; a GitHub URL with a
    # port and an scp-like one count, a mirror that only contains the text
    # does not; a scoped name needs a mapping even with an allowed source; an
    # inherited workspace dependency is judged at the workspace; a
    # URL-qualified [replace] id; a Poetry list of constraint tables; a Yarn
    # resolution path; a control character in a key is escaped in the output.
    expect("go tab", run({"go.mod": "module demo\n\nrequire\tgithub.com/action-state-group/"
                                    "capsule-cli v0.1.0\n"}), 1, "capsule-cli")
    expect("url with port", run({"pyproject.toml": '[project]\nname = "d"\ndependencies = '
                                 '["t @ git+https://github.com:443/action-state-group/capsule-cli"]\n'}),
           1, f"belongs to {ORG}/capsule-cli")
    expect("scp url", run({"Cargo.toml": '[dependencies]\nt = { git = '
                                         '"git@github.com:action-state-group/capsule-cli.git" }\n'}),
           1, f"belongs to {ORG}/capsule-cli")
    # A mirror whose path merely contains a GitHub path of the organisation is
    # not owned by it (the parser judges the URL by its host), but the
    # syntax-independent pass still sees the reference and fails closed.
    if _source_repo("https://example.com/github.com/action-state-group/x.tgz") is not None:
        errors.append("dependency test mirror url: a mirror path was read as the organisation's")
    expect("mirror url", run({"pyproject.toml": '[project]\nname = "d"\ndependencies = '
                              '["pycose @ https://example.com/github.com/action-state-group/x.tgz"]\n'}),
           1, "x.tgz")
    expect("scoped name with allowed source", run({"package.json": json.dumps(
        {"dependencies": {"@action-state-group/new-thing":
                          "github:action-state-group/checkpointed-local-log"}})}),
        1, "does not map")
    expect("workspace inheritance", run({
        "Cargo.toml": '[workspace]\nmembers = ["m"]\n[workspace.dependencies]\n'
                      'capsule-emit = { package = "serde", version = "1" }\n',
        "m/Cargo.toml": '[package]\nname = "m"\n[dependencies]\ncapsule-emit = { workspace = true }\n',
    }), 0, "OK")
    expect("replace url pkgid", run({"Cargo.toml": '[replace]\n"https://github.com/rust-lang/'
                                                   'crates.io-index#capsule-emit@0.1.0" = '
                                                   '{ path = "x" }\n'}), 1, "capsule-emit")
    expect("replace git pkgid", run({"Cargo.toml": '[replace]\n"https://github.com/action-state-group/'
                                                   'capsule-cli#0.1.0" = { path = "x" }\n'}),
           1, f"belongs to {ORG}/capsule-cli")
    expect("poetry constraint list", run({"pyproject.toml": '[tool.poetry.dependencies]\nthing = ['
                                          '{ git = "https://github.com/action-state-group/capsule-cli", '
                                          'python = "<3.11" }, { version = "1" }]\n'}),
           1, "capsule-cli")
    expect("yarn resolution path", run({"package.json": json.dumps(
        {"resolutions": {"parent/**/@action-state-group/capsule-viewer": "1"}})}),
        1, f"belongs to {ORG}/capsule-viewer")
    status, out = run({"package.json": json.dumps(
        {"dependencies": {"@action-state-group/x\n::warning::injected": "1"}})})
    if status != 1 or "\n::warning::" in out or "\\x0a::warning::" not in out:
        errors.append(f"dependency test control characters: expected an escaped key, got {out!r}")
    # Round-two review cases: npm's git+ssh form with a colon; "require(" and
    # "replace(" with no space; a branch-qualified [replace] id on another
    # host; an npm override key with a range.
    expect("npm git+ssh colon", run({"package.json": json.dumps(
        {"dependencies": {"t": "git+ssh://git@github.com:action-state-group/capsule-cli.git"}})}),
        1, f"belongs to {ORG}/capsule-cli")
    for directive in ("require", "replace example.com/x =>"):
        block = ("require(\n\tgithub.com/action-state-group/capsule-cli v0.1.0\n)\n"
                 if directive == "require" else
                 "replace(\n\texample.com/x => github.com/action-state-group/capsule-cli v0.1.0\n)\n")
        if _go_deps(block, "go.mod") == []:
            errors.append(f"dependency test go {directive.split()[0]}(: the block was not parsed")
        expect(f"go {directive.split()[0]}(", run({"go.mod": "module demo\n\n" + block}),
               1, f"belongs to {ORG}/capsule-cli")
    expect("replace query pkgid", run({"Cargo.toml": '[replace]\n"git+https://example.com/x/capsule-emit'
                                                     '?branch=dev#0.1.0" = { path = "x" }\n'}),
           1, f"belongs to {ORG}/capsule-emit")
    for key, chains, want in (("@action-state-group/capsule-viewer@>=1", False,
                               "@action-state-group/capsule-viewer"),
                              ("a>@action-state-group/x@1", True, "@action-state-group/x")):
        if _selector_target(key, chains) != want:
            errors.append(f"dependency test selector {key!r}: got {_selector_target(key, chains)!r}")
    expect("override range key", run({"package.json": json.dumps(
        {"overrides": {"@action-state-group/capsule-viewer@>=1": "2"}})}),
        1, f"belongs to {ORG}/capsule-viewer")
    # The syntax-independent pass: a reference outside every parsed form still
    # counts, and one in no known form fails; project metadata stays exempt
    # (the "clean manifests" case above names the organisation there).
    expect("reference in scripts", run({"package.json": json.dumps(
        {"scripts": {"x": "npx github:action-state-group/capsule-cli"}})}),
        1, f"belongs to {ORG}/capsule-cli")
    expect("reference in a tool table", run({"pyproject.toml": '[[tool.uv.index]]\nurl = '
                                             '"https://github.com/action-state-group/capsule-cli"\n'}),
           1, f"belongs to {ORG}/capsule-cli")
    expect("alias key is a local name", run({"package.json": json.dumps(
        {"dependencies": {"@action-state-group/capsule-viewer": "npm:cborg@6.1.2"}})}), 0, "OK")
    expect("override object alias key", run({"package.json": json.dumps(
        {"overrides": {"@action-state-group/capsule-viewer": {".": "npm:cborg@6.1.2"}}})}),
        0, "OK")
    # Only in dependency and override tables: elsewhere such a key is scanned.
    expect("npm: value outside dependency tables", run({"package.json": json.dumps(
        {"scripts": {"action-state-group:lint": "npm:lint"}})}), 1, "cannot judge")
    expect("npm: value in a tool table", run({"pyproject.toml": '[tool.x]\n'
                                              '"action-state-group:y" = "npm:z"\n'}),
           1, "cannot judge")
    expect("unrecognised reference", run({"Cargo.toml": '[dependencies]\nt = { version = "1", '
                                          'registry = "action-state-group" }\n'}),
           1, "cannot judge")
    # A scoped name no map lists has no known repository, and fails.
    expect("unmapped scope", run({"package.json": json.dumps(
        {"dependencies": {"@action-state-group/new-thing": "1"}})}), 1, "does not map")
    # Missing, invalid and misshapen allowlists stop the check (exit 2).
    expect("missing base", run(clean, base=None), 2, "cannot read")
    expect("missing head", run(clean, head=None), 2, "cannot read")
    expect("empty head", run(clean, head=""), 2, "not valid JSON")
    expect("invalid JSON", run(clean, base="{not json"), 2, "not valid JSON")
    expect("wrong schema", run(clean, head={"allowed_repositories": "x", "packages": {}}),
           2, "allowed_repositories")
    expect("missing registry", run(clean, head={"allowed_repositories": [],
                                                "packages": {"npm": {}, "pypi": {}}}),
           2, "packages")
    # One allowlist change that drops both a used name's mapping and its
    # permission, manifests unchanged: the base map still marks it as ours,
    # and the guard refuses the dropped mapping.
    both = edit(allowed=["agent-action-capsule"],
                drop=(("crates", "checkpointed-local-log"), ("pypi", "checkpointed-local-log")))
    # Only the bare-name manifests, so no URL or scope marks the package as
    # ours and the base map alone must.
    bare = {k: clean[k] for k in ("Cargo.toml", "pyproject.toml")}
    status, out = run(bare, head=both)
    expect("drop mapping and permission", (status, out), 1, "does not allow")
    expect("drop mapping and permission (guard)", (status, out), 1, "removes the mapping")
    # Dropping only the mapping, or re-pointing it, fails even when the
    # permission stays.
    expect("drop mapping only", run(clean, head=edit(drop=(("crates", "checkpointed-local-log"),))),
           1, "removes the mapping")
    expect("re-point mapping", run(clean, head=edit(
        point=(("crates", "checkpointed-local-log", "capsule-emit"),))),
           1, "re-points")
    # Dropping only the permission of a repository still in use fails on the
    # final head and on the pull request (both lists), though not on the base
    # list alone.
    narrowed = edit(allowed=["agent-action-capsule"])
    expect("drop permission only (head)", run(clean, head=narrowed), 1, "does not allow")
    expect("drop permission only (both)", run(clean, head=narrowed, permit="both"),
           1, "does not allow")
    expect("drop permission only (base)", run(clean, head=narrowed, permit="base"), 0, "OK")
    # On a pull request the base list must allow it: adding a dependency and
    # its permission in the same change fails. Two pull requests, the
    # allowlist first, pass.
    added = {"Cargo.toml": '[dependencies]\ncapsule-emit = "0.1"\n'}
    expect("PR adds dependency and permission", run(added, head=emit_allowed, permit="both"),
           1, "base and head lists")
    expect("allowlist PR first", run(clean, head=emit_allowed, permit="both"), 0, "OK")
    expect("dependency PR second", run(added, base=emit_allowed, head=emit_allowed,
                                       permit="both"), 0, "OK")
    # A manifest or allowlist that is a symbolic link stops the check.
    if hasattr(os, "symlink"):
        with tempfile.TemporaryDirectory() as td:
            troot = Path(td) / "tree"
            troot.mkdir()
            (Path(td) / "real.toml").write_text(added["Cargo.toml"], encoding="utf-8")
            os.symlink(Path(td) / "real.toml", troot / "Cargo.toml")
            listfile = Path(td) / "allow.json"
            listfile.write_text(json.dumps(allow), encoding="utf-8")
            linked = Path(td) / "linked.json"
            os.symlink(listfile, linked)
            for label, argv in (
                ("linked manifest", ["--base", str(listfile), "--head", str(listfile)]),
                ("linked allowlist", ["--base", str(listfile), "--head", str(linked)]),
            ):
                r = subprocess.run(
                    [sys.executable, "-I", str(Path(__file__).resolve()), "--deps", str(troot),
                     *argv, "--permit", "head"],
                    env={"PATH": os.environ.get("PATH", os.defpath)},
                    capture_output=True, text=True, check=False)
                expect(label, (r.returncode, r.stdout + r.stderr), 2, "symbolic link")


#: The dependency check's step, line for line (significant lines, stripped):
#: the base scanner, the base allowlist as --base, the pull request head as the
#: root on a pull request, and both lists deciding there.
_DEPS_STEP = (
    "- name: Dependency allowlist check (no secret)",
    "if: github.event_name != 'pull_request' || steps.base.outputs.run == 'true'",
    "env:",
    "DEPS_ROOT: ${{ github.event_name == 'pull_request' && 'pr' || 'base' }}",
    _DEPS_PERMIT_LINE,
)


#: The step before it that decides whether a pull request's base carries the
#: check (only the pull request adding it does not), line for line.
_DEPS_PROBE = (
    "- name: Does the base carry the dependency check?",
    "id: base",
    "if: github.event_name == 'pull_request'",
    "run: |",
    "if [ -f base/.github/neutrality-dependencies.json ] || grep -rqF "
    "neutrality-dependencies.json base/.github; then",
    'echo "run=true" >> "$GITHUB_OUTPUT"',
    "else",
    'echo "::notice::The base commit predates the dependency allowlist, so there is '
    'no trusted list to check against."',
    'echo "run=false" >> "$GITHUB_OUTPUT"',
    "fi",
)


def _check_workflow_deps_step(workflow: Path) -> list[str]:
    """Problems with the dependency check's step in *workflow*; empty when it
    is correct: exactly one ``run:`` line matching _DEPS_RUN_RE, and the step
    that holds it is _DEPS_STEP line for line, so the step runs, reads the pull
    request head, and judges it with the base list as well as its own."""
    try:
        lines = workflow.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [f"workflow deps check: cannot read {workflow}: {exc}"]
    runs = [j for j, line in enumerate(lines) if _significant(line) and _DEPS_RUN_RE.match(line)]
    if len(runs) != 1:
        return [f"workflow deps check: expected one --deps run line, found {len(runs)}"]
    run_idx = runs[0]
    start = next((j for j in range(run_idx - 1, -1, -1)
                  if lines[j].lstrip().startswith("- ")), None)
    end = next((j for j in range(run_idx + 1, len(lines)) if _significant(lines[j])
                and (_indent(lines[j]) < _indent(lines[run_idx])
                     or lines[j].lstrip().startswith("- "))), len(lines))
    if start is None:
        return ["workflow deps check: the --deps run line is not in a step"]
    step = tuple(lines[j].strip() for j in range(start, run_idx) if _significant(lines[j]))
    extra = [lines[j].strip() for j in range(run_idx + 1, end) if _significant(lines[j])]
    if step != _DEPS_STEP or extra:
        return [f"workflow deps check: the --deps step must be exactly {_DEPS_STEP!r} "
                f"before its run: line and nothing after it, found {step!r} and {extra!r}"]
    # The probe step must be the one just before it, exactly.
    before = [line.strip() for line in lines[:start] if _significant(line)]
    if tuple(before[-len(_DEPS_PROBE):]) != _DEPS_PROBE \
            or sum(1 for line in lines if line.strip() == "id: base") != 1:
        return [f"workflow deps check: the step before it must be exactly {_DEPS_PROBE!r}"]
    return []


def _run_self_tests() -> None:
    """Anton two-occurrence test: span-based allow-phrase exemption.

    One occurrence of the term inside the allow-phrase span → exempt.
    One occurrence outside → flagged.  Both on the same line.
    """
    errors: list[str] = []
    pattern = re.compile(r"reserved", re.IGNORECASE)
    allow: tuple[str, ...] = ("use of reserved keyword",)

    # Occurrence entirely outside any allow-phrase → must be flagged.
    line1 = "reserved word found here"
    hits1 = _line_offenders(line1, pattern, allow)
    if hits1 != ["reserved"]:
        errors.append(
            f"two-occurrence test 1 failed: expected ['reserved'], got {hits1!r}"
        )

    # Occurrence inside the allow-phrase → must be exempt.
    line2 = "see use of reserved keyword in docs"
    hits2 = _line_offenders(line2, pattern, allow)
    if hits2 != []:
        errors.append(
            f"two-occurrence test 2 failed: expected [], got {hits2!r}"
        )

    # Two occurrences on the same line: one inside the phrase (exempt), one outside (flagged).
    line3 = "reserved is bad but use of reserved keyword is documented"
    hits3 = _line_offenders(line3, pattern, allow)
    if len(hits3) != 1 or hits3[0].lower() != "reserved":
        errors.append(
            f"two-occurrence test 3 failed: expected exactly one 'reserved', got {hits3!r}"
        )

    # kramdown-rfc markdown-source comment: a reserved term that appears only
    # inside the compressed/base64 echo must NOT be flagged; the same term in
    # real content, outside the comment, still must be.
    pattern2 = re.compile(r"reserved", re.IGNORECASE)
    doc = (
        "real content before\n"
        "<!-- ##markdown-source:\n"
        "b64noisereservedmorenoise\n"
        "-->\n"
        "reserved appears here in real content\n"
    )
    stripped = _strip_generated_comments(doc)
    if "reservedmorenoise" in stripped:
        errors.append(
            "markdown-source comment test failed: blob text survived stripping"
        )
    hits4 = [
        tok
        for line in stripped.splitlines()
        for tok in _line_offenders(line, pattern2, ())
    ]
    if hits4 != ["reserved"]:
        errors.append(
            f"markdown-source comment test failed: expected exactly one "
            f"real-content 'reserved' hit after stripping, got {hits4!r}"
        )

    # Redaction: the matched term must never appear in redacted output, and
    # must appear when the caller explicitly opts in. Run against a real tree
    # rather than _line_offenders, since scan() is what formats the output.
    # The stand-in term must not collide with the wording of the redaction
    # label itself, or "term absent from the output" cannot be asserted.
    secret_term = "zzsecretterm"
    pattern3 = re.compile(re.escape(secret_term), re.IGNORECASE)

    with tempfile.TemporaryDirectory() as td:
        troot = Path(td)
        (troot / "doc.md").write_text(
            f"{secret_term} here\nclean line\n{secret_term} and {secret_term}\n",
            encoding="utf-8",
        )

        redacted = scan(troot, pattern3, (), reveal=False)
        if any(secret_term in o.lower() for o in redacted):
            errors.append(
                f"redaction test failed: matched term echoed in redacted "
                f"output: {redacted!r}"
            )
        if redacted != [
            "doc.md:1: 1 reserved term (redacted)",
            "doc.md:3: 2 reserved terms (redacted)",
        ]:
            errors.append(
                f"redaction test failed: expected path:line + per-line count, "
                f"got {redacted!r}"
            )

        # The default path, with no reveal argument and no env set, is the one
        # a fork run actually takes — assert it directly. Passing reveal=False
        # above only proves the formatting branch, not that it is the default.
        prior = os.environ.pop("NEUTRALITY_REVEAL", None)
        try:
            defaulted = scan(troot, pattern3, ())
        finally:
            if prior is not None:
                os.environ["NEUTRALITY_REVEAL"] = prior
        if defaulted != redacted:
            errors.append(
                f"redaction-default test failed: with NEUTRALITY_REVEAL unset "
                f"scan() must redact, got {defaulted!r}"
            )

        revealed = scan(troot, pattern3, (), reveal=True)
        if revealed != [f"doc.md:1: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'"]:
            errors.append(
                f"reveal test failed: expected one entry per hit with the term, "
                f"got {revealed!r}"
            )

    # Default must be redacted: an unset NEUTRALITY_REVEAL is the untrusted
    # case, and this is the assertion that keeps redaction opt-in rather than
    # opt-out if the env plumbing is ever changed.
    # Under GitHub Actions no value opts in, whatever the workflow sets; a local
    # run (GITHUB_ACTIONS unset) keeps the opt-in.
    for value, actions, expected in (
        ("", "", False), ("0", "", False), ("no", "", False), ("false", "", False),
        ("1", "", True), ("true", "", True), ("YES", "", True),
        ("1", "true", False), ("true", "TRUE", False), ("", "true", False),
    ):
        names = ("NEUTRALITY_REVEAL", "GITHUB_ACTIONS")
        priors = {name: os.environ.get(name) for name in names}
        try:
            for name, v in zip(names, (value, actions)):
                if v:
                    os.environ[name] = v
                else:
                    os.environ.pop(name, None)
            if _reveal_matches() is not expected:
                errors.append(
                    f"reveal-env test failed: NEUTRALITY_REVEAL={value!r} "
                    f"GITHUB_ACTIONS={actions!r} should be {expected}"
                )
        finally:
            for name, v in priors.items():
                if v is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = v

    # CI output carries NOTHING that varies with the input. Redacting the term
    # is not enough: path:line describes the scanned content, so one candidate
    # per line turns the log into a per-line oracle. This asserts the whole-run
    # output (stdout and stderr), not scan()'s return value, because the process
    # output is what the log sees. It covers both forms without the opt-in: the
    # variable unset, and the literal "false" the workflow sets on every CI run;
    # and, under GitHub Actions, every value including a truthy one, which is
    # what a pull request that changed the pin in its own workflow copy gets.
    # The scanner runs as a child process, as in CI, so a write that bypasses
    # sys.stdout or sys.stderr is caught as well. The child gets only the
    # placeholder term list: any term list or opt-in in the caller's
    # environment is dropped.
    for reveal_env, actions in ((None, None), ("false", None), (None, "true"),
                                ("false", "true"), ("1", "true")):
        label = "unset" if reveal_env is None else repr(reveal_env)
        if actions is not None:
            label += f", GITHUB_ACTIONS={actions}"
        with tempfile.TemporaryDirectory() as td:
            first = Path(td) / "first"
            first.mkdir()
            (first / "secretfile.md").write_text(
                f"clean line\n{secret_term} here\nclean\n", encoding="utf-8"
            )
            # A second tree differing in filename, line number and hit count
            # must produce byte-identical output. This catches leaks nobody
            # thought to enumerate, which a list of forbidden substrings cannot.
            other = Path(td) / "second"
            other.mkdir()
            (other / "wholly-different-name.md").write_text(
                f"{secret_term}\n{secret_term} and {secret_term}\n",
                encoding="utf-8",
            )
            # A minimal environment: PATH for git, the placeholder list, and
            # nothing else from the caller (no term list, no opt-in, and no
            # GIT_DIR that would point `git ls-files` at another repository).
            env = {"PATH": os.environ.get("PATH", os.defpath),
                   "NEUTRALITY_TERMS": json.dumps({"substring": [secret_term]})}
            if reveal_env is not None:
                env["NEUTRALITY_REVEAL"] = reveal_env
            if actions is not None:
                env["GITHUB_ACTIONS"] = actions
            for tree in (first, other):
                r = subprocess.run(
                    [sys.executable, "-I", str(Path(__file__).resolve()), str(tree)],
                    env=env, capture_output=True, text=True, check=False,
                )
                where = f"CI-output test (NEUTRALITY_REVEAL {label}, {tree.name})"
                if r.returncode != 1:
                    errors.append(f"{where}: expected exit 1, got {r.returncode}")
                if r.stdout != CI_VERDICT + "\n":
                    errors.append(
                        f"{where}: stdout must be exactly the constant verdict, "
                        f"got {r.stdout!r}"
                    )
                if r.stderr:
                    errors.append(f"{where}: stderr must be empty, got {r.stderr!r}")
    if secret_term in CI_VERDICT.lower():
        errors.append("CI-output test failed: the verdict itself names the stand-in term")

    # The local opt-in still works end to end: with GITHUB_ACTIONS unset and
    # NEUTRALITY_REVEAL=1, the CLI prints the detail the verdict sends a
    # maintainer to find. Without this, a main() that stopped revealing would
    # pass every check above and break the recovery the verdict describes.
    with tempfile.TemporaryDirectory() as td:
        local = Path(td) / "local"
        local.mkdir()
        (local / "secretfile.md").write_text(
            f"clean line\n{secret_term} here\nclean\n", encoding="utf-8"
        )
        env = {"PATH": os.environ.get("PATH", os.defpath),
               "NEUTRALITY_TERMS": json.dumps({"substring": [secret_term]}),
               "NEUTRALITY_REVEAL": "1"}
        r = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve()), str(local)],
            env=env, capture_output=True, text=True, check=False,
        )
        where = "local-reveal test (NEUTRALITY_REVEAL '1', GITHUB_ACTIONS unset)"
        if r.returncode != 1:
            errors.append(f"{where}: expected exit 1, got {r.returncode}")
        if f"  secretfile.md:2: '{secret_term}'\n" not in r.stdout:
            errors.append(f"{where}: expected path, line and term, got {r.stdout!r}")
        if r.stderr:
            errors.append(f"{where}: stderr must be empty, got {r.stderr!r}")

    # The workflow pin is the second safeguard, behind the GITHUB_ACTIONS
    # refusal in _reveal_matches(): the scan step must pin the opt-in to the
    # literal "false" on every event, never compute it.
    errors.extend(_check_workflow_reveal_pin(WORKFLOW_PATH))
    errors.extend(_check_workflow_deps_step(WORKFLOW_PATH))
    probe = "".join(
        ("      " if line.startswith("- ") else "          " if i > 3 else "        ") + line + "\n"
        for i, line in enumerate(_DEPS_PROBE)
    )
    deps_good = probe + "".join(
        ("      " if line.startswith("- ") else "        "
         + ("  " if line.startswith(("DEPS_ROOT", "PERMIT")) else "")) + line + "\n"
        for line in _DEPS_STEP
    ) + ('        run: python base/.github/neutrality_scan.py --deps "$DEPS_ROOT" --base '
         'base/.github/neutrality-dependencies.json --head '
         '"$DEPS_ROOT/.github/neutrality-dependencies.json" --permit "$PERMIT"\n')
    for name, text, should_pass in (
        ("the real deps step", deps_good, True),
        ("a pull request judged by its own list only",
         deps_good.replace("&& 'both' ||", "&& 'head' ||"), False),
        ("the head allowlist as --base",
         deps_good.replace("--base base/", '--base "$DEPS_ROOT"/'), False),
        ("the pull request's scanner", deps_good.replace("python base/", "python pr/"), False),
        ("the base checked instead of the head",
         deps_good.replace("&& 'pr' ||", "&& 'base' ||"), False),
        ("a step that never runs", deps_good.replace(
            "if: github.event_name != 'pull_request' || steps.base.outputs.run == 'true'",
            "if: false"), False),
        ("an extra key after run:", deps_good + "        continue-on-error: true\n", False),
        ("the probe disabled", deps_good.replace(
            "if: github.event_name == 'pull_request'\n", "if: false\n", 1), False),
        ("the probe renamed", deps_good.replace("id: base", "id: other"), False),
        ("the probe never says run", deps_good.replace('echo "run=true"', 'echo "run=no"'), False),
        ("no probe", deps_good.replace(probe, ""), False),
        ("no deps step", "", False),
        ("two deps steps", deps_good + deps_good, False),
    ):
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "neutrality.yml"
            wf.write_text(text, encoding="utf-8")
            problems = _check_workflow_deps_step(wf)
        if bool(problems) == should_pass:
            errors.append(f"workflow deps checker test failed for {name}: got {problems!r}")
    good = (
        "jobs:\n  neutrality:\n    steps:\n"
        "      - name: Neutrality scanner self-test\n"
        "        run: python base/.github/neutrality_scan.py --self-test\n"
        "\n"
        "      - name: Reserved-vocabulary neutrality scan (term list from secret)\n"
        "        env:\n"
        "          NEUTRALITY_TERMS: ${{ secrets.NEUTRALITY_TERMS }}\n"
        "          # never reveal in CI\n"
        "          NEUTRALITY_REVEAL: \"false\"\n"
        "        run: python base/.github/neutrality_scan.py \"$SCAN_ROOT\"\n"
    )
    scan_step_pin = '          NEUTRALITY_REVEAL: "false"\n'
    self_test_unpinned_scan = good.replace(scan_step_pin, "")
    for name, text, should_pass in (
        ("the real layout", good, True),
        ("a computed expression", good.replace(
            '"false"', "${{ github.event_name == 'push' }}"), False),
        ("an unquoted false", good.replace('"false"', "false"), False),
        ("the value true", good.replace('"false"', '"true"'), False),
        ("the pin missing", self_test_unpinned_scan, False),
        ("the pin at workflow level only",
         'env:\n  NEUTRALITY_REVEAL: "false"\n' + self_test_unpinned_scan, False),
        ("a duplicate on another step",
         good + '      - name: Other\n        env:\n          NEUTRALITY_REVEAL: "false"\n'
                '        run: echo other\n', False),
        ("a duplicate inside the scan step", good.replace(
            scan_step_pin, scan_step_pin + scan_step_pin), False),
        ("the pin only on the self-test step", self_test_unpinned_scan.replace(
            "        run: python base/.github/neutrality_scan.py --self-test\n",
            "        env:\n" + scan_step_pin
            + "        run: python base/.github/neutrality_scan.py --self-test\n"), False),
        ("the pin on a step that only mentions the scanner", good.replace(
            'python base/.github/neutrality_scan.py "$SCAN_ROOT"',
            'echo "see python base/.github/neutrality_scan.py"')
         + '      - name: Scan\n        run: python base/.github/neutrality_scan.py "$SCAN_ROOT"\n',
         False),
        ("a second scan in a run: block", good
         + '      - name: Again\n        run: |\n'
           '          python base/.github/neutrality_scan.py "$SCAN_ROOT"\n', False),
        ("the pin in an inline env mapping", good.replace(
            "        env:\n          NEUTRALITY_TERMS: ${{ secrets.NEUTRALITY_TERMS }}\n"
            "          # never reveal in CI\n" + scan_step_pin,
            '        env: {NEUTRALITY_REVEAL: "false"}\n'), False),
    ):
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "neutrality.yml"
            wf.write_text(text, encoding="utf-8")
            problems = _check_workflow_reveal_pin(wf)
        if bool(problems) == should_pass:
            errors.append(
                f"workflow-pin checker test failed for {name}: got {problems!r}"
            )

    # The deps line is the one extra invocation the reveal-pin check accepts.
    with tempfile.TemporaryDirectory() as td:
        wf = Path(td) / "neutrality.yml"
        wf.write_text(good + deps_good, encoding="utf-8")
        if _check_workflow_reveal_pin(wf):
            errors.append("workflow-pin checker test failed: the deps step was refused")
        wf.write_text(good + deps_good.replace("--permit", "--self-test --permit"), encoding="utf-8")
        if not _check_workflow_reveal_pin(wf):
            errors.append("workflow-pin checker test failed: an altered deps line was accepted")

    # Links are never followed: a link to a file outside the root, a linked
    # directory, and a real directory reached through a linked parent are all
    # skipped, and the outside file's text never reaches the output. Checked
    # both on a plain tree and as tracked files in a git checkout (the path a
    # CI run takes).
    if hasattr(os, "symlink"):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside = base / "outside"
            outside.mkdir()
            (outside / "secret.md").write_text(f"{secret_term}\n", encoding="utf-8")
            troot = base / "root"
            troot.mkdir()
            (troot / "clean.md").write_text("clean\n", encoding="utf-8")
            os.symlink(outside / "secret.md", troot / "link.md")
            os.symlink(outside, troot / "linked-dir")
            (outside / "sub").mkdir()
            (outside / "sub" / "deep.md").write_text(f"{secret_term}\n", encoding="utf-8")
            if _read_regular_file(troot, troot / "link.md") is not None:
                errors.append("symlink test failed: a link to a file outside the root was read")
            if _read_regular_file(troot, troot / "linked-dir" / "secret.md") is not None:
                errors.append("symlink test failed: a file under a linked directory was read")
            if _read_regular_file(troot, troot / "linked-dir" / "sub" / "deep.md") is not None:
                errors.append("symlink test failed: a file under a linked parent was read")
            found = scan(troot, pattern3, (), reveal=True)
            if found:
                errors.append(f"symlink test failed: the plain-tree scan read through a link: {found!r}")
            if subprocess.run(["git", "--version"], capture_output=True).returncode == 0:
                git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(troot)]
                subprocess.run(git + ["init", "-q"], check=True)
                subprocess.run(git + ["add", "-A"], check=True)
                subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
                tracked = subprocess.run(git + ["ls-files"], capture_output=True, text=True).stdout
                if "link.md" not in tracked:
                    errors.append("symlink test setup failed: the link is not a tracked file")
                found = scan(troot, pattern3, (), reveal=True)
                if found:
                    errors.append(f"symlink test failed: the git-tracked scan read through a link: {found!r}")
            (troot / "inner").mkdir()
            (troot / "inner" / "real.md").write_text("inside\n", encoding="utf-8")
            os.symlink(troot / "inner", troot / "inner-link")
            if _read_regular_file(troot, troot / "inner-link" / "real.md") is not None:
                errors.append("symlink test failed: a path through a linked directory inside the root was read")
            if _read_regular_file(troot, troot / "inner" / "real.md") != "inside\n":
                errors.append("symlink test failed: the same file by its real path was not read")
            if _read_regular_file(troot, troot / "clean.md") != "clean\n":
                errors.append("symlink test failed: a regular file inside the root was not read")

    # Every tracked name is scanned, however unusual: a non-ASCII character, a
    # newline or a quote in a name must not make the file invisible.
    if subprocess.run(["git", "--version"], capture_output=True).returncode == 0:
        with tempfile.TemporaryDirectory() as td:
            troot = Path(td)
            odd = ["caf\u00e9.md", "a\nb.md", 'q"x.md']
            for name in odd:
                try:
                    (troot / name).write_text(f"{secret_term}\n", encoding="utf-8")
                except OSError:
                    odd.remove(name)
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(troot)]
            subprocess.run(git + ["init", "-q"], check=True)
            subprocess.run(git + ["add", "-A"], check=True)
            subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
            found = scan(troot, pattern3, (), reveal=True)
            flagged = {o.rsplit(":", 2)[0] for o in found}
            missing = [n for n in odd if n not in flagged]
            if missing:
                errors.append(f"tracked-name test failed: files with these names were not scanned: {missing!r}")

    _deps_self_tests(errors)

    if errors:
        print("NEUTRALITY SELF-TEST FAILURES:")
        for e in errors:
            print(f"  {e}")
        raise SystemExit(1)

    print("neutrality self-test: OK (span-based allow-phrase exemption; no links followed; every tracked name scanned; redacted by default; CI output constant with NEUTRALITY_REVEAL unset or \"false\", and with any value under GITHUB_ACTIONS; local opt-in reveals; workflow pins NEUTRALITY_REVEAL to \"false\" on the scan step; dependency allowlist check)")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv

    if argv and argv[0] == "--self-test":
        _run_self_tests()
        return 0
    if argv and argv[0].split("=", 1)[0] == "--deps":
        return _deps_main(argv)

    root = Path(argv[0]) if argv else Path(".")
    pattern, allow = _load_config()
    offenders = scan(root, pattern, allow)
    if offenders:
        if not _reveal_matches():
            # Every CI run: verdict only. The location count is the same oracle
            # at lower resolution, so it is withheld too.
            print(CI_VERDICT)
            return 1
        # "location(s)", not "hit(s)": a redacted entry collapses every hit on a
        # line into one entry carrying its own count, so entry count == hit
        # count only on a revealing run.
        print(
            f"NEUTRALITY VIOLATION: reserved vocabulary present "
            f"({len(offenders)} location(s)):"
        )
        for o in offenders:
            print(f"  {o}")
        print("\nThis public repo must carry none of the reserved vocabulary. "
              "Remove the flagged content.")
        return 1
    print("OK: no reserved vocabulary found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
