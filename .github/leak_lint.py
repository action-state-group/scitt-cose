#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""leak-lint — fail the build if internal coordination-layer text reaches a public repo.

This repo is donation-intended and public. It must never carry the vocabulary, ids, or paths
of the private coordination workspace that produces it — a stray bracketed task id, a queue
script name, an internal path, or a sentence naming one person as decision-maker in governance
prose reads, to an outside contributor or downstream adopter, as evidence the "neutral" repo has
an owner steering it from behind the curtain. Four independent rule classes, each catching a
distinct leak shape seen in review:

  1. bracketed internal ids   -- `[` + 3-or-more hyphen-separated lowercase-alnum segments + `]`,
                                  e.g. `[public-repo-internal-leak-lint]`. The 3-segment floor
                                  excludes TOML table headers (`[build-system]`, 2 segments) and
                                  pip extras (`capsule-emit[langchain]`, 1 segment, no brackets
                                  around the whole token). Never fires on markdown inline links
                                  (`[text](url)`), reference links (`[text][ref]` / `[ref]: url`),
                                  or uppercase citation tags (`[RFC2119]`, `[I-D.foo]`) -- those
                                  are excluded structurally: citation tags fail the lowercase-only
                                  character class, and link/reference forms are excluded by what
                                  immediately follows the closing bracket.
  2. ops/lane vocabulary      -- coordination-script and buffer names that only make sense next
                                  to a private queue.
  3. internal paths           -- workspace-relative paths that do not exist outside the private
                                  checkout.
  4. named-decider prose      -- governance text naming one person as the decision authority,
                                  which undercuts the neutrality optic a donatable repo exists to
                                  hold.

Design (same shape as the sibling `hostname_lint.py`):
  - **Exact-text allowlist**, `leak_lint_allowlist.txt` next to this script. Never line numbers
    (they rot the moment a file is edited above the hit) -- the exact stripped line text.
  - **Scans generated artifacts too** (`.txt`, `.xml` I-D outputs), not just `.md` sources -- a
    fix applied to source without a rebuild leaves the leak live in the rendered artifact.
  - **Lockfile URL and hash values are not term-matched** (`package-lock.json`, `yarn.lock`,
    `pnpm-lock.yaml`) when they are what a public registry or a hash looks like: an https URL
    on a host in `PUBLIC_REGISTRY_HOSTS` (its #fragment is still matched), an SRI integrity
    value whose digest is its algorithm's length, a hex checksum. A URL on any other host, or
    a file:, git+ssh:, link: or workspace: value, is matched as usual, and so is the rest of a
    lockfile (see `exempt_remainder`).
  - **Excludes this script, its allowlist, its own CI workflow, and its own test fixtures by
    filename** -- they legitimately name the patterns they ban, in prose that describes the ban
    or in fixture data that exercises the ban.
  - **Scans the COMMITTED tree** (`git ls-files`), not the working tree -- an untracked file
    reads clean for the wrong reason.

Usage: python leak_lint.py [ROOT=.]
Exit 0 = clean; 1 = leak(s) found (prints file:line:class).
"""
from __future__ import annotations

import base64
import os
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path

SELF_NAMES = {
    "leak_lint.py",
    "leak_lint_allowlist.txt",
    "leak-lint.yml",
    "test_leak_lint.py",
}

SCAN_SUFFIXES = (
    ".py", ".go", ".rs", ".ts", ".js", ".mjs",
    ".md", ".rst", ".txt", ".xml",
    ".toml", ".cfg", ".yml", ".yaml", ".json",
    ".html", ".sh",
)

#: Files scanned by name whose suffix is not in SCAN_SUFFIXES.
SCAN_NAMES = {"yarn.lock"}

# Rule 1 -- bracketed internal ids. Lowercase-alnum segments only (excludes uppercase citation
# tags structurally), each segment 2+ chars (excludes a hex regex character class like
# `[0-9a-f]`, which the hyphen-as-range-operator would otherwise fake as 2 hyphen-separated
# segments -- a real task id is always built from meaningful words, never single hex digits),
# 3+ segments (excludes 2-segment TOML headers like [build-system]).
BRACKET_ID = re.compile(r"\[[a-z0-9]{2,}(?:-[a-z0-9]{2,}){2,}\]")

# Rule 2 -- ops/lane vocabulary. Literal substrings, matched case-sensitively as written in the
# spec (avoids false positives like an unrelated product's own "inbox" or "outbox" feature named
# in different casing/context).
OPS_VOCAB = (
    "QUEUE_PROTOCOL",
    "claim.sh",
    "close.sh",
    "decide.sh",
    "outbox",
    "inbox",
    "lane:",
    "worktree",
    "held for EM push",
    "coder-",
    "Needs decision",
    "Do line",
    "R4:",
)

# Rule 3 -- internal paths.
INTERNAL_PATHS = (
    "/dev/asg",
    "_work/",
    "_ops/",
    "action-state-ops",
)

# Rule 4 -- named-decider governance prose.
NAMED_DECIDER = (
    "Steven rules",
    "Steven ratifies",
    "Steven decides",
)


# Lockfiles: a dependency URL or hash is not prose (a registry URL can contain any substring),
# so its value is exempt from term matching, but only when it is what a public registry or a
# content hash looks like. A URL on any other host, a file:, git+ssh:, link: or workspace:
# value, or a hash field holding anything but a hash, is matched as usual: those are where a
# private registry host or a path into a private workspace would show. Every other field of a
# lockfile, and every other file whatever its keys, is matched as usual, and the bracketed-id
# rule still sees the whole line.

#: The public registries a lockfile URL may point at and stay exempt: npm
#: (registry.npmjs.org), yarn's npm mirror (registry.yarnpkg.com), and crates.io (crates.io,
#: static.crates.io). Not GitHub's tarball host: it serves private repositories too, so a
#: GitHub tarball dependency is matched as usual.
PUBLIC_REGISTRY_HOSTS = frozenset({"registry.npmjs.org", "registry.yarnpkg.com", "crates.io", "static.crates.io"})

#: A Subresource Integrity value: `<algorithm>-<base64 digest>`, the digest exactly as long as
#: its algorithm's (sha1 20 bytes, sha256 32, sha384 48, sha512 64), so text that only looks
#: like base64 is not taken for a digest unless it is that long.
SRI = re.compile(r"(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})")
SRI_DIGEST_BYTES = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}


def sri_digest(part: str) -> bool:
    """Whether `part` is an SRI value whose digest decodes to its algorithm's length."""
    m = SRI.fullmatch(part)
    if m is None:
        return False
    try:
        digest = base64.b64decode(m.group(2), validate=True)
    except ValueError:
        return False
    return len(digest) == SRI_DIGEST_BYTES[m.group(1)]
#: A yarn 2+ checksum: hex, after an optional cache-key prefix (`10c0/`).
YARN_CHECKSUM = re.compile(r"(?:[0-9]+[a-z][0-9]*/)?[0-9a-f]{32,}")
#: A yarn 2+ resolution from the npm registry: `<package>@npm:<version>`.
NPM_RESOLUTION = re.compile(r"(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*@npm:[0-9A-Za-z.+-]+")

# Per lockfile, the field patterns: `lead` is kept, `value` is dropped when it is exempt.
LOCKFILE_EXEMPT_VALUES = {
    # npm: `"resolved": "<url>",` and `"integrity": "<hash>",`
    "package-lock.json": (
        re.compile(r'^(?P<lead>\s*"(?P<field>resolved|integrity)"\s*:\s*)(?P<value>"(?:[^"\\]|\\.)*")'),
    ),
    # yarn 1: `  resolved "<url>"`, `  integrity <hash>`;
    # yarn 2+: `  resolution: "<package>@npm:<version>"`, `  checksum: <hash>`
    "yarn.lock": (
        re.compile(r"^(?P<lead>\s+(?P<field>resolved|integrity)\s+)(?P<value>\S.*)$"),
        re.compile(r"^(?P<lead>\s+(?P<field>resolution|checksum):\s*)(?P<value>\S.*)$"),
    ),
    # pnpm: `integrity: <hash>` and `tarball: <url>`, as a block key at the start of a line or
    # as a member of the inline `resolution: {integrity: ..., tarball: ...}` map
    "pnpm-lock.yaml": (
        re.compile(r"(?P<lead>(?:^\s*|[{,]\s*)(?P<field>integrity|tarball):\s*)(?P<value>[^\s,{}][^,{}]*?)(?=\s*(?:[,}]|$))"),
    ),
}


def public_registry_url(value: str) -> bool:
    """Whether `value`, without its #fragment, is an https URL on a public registry host, with
    no credentials or port. Raises ValueError for a URL that cannot be parsed (an invalid port,
    an unmatched IPv6 bracket); `scan` reports that as a `malformed-url` finding."""
    url = urllib.parse.urlsplit(value.split("#", 1)[0])
    # Read the port first, whatever the scheme or host, so an invalid port raises even where
    # the checks below would short-circuit.
    port = url.port
    return (
        url.scheme == "https" and url.hostname in PUBLIC_REGISTRY_HOSTS and url.username is None
        and port is None
    )


def exempt_remainder(field: str, value: str) -> str | None:
    """None when a lockfile field's value is not exempt. When it is (a public registry URL or a
    hash), the part of it still to term-match: an exempt URL's #fragment, which the registry
    host says nothing about; nothing for a hash."""
    value = value.strip().strip("\"'")
    fragment = value[value.find("#"):] if "#" in value else ""
    if field in ("resolved", "tarball"):
        return fragment if public_registry_url(value) else None
    if field == "integrity":
        return "" if value.split() and all(sri_digest(part) for part in value.split()) else None
    if field == "checksum":
        return "" if YARN_CHECKSUM.fullmatch(value) else None
    if field == "resolution":
        if NPM_RESOLUTION.fullmatch(value):
            return ""
        _, at, url = value.rpartition("@")
        return fragment if at and public_registry_url(url) else None
    return None


def term_text(name: str, line: str) -> str:
    """`line` as term matching sees it: when the file named `name` is a lockfile, with the
    exempt part of its URL and hash values removed (see exempt_remainder); otherwise as is."""

    def drop(m: re.Match) -> str:
        rest = exempt_remainder(m.group("field"), m.group("value"))
        return m.group(0) if rest is None else m.group("lead") + rest

    for pattern in LOCKFILE_EXEMPT_VALUES.get(name, ()):
        line = pattern.sub(drop, line)
    return line


def _tracked_files(root: Path) -> list[Path]:
    """Every tracked path, exactly. ``-z`` separates names with NUL and never
    quotes them: without it, a name holding a non-ASCII character, a newline
    or a double quote comes back quoted, names no file, and would be skipped."""
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True)
    return [root / os.fsdecode(p) for p in out.stdout.split(b"\0") if p]


#: A comment line in the allowlist file is `#` followed by whitespace or end-of-line -- NOT
#: just `#` as the first character. A bare `startswith("#")` check would also swallow any
#: allowlisted line that is itself a Markdown heading (e.g. a CHANGELOG.md entry: `### Fixed —
#: ...`), which is exactly the historical-record text this allowlist exists to hold -- silently
#: dropping it from the loaded set and making it impossible to ever allowlist a changelog line.
_COMMENT_LINE = re.compile(r"^#(\s|$)")


def _load_allowlist(root: Path) -> set[str]:
    p = root / ".github" / "leak_lint_allowlist.txt"
    if not p.exists():
        return set()
    return {
        line.rstrip("\n")
        for line in p.read_text().splitlines()
        if line.strip() and not _COMMENT_LINE.match(line.lstrip())
    }


def _has_bracket_id_leak(line: str) -> bool:
    """True if `line` contains a bracketed id that is NOT a markdown link/reference/citation.

    Checked per-match rather than with a single blanket lookahead, because the exempt shapes
    need different context:
      - a pip extra, e.g. `capsule-emit[msft-agent-framework]`: exempt whenever the match is
        immediately preceded by an identifier character (letter/digit/`_`/`-`) with no
        separating whitespace -- that is the `package[extra]` shape, indistinguishable from a
        real id by bracket content alone once the extra name itself has 3+ hyphenated words. A
        real id reference in prose is always set off by whitespace, a paren, a backtick, or
        the start of the line/string before the bracket.
      - inline link `[text](url)` or the first half of `[text][ref]`: exempt whenever the
        match is immediately followed by `(` or `[`, regardless of position in the line.
      - reference-link DEFINITION `[ref]: url`: exempt only when the id-shaped bracket is the
        first thing on the line (only whitespace before it) and is followed by `:` -- that is
        the actual markdown reference-definition shape. An id followed by `:` in the MIDDLE of
        a sentence (e.g. a docstring's opening line naming the id it documents, then a colon)
        is not a reference definition and must still be flagged; a blanket "never follows `:`" rule
        (an earlier version of this check) missed exactly this shape.
      - uppercase citation tags (`[RFC2119]`, `[I-D.foo]`): excluded structurally by
        BRACKET_ID's lowercase-only character class, not handled here.
      - HTML attribute selectors, e.g. `querySelector('[data-report-date]')` or
        `[aria-describedby-id]`: exempt when the bracket content starts with `data-` or
        `aria-`. Those prefixes are reserved by HTML for attributes, so no task id uses them.
    """
    for m in BRACKET_ID.finditer(line):
        if m.group(0)[1:].startswith(("data-", "aria-")):
            continue
        before = line[m.start() - 1 : m.start()]
        if before and (before.isalnum() or before in "_-"):
            continue
        after = line[m.end() : m.end() + 1]
        if after and after in "([":
            continue
        if after == ":" and line[: m.start()].strip() == "":
            continue
        return True
    return False


def _classify(line: str, file_name: str = "") -> list[str]:
    hits = []
    if _has_bracket_id_leak(line):
        hits.append("bracketed-id")
    matched = term_text(file_name, line)
    if any(term in matched for term in OPS_VOCAB):
        hits.append("ops-vocab")
    if any(term in matched for term in INTERNAL_PATHS):
        hits.append("internal-path")
    if any(term in matched for term in NAMED_DECIDER):
        hits.append("named-decider")
    return hits


def scan(root: Path) -> list[str]:
    allow = _load_allowlist(root)
    hits: list[str] = []
    for f in _tracked_files(root):
        if f.name in SELF_NAMES:
            continue
        if f.suffix not in SCAN_SUFFIXES and f.name not in SCAN_NAMES:
            continue
        try:
            text = f.read_text(errors="ignore")
        except OSError:
            # git ls-files can list a path that no longer exists on disk (deleted-but-staged,
            # a broken symlink) -- not a leak either way, so skip rather than fail the whole
            # scan on an unrelated repo-hygiene issue this lint isn't responsible for catching.
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped in allow:
                continue
            try:
                classes = _classify(line, f.name)
            except ValueError:
                # A malformed URL in a lockfile value: fail closed. Match the raw line with no
                # exemption, and report file, line and labels only, never the line's text.
                classes = ["malformed-url"] + _classify(line)
                hits.append(f"{f.relative_to(root)}:{i}:{','.join(classes)}")
                continue
            if classes:
                hits.append(f"{f.relative_to(root)}:{i}:{','.join(classes)}: {stripped}")
    return hits


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    hits = scan(root)
    if hits:
        print(f"leak-lint: {len(hits)} internal-leak hit(s) found in the committed tree.")
        print(
            "If a hit is a genuine historical record (not live drift), add its exact stripped "
            "line text to .github/leak_lint_allowlist.txt. Otherwise, fix it -- an allowlist "
            "seeded with a real leak teaches the next person the lint is advisory."
        )
        for h in hits:
            print(" ", h)
        return 1
    print("leak-lint: clean.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
