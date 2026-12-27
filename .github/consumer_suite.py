# SPDX-License-Identifier: Apache-2.0
"""Compare a consumer's pytest results on a release candidate with the previous release.

Usage: consumer_suite.py previous.xml candidate.xml

Exit 1 when a test fails only with the candidate: it errors or fails there and
did not with the previous release, or it passed before and does not now
(skipped or gone).
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET


def outcomes(path):
    """Map test id to "passed", "failed" or "skipped"; "failed" wins."""
    rank = {"skipped": 0, "passed": 1, "failed": 2}
    result = {}
    for case in ET.parse(path).getroot().iter("testcase"):
        name = "{}::{}".format(case.get("classname", ""), case.get("name", ""))
        tags = {child.tag for child in case}
        if tags & {"failure", "error"}:
            state = "failed"
        elif "skipped" in tags:
            state = "skipped"
        else:
            state = "passed"
        # A teardown error is a second entry for the same test.
        if name not in result or rank[state] > rank[result[name]]:
            result[name] = state
    return result


def regressions(previous, candidate):
    new_failures = {
        name for name, state in candidate.items()
        if state == "failed" and previous.get(name) != "failed"
    }
    lost = {
        name for name, state in previous.items()
        if state == "passed" and candidate.get(name) != "passed"
    }
    return sorted(new_failures | lost)


def main(argv):
    previous, candidate = outcomes(argv[0]), outcomes(argv[1])
    if "passed" not in previous.values():
        print("no test passed with the previous release: nothing was compared")
        return 1
    bad = regressions(previous, candidate)
    for label, run in (("previous", previous), ("candidate", candidate)):
        states = list(run.values())
        print(label, ", ".join(
            "{} {}".format(states.count(s), s) for s in ("passed", "failed", "skipped")))
    for name in bad:
        print("only with the candidate:", name)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
