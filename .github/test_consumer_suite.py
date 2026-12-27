# SPDX-License-Identifier: Apache-2.0
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "consumer_suite", Path(__file__).with_name("consumer_suite.py"))
consumer_suite = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(consumer_suite)

TAGS = {"passed": "", "failed": "<failure/>", "error": "<error/>", "skipped": "<skipped/>"}


def _xml(tmp_path, name, cases):
    body = "".join(
        '<testcase classname="t" name="{}">{}</testcase>'.format(n, TAGS[s]) for n, s in cases)
    path = tmp_path / name
    path.write_text("<testsuites><testsuite>{}</testsuite></testsuites>".format(body))
    return str(path)


def _run(tmp_path, previous, candidate):
    return consumer_suite.main(
        [_xml(tmp_path, "p.xml", previous), _xml(tmp_path, "c.xml", candidate)])


def test_same_failure_on_both_is_not_a_regression(tmp_path):
    both = [("a", "passed"), ("b", "failed"), ("c", "skipped")]
    assert _run(tmp_path, both, both) == 0


def test_new_failure_error_and_missing_test_hold(tmp_path, capsys):
    previous = [("a", "passed"), ("b", "passed"), ("c", "passed"), ("d", "skipped")]
    candidate = [("a", "failed"), ("b", "error"), ("d", "failed")]
    assert _run(tmp_path, previous, candidate) == 1
    out = capsys.readouterr().out
    for name in "abcd":
        assert "only with the candidate: t::" + name in out


def test_passed_then_skipped_holds(tmp_path):
    assert _run(tmp_path, [("a", "passed"), ("b", "passed")],
                [("a", "passed"), ("b", "skipped")]) == 1


def test_teardown_error_counts(tmp_path):
    assert _run(tmp_path, [("a", "passed")], [("a", "passed"), ("a", "error")]) == 1


def test_nothing_passing_before_is_not_a_pass(tmp_path):
    assert _run(tmp_path, [("a", "failed")], [("a", "failed")]) == 1
