"""Both record pages, and the copy saved from /bundle, say when they were corrected."""

from __future__ import annotations

import pytest

from hosted_profiles import hosted

PAGES = {
    "record": lambda: hosted.render_capsule_page("a" * 64),
    "bundle": hosted.render_bundle_page,
    "saved copy": lambda: hosted.render_bundle_page(offline=True),
}


@pytest.mark.parametrize("page", sorted(PAGES))
def test_the_page_says_when_it_was_corrected(page):
    html = PAGES[page]()
    assert html.count(
        "Fixed on 30 December 2026: before that, this page could show a stronger result "
        "than it had checked. If you relied on it, check the file again. "
        'Details: <a href="https://github.com/action-state-group/scitt-cose/security/advisories/'
        'GHSA-3jcq-h78w-x4j2">GHSA-3jcq-h78w-x4j2</a></p>'
    ) == 1
