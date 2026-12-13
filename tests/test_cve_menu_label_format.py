#!/usr/bin/env python3
"""Regression: vuln-check menu items render the CVE number at the END of
the label, dash-separated — never in the middle or wrapped in brackets.

Operator-reported inconsistency: the per-node Scanning context menu and
the "Check All" bulk menus mixed three styles — CVE-in-middle
(``Check CVE-2022-22536 (ICMAD smuggle)``), CVE-in-parens
(``Check MS Betrusted — 10KBlaze (CVE-2020-6207)``) and CVE-at-end.  The
canonical form is::

    Check <description> — CVE-XXXX-NNNNN

with the CVE as the final token.  These tests pin that so a newly added
vuln item can't reintroduce the drift.
"""
from __future__ import annotations

import re

import pytest

import sapmap_html


# CVE token as the final label element, preceded by an em-dash separator.
_CVE_AT_END = re.compile(r"—\s*CVE-\d{4}-\d{3,}\s*$")
_ANY_CVE = re.compile(r"CVE-\d{4}-\d{3,}")

# Per-node Scanning context-menu actions whose label carries a CVE.
_PER_NODE_CVE_ACTIONS = [
    "check_ms",            # MS Betrusted / 10KBlaze — CVE-2020-6207
    "check_cve_58240",     # MS ASCS_GW rogue reg. — CVE-2026-58240
    "check_cve_31324",     # Java VisualComposer — CVE-2025-31324
    "check_cve_42884",     # Java EP PCM JNDI inj. — CVE-2025-42884
    "check_cve_6287",      # RECON — CVE-2020-6287
    "check_cve_22536",     # ICMAD smuggle — CVE-2022-22536
    "check_ms_info_leak",  # MS Info Disclosure — CVE-2026-120179
]


def _html():
    return sapmap_html.get_html()


def _label_for_action(html, action):
    m = re.search(
        r'data-action="' + re.escape(action) + r'"[^>]*>(.*?)</div>',
        html, re.DOTALL)
    assert m, f"menu item data-action={action!r} not found in rendered HTML"
    # Strip a leading HTML-entity glyph (&#NNNNN;) + whitespace.
    return re.sub(r"^\s*&#\d+;\s*", "", m.group(1)).strip()


def _assert_cve_at_end(label):
    assert _CVE_AT_END.search(label), (
        f"CVE must be the final token, em-dash separated: {label!r}")
    head = _CVE_AT_END.sub("", label)
    assert not _ANY_CVE.search(head), (
        f"a CVE appears before the end of the label: {label!r}")
    assert "(CVE-" not in label, (
        f"the CVE must not be wrapped in brackets: {label!r}")


@pytest.mark.parametrize("action", _PER_NODE_CVE_ACTIONS)
def test_per_node_cve_label_ends_with_cve(action):
    """Each per-node Scanning menu item ends with ``— CVE-XXXX-NNNNN``."""
    _assert_cve_at_end(_label_for_action(_html(), action))


def test_check_all_cve_labels_end_with_cve():
    """Every "Check All <vuln>" bulk-menu entry that names a CVE puts it
    at the end of the line (toolbar dropdown + canvas right-click)."""
    html = _html()
    labels = [l.strip() for l in re.findall(r"Check All [^<]*", html)]
    cve_labels = [l for l in labels if _ANY_CVE.search(l)]
    assert len(cve_labels) >= 6, (
        f"expected to find the bulk CVE items, got: {cve_labels}")
    for label in cve_labels:
        _assert_cve_at_end(label)
