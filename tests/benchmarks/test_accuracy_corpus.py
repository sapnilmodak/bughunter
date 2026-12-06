"""
Regression gate: every labeled corpus case must pass - no missed expected
issue, no extra shown finding, and no unexpected confirmed finding.
See siorf/benchmarks/accuracy_corpus.py for the cases.
"""

import pytest

from siorf.benchmarks.accuracy_corpus import CODE_CASES, ELF_CASES, IMPORT_CASES, evaluate

ALL_CASES = CODE_CASES + ELF_CASES + IMPORT_CASES


@pytest.mark.parametrize("case", ALL_CASES, ids=[c.name for c in ALL_CASES])
def test_corpus_case(case):
    [row] = evaluate([case])["cases"]
    assert not row["missed"], f"missed expected finding(s): {row['missed']}"
    assert not row["false_positives"], f"false positive(s): {row['false_positives']}"


def test_corpus_totals():
    report = evaluate()
    assert report["confirmed_precision"] == 1.0
    assert report["recall"] == 1.0
    # The corpus must keep exercising both directions.
    assert sum(1 for c in ALL_CASES if c.expect) >= 15
    assert sum(1 for c in ALL_CASES if not c.expect) >= 15
