"""Polityka: tablica decyzyjna (TC-11)."""

import itertools

import pytest

from commitseal.policy import Verdict, decide, evaluate
from commitseal.rules import RuleKind
from commitseal.scanner import scan_text
from tests.helpers import fake_secrets as fs

ANY = None  # „dowolny” w tablicy decyzyjnej
VENDOR, GENERIC = RuleKind.VENDOR, RuleKind.GENERIC

# Wiersze tablicy: (ID, typ reguły, w baseline?, znacznik w linii?, --strict?, wynik)
DECISION_TABLE = [
    ("TD1", VENDOR, False, False, ANY, Verdict.BLOCK),
    ("TD2", VENDOR, False, True, ANY, Verdict.BLOCK),
    ("TD3", VENDOR, True, ANY, ANY, Verdict.IGNORE),
    ("TD4", GENERIC, False, False, False, Verdict.WARN),
    ("TD5", GENERIC, False, False, True, Verdict.BLOCK),
    ("TD6", GENERIC, False, True, ANY, Verdict.IGNORE),
    ("TD7", GENERIC, True, ANY, ANY, Verdict.IGNORE),
]


def _expand(value):
    return (False, True) if value is ANY else (value,)


@pytest.mark.parametrize(
    ("kind", "in_baseline", "has_marker", "strict", "expected"),
    [row[1:] for row in DECISION_TABLE],
    ids=[row[0] for row in DECISION_TABLE],
)
def test_decision_table(kind, in_baseline, has_marker, strict, expected):
    # Arrange: „dowolny” sprawdzamy w obu wariantach
    combinations = itertools.product(_expand(in_baseline), _expand(has_marker), _expand(strict))
    for baseline_value, marker_value, strict_value in combinations:
        # Act
        verdict = decide(kind, baseline_value, marker_value, strict_value)
        # Assert
        assert verdict is expected, (baseline_value, marker_value, strict_value)


def test_decision_table_covers_all_condition_combinations():
    # Arrange: 2 typy reguł × 2^3 warunki = 16 kombinacji
    covered = []
    for _, kind, in_baseline, has_marker, strict, _ in DECISION_TABLE:
        combos = itertools.product(_expand(in_baseline), _expand(has_marker), _expand(strict))
        covered += [(kind, *combo) for combo in combos]
    # Assert: tablica jest kompletna, a wiersze się nie nakładają
    assert len(covered) == len(set(covered)) == 16


def test_inline_marker_on_vendor_key_explains_baseline(rng):
    # Arrange: TD2, znacznik nie działa dla kluczy dostawców
    line = f"x = {fs.aws_access_key(rng)}  # commitseal:ignore"
    # Act
    (item,) = evaluate(scan_text(line, "app.py"), accepted=(), strict=False)
    # Assert: komunikat mówi, co zrobić zamiast znacznika
    assert item.verdict is Verdict.BLOCK
    assert "baseline accept" in item.hint
    assert item.fingerprint in item.hint
