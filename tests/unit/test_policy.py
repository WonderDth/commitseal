"""F6 — polityka: tablica decyzyjna (TC-11)."""

import dataclasses
import itertools

import pytest

from commitseal.baseline import fingerprint
from commitseal.policy import Verdict, decide, evaluate, has_blocking
from commitseal.rules import RuleKind
from commitseal.scanner import scan_text
from tests.helpers import fake_secrets as fs

ANY = None  # „dowolny” w tablicy decyzyjnej

VENDOR, GENERIC = RuleKind.VENDOR, RuleKind.GENERIC

# (ID, typ reguły, w baseline?, znacznik w linii?, --strict?, wynik) — wiersze tabeli F6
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
    """„Dowolny” = obie wartości logiczne."""
    return (False, True) if value is ANY else (value,)


@pytest.mark.parametrize(
    ("kind", "in_baseline", "has_marker", "strict", "expected"),
    [row[1:] for row in DECISION_TABLE],
    ids=[row[0] for row in DECISION_TABLE],
)
def test_decision_table(kind, in_baseline, has_marker, strict, expected):
    # Arrange — każda wartość „dowolny” rozwinięta do obu wariantów
    combinations = itertools.product(_expand(in_baseline), _expand(has_marker), _expand(strict))
    for baseline_value, marker_value, strict_value in combinations:
        # Act
        verdict = decide(kind, baseline_value, marker_value, strict_value)
        # Assert
        assert verdict is expected, (baseline_value, marker_value, strict_value)


def test_decision_table_covers_all_condition_combinations():
    # Arrange — 2 typy × 2^3 warunki = 16 kombinacji
    covered = set()
    for _, kind, in_baseline, has_marker, strict, _ in DECISION_TABLE:
        for combo in itertools.product(_expand(in_baseline), _expand(has_marker), _expand(strict)):
            covered.add((kind, *combo))
    # Assert — tablica jest kompletna i reguły się nie nakładają
    assert len(covered) == 16
    total_rows = sum(
        len(_expand(b)) * len(_expand(m)) * len(_expand(s)) for _, _, b, m, s, _ in DECISION_TABLE
    )
    assert total_rows == 16


def _evaluate_line(line, accepted=(), strict=False):
    return evaluate(scan_text(line, "app.py"), accepted, strict)


def test_inline_marker_on_vendor_key_explains_baseline(rng):
    # Arrange — TD2: znacznik inline nie działa dla kluczy dostawców
    key = fs.aws_access_key(rng)
    # Act
    (item,) = _evaluate_line(f"x = {key}  # commitseal:ignore")
    # Assert
    assert item.verdict is Verdict.BLOCK
    assert "commitseal:ignore" in item.hint
    assert "baseline accept" in item.hint


def test_evaluate_uses_baseline_fingerprints(rng):
    # Arrange
    key = fs.aws_access_key(rng)
    accepted = {fingerprint("AWS_ACCESS_KEY", key)}
    # Act
    (item,) = _evaluate_line(f"x = {key}", accepted)
    # Assert
    assert item.verdict is Verdict.IGNORE
    assert item.fingerprint in accepted


def test_evaluate_strict_turns_warning_into_block(rng):
    # Arrange
    line = f'password = "{fs.random_password(rng, 12)}"'  # commitseal:ignore
    # Act
    (normal,) = _evaluate_line(line)
    (strict,) = _evaluate_line(line, strict=True)
    # Assert
    assert (normal.verdict, strict.verdict) == (Verdict.WARN, Verdict.BLOCK)


@pytest.mark.parametrize(
    ("verdicts", "expected"),
    [
        ([], False),
        ([Verdict.WARN, Verdict.IGNORE], False),
        ([Verdict.WARN, Verdict.BLOCK], True),
    ],
)
def test_has_blocking(verdicts, expected, rng):
    # Arrange
    key = fs.aws_access_key(rng)
    (item,) = _evaluate_line(f"x = {key}")
    items = [dataclasses.replace(item, verdict=v) for v in verdicts]
    # Act / Assert
    assert has_blocking(items) is expected


@pytest.mark.parametrize(
    ("line_builder", "expected_phrases"),
    [
        (
            lambda rng: f"x = {fs.aws_access_key(rng)}",
            ["usuń", "zmiennej środowiskowej", "baseline accept"],
        ),
        (
            lambda rng: f'password = "{fs.random_password(rng, 12)}"',  # commitseal:ignore
            ["zmiennej środowiskowej", "commitseal:ignore", "baseline accept"],
        ),
    ],
    ids=["dostawca", "generyczne"],
)
def test_hint_tells_what_to_do(line_builder, expected_phrases, rng):
    # Act
    (item,) = _evaluate_line(line_builder(rng))
    # Assert — REQ-06: instrukcja naprawy z gotowym fingerprintem
    for phrase in expected_phrases:
        assert phrase in item.hint
    assert item.fingerprint in item.hint
