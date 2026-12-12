"""Baseline: uzasadnienie, brak sekretu w pliku, przejścia stanów (TC-12, TC-13)."""

import json
from datetime import date

import pytest

from commitseal.baseline import (
    Baseline,
    FindingState,
    accept,
    audit,
    classify,
    fingerprint,
    load_baseline,
    save_baseline,
)
from commitseal.errors import BaselineError
from commitseal.scanner import scan_text
from tests.helpers import fake_secrets as fs

DAY = date(2026, 12, 11)  # stała data, żeby testy były powtarzalne
REASON = "klucz testowy do dokumentacji"


def _finding(key, path="app.py"):
    (finding,) = scan_text(f"x = {key}", path)
    return finding


def _fp(finding):
    return fingerprint(finding.rule_id, finding.secret)


def test_fingerprint_depends_on_rule_id(rng):
    # Arrange
    secret = fs.random_password(rng, 24)
    # Act / Assert
    assert fingerprint("GENERIC_ASSIGNMENT", secret) != fingerprint("HIGH_ENTROPY", secret)


@pytest.mark.parametrize("reason", [None, "", "   "], ids=["brak", "pusty", "spacje"])
def test_accept_requires_reason(reason, rng):
    # Arrange
    finding = _finding(fs.aws_access_key(rng))
    # Act / Assert
    with pytest.raises(BaselineError, match="uzasadnienie"):
        accept(Baseline(), [finding], _fp(finding), reason, DAY)


def test_baseline_file_has_no_secret(rng, tmp_path):
    # Arrange
    key = fs.aws_access_key(rng)
    finding = _finding(key)
    path = tmp_path / ".commitseal-baseline.json"
    # Act
    save_baseline(accept(Baseline(), [finding], _fp(finding), REASON, DAY), path)
    # Assert: R10, w pliku jest tylko fingerprint
    content = path.read_text(encoding="utf-8")
    assert key[4:] not in content
    assert _fp(finding) in content
    assert load_baseline(path).fingerprints == {_fp(finding)}


@pytest.mark.parametrize(
    "content",
    [
        "{nie json",
        json.dumps({"version": 1, "entries": [
            {"fingerprint": "a" * 16, "rule_id": "X", "path": "p", "reason": "", "added": "d"}
        ]}),
    ],
    ids=["zly_json", "puste_uzasadnienie"],
)
def test_load_invalid_baseline_is_an_error(content, tmp_path):
    # Arrange: zepsuty baseline to błąd (fail-closed), a nie pusty baseline
    path = tmp_path / "b.json"
    path.write_text(content, encoding="utf-8")
    # Act / Assert
    with pytest.raises(BaselineError):
        load_baseline(path)


def test_state_transitions_st1_new_accepted_with_reason(rng):
    # Arrange
    finding = _finding(fs.aws_access_key(rng))
    fp = _fp(finding)
    assert classify(Baseline(), {fp}) == {fp: FindingState.NEW}
    # Act
    accepted = accept(Baseline(), [finding], fp, REASON, DAY)
    # Assert
    assert classify(accepted, {fp}) == {fp: FindingState.ACCEPTED}


def test_state_transitions_st2_new_accept_without_reason_stays_new(rng):
    # Arrange
    finding = _finding(fs.aws_access_key(rng))
    fp = _fp(finding)
    # Act
    with pytest.raises(BaselineError):
        accept(Baseline(), [finding], fp, None, DAY)
    # Assert
    assert classify(Baseline(), {fp}) == {fp: FindingState.NEW}


def test_state_transitions_st3_new_removed_disappears():
    # Act / Assert: sekretu nie ma ani w kodzie, ani w baseline
    assert classify(Baseline(), set()) == {}


def test_state_transitions_st4_accepted_removed_becomes_stale(rng):
    # Arrange
    finding = _finding(fs.aws_access_key(rng))
    fp = _fp(finding)
    accepted = accept(Baseline(), [finding], fp, REASON, DAY)
    # Act / Assert
    assert classify(accepted, set()) == {fp: FindingState.STALE}
    assert [entry.fingerprint for entry in audit(accepted, set())] == [fp]


def test_state_transitions_st5_accepted_value_changed(rng):
    # Arrange
    old = _finding(fs.aws_access_key(rng))
    new = _finding(fs.aws_access_key(rng))
    accepted = accept(Baseline(), [old], _fp(old), REASON, DAY)
    # Act / Assert
    assert classify(accepted, {_fp(new)}) == {
        _fp(old): FindingState.STALE,
        _fp(new): FindingState.NEW,
    }


def test_state_transitions_st6_stale_secret_returns_accepted(rng):
    # Arrange: ten sam sekret wraca w innym pliku, więc ma ten sam fingerprint
    key = fs.aws_access_key(rng)
    first = _finding(key)
    accepted = accept(Baseline(), [first], _fp(first), REASON, DAY)
    returned = _finding(key, "inny_plik.py")
    # Act / Assert
    assert classify(accepted, {_fp(returned)}) == {_fp(returned): FindingState.ACCEPTED}


def test_state_transitions_disallowed_accept_of_stale_entry(rng):
    # Arrange: fingerprintu nie ma w bieżącym skanie
    old = _finding(fs.aws_access_key(rng))
    accepted = accept(Baseline(), [old], _fp(old), REASON, DAY)
    # Act / Assert
    with pytest.raises(BaselineError, match="nieznany"):
        accept(accepted, [], _fp(old), REASON, DAY)
