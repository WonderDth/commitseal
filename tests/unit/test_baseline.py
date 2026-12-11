"""F7 — baseline: fingerprint, akceptacja, audyt, przejścia stanów (TC-12, TC-13)."""

import hashlib
import json
from datetime import date

import pytest

from commitseal.baseline import (
    Baseline,
    BaselineEntry,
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

DAY = date(2026, 12, 11)  # data wstrzykiwana — determinizm testów
REASON = "klucz testowy do dokumentacji"


def _finding(key, path="app.py"):
    (finding,) = scan_text(f"x = {key}", path)
    return finding


def _fp(finding):
    return fingerprint(finding.rule_id, finding.secret)


# ---------------------------------------------------------------- fingerprint


def test_fingerprint_is_first_16_hex_of_sha256(rng):
    # Arrange
    key = fs.aws_access_key(rng)
    expected = hashlib.sha256(f"AWS_ACCESS_KEY:{key}".encode()).hexdigest()[:16]
    # Act
    result = fingerprint("AWS_ACCESS_KEY", key)
    # Assert
    assert result == expected
    assert len(result) == 16


def test_fingerprint_depends_on_rule_id(rng):
    # Arrange
    secret = fs.random_password(rng, 24)
    # Act / Assert
    assert fingerprint("GENERIC_ASSIGNMENT", secret) != fingerprint("HIGH_ENTROPY", secret)


# ---------------------------------------------------------------- TC-12


@pytest.mark.parametrize("reason", [None, "", "   "], ids=["brak", "pusty", "spacje"])
def test_accept_requires_reason(reason, rng):
    # Arrange
    finding = _finding(fs.aws_access_key(rng))
    # Act / Assert
    with pytest.raises(BaselineError, match="uzasadnienie"):
        accept(Baseline(), [finding], _fp(finding), reason, DAY)


def test_accept_unknown_fingerprint_is_refused(rng):
    # Arrange
    finding = _finding(fs.aws_access_key(rng))
    # Act / Assert
    with pytest.raises(BaselineError, match="nieznany"):
        accept(Baseline(), [finding], "0" * 16, REASON, DAY)


def test_accept_creates_complete_entry(rng):
    # Arrange
    finding = _finding(fs.aws_access_key(rng), "src/config.py")
    # Act
    result = accept(Baseline(), [finding], _fp(finding), f"  {REASON} ", DAY)
    # Assert
    assert result.entries == (
        BaselineEntry(_fp(finding), "AWS_ACCESS_KEY", "src/config.py", REASON, "2026-12-11"),
    )


def test_accept_is_idempotent(rng):
    # Arrange
    finding = _finding(fs.aws_access_key(rng))
    once = accept(Baseline(), [finding], _fp(finding), REASON, DAY)
    # Act
    twice = accept(once, [finding], _fp(finding), REASON, DAY)
    # Assert
    assert twice == once


def test_baseline_file_has_no_secret(rng, tmp_path):
    # Arrange
    key = fs.aws_access_key(rng)
    finding = _finding(key)
    path = tmp_path / ".commitseal-baseline.json"
    # Act
    save_baseline(accept(Baseline(), [finding], _fp(finding), REASON, DAY), path)
    # Assert — R10: plik zawiera tylko fingerprint
    content = path.read_text(encoding="utf-8")
    assert key not in content
    assert key[4:] not in content
    assert _fp(finding) in content


def test_save_and_load_roundtrip(rng, tmp_path):
    # Arrange
    finding = _finding(fs.github_token(rng))
    original = accept(Baseline(), [finding], _fp(finding), "wyjątek — zażółć", DAY)
    path = tmp_path / "b.json"
    # Act
    save_baseline(original, path)
    loaded = load_baseline(path)
    # Assert
    assert loaded == original


def test_load_missing_file_gives_empty_baseline(tmp_path):
    # Act / Assert
    assert load_baseline(tmp_path / "brak.json") == Baseline()


@pytest.mark.parametrize(
    "content",
    [
        "{nie json",
        "[]",
        json.dumps({"version": 1, "entries": [{"fingerprint": "abc"}]}),
        json.dumps({"version": 1, "entries": [
            {"fingerprint": "a" * 16, "rule_id": "X", "path": "p", "reason": "", "added": "d"}
        ]}),
    ],
    ids=["zly_json", "zly_typ", "brak_pol", "puste_uzasadnienie"],
)
def test_load_invalid_baseline_is_an_error(content, tmp_path):
    # Arrange — fail-closed: zepsuty baseline to błąd, nie „pusty baseline”
    path = tmp_path / "b.json"
    path.write_text(content, encoding="utf-8")
    # Act / Assert
    with pytest.raises(BaselineError):
        load_baseline(path)


# ---------------------------------------------------------------- TC-13 przejścia stanów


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
    baseline = Baseline()
    # Act
    with pytest.raises(BaselineError):
        accept(baseline, [finding], fp, None, DAY)
    # Assert
    assert classify(baseline, {fp}) == {fp: FindingState.NEW}


def test_state_transitions_st3_new_removed_disappears(rng):
    # Arrange — sekret był NOWY i zniknął z kodu: brak bieżących fingerprintów
    current = set()
    # Act / Assert
    assert classify(Baseline(), current) == {}


def test_state_transitions_st4_accepted_removed_becomes_stale(rng):
    # Arrange
    finding = _finding(fs.aws_access_key(rng))
    fp = _fp(finding)
    accepted = accept(Baseline(), [finding], fp, REASON, DAY)
    # Act
    states = classify(accepted, set())
    stale = audit(accepted, set())
    # Assert
    assert states == {fp: FindingState.STALE}
    assert [entry.fingerprint for entry in stale] == [fp]


def test_state_transitions_st5_accepted_value_changed(rng):
    # Arrange
    old = _finding(fs.aws_access_key(rng))
    new = _finding(fs.aws_access_key(rng))
    accepted = accept(Baseline(), [old], _fp(old), REASON, DAY)
    # Act
    states = classify(accepted, {_fp(new)})
    # Assert
    assert states == {_fp(old): FindingState.STALE, _fp(new): FindingState.NEW}


def test_state_transitions_st6_stale_secret_returns_accepted(rng):
    # Arrange — decyzja do dyskusji: ten sam sekret wraca → ten sam fingerprint
    key = fs.aws_access_key(rng)
    accepted = accept(Baseline(), [_finding(key)], _fp(_finding(key)), REASON, DAY)
    assert classify(accepted, set()) == {_fp(_finding(key)): FindingState.STALE}
    # Act
    returned = _finding(key, "inny_plik.py")
    states = classify(accepted, {_fp(returned)})
    # Assert
    assert states == {_fp(returned): FindingState.ACCEPTED}


def test_state_transitions_disallowed_accept_of_stale_entry(rng):
    # Arrange — nie można „zaakceptować” fingerprintu, którego nie ma w bieżącym skanie
    old = _finding(fs.aws_access_key(rng))
    accepted = accept(Baseline(), [old], _fp(old), REASON, DAY)
    # Act / Assert
    with pytest.raises(BaselineError):
        accept(accepted, [], _fp(old), REASON, DAY)
