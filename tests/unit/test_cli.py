"""CLI jako system: kody wyjścia, format, JSON, konfiguracja, Mock gita, baseline (TC-10, TC-11)."""

import io
import json
import os
import re
from datetime import date
from unittest.mock import Mock

import pytest

from commitseal import cli, scanner
from tests.helpers import fake_secrets as fs

DAY = date(2026, 12, 11)


class Run:
    """Wynik wywołania CLI w procesie testów."""

    def __init__(self, code, out, err):
        self.code, self.out, self.err = code, out, err


def run_cli(argv, environ=None, runner=None):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, environ=environ or {}, runner=runner, stdout=out, stderr=err, today=DAY)
    return Run(code, out.getvalue(), err.getvalue())


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    """Katalog roboczy testu; tu trafia domyślny plik baseline."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _write(workdir, name, text):
    (workdir / name).write_text(text, encoding="utf-8")
    return workdir / name


def _json_run(argv, **kwargs):
    result = run_cli([*argv, "--format", "json"], **kwargs)
    return result, json.loads(result.out)


def _password_line(rng):
    return f'password = "{fs.random_password(rng, 12)}"\n'  # commitseal:ignore


@pytest.mark.parametrize(
    ("content", "argv", "expected_code"),
    [
        (lambda rng: "print('hello')\n", ["scan", "app.py"], 0),
        (_password_line, ["scan", "app.py"], 0),
        (lambda rng: f"key = {fs.aws_access_key(rng)}\n", ["scan", "app.py"], 1),
        (_password_line, ["scan", "--strict", "app.py"], 1),
    ],
    ids=["czysty", "tylko_warn", "klucz_dostawcy", "strict_warn"],
)
def test_exit_codes(content, argv, expected_code, workdir, rng):
    _write(workdir, "app.py", content(rng))
    result = run_cli(argv)
    assert result.code == expected_code


def test_paths_after_options_are_scanned(workdir, rng):
    # D-04: ścieżka po opcji musi trafić do skanu także na Pythonie 3.11
    _write(workdir, "czysty.py", "x = 1\n")
    _write(workdir, "app.py", f"key = {fs.aws_access_key(rng)}\n")
    result = run_cli(["scan", "czysty.py", "--strict", "app.py"])
    assert result.code == 1
    assert "app.py:1:7  [AWS_ACCESS_KEY]" in result.out


def test_unknown_option_exit_code_2(workdir):
    _write(workdir, "app.py", "x = 1\n")
    assert run_cli(["scan", "app.py", "--nieznana-opcja"]).code == 2


def test_internal_error_exit_code_2(workdir, monkeypatch, rng):
    # Arrange: wyjątek wewnętrzny, którego treść zawiera sekret
    key = fs.aws_access_key(rng)
    _write(workdir, "app.py", "x = 1\n")

    def broken_scan(*args, **kwargs):
        raise RuntimeError(f"awaria przy {key}")

    monkeypatch.setattr(scanner, "scan_paths", broken_scan)
    # Act
    result = run_cli(["scan", "app.py"])
    # Assert: fail-closed i brak wycieku treści wyjątku
    assert result.code == 2
    assert "błąd wewnętrzny" in result.err
    assert key[4:] not in result.err + result.out


def test_finding_message_format(workdir, rng):
    # Arrange: klucz w linii 2, kolumnie 7
    key = fs.aws_access_key(rng)
    _write(workdir, "app.py", f"import os\naws = {key}\n")
    # Act
    result = run_cli(["scan", "app.py"])
    # Assert: REQ-06, plik:linia:kolumna, reguła, maska i instrukcja
    pattern = r"^app\.py:2:7  \[AWS_ACCESS_KEY\]  AKIA…\(20 znaków\)  → (.+)$"
    match = re.search(pattern, result.out, re.MULTILINE)
    assert match is not None, result.out
    assert "zmiennej środowiskowej" in match.group(1)
    assert key[4:] not in result.out


def test_json_output_keys_and_no_secret(workdir, rng):
    # Arrange
    key = fs.aws_access_key(rng)
    _write(workdir, "app.py", f"key = {key}\n")
    # Act
    result, data = _json_run(["scan", "app.py"])
    # Assert
    (item,) = data["findings"]
    assert set(item) == {
        "path", "line", "column", "rule_id", "severity", "verdict", "masked", "fingerprint",
    }
    assert (item["rule_id"], item["verdict"]) == ("AWS_ACCESS_KEY", "BLOCK")
    assert key[4:] not in result.out


def test_too_large_file_is_reported_as_warning(workdir, rng):
    _write(workdir, "duzy.txt", f"key = {fs.aws_access_key(rng)}\n")
    result = run_cli(["scan", "duzy.txt"], environ={"COMMITSEAL_MAX_FILE_BYTES": "10"})
    # R9, plik pominięty, ale nie po cichu
    assert "SKIPPED_TOO_LARGE" in result.out
    assert result.code == 0


def test_env_entropy_threshold_changes_result(workdir, monkeypatch, rng):
    # Arrange: 20 różnych znaków daje entropię log2(20), około 4.32
    _write(workdir, "app.py", f"value = {fs.high_entropy_token(rng, 20)}\n")
    # Act
    _, default = _json_run(["scan", "app.py"])
    monkeypatch.setenv("COMMITSEAL_ENTROPY_THRESHOLD", "4.5")
    _, raised = _json_run(["scan", "app.py"], environ=dict(os.environ))
    # Assert
    assert [f["rule_id"] for f in default["findings"]] == ["HIGH_ENTROPY"]
    assert raised["findings"] == []


@pytest.mark.parametrize("raw", ["abc", "-1"])
def test_invalid_env_config_exit_code_2(raw, workdir, monkeypatch):
    _write(workdir, "app.py", "x = 1\n")
    monkeypatch.setenv("COMMITSEAL_ENTROPY_THRESHOLD", raw)
    result = run_cli(["scan", "app.py"], environ=dict(os.environ))
    assert result.code == 2
    assert "COMMITSEAL_ENTROPY_THRESHOLD" in result.err


def test_git_missing_exit_code_2(workdir):
    # Arrange
    runner = Mock(side_effect=FileNotFoundError("git"))
    # Act
    result = run_cli(["scan", "--staged"], runner=runner)
    # Assert
    assert result.code == 2
    assert "nie znaleziono git" in result.err
    (args,), _ = runner.call_args
    assert isinstance(args, list)  # lista argumentów, nie napis dla powłoki


def _only_fingerprint(argv):
    _, data = _json_run(argv)
    (item,) = data["findings"]
    return item["fingerprint"]


def test_baseline_accept_then_scan_passes(workdir, rng):
    # Arrange
    _write(workdir, "app.py", f"key = {fs.aws_access_key(rng)}\n")
    fp = _only_fingerprint(["scan", "app.py"])
    # Act
    accepted = run_cli(["baseline", "accept", fp, "--reason", "klucz z dokumentacji", "app.py"])
    rescan, data = _json_run(["scan", "app.py"])
    # Assert
    assert (accepted.code, rescan.code) == (0, 0)
    assert data["findings"][0]["verdict"] == "IGNORE"


def test_baseline_accept_without_reason_exit_code_2(workdir, rng):
    _write(workdir, "app.py", f"key = {fs.aws_access_key(rng)}\n")
    fp = _only_fingerprint(["scan", "app.py"])
    result = run_cli(["baseline", "accept", fp, "app.py"])
    assert result.code == 2
    assert not (workdir / ".commitseal-baseline.json").exists()


def test_baseline_audit_lists_stale_entries(workdir, rng):
    # Arrange
    path = _write(workdir, "app.py", f"key = {fs.aws_access_key(rng)}\n")
    fp = _only_fingerprint(["scan", "app.py"])
    run_cli(["baseline", "accept", fp, "--reason", "test", "app.py"])
    path.write_text("x = 1\n", encoding="utf-8")
    # Act
    result = run_cli(["baseline", "audit", "app.py"])
    # Assert
    assert result.code == 0
    assert f"NIEAKTUALNE  {fp}" in result.out
