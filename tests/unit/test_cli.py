"""F9 — CLI jako system (TC-14, TC-15, TC-16, TC-21).

Kody wyjścia, format komunikatów, JSON, konfiguracja, Mock runnera gita, baseline.
"""

import io
import json
import os
import re
import subprocess
import sys
from datetime import date
from pathlib import Path
from unittest.mock import Mock

import pytest

from commitseal import cli, scanner
from commitseal.errors import GitError
from tests.helpers import fake_secrets as fs

DAY = date(2026, 12, 11)


class Run:
    """Wynik wywołania CLI w procesie testów."""

    def __init__(self, code, out, err):
        self.code, self.out, self.err = code, out, err


def run_cli(argv, environ=None, runner=None):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(
        argv, environ=environ or {}, runner=runner, stdout=out, stderr=err, today=DAY
    )
    return Run(code, out.getvalue(), err.getvalue())


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    """Katalog roboczy testu (tu trafia domyślny plik baseline)."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _write(workdir, name, text):
    path = workdir / name
    path.write_text(text, encoding="utf-8")
    return path


def _json_run(argv, **kwargs):
    result = run_cli([*argv, "--format", "json"], **kwargs)
    return result, json.loads(result.out)


# ---------------------------------------------------------------- kody wyjścia


def test_exit_code_0_for_clean_file(workdir):
    # Arrange
    _write(workdir, "czysty.py", "print('hello')\n")
    # Act
    result = run_cli(["scan", "czysty.py"])
    # Assert
    assert result.code == 0


def test_exit_code_0_for_warning_only(workdir, rng):
    # Arrange
    _write(workdir, "app.py", f'password = "{fs.random_password(rng, 12)}"\n')  # commitseal:ignore
    # Act
    result = run_cli(["scan", "app.py"])
    # Assert
    assert result.code == 0
    assert "WARN" in result.out


def test_exit_code_1_for_vendor_key(workdir, rng):
    # Arrange
    _write(workdir, "app.py", f"key = {fs.aws_access_key(rng)}\n")
    # Act
    result = run_cli(["scan", "app.py"])
    # Assert
    assert result.code == 1
    assert "BLOCK" in result.out


def test_exit_code_1_for_warning_with_strict(workdir, rng):
    # Arrange
    _write(workdir, "app.py", f'password = "{fs.random_password(rng, 12)}"\n')  # commitseal:ignore
    # Act
    result = run_cli(["scan", "--strict", "app.py"])
    # Assert
    assert result.code == 1


def test_internal_error_exit_code_2(workdir, monkeypatch, rng):
    # Arrange — wyjątek wewnętrzny, którego komunikat zawiera sekret
    key = fs.aws_access_key(rng)
    _write(workdir, "app.py", "x = 1\n")

    def broken_scan(*args, **kwargs):
        raise RuntimeError(f"awaria przy {key}")

    monkeypatch.setattr(scanner, "scan_paths", broken_scan)
    # Act
    result = run_cli(["scan", "app.py"])
    # Assert — fail-closed i brak wycieku treści wyjątku
    assert result.code == 2
    assert "błąd wewnętrzny" in result.err
    assert key[4:] not in result.err + result.out


def test_missing_path_exit_code_2(workdir):
    # Act
    result = run_cli(["scan", "nie_istnieje.py"])
    # Assert
    assert result.code == 2
    assert "nie_istnieje.py" in result.err


def test_staged_with_paths_is_rejected(workdir):
    # Act
    result = run_cli(["scan", "--staged", "app.py"], runner=Mock())
    # Assert
    assert result.code == 2


@pytest.mark.parametrize("argv", [[], ["nieznana-komenda"], ["scan", "--format", "xml"]])
def test_invalid_command_line_exit_code_2(argv, workdir):
    # Act
    result = run_cli(argv)
    # Assert
    assert result.code == 2


def test_default_scan_path_is_current_directory(workdir, rng):
    # Arrange
    _write(workdir, "app.py", f"key = {fs.aws_access_key(rng)}\n")
    # Act
    result = run_cli(["scan"])
    # Assert
    assert result.code == 1


# ---------------------------------------------------------------- REQ-06 format


def test_finding_message_format(workdir, rng):
    # Arrange — klucz w linii 2, kolumnie 7
    key = fs.aws_access_key(rng)
    _write(workdir, "app.py", f"import os\naws = {key}\n")
    # Act
    result = run_cli(["scan", "app.py"])
    # Assert
    pattern = re.compile(
        r"^app\.py:2:7  \[AWS_ACCESS_KEY\]  AKIA…\(20 znaków\)  → (?P<hint>.+)$", re.MULTILINE
    )
    match = pattern.search(result.out)
    assert match is not None, result.out
    hint = match.group("hint")
    assert "zmiennej środowiskowej" in hint
    assert "baseline accept" in hint
    assert key[4:] not in result.out


def test_too_large_file_is_reported_as_warning(workdir, rng):
    # Arrange
    _write(workdir, "duzy.txt", f"key = {fs.aws_access_key(rng)}\n")
    # Act
    result = run_cli(["scan", "duzy.txt"], environ={"COMMITSEAL_MAX_FILE_BYTES": "10"})
    # Assert — plik pominięty, ale NIE po cichu
    assert "SKIPPED_TOO_LARGE" in result.out
    assert "duzy.txt" in result.out
    assert result.code == 0


# ---------------------------------------------------------------- JSON


def test_json_output_keys_and_no_secret(workdir, rng):
    # Arrange
    key = fs.aws_access_key(rng)
    _write(workdir, "app.py", f"key = {key}\n")
    # Act
    result, data = _json_run(["scan", "app.py"])
    # Assert
    assert result.code == 1
    (item,) = data["findings"]
    assert set(item) == {
        "path", "line", "column", "rule_id", "severity", "verdict", "masked", "fingerprint",
    }
    assert (item["rule_id"], item["verdict"], item["line"], item["column"]) == (
        "AWS_ACCESS_KEY", "BLOCK", 1, 7,
    )
    assert data["summary"]["block"] == 1
    assert data["summary"]["exit_code"] == 1
    assert key[4:] not in result.out


def test_json_summary_lists_skipped_files(workdir):
    # Arrange
    (workdir / "obraz.bin").write_bytes(b"\x00\x01\x02")
    # Act
    _, data = _json_run(["scan", "obraz.bin"])
    # Assert
    assert data["summary"]["skipped"] == [{"path": "obraz.bin", "status": "SKIPPED_BINARY"}]


# ---------------------------------------------------------------- konfiguracja (monkeypatch.setenv)


def test_env_entropy_threshold_changes_result(workdir, monkeypatch, rng):
    # Arrange — 20 różnych znaków: entropia log2(20) ≈ 4.32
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
    # Arrange
    _write(workdir, "app.py", "x = 1\n")
    monkeypatch.setenv("COMMITSEAL_ENTROPY_THRESHOLD", raw)
    # Act
    result = run_cli(["scan", "app.py"], environ=dict(os.environ))
    # Assert
    assert result.code == 2
    assert "COMMITSEAL_ENTROPY_THRESHOLD" in result.err


def test_process_environment_is_used_by_default(workdir, monkeypatch):
    # Arrange — bez wstrzykniętego environ CLI czyta os.environ
    _write(workdir, "app.py", "x = 1\n")
    monkeypatch.setenv("COMMITSEAL_MAX_FILE_BYTES", "abc")
    out, err = io.StringIO(), io.StringIO()
    # Act
    code = cli.main(["scan", "app.py"], stdout=out, stderr=err)
    # Assert
    assert code == 2


# ---------------------------------------------------------------- git (Mock runnera)


def test_git_missing_exit_code_2(workdir):
    # Arrange
    runner = Mock(side_effect=FileNotFoundError("git"))
    # Act
    result = run_cli(["scan", "--staged"], runner=runner)
    # Assert
    assert result.code == 2
    assert "nie znaleziono git" in result.err
    runner.assert_called_once()
    (args,), _ = runner.call_args
    assert isinstance(args, list)  # lista argumentów, nie napis dla powłoki


def test_staged_scan_reads_content_from_index(workdir, rng):
    # Arrange — runner udaje gita: jeden plik w indeksie z kluczem
    key = fs.aws_access_key(rng)
    calls = []

    def fake_git(args):
        calls.append(args)
        if args[0] == "diff":
            return "zażółć gęślą.txt\0".encode()
        if args == ["show", ":zażółć gęślą.txt"]:
            return f"x = {key}\n".encode()
        raise AssertionError(args)

    # Act
    result = run_cli(["scan", "--staged"], runner=fake_git)
    # Assert
    assert result.code == 1
    assert calls[0] == ["diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"]
    assert ["show", ":zażółć gęślą.txt"] in calls


def test_git_command_failure_exit_code_2(workdir):
    # Arrange
    runner = Mock(side_effect=GitError("not a git repository"))
    # Act
    result = run_cli(["scan", "--staged"], runner=runner)
    # Assert
    assert result.code == 2
    assert "not a git repository" in result.err


# ---------------------------------------------------------------- baseline przez CLI


def _fingerprint_of_only_finding(argv):
    _, data = _json_run(argv)
    (item,) = data["findings"]
    return item["fingerprint"]


def test_baseline_accept_then_scan_passes(workdir, rng):
    # Arrange
    _write(workdir, "app.py", f"key = {fs.aws_access_key(rng)}\n")
    fp = _fingerprint_of_only_finding(["scan", "app.py"])
    # Act
    accepted = run_cli(["baseline", "accept", fp, "--reason", "klucz z dokumentacji", "app.py"])
    rescan, data = _json_run(["scan", "app.py"])
    # Assert
    assert accepted.code == 0
    assert rescan.code == 0
    assert data["findings"][0]["verdict"] == "IGNORE"
    assert data["summary"]["known"] == 1
    stored = json.loads((workdir / ".commitseal-baseline.json").read_text(encoding="utf-8"))
    assert stored["entries"][0]["added"] == "2026-12-11"


def test_baseline_accept_without_reason_exit_code_2(workdir, rng):
    # Arrange
    _write(workdir, "app.py", f"key = {fs.aws_access_key(rng)}\n")
    fp = _fingerprint_of_only_finding(["scan", "app.py"])
    # Act
    result = run_cli(["baseline", "accept", fp, "app.py"])
    # Assert
    assert result.code == 2
    assert "uzasadnienie" in result.err
    assert not (workdir / ".commitseal-baseline.json").exists()


def test_baseline_accept_unknown_fingerprint_exit_code_2(workdir):
    # Arrange
    _write(workdir, "app.py", "x = 1\n")
    # Act
    result = run_cli(["baseline", "accept", "0" * 16, "--reason", "test", "app.py"])
    # Assert
    assert result.code == 2


def test_baseline_audit_lists_stale_entries(workdir, rng):
    # Arrange
    path = _write(workdir, "app.py", f"key = {fs.aws_access_key(rng)}\n")
    fp = _fingerprint_of_only_finding(["scan", "app.py"])
    run_cli(["baseline", "accept", fp, "--reason", "test", "app.py"])
    path.write_text("x = 1\n", encoding="utf-8")
    # Act
    result = run_cli(["baseline", "audit", "app.py"])
    # Assert
    assert result.code == 0
    assert fp in result.out
    assert "NIEAKTUALNE" in result.out


def test_corrupted_baseline_exit_code_2(workdir):
    # Arrange
    _write(workdir, "app.py", "x = 1\n")
    _write(workdir, ".commitseal-baseline.json", "{zepsuty")
    # Act
    result = run_cli(["scan", "app.py"])
    # Assert
    assert result.code == 2


# ---------------------------------------------------------------- python -m commitseal


def test_module_entry_point(workdir, rng):
    # Arrange
    _write(workdir, "app.py", f"key = {fs.aws_access_key(rng)}\n")
    # Act
    completed = subprocess.run(
        [sys.executable, "-m", "commitseal", "scan", "app.py"],
        capture_output=True, text=True, check=False,
        env={"PYTHONPATH": str(Path(cli.__file__).parents[1]), "PYTHONIOENCODING": "utf-8"},
    )
    # Assert
    assert completed.returncode == 1
    assert "AWS_ACCESS_KEY" in completed.stdout
