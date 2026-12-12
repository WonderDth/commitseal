"""Fixtury testów integracyjnych: prawdziwe repozytorium Git w katalogu tymczasowym."""

import io
import os
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

import commitseal
from commitseal import cli

PROJECT_ROOT = Path(commitseal.__file__).resolve().parents[1]


def git(repo, *args, check=True, env=None):
    """Uruchamia git w repozytorium testowym (lista argumentów, bez powłoki)."""
    # git i hook (PYTHONIOENCODING=utf-8) piszą w UTF-8; bez jawnego kodowania Windows
    # dekodowałby wyjście jako cp1252 i polskie znaki oraz „…” byłyby zniekształcone.
    return subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, encoding="utf-8",
        check=check, env=env,
    )


@pytest.fixture
def git_repo(tmp_path, monkeypatch):
    """Świeże repo: `git init`, lokalne user.name/email, odcięta konfiguracja globalna."""
    if shutil.which("git") is None:
        pytest.skip("brak programu git w PATH")
    # Globalny core.hooksPath czy podpisywanie commitów użytkownika nie mogą wpływać na testy.
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "Test CommitSeal")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "commit.gpgsign", "false")
    monkeypatch.chdir(repo)
    return repo


class CliRun:
    """Wynik wywołania CLI w procesie testów."""

    def __init__(self, code, out, err):
        self.code, self.out, self.err = code, out, err


@pytest.fixture
def run_cli():
    """CLI z prawdziwym runnerem gita (bez Mocków)."""

    def _run(*argv):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(list(argv), stdout=out, stderr=err, today=date(2026, 12, 11))
        return CliRun(code, out.getvalue(), err.getvalue())

    return _run


@pytest.fixture
def hook_env():
    """Środowisko dla `git commit` z hookiem: `python3` z venv testów i pakiet w PYTHONPATH."""
    env = dict(os.environ)
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    env["PYTHONIOENCODING"] = "utf-8"
    return env
