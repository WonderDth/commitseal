"""E2E: `install-hook` + prawdziwy `git commit` (TC-18, ryzyka R4, R6)."""

import os
import stat

import pytest

from tests.helpers import fake_secrets as fs
from tests.integration.conftest import git

pytestmark = pytest.mark.integration

HOOK_COMMAND = "python3 -m commitseal scan --staged"


def _hook_path(repo):
    return repo / ".git" / "hooks" / "pre-commit"


def _has_commit(repo):
    return git(repo, "rev-parse", "--verify", "-q", "HEAD", check=False).returncode == 0


# ---------------------------------------------------------------- install-hook


def test_install_hook_creates_executable_script(git_repo, run_cli):
    # Act
    result = run_cli("install-hook")
    # Assert
    assert result.code == 0
    hook = _hook_path(git_repo)
    content = hook.read_text(encoding="utf-8")
    assert content.startswith("#!/bin/sh\n")
    assert HOOK_COMMAND in content
    assert hook.stat().st_mode & stat.S_IXUSR


def test_install_hook_refuses_to_overwrite_existing_hook(git_repo, run_cli):
    # Arrange — cudzy hook już istnieje
    hook = _hook_path(git_repo)
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho cudzy hook\n", encoding="utf-8")
    # Act
    result = run_cli("install-hook")
    # Assert — nie niszczymy cudzej konfiguracji
    assert result.code == 2
    assert "--force" in result.err
    assert "cudzy hook" in hook.read_text(encoding="utf-8")


def test_install_hook_force_overwrites(git_repo, run_cli):
    # Arrange
    hook = _hook_path(git_repo)
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho cudzy hook\n", encoding="utf-8")
    # Act
    result = run_cli("install-hook", "--force")
    # Assert
    assert result.code == 0
    content = hook.read_text(encoding="utf-8")
    assert "cudzy hook" not in content
    assert HOOK_COMMAND in content
    assert os.access(hook, os.X_OK)


def test_install_hook_outside_repository_is_error(tmp_path, monkeypatch, run_cli):
    # Arrange
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    outside = tmp_path / "poza_repo"
    outside.mkdir()
    monkeypatch.chdir(outside)
    # Act
    result = run_cli("install-hook")
    # Assert
    assert result.code == 2


# ---------------------------------------------------------------- prawdziwy git commit


def test_commit_blocked_by_hook(git_repo, run_cli, hook_env, rng):
    # Arrange
    key = fs.aws_access_key(rng)
    assert run_cli("install-hook").code == 0
    (git_repo / "config.py").write_text(f"KEY = {key}\n", encoding="utf-8")
    git(git_repo, "add", "config.py")
    # Act
    commit = git(git_repo, "commit", "-m", "dodaj konfiguracje", check=False, env=hook_env)
    # Assert — commit odrzucony, historia pusta, sekret zamaskowany w komunikacie
    output = commit.stdout + commit.stderr
    assert commit.returncode != 0
    assert not _has_commit(git_repo)
    assert "AKIA…(20 znaków)" in output
    assert key[4:] not in output


def test_clean_commit_passes_hook(git_repo, run_cli, hook_env):
    # Arrange
    assert run_cli("install-hook").code == 0
    (git_repo / "app.py").write_text("print('czysto')\n", encoding="utf-8")
    git(git_repo, "add", "app.py")
    # Act
    commit = git(git_repo, "commit", "-m", "czysty commit", check=False, env=hook_env)
    # Assert
    assert commit.returncode == 0, commit.stdout + commit.stderr
    assert _has_commit(git_repo)


def test_commit_passes_after_secret_removed_from_index(git_repo, run_cli, hook_env, rng):
    # Arrange — pierwsza próba zablokowana, programista poprawia plik i dodaje go ponownie
    assert run_cli("install-hook").code == 0
    path = git_repo / "config.py"
    path.write_text(f"KEY = {fs.aws_access_key(rng)}\n", encoding="utf-8")
    git(git_repo, "add", "config.py")
    blocked = git(git_repo, "commit", "-m", "proba 1", check=False, env=hook_env)
    path.write_text("KEY = os.environ['KEY']\n", encoding="utf-8")
    git(git_repo, "add", "config.py")
    # Act
    fixed = git(git_repo, "commit", "-m", "proba 2", check=False, env=hook_env)
    # Assert
    assert blocked.returncode != 0
    assert fixed.returncode == 0, fixed.stdout + fixed.stderr
    assert git(git_repo, "rev-list", "--count", "HEAD").stdout.strip() == "1"


def test_hook_fails_closed_on_tool_error(git_repo, run_cli, hook_env):
    # Arrange — zła konfiguracja w środowisku hooka → kod 2 → commit zablokowany
    assert run_cli("install-hook").code == 0
    (git_repo / "app.py").write_text("print('czysto')\n", encoding="utf-8")
    git(git_repo, "add", "app.py")
    env = {**hook_env, "COMMITSEAL_ENTROPY_THRESHOLD": "abc"}
    # Act
    commit = git(git_repo, "commit", "-m", "x", check=False, env=env)
    # Assert
    assert commit.returncode != 0
    assert not _has_commit(git_repo)
    assert "COMMITSEAL_ENTROPY_THRESHOLD" in commit.stdout + commit.stderr
