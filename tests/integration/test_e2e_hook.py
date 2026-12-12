"""E2E: `install-hook` i prawdziwy `git commit` (TC-18, ryzyka R4, R6)."""

import pytest

from tests.helpers import fake_secrets as fs
from tests.integration.conftest import git

pytestmark = pytest.mark.integration


def _hook_path(repo):
    return repo / ".git" / "hooks" / "pre-commit"


def _commit_count(repo):
    result = git(repo, "rev-list", "--count", "HEAD", check=False)
    return int(result.stdout.strip()) if result.returncode == 0 else 0


def test_install_hook_refuses_to_overwrite_existing_hook(git_repo, run_cli):
    # Arrange: cudzy hook już istnieje
    hook = _hook_path(git_repo)
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho cudzy hook\n", encoding="utf-8")
    # Act
    refused = run_cli("install-hook")
    forced = run_cli("install-hook", "--force")
    # Assert: bez --force nie niszczymy cudzej konfiguracji
    assert refused.code == 2
    assert "--force" in refused.err
    assert forced.code == 0
    assert "python3 -m commitseal scan --staged" in hook.read_text(encoding="utf-8")


def test_commit_blocked_by_hook(git_repo, run_cli, hook_env, rng):
    # Arrange
    key = fs.aws_access_key(rng)
    assert run_cli("install-hook").code == 0
    path = git_repo / "config.py"
    path.write_text(f"KEY = {key}\n", encoding="utf-8")
    git(git_repo, "add", "config.py")
    # Act
    blocked = git(git_repo, "commit", "-m", "proba 1", check=False, env=hook_env)
    path.write_text("KEY = os.environ['KEY']\n", encoding="utf-8")
    git(git_repo, "add", "config.py")
    fixed = git(git_repo, "commit", "-m", "proba 2", check=False, env=hook_env)
    # Assert: pierwszy commit odrzucony z zamaskowanym kluczem, poprawiony przechodzi
    output = blocked.stdout + blocked.stderr
    assert blocked.returncode != 0
    assert "AKIA…(20 znaków)" in output
    assert key[4:] not in output
    assert fixed.returncode == 0, fixed.stdout + fixed.stderr
    assert _commit_count(git_repo) == 1
