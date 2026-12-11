"""F8 — skan indeksu Git z prawdziwym gitem (TC-17, ryzyko R4)."""

import pytest

from tests.helpers import fake_secrets as fs
from tests.integration.conftest import git

pytestmark = pytest.mark.integration


def _write(repo, name, text):
    path = repo / name
    path.write_text(text, encoding="utf-8")
    return path


def test_staged_file_with_aws_key_blocks(git_repo, run_cli, rng):
    # Arrange
    key = fs.aws_access_key(rng)
    _write(git_repo, "config.py", f"KEY = {key}\n")
    git(git_repo, "add", "config.py")
    # Act
    result = run_cli("scan", "--staged")
    # Assert
    assert result.code == 1
    assert "config.py:1:7  [AWS_ACCESS_KEY]" in result.out
    assert key[4:] not in result.out


def test_empty_index_passes(git_repo, run_cli):
    # Act
    result = run_cli("scan", "--staged")
    # Assert
    assert result.code == 0


def test_index_vs_working_tree_clean_index_dirty_disk(git_repo, run_cli, rng):
    # Arrange — (a) w indeksie czysta wersja, klucz dopisany tylko na dysku
    path = _write(git_repo, "app.py", "print('ok')\n")
    git(git_repo, "add", "app.py")
    path.write_text(f"print('ok')\nKEY = {fs.aws_access_key(rng)}\n", encoding="utf-8")
    # Act
    result = run_cli("scan", "--staged")
    # Assert — do commita trafi czysta wersja
    assert result.code == 0


def test_index_vs_working_tree(git_repo, run_cli, rng):
    # Arrange — (b) w indeksie wersja z kluczem, klucz usunięty tylko z dysku
    path = _write(git_repo, "app.py", f"KEY = {fs.aws_access_key(rng)}\n")
    git(git_repo, "add", "app.py")
    path.write_text("KEY = os.environ['KEY']\n", encoding="utf-8")
    # Act
    result = run_cli("scan", "--staged")
    # Assert — skan z dysku przepuściłby sekret; skan indeksu go blokuje
    assert result.code == 1


def test_deleted_file_in_index_is_ignored(git_repo, run_cli, rng):
    # Arrange — plik z kluczem był w historii (commit bez hooka), teraz jest usuwany
    _write(git_repo, "stary.py", f"KEY = {fs.aws_access_key(rng)}\n")
    git(git_repo, "add", "stary.py")
    git(git_repo, "commit", "-q", "-m", "stan poczatkowy")
    git(git_repo, "rm", "-q", "stary.py")
    # Act
    result = run_cli("scan", "--staged")
    # Assert
    assert result.code == 0
    assert "stary.py" not in result.out


def test_filename_with_space_and_polish_characters(git_repo, run_cli, rng):
    # Arrange
    name = "zażółć gęślą.txt"
    _write(git_repo, name, f"token = {fs.github_token(rng)}\n")
    git(git_repo, "add", name)
    # Act
    result = run_cli("scan", "--staged")
    # Assert
    assert result.code == 1
    assert f"{name}:1:9  [GITHUB_TOKEN]" in result.out


def test_file_in_subdirectory(git_repo, run_cli, rng):
    # Arrange
    (git_repo / "src" / "pkg").mkdir(parents=True)
    _write(git_repo, "src/pkg/settings.py", f"KEY = {fs.stripe_live_key(rng)}\n")
    git(git_repo, "add", "src")
    # Act
    result = run_cli("scan", "--staged")
    # Assert
    assert result.code == 1
    assert "src/pkg/settings.py:1:7  [STRIPE_LIVE_KEY]" in result.out


def test_staged_binary_file_is_skipped(git_repo, run_cli):
    # Arrange
    (git_repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00binarne")
    git(git_repo, "add", "logo.png")
    # Act
    result = run_cli("scan", "--staged", "--format", "json")
    # Assert
    assert result.code == 0
    assert '"SKIPPED_BINARY"' in result.out


def test_staged_scan_outside_repository_is_error(tmp_path, monkeypatch, run_cli):
    # Arrange — katalog bez repozytorium (konfiguracja globalna odcięta)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    outside = tmp_path / "poza_repo"
    outside.mkdir()
    monkeypatch.chdir(outside)
    # Act
    result = run_cli("scan", "--staged")
    # Assert — fail-closed
    assert result.code == 2
