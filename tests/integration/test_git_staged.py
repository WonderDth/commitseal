"""Skan indeksu Git z prawdziwym gitem (TC-17, ryzyko R4)."""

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


def test_index_vs_working_tree_clean_index_dirty_disk(git_repo, run_cli, rng):
    # Arrange: w indeksie czysta wersja, klucz dopisany tylko na dysku
    path = _write(git_repo, "app.py", "print('ok')\n")
    git(git_repo, "add", "app.py")
    path.write_text(f"print('ok')\nKEY = {fs.aws_access_key(rng)}\n", encoding="utf-8")
    # Act / Assert: do commita trafi czysta wersja
    assert run_cli("scan", "--staged").code == 0


def test_index_vs_working_tree(git_repo, run_cli, rng):
    # Arrange: w indeksie wersja z kluczem, klucz usunięty tylko z dysku
    path = _write(git_repo, "app.py", f"KEY = {fs.aws_access_key(rng)}\n")
    git(git_repo, "add", "app.py")
    path.write_text("KEY = os.environ['KEY']\n", encoding="utf-8")
    # Act / Assert: skan z dysku przepuściłby sekret, skan indeksu go blokuje
    assert run_cli("scan", "--staged").code == 1


def test_deleted_file_in_index_is_ignored(git_repo, run_cli, rng):
    # Arrange: plik z kluczem był w historii, teraz jest usuwany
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
