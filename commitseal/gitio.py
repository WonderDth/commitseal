"""F8 — komunikacja z Gitem przez WSTRZYKIWANY runner (testy podmieniają go na Mock).

Zasady: tylko lista argumentów, nigdy `shell=True` (SAST); treść plików z INDEKSU
(`git show :ścieżka`), nie z dysku — inaczej sekret zastage'owany i usunięty z working
tree przeszedłby przez hook (ryzyko R4).
"""

import stat
# Bandit B404/B603/B607 przejrzane ręcznie: wyłącznie lista argumentów (nigdy shell=True),
# a `git` celowo z PATH użytkownika.
import subprocess  # nosec B404
from collections.abc import Callable, Sequence
from pathlib import Path

from commitseal.errors import GitError, GitNotFoundError, HookExistsError

GitRunner = Callable[[list[str]], bytes]
PATH_ENCODING_ERRORS = "surrogateescape"   # dowolne bajty nazw plików przechodzą w obie strony
HOOK_NAME = "pre-commit"
HOOK_SCRIPT = (
    "#!/bin/sh\n"
    "# CommitSeal: blokuje commit, gdy w zmianach jest sekret (kod != 0 = commit odrzucony).\n"
    "python3 -m commitseal scan --staged\n"
)
EXECUTABLE_BITS = stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH


def default_runner(args: list[str]) -> bytes:
    """Uruchamia `git <args>` i zwraca stdout; niezerowy kod → GitError."""
    completed = subprocess.run(  # nosec B603 B607
        ["git", *args], capture_output=True, check=False
    )
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"git {args[0]} zakończył się kodem {completed.returncode}: {detail}")
    return completed.stdout


def run_git(args: Sequence[str], runner: GitRunner) -> bytes:
    """Wywołuje runner; brak programu git → GitNotFoundError."""
    try:
        return runner(list(args))
    except FileNotFoundError as exc:
        raise GitNotFoundError(
            "nie znaleziono git — zainstaluj Git lub sprawdź zmienną PATH"
        ) from exc


def list_staged_paths(runner: GitRunner = default_runner) -> list[str]:
    """Pliki dodane/skopiowane/zmienione w indeksie (-z: spacje i polskie znaki w nazwach)."""
    output = run_git(["diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"], runner)
    names = output.decode("utf-8", errors=PATH_ENCODING_ERRORS).split("\0")
    return [name for name in names if name]


def read_staged(path: str, runner: GitRunner = default_runner) -> bytes:
    """Treść pliku z indeksu Git (to, co naprawdę trafi do commita)."""
    return run_git(["show", f":{path}"], runner)


def hooks_dir(runner: GitRunner = default_runner) -> Path:
    """Katalog hooków repozytorium (zwykle .git/hooks; uwzględnia worktree i core.hooksPath)."""
    output = run_git(["rev-parse", "--git-path", "hooks"], runner)
    return Path(output.decode("utf-8", errors=PATH_ENCODING_ERRORS).strip())


def install_pre_commit_hook(runner: GitRunner = default_runner, force: bool = False) -> Path:
    """Tworzy hook pre-commit. Istniejącego hooka nie nadpisuje bez `force`."""
    hook = hooks_dir(runner) / HOOK_NAME
    if hook.exists() and not force:
        raise HookExistsError(
            f"hook już istnieje: {hook} — nie nadpisuję cudzej konfiguracji; "
            "użyj --force, aby go zastąpić"
        )
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(HOOK_SCRIPT, encoding="utf-8")
    hook.chmod(hook.stat().st_mode | EXECUTABLE_BITS)
    return hook
