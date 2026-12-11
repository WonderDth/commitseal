"""F8 — komunikacja z Gitem przez WSTRZYKIWANY runner (testy podmieniają go na Mock).

Zasady: tylko lista argumentów, nigdy `shell=True` (SAST); treść plików z INDEKSU
(`git show :ścieżka`), nie z dysku — inaczej sekret zastage'owany i usunięty z working
tree przeszedłby przez hook (ryzyko R4).
"""

import subprocess  # nosec B404 — wywołania wyłącznie z listą argumentów
from collections.abc import Callable, Sequence

from commitseal.errors import GitError, GitNotFoundError

GitRunner = Callable[[list[str]], bytes]
PATH_ENCODING_ERRORS = "surrogateescape"   # dowolne bajty nazw plików przechodzą w obie strony


def default_runner(args: list[str]) -> bytes:
    """Uruchamia `git <args>` i zwraca stdout; niezerowy kod → GitError."""
    completed = subprocess.run(  # nosec B603 B607 — lista argumentów, bez powłoki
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
