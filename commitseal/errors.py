"""Wyjątki narzędzia. Każdy z nich kończy CLI kodem 2 (fail-closed)."""


class CommitSealError(Exception):
    """Błąd narzędzia z komunikatem dla użytkownika (bez wartości sekretów)."""


class ConfigError(CommitSealError):
    """Niepoprawna konfiguracja (F10)."""


class BaselineError(CommitSealError):
    """Niepoprawny plik baseline lub odmowa akceptacji (F7)."""


class GitError(CommitSealError):
    """Błąd wywołania gita (F8)."""


class GitNotFoundError(GitError):
    """Program git nie jest dostępny."""


class HookExistsError(CommitSealError):
    """Hook pre-commit już istnieje, a nie podano --force."""
