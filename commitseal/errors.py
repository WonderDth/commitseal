"""Wyjątki narzędzia. Każdy z nich kończy CLI kodem 2 (fail-closed)."""


class CommitSealError(Exception):
    """Błąd narzędzia z komunikatem dla użytkownika (bez wartości sekretów)."""


class ConfigError(CommitSealError):
    """Niepoprawna konfiguracja."""


class BaselineError(CommitSealError):
    """Niepoprawny plik baseline lub odmowa akceptacji."""


class GitError(CommitSealError):
    """Błąd wywołania gita."""


class GitNotFoundError(GitError):
    """Program git nie jest dostępny."""


class HookExistsError(CommitSealError):
    """Hook pre-commit już istnieje, a nie podano --force."""
