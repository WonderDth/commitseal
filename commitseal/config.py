"""Konfiguracja: wszystkie stałe domyślne w jednym miejscu + ustawienia skanu (F10)."""

import math
from collections.abc import Mapping
from dataclasses import dataclass

from commitseal.errors import ConfigError

# F2 — entropia
ENTROPY_THRESHOLD = 4.0          # bit/znak
ENTROPY_PRECISION = 6            # miejsca po przecinku przy porównaniu (float na granicy)
MIN_ENTROPY_TOKEN_LENGTH = 20    # krótsze tokeny nie są oceniane
WORD_LIKE_MIN_AVG_PART = 4.5     # średnia długość „słowa” w tokenie, od której token uznajemy
                                 # za zbudowany ze słów (identyfikator, URL, ścieżka) — F3, D-03

# F1 — reguła GENERIC_ASSIGNMENT
GENERIC_MIN_VALUE_LENGTH = 8

# F5 — maskowanie
MASK_VISIBLE_CHARS = 4           # ile pierwszych znaków sekretu wolno pokazać
MASK_MIN_LENGTH_TO_REVEAL = 8    # krótsze sekrety: zero widocznych znaków

# F4 — pliki
BINARY_SNIFF_BYTES = 8192        # NUL w indeksach 0..8191 → plik binarny
MAX_FILE_BYTES = 1_048_576       # 1 MiB; większe pliki pomijane z ostrzeżeniem
SKIPPED_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
)

# F6 — znacznik wyjątku w linii
IGNORE_MARKER = "commitseal:ignore"


@dataclass(frozen=True)
class ScanSettings:
    """Parametry skanu, które można zmienić konfiguracją (F10)."""

    entropy_threshold: float = ENTROPY_THRESHOLD
    max_file_bytes: int = MAX_FILE_BYTES


DEFAULT_SETTINGS = ScanSettings()


# F10 — zmienne środowiskowe
ENV_ENTROPY_THRESHOLD = "COMMITSEAL_ENTROPY_THRESHOLD"
ENV_MAX_FILE_BYTES = "COMMITSEAL_MAX_FILE_BYTES"


def _positive_float(name: str, raw: str) -> float:
    try:
        value = float(raw)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value <= 0:
        raise ConfigError(f"{name}={raw!r}: oczekiwano skończonej liczby dodatniej, np. 4.0")
    return value


def _positive_int(name: str, raw: str) -> int:
    try:
        value = int(raw.strip())
    except ValueError:
        value = 0
    if value <= 0:
        raise ConfigError(f"{name}={raw!r}: oczekiwano dodatniej liczby całkowitej bajtów")
    return value


def load_settings(environ: Mapping[str, str]) -> ScanSettings:
    """Ustawienia ze zmiennych środowiskowych.

    Niepoprawna wartość → ConfigError (kod 2), a NIE cichy powrót do domyślnej (fail-closed).
    """
    threshold = ENTROPY_THRESHOLD
    max_bytes = MAX_FILE_BYTES
    if ENV_ENTROPY_THRESHOLD in environ:
        threshold = _positive_float(ENV_ENTROPY_THRESHOLD, environ[ENV_ENTROPY_THRESHOLD])
    if ENV_MAX_FILE_BYTES in environ:
        max_bytes = _positive_int(ENV_MAX_FILE_BYTES, environ[ENV_MAX_FILE_BYTES])
    return ScanSettings(entropy_threshold=threshold, max_file_bytes=max_bytes)
