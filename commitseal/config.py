"""Konfiguracja: wszystkie stałe domyślne w jednym miejscu + ustawienia skanu.

Odczyt zmiennych środowiskowych (F10) zostanie dodany w ETAPIE 3.
"""

from dataclasses import dataclass

# F2 — entropia
ENTROPY_THRESHOLD = 4.0          # bit/znak
ENTROPY_PRECISION = 6            # miejsca po przecinku przy porównaniu (float na granicy)
MIN_ENTROPY_TOKEN_LENGTH = 20    # krótsze tokeny nie są oceniane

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
