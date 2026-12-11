"""F3 — wykluczenia (redukcja fałszywych alarmów, ryzyko R3).

Świadoma decyzja: tokeny czysto szesnastkowe nie są zgłaszane przez HIGH_ENTROPY
(koszt: FN dla sekretów w hex; zysk: brak setek alarmów na git SHA i sha256).
"""

import re

_HEX = re.compile(r"[0-9a-fA-F]+")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_SRI_PREFIXES = ("sha256-", "sha384-", "sha512-")

# data URI: „data:<typ>/<podtyp>[;parametry],” — \b odrzuca np. „metadata:”
_DATA_URI = re.compile(r"\bdata:[a-z]+/[a-z0-9.+-]+[;,]", re.IGNORECASE)

# Szablony obejmujące CAŁĄ wartość: ${...}, {{...}}, <...>
_TEMPLATE = re.compile(r"\$\{.*\}|\{\{.*\}\}|<.*>")
PLACEHOLDER_MARKERS = (
    "changeme", "example", "placeholder", "your_", "twoj", "dummy", "xxxx", "****", "todo",
)


def is_excluded_token(token: str) -> bool:
    """Czy token HIGH_ENTROPY jest znanym niesekretnym formatem (hex, UUID, integrity)."""
    return (
        _HEX.fullmatch(token) is not None
        or _UUID.fullmatch(token) is not None
        or token.startswith(_SRI_PREFIXES)
    )


def contains_data_uri(line: str) -> bool:
    """Czy linia zawiera data URI (wtedy HIGH_ENTROPY jej nie zgłasza)."""
    return _DATA_URI.search(line) is not None


def is_placeholder(value: str) -> bool:
    """Czy wartość przypisania to placeholder, a nie prawdziwy sekret."""
    stripped = value.strip()
    if not stripped or _TEMPLATE.fullmatch(stripped):
        return True
    lowered = stripped.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)
