"""F3 — wykluczenia (redukcja fałszywych alarmów, ryzyko R3).

Świadoma decyzja: tokeny czysto szesnastkowe nie są zgłaszane przez HIGH_ENTROPY
(koszt: FN dla sekretów w hex; zysk: brak setek alarmów na git SHA i sha256).
"""

import re

from commitseal.config import WORD_LIKE_MIN_AVG_PART

_HEX = re.compile(r"[0-9a-fA-F]+")
_UUID_PATTERN = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_UUID = re.compile(_UUID_PATTERN)
_SRI_PREFIXES = ("sha256-", "sha384-", "sha512-")

# UUID lub długi ciąg hex (md5 = 32, sha1 = 40, sha256 = 64) OSADZONY w dłuższym tokenie,
# np. „request_id=<uuid>” albo „/api/orders/<uuid>/items” (znaki = / - należą do tokenu).
MIN_EMBEDDED_HEX = 32
_EMBEDDED_FORMAT = re.compile(rf"{_UUID_PATTERN}|[0-9a-fA-F]{{{MIN_EMBEDDED_HEX},}}")
_CUT_EDGE_CHARS = "/=_-"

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


def split_known_formats(token: str) -> list[tuple[int, str]]:
    """Fragmenty tokenu po wycięciu osadzonych UUID i długich ciągów hex: [(przesunięcie, tekst)].

    Token bez osadzonych formatów zwracany jest bez zmian. Separatory na krawędziach
    cięcia (/ = _ -) są obcinane, żeby „/items” nie sklejało się z sąsiednim fragmentem.
    """
    cuts = list(_EMBEDDED_FORMAT.finditer(token))
    if not cuts:
        return [(0, token)]
    fragments, position = [], 0
    for match in cuts:
        fragments.append((position, token[position:match.start()]))
        position = match.end()
    fragments.append((position, token[position:]))
    return [_strip_edges(offset, text) for offset, text in fragments if text.strip(_CUT_EDGE_CHARS)]


def _strip_edges(offset: int, text: str) -> tuple[int, str]:
    stripped = text.lstrip(_CUT_EDGE_CHARS)
    return offset + len(text) - len(stripped), stripped.rstrip(_CUT_EDGE_CHARS)


# „Słowo” w tokenie: Wielka+małe (Revenue), same małe (user) albo blok wielkich (HTTP, MAX).
_WORD_PART = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")


def looks_like_words(token: str) -> bool:
    """Czy token jest zbudowany ze słów (camelCase, snake_case, segmenty URL/ścieżki).

    Losowy klucz ma litery w krótkich, przypadkowych kawałkach (śr. ~2 znaki), a identyfikator
    czy ścieżka — w długich słowach. Entropia per znak tego nie widzi: długi identyfikator
    z wieloma różnymi literami ma H ≈ 4.0–4.4 (fałszywe alarmy w przebiegu 1 korpusu, D-03).
    Koszt (FN): losowe sekrety z samych małych liter i cyfr bywają uznane za „słowa”.
    """
    parts = _WORD_PART.findall(token)
    if not parts:
        return False
    return sum(map(len, parts)) / len(parts) >= WORD_LIKE_MIN_AVG_PART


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
