"""F5 — maskowanie sekretów. Pełna wartość sekretu NIGDY nie trafia do wyjścia (REQ-03)."""

from commitseal.config import MASK_MIN_LENGTH_TO_REVEAL, MASK_VISIBLE_CHARS

PRIVATE_KEY_RULE = "PRIVATE_KEY"
ELLIPSIS = "…"


def mask_secret(secret: str, rule_id: str | None = None) -> str:
    """Zwraca bezpieczną reprezentację sekretu.

    - klucz prywatny: sam nagłówek PEM (dopasowanie reguły i tak obejmuje tylko nagłówek),
    - długość ≥ 8: pierwsze 4 znaki + „…(N znaków)”,
    - długość < 8: „…(N znaków)”.
    """
    if rule_id == PRIVATE_KEY_RULE:
        return secret
    length = len(secret)
    visible = secret[:MASK_VISIBLE_CHARS] if length >= MASK_MIN_LENGTH_TO_REVEAL else ""
    return f"{visible}{ELLIPSIS}({length} znaków)"
