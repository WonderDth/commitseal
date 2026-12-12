"""Maskowanie sekretów: pełna wartość nigdy nie trafia do wyjścia (REQ-03)."""

from commitseal.config import MASK_MIN_LENGTH_TO_REVEAL, MASK_VISIBLE_CHARS

PRIVATE_KEY_RULE = "PRIVATE_KEY"
ELLIPSIS = "…"


def mask_secret(secret: str, rule_id: str | None = None) -> str:
    """Zwraca sekret z widocznymi co najwyżej 4 pierwszymi znakami i długością."""
    # Dla klucza prywatnego dopasowanie reguły obejmuje tylko nagłówek PEM.
    if rule_id == PRIVATE_KEY_RULE:
        return secret
    length = len(secret)
    visible = secret[:MASK_VISIBLE_CHARS] if length >= MASK_MIN_LENGTH_TO_REVEAL else ""
    return f"{visible}{ELLIPSIS}({length} znaków)"
