"""Entropia Shannona i decyzja, czy token wygląda na losowy."""

import math
from collections import Counter

from commitseal.config import ENTROPY_PRECISION, ENTROPY_THRESHOLD, MIN_ENTROPY_TOKEN_LENGTH


def shannon_entropy(text: str) -> float:
    """H(s) = -Σ p·log2(p) po znakach, w bitach na znak. Pusty tekst → 0.0."""
    if not text:
        return 0.0
    length = len(text)
    # p·log2(1/p) zamiast -p·log2(p): ten sam wynik, bez „-0.0” dla jednego znaku
    return sum(
        (count / length) * math.log2(length / count) for count in Counter(text).values()
    )


def is_high_entropy(
    entropy: float, length: int, threshold: float = ENTROPY_THRESHOLD
) -> bool:
    """Czy token jest „losowy”: wystarczająco długi i o entropii ≥ progu.

    round() chroni przed błędami float na granicy (np. 3.9999999999 zamiast 4.0).
    """
    return length >= MIN_ENTROPY_TOKEN_LENGTH and round(entropy, ENTROPY_PRECISION) >= threshold
