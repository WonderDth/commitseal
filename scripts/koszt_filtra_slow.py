#!/usr/bin/env python3
"""Koszt filtra `looks_like_words` (D-03): jaki odsetek LOSOWYCH sekretów filtr uznałby za „słowa”.

Mierzy klasy sekretów spoza korpusu ewaluacyjnego, żeby uczciwie pokazać cenę redukcji FP.
Użycie: python scripts/koszt_filtra_slow.py > docs/wyniki_surowe/koszt_filtra_slow.txt
"""

import base64
import random
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from commitseal.config import WORD_LIKE_MIN_AVG_PART  # noqa: E402
from commitseal.filters import looks_like_words  # noqa: E402

SEED = 2026
SAMPLES = 10_000
LENGTHS = (20, 32, 48)


def _base64(rng: random.Random, length: int) -> str:
    return base64.b64encode(rng.randbytes(length)).decode("ascii")[:length]


def _from(alphabet: str):
    return lambda rng, length: "".join(rng.choice(alphabet) for _ in range(length))


CLASSES = {
    "base64 (A-Za-z0-9+/)": _base64,
    "alfanumeryczne mieszane (A-Za-z0-9)": _from(string.ascii_letters + string.digits),
    "małe litery + cyfry (a-z0-9)": _from(string.ascii_lowercase + string.digits),
    "wielkie litery + cyfry (A-Z0-9)": _from(string.ascii_uppercase + string.digits),
}


def main() -> int:
    rng = random.Random(SEED)
    print(f"Próg WORD_LIKE_MIN_AVG_PART = {WORD_LIKE_MIN_AVG_PART}; {SAMPLES} próbek na komórkę; "
          f"seed {SEED}")
    print(f"{'klasa sekretu':<38}" + "".join(f"{'dł. ' + str(n):>10}" for n in LENGTHS))
    for name, build in CLASSES.items():
        rates = []
        for length in LENGTHS:
            hidden = sum(looks_like_words(build(rng, length)) for _ in range(SAMPLES))
            rates.append(hidden / SAMPLES)
        print(f"{name:<38}" + "".join(f"{rate:>10.2%}" for rate in rates))
    return 0


if __name__ == "__main__":
    sys.exit(main())
