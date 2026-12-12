"""Testy wydajności i ReDoS dla REQ-04, ryzyko R5 (TC-20).

Marker `perf`: nie działają w CI, bo współdzielone runnery mają niestabilne czasy (flaky).
Każdy pomiar to mediana z 3 powtórzeń, żeby jednorazowe zakłócenie (np. GC) nie psuło wyniku.
"""

import statistics
import string
import time

import pytest

from commitseal.scanner import scan_text
from tests.helpers import fake_secrets as fs

pytestmark = pytest.mark.perf

LINE_LENGTH = 200_000
TIME_LIMIT_S = 1.0
REPEATS = 3


def _median_seconds(text):
    timings = []
    for _ in range(REPEATS):
        start = time.perf_counter()
        scan_text(text)
        timings.append(time.perf_counter() - start)
    return statistics.median(timings)


def test_long_random_line_under_1s(rng):
    # Arrange, 200 000 losowych znaków drukowalnych w jednej linii
    alphabet = string.ascii_letters + string.digits + " +/=_-.,;:'\"()[]{}"
    line = "".join(rng.choice(alphabet) for _ in range(LINE_LENGTH))
    # Act
    elapsed = _median_seconds(line)
    # Assert
    assert elapsed <= TIME_LIMIT_S, f"{elapsed:.3f} s"


def test_unclosed_password_line_under_1s():
    # Arrange, patologia dla GENERIC_ASSIGNMENT: brak zamykającego cudzysłowu
    line = 'password = "' + "a" * LINE_LENGTH
    # Act
    elapsed = _median_seconds(line)
    # Assert
    assert elapsed <= TIME_LIMIT_S, f"{elapsed:.3f} s"


def test_single_huge_token_under_1s(rng):
    # Arrange, jeden token 200 000 znaków (pełny skan HIGH_ENTROPY + entropia)
    line = "".join(rng.choice(fs.ALNUM + "+/") for _ in range(LINE_LENGTH))
    # Act
    elapsed = _median_seconds(line)
    # Assert
    assert elapsed <= TIME_LIMIT_S, f"{elapsed:.3f} s"


def test_many_short_near_miss_tokens_under_1s():
    # Arrange, wiele tokenów o długości 19 (o 1 za krótkie dla HIGH_ENTROPY) i prawie-prefiksów
    chunk = "AKIA" + "Q" * 15 + " ghp_ xoxb- sk_live_ "
    line = chunk * (LINE_LENGTH // len(chunk))
    # Act
    elapsed = _median_seconds(line)
    # Assert
    assert elapsed <= TIME_LIMIT_S, f"{elapsed:.3f} s"


def test_alternating_quotes_assignments_under_1s():
    # Arrange, wiele słów kluczowych z niedomkniętymi, mieszanymi cudzysłowami
    chunk = "password=\"aaaa token='bbbb "
    line = chunk * (LINE_LENGTH // len(chunk))
    # Act
    elapsed = _median_seconds(line)
    # Assert
    assert elapsed <= TIME_LIMIT_S, f"{elapsed:.3f} s"
