"""Testy wydajności i ReDoS dla REQ-04, ryzyko R5 (TC-20).

Marker `perf`: nie działają w CI, bo czasy na współdzielonych runnerach są niestabilne.
Każdy pomiar to mediana z 3 powtórzeń.
"""

import statistics
import string
import time

import pytest

from commitseal.scanner import scan_text

pytestmark = pytest.mark.perf

LINE_LENGTH = 200_000
TIME_LIMIT_S = 1.0


def _median_seconds(text, repeats=3):
    timings = []
    for _ in range(repeats):
        start = time.perf_counter()
        scan_text(text)
        timings.append(time.perf_counter() - start)
    return statistics.median(timings)


def test_long_random_line_under_1s(rng):
    # Arrange: 200 000 losowych znaków w jednej linii
    alphabet = string.ascii_letters + string.digits + " +/=_-.,;:'\"()[]{}"
    line = "".join(rng.choice(alphabet) for _ in range(LINE_LENGTH))
    # Act
    elapsed = _median_seconds(line)
    # Assert
    assert elapsed <= TIME_LIMIT_S, f"{elapsed:.3f} s"


def test_unclosed_password_line_under_1s():
    # Arrange: brak zamykającego cudzysłowu to najgorszy przypadek dla GENERIC_ASSIGNMENT
    line = 'password = "' + "a" * LINE_LENGTH
    # Act
    elapsed = _median_seconds(line)
    # Assert
    assert elapsed <= TIME_LIMIT_S, f"{elapsed:.3f} s"
