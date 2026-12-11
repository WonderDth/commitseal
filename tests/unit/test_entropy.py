"""F2 — entropia Shannona i decyzja o wysokiej entropii (TC-03)."""

import math
import string

import pytest

from commitseal.config import ENTROPY_THRESHOLD
from commitseal.entropy import is_high_entropy, shannon_entropy

SIXTEEN_CHARS = string.ascii_lowercase[:16]
FIFTEEN_CHARS = string.ascii_lowercase[:15]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", 0.0),
        ("aaaa", 0.0),
        ("ab" * 10, 1.0),
        (SIXTEEN_CHARS * 2, 4.0),
    ],
    ids=["pusty", "jeden_znak", "dwa_znaki_po_rowno", "16_znakow_po_rowno"],
)
def test_shannon_entropy_known_values(text, expected):
    # Arrange — dane w parametrach
    # Act
    result = shannon_entropy(text)
    # Assert
    assert result == pytest.approx(expected, abs=1e-12)


def test_shannon_entropy_is_never_negative_zero():
    # Act
    result = shannon_entropy("aaaa")
    # Assert — brak „-0.0” w wyjściu
    assert math.copysign(1.0, result) == 1.0


@pytest.mark.parametrize(
    ("entropy", "length", "expected"),
    [
        (3.99, 30, False),
        (4.00, 30, True),
        (4.01, 30, True),
        (4.5, 19, False),
        (4.5, 20, True),
        (4.5, 21, True),
    ],
    ids=["H_ponizej", "H_na_granicy", "H_powyzej", "L_19", "L_20", "L_21"],
)
def test_is_high_entropy_boundaries(entropy, length, expected):
    # Act
    result = is_high_entropy(entropy, length)
    # Assert
    assert result is expected


def test_default_threshold_is_four_bits():
    # Assert
    assert ENTROPY_THRESHOLD == 4.0


def test_fifteen_equal_chars_are_below_threshold():
    # Arrange — 15 różnych znaków po równo ≈ 3.907 bit/znak
    text = FIFTEEN_CHARS * 2
    # Act
    entropy = shannon_entropy(text)
    # Assert
    assert entropy == pytest.approx(math.log2(15))
    assert is_high_entropy(entropy, len(text)) is False


def test_sixteen_equal_chars_reach_threshold():
    # Arrange
    text = SIXTEEN_CHARS * 2
    # Act
    result = is_high_entropy(shannon_entropy(text), len(text))
    # Assert
    assert result is True


def test_float_noise_on_boundary_is_rounded():
    # Arrange — wartość „prawie 4.0” z błędem zaokrągleń float
    entropy = 4.0 - 1e-12
    # Act
    result = is_high_entropy(entropy, 30)
    # Assert — round(·, 6) traktuje ją jak 4.0
    assert result is True


def test_custom_threshold_is_respected():
    # Act
    result = is_high_entropy(4.2, 30, threshold=4.5)
    # Assert
    assert result is False
