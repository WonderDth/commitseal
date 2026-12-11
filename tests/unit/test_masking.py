"""F5 — maskowanie sekretów (TC-07)."""

import pytest

from commitseal.masking import mask_secret
from tests.helpers import fake_secrets as fs


@pytest.mark.parametrize(
    ("length", "visible_prefix"),
    [(0, False), (1, False), (7, False), (8, True), (9, True)],
)
def test_mask_boundaries(length, visible_prefix, rng):
    # Arrange
    secret = fs.random_password(rng, length) if length else ""
    # Act
    masked = mask_secret(secret)
    # Assert
    expected_prefix = secret[:4] if visible_prefix else ""
    assert masked == f"{expected_prefix}…({length} znaków)"


def test_mask_aws_key_shows_only_prefix(rng):
    # Arrange
    key = fs.aws_access_key(rng)
    # Act
    masked = mask_secret(key, "AWS_ACCESS_KEY")
    # Assert
    assert masked == "AKIA…(20 znaków)"
    assert key[4:] not in masked


@pytest.mark.parametrize("kind", ["", "RSA ", "OPENSSH "])
def test_mask_private_key_shows_header_only(kind):
    # Arrange
    header = fs.private_key_header(kind)
    # Act
    masked = mask_secret(header, "PRIVATE_KEY")
    # Assert
    assert masked == header


def test_mask_long_secret_hides_tail(rng):
    # Arrange
    secret = fs.high_entropy_token(rng, 40)
    # Act
    masked = mask_secret(secret, "HIGH_ENTROPY")
    # Assert
    assert secret[4:] not in masked
    assert masked.startswith(secret[:4])
