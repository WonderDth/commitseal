"""Maskowanie sekretów (TC-05)."""

import pytest

from commitseal.masking import mask_secret
from tests.helpers import fake_secrets as fs


@pytest.mark.parametrize(("length", "visible_prefix"), [(7, False), (8, True)])
def test_mask_boundaries(length, visible_prefix, rng):
    # Arrange
    secret = fs.random_password(rng, length)
    # Act
    masked = mask_secret(secret)
    # Assert: od 8 znaków widać tylko 4 pierwsze
    expected_prefix = secret[:4] if visible_prefix else ""
    assert masked == f"{expected_prefix}…({length} znaków)"
    assert secret[4:] not in masked


def test_mask_private_key_shows_header_only():
    # Arrange
    header = fs.private_key_header("RSA ")
    # Act / Assert
    assert mask_secret(header, "PRIVATE_KEY") == header
