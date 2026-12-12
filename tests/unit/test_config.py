"""Konfiguracja ze zmiennych środowiskowych (fail-closed)."""

import pytest

from commitseal.config import ENV_ENTROPY_THRESHOLD, ENV_MAX_FILE_BYTES, load_settings
from commitseal.errors import ConfigError


@pytest.mark.parametrize("raw", ["abc", "-1", "0", "nan"])
def test_invalid_entropy_threshold(raw):
    # Act / Assert: brak cichego powrotu do wartości domyślnej
    with pytest.raises(ConfigError, match=ENV_ENTROPY_THRESHOLD):
        load_settings({ENV_ENTROPY_THRESHOLD: raw})


@pytest.mark.parametrize("raw", ["abc", "0", "1.5"])
def test_invalid_max_file_bytes(raw):
    # Act / Assert
    with pytest.raises(ConfigError, match=ENV_MAX_FILE_BYTES):  # commitseal:ignore
        load_settings({ENV_MAX_FILE_BYTES: raw})
