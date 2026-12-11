"""F10 — konfiguracja ze zmiennych środowiskowych (fail-closed)."""

import pytest

from commitseal.config import (
    ENTROPY_THRESHOLD,
    ENV_ENTROPY_THRESHOLD,
    ENV_MAX_FILE_BYTES,
    MAX_FILE_BYTES,
    ScanSettings,
    load_settings,
)
from commitseal.errors import ConfigError


def test_defaults_without_environment():
    # Act
    settings = load_settings({})
    # Assert
    assert settings == ScanSettings(ENTROPY_THRESHOLD, MAX_FILE_BYTES)


def test_environment_variable_names():
    # Assert
    assert (ENV_ENTROPY_THRESHOLD, ENV_MAX_FILE_BYTES) == (
        "COMMITSEAL_ENTROPY_THRESHOLD",
        "COMMITSEAL_MAX_FILE_BYTES",
    )


@pytest.mark.parametrize(("raw", "expected"), [("4.5", 4.5), (" 3 ", 3.0), ("0.1", 0.1)])
def test_valid_entropy_threshold(raw, expected):
    # Act
    settings = load_settings({ENV_ENTROPY_THRESHOLD: raw})
    # Assert
    assert settings.entropy_threshold == expected


@pytest.mark.parametrize("raw", ["abc", "-1", "0", "", "nan", "inf", "4,5"])
def test_invalid_entropy_threshold(raw):
    # Act / Assert — brak cichego powrotu do wartości domyślnej
    with pytest.raises(ConfigError, match=ENV_ENTROPY_THRESHOLD):
        load_settings({ENV_ENTROPY_THRESHOLD: raw})


@pytest.mark.parametrize(("raw", "expected"), [("1", 1), ("2048", 2048)])
def test_valid_max_file_bytes(raw, expected):
    # Act
    settings = load_settings({ENV_MAX_FILE_BYTES: raw})
    # Assert
    assert settings.max_file_bytes == expected


@pytest.mark.parametrize("raw", ["abc", "-5", "0", "1.5", ""])
def test_invalid_max_file_bytes(raw):
    # Act / Assert
    with pytest.raises(ConfigError, match=ENV_MAX_FILE_BYTES):  # commitseal:ignore
        load_settings({ENV_MAX_FILE_BYTES: raw})
