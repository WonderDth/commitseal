"""F3 — wykluczenia HIGH_ENTROPY i placeholdery (TC-04, TC-05)."""

import pytest

from commitseal.filters import (
    contains_data_uri,
    is_excluded_token,
    is_placeholder,
    split_known_formats,
)
from commitseal.scanner import scan_text
from tests.helpers import fake_secrets as fs


def _rule_ids(text):
    return [f.rule_id for f in scan_text(text)]


EXCLUDED_TOKEN_BUILDERS = {
    "git_sha_40_hex": lambda rng: fs.hex_string(rng, 40),
    "sha256_64_hex": lambda rng: fs.hex_string(rng, 64),
    "hex_wielkie_litery": lambda rng: fs.hex_string(rng, 64).upper(),
    "uuid": fs.uuid_string,
    "integrity_sha512": lambda rng: fs.sri_integrity(rng, "sha512"),
    "integrity_sha384": lambda rng: fs.sri_integrity(rng, "sha384"),
    "integrity_sha256": lambda rng: fs.sri_integrity(rng, "sha256"),
}


# ---------------------------------------------------------------- TC-04


@pytest.mark.parametrize("name", EXCLUDED_TOKEN_BUILDERS)
def test_is_excluded_token(name, rng):
    # Arrange
    token = EXCLUDED_TOKEN_BUILDERS[name](rng)
    # Act / Assert
    assert is_excluded_token(token) is True


@pytest.mark.parametrize("name", EXCLUDED_TOKEN_BUILDERS)
def test_high_entropy_exclusions(name, rng):
    # Arrange
    line = f'"integrity": "{EXCLUDED_TOKEN_BUILDERS[name](rng)}"'
    # Act
    rule_ids = _rule_ids(line)
    # Assert
    assert "HIGH_ENTROPY" not in rule_ids


def test_high_entropy_exclusion_data_uri_line(rng):
    # Arrange
    line = fs.data_uri_line(rng)
    # Act
    rule_ids = _rule_ids(line)
    # Assert
    assert contains_data_uri(line) is True
    assert "HIGH_ENTROPY" not in rule_ids


@pytest.mark.parametrize(
    "template",
    [
        "request_id={u}",
        "GET /api/orders/{u}/items",
        "trace={u}-{u}",
        "https://github.com/org/repo/commit/{h}",
        "cache_key={h}_v2",
    ],
)
def test_embedded_uuid_or_hex_is_not_reported(template, rng):
    # Arrange — D-02: UUID/hex sklejony z sąsiednimi znakami tokenu
    line = template.format(u=fs.uuid_string(rng), h=fs.hex_string(rng, 40))
    # Act
    rule_ids = _rule_ids(line)
    # Assert
    assert "HIGH_ENTROPY" not in rule_ids


def test_secret_next_to_embedded_uuid_is_still_reported(rng):
    # Arrange — wycięcie UUID nie może ukryć sekretu, który z nim sąsiaduje
    token = fs.high_entropy_token(rng)
    line = f"path = {fs.uuid_string(rng)}/{token}"
    # Act
    findings = [f for f in scan_text(line) if f.rule_id == "HIGH_ENTROPY"]
    # Assert — znalezisko wskazuje dokładnie sekret (bez separatora „/”)
    assert [f.secret for f in findings] == [token]
    assert findings[0].column == line.index(token) + 1


def test_split_known_formats_without_embedded_formats_keeps_token(rng):
    # Arrange
    token = fs.high_entropy_token(rng)
    # Act / Assert
    assert split_known_formats(token) == [(0, token)]


def test_split_known_formats_offsets(rng):
    # Arrange
    uuid = fs.uuid_string(rng)
    token = f"abc/{uuid}/defgh"
    # Act / Assert
    assert split_known_formats(token) == [(0, "abc"), (len(token) - 5, "defgh")]


def test_random_token_is_not_excluded(rng):
    # Arrange
    token = fs.high_entropy_token(rng)
    # Act / Assert
    assert is_excluded_token(token) is False


def test_word_metadata_is_not_a_data_uri(rng):
    # Arrange — „metadata:” zawiera „data:”, ale nie jest data URI
    token = fs.high_entropy_token(rng)
    line = f"metadata: {token}"
    # Act
    rule_ids = _rule_ids(line)
    # Assert
    assert contains_data_uri(line) is False
    assert "HIGH_ENTROPY" in rule_ids


# ---------------------------------------------------------------- TC-05

PLACEHOLDER_VALUES = [
    "",
    "   ",
    "${DB_PASSWORD}",
    "{{ db_password }}",
    "<db-password>",
    "changeme123",
    "EXAMPLE-value-1",
    "my_placeholder",
    "your_password_here",
    "TwojeHaslo123",
    "dummy-secret-1",
    "xxxxxxxxxx",
    "**********",
    "TODO-set-me-1",
]


@pytest.mark.parametrize("value", PLACEHOLDER_VALUES)
def test_is_placeholder(value):
    # Act / Assert
    assert is_placeholder(value) is True


@pytest.mark.parametrize("value", PLACEHOLDER_VALUES)
def test_generic_placeholders_not_reported(value):
    # Arrange
    line = f'password = "{value}"'
    # Act
    rule_ids = _rule_ids(line)
    # Assert
    assert "GENERIC_ASSIGNMENT" not in rule_ids


def test_random_password_is_not_placeholder(rng):
    # Arrange
    value = fs.random_password(rng, 12)
    # Act / Assert
    assert is_placeholder(value) is False


def test_template_must_wrap_whole_value(rng):
    # Arrange — „${” w środku wartości nie czyni jej szablonem
    value = fs.random_password(rng, 10) + "${X}"
    # Act / Assert
    assert is_placeholder(value) is False
