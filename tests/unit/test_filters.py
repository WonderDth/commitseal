"""Wykluczenia HIGH_ENTROPY i placeholdery (TC-04, TC-05) oraz regresja D-02 i D-03."""

import pytest

from commitseal.entropy import shannon_entropy
from commitseal.filters import contains_data_uri, looks_like_words
from commitseal.scanner import scan_text
from tests.helpers import fake_secrets as fs


def _rule_ids(text):
    return [f.rule_id for f in scan_text(text)]


@pytest.mark.parametrize(
    "builder",
    [
        lambda rng: fs.hex_string(rng, 40),
        lambda rng: fs.hex_string(rng, 64),
        fs.uuid_string,
        lambda rng: fs.sri_integrity(rng, "sha512"),
    ],
    ids=["git_sha", "sha256", "uuid", "integrity_sha512"],
)
def test_high_entropy_exclusions(builder, rng):
    # Arrange
    line = f'"integrity": "{builder(rng)}"'
    # Act / Assert
    assert "HIGH_ENTROPY" not in _rule_ids(line)


def test_high_entropy_exclusion_data_uri_line(rng):
    # Arrange
    line = fs.data_uri_line(rng)
    # Act / Assert
    assert contains_data_uri(line) is True
    assert "HIGH_ENTROPY" not in _rule_ids(line)


def test_word_metadata_is_not_a_data_uri(rng):
    # Arrange: „metadata:” zawiera „data:”, ale nie jest data URI
    line = f"metadata: {fs.high_entropy_token(rng)}"
    # Act / Assert
    assert contains_data_uri(line) is False
    assert "HIGH_ENTROPY" in _rule_ids(line)


@pytest.mark.parametrize(
    "template",
    ["request_id={u}", "GET /api/orders/{u}/items", "https://github.com/org/repo/commit/{h}"],
)
def test_embedded_uuid_or_hex_is_not_reported(template, rng):
    # Arrange: D-02, UUID albo hex sklejony z sąsiednimi znakami tokenu
    line = template.format(u=fs.uuid_string(rng), h=fs.hex_string(rng, 40))
    # Act / Assert
    assert "HIGH_ENTROPY" not in _rule_ids(line)


def test_secret_next_to_embedded_uuid_is_still_reported(rng):
    # Arrange: wycięcie UUID nie może ukryć sąsiedniego sekretu
    token = fs.high_entropy_token(rng)
    line = f"path = {fs.uuid_string(rng)}/{token}"
    # Act
    findings = [f for f in scan_text(line) if f.rule_id == "HIGH_ENTROPY"]
    # Assert
    assert [f.secret for f in findings] == [token]
    assert findings[0].column == line.index(token) + 1


@pytest.mark.parametrize(
    "token",
    [
        "/clientRequestRegionCacheHandlerReport",
        "BILLING_NUMBER_BUFFER_VALIDATE_USER_CACHE_UPDATE",
        "com/billing/shipping/retry/45775",
    ],
)
def test_word_built_token_is_not_reported(token):
    # Arrange: D-03, bez filtra te tokeny przekraczały próg entropii
    assert shannon_entropy(token) >= 4.0
    # Act / Assert
    assert looks_like_words(token) is True
    assert "HIGH_ENTROPY" not in _rule_ids(f"value = {token}")


@pytest.mark.parametrize(
    ("token", "expected"),
    [("abcdEfgh", False), ("abcdEfghi", True), ("abcdeFghij", True)],
    ids=["sr_4.0", "sr_4.5", "sr_5.0"],
)
def test_looks_like_words_boundary(token, expected):
    # Act / Assert: średnia długość słowa 4,0 / 4,5 / 5,0 przy progu 4,5
    assert looks_like_words(token) is expected


@pytest.mark.parametrize(
    "value",
    ["", "${DB_PASSWORD}", "{{ db_password }}", "<db-password>", "changeme123",
     "your_password_here", "xxxxxxxxxx", "TODO-set-me-1"],
)
def test_generic_placeholders_not_reported(value):
    # Act / Assert
    assert "GENERIC_ASSIGNMENT" not in _rule_ids(f'password = "{value}"')
