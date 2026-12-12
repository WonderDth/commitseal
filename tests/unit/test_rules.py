"""Reguły wykrywania (TC-01, TC-02, TC-06). Klucze to fałszywki budowane w runtime."""

import pytest

from commitseal.rules import RULES_BY_ID
from commitseal.scanner import scan_text
from tests.helpers import fake_secrets as fs

VENDOR_IDS = ["AWS_ACCESS_KEY", "GITHUB_TOKEN", "SLACK_TOKEN", "STRIPE_LIVE_KEY", "PRIVATE_KEY"]

VALID_BUILDERS = {
    "AWS_ACCESS_KEY": fs.aws_access_key,
    "GITHUB_TOKEN": fs.github_token,
    "SLACK_TOKEN": fs.slack_token,
    "STRIPE_LIVE_KEY": fs.stripe_live_key,
    "PRIVATE_KEY": lambda rng: fs.private_key_header(),
}

TOO_SHORT_BUILDERS = {
    "AWS_ACCESS_KEY": lambda rng: fs.aws_access_key(rng, body_len=15),
    "GITHUB_TOKEN": lambda rng: fs.github_token(rng, body_len=35),
    "SLACK_TOKEN": lambda rng: fs.slack_token(rng, body_len=9),
    "STRIPE_LIVE_KEY": lambda rng: fs.stripe_live_key(rng, body_len=23),
    "PRIVATE_KEY": lambda rng: fs.private_key_header()[:-1],
}


def _vendor_match(rule_id, line):
    match = RULES_BY_ID[rule_id].pattern.search(line)
    return match.group(0) if match else None


def _generic_findings(line):
    return [f for f in scan_text(line) if f.rule_id == "GENERIC_ASSIGNMENT"]


@pytest.mark.parametrize("rule_id", VENDOR_IDS)
def test_vendor_rule_detects_valid_example(rule_id, rng):
    # Arrange
    key = VALID_BUILDERS[rule_id](rng)
    # Act
    matched = _vendor_match(rule_id, f"value = {key}")
    # Assert: dopasowanie obejmuje dokładnie cały klucz
    assert matched == key


def _wrong_case(rule_id, rng):
    key = VALID_BUILDERS[rule_id](rng)
    # AWS i PEM wymagają wielkich liter, pozostałe prefiksy małych
    return key.lower() if rule_id in {"AWS_ACCESS_KEY", "PRIVATE_KEY"} else key.upper()


@pytest.mark.parametrize(
    ("rule_id", "variant", "expected_match"),
    [
        *[(rule_id, "za_krotki", False) for rule_id in VENDOR_IDS],
        *[(rule_id, "zla_wielkosc_liter", False) for rule_id in VENDOR_IDS],
        ("AWS_ACCESS_KEY", "osadzony", False),
        ("GITHUB_TOKEN", "osadzony", False),
        # Wzorzec PEM nie ma \b, więc nagłówek jest wykrywany także wewnątrz tekstu.
        ("PRIVATE_KEY", "osadzony", True),
    ],
)
def test_vendor_rule_invalid_variants(rule_id, variant, expected_match, rng):
    # Arrange
    builders = {
        "za_krotki": lambda: TOO_SHORT_BUILDERS[rule_id](rng),
        "zla_wielkosc_liter": lambda: _wrong_case(rule_id, rng),
        "osadzony": lambda: "X" + VALID_BUILDERS[rule_id](rng),
    }
    text = builders[variant]()
    # Act
    matched = _vendor_match(rule_id, f"x = {text}")
    # Assert
    assert (matched is not None) is expected_match


@pytest.mark.parametrize(
    ("rule_id", "builder", "expected_match"),
    [
        # Stała długość i \b na końcu: jeden znak za dużo psuje granicę słowa.
        ("AWS_ACCESS_KEY", lambda rng: fs.aws_access_key(rng, body_len=17), False),
        ("GITHUB_TOKEN", lambda rng: fs.github_token(rng, body_len=37), False),
        # Długość „co najmniej N”: dłuższy klucz nadal pasuje.
        ("SLACK_TOKEN", lambda rng: fs.slack_token(rng, body_len=25), True),
        ("STRIPE_LIVE_KEY", lambda rng: fs.stripe_live_key(rng, body_len=25), True),
    ],
)
def test_vendor_rule_one_char_too_long(rule_id, builder, expected_match, rng):
    # Arrange
    key = builder(rng)
    # Act
    matched = _vendor_match(rule_id, f"x = {key}")
    # Assert
    assert (matched == key) is expected_match


@pytest.mark.parametrize(("length", "reported"), [(7, False), (8, True), (9, True)])
def test_generic_assignment_value_length(length, reported, rng):
    # Arrange
    value = fs.random_password(rng, length)
    # Act
    findings = _generic_findings(f'password = "{value}"')
    # Assert
    assert [f.secret for f in findings] == ([value] if reported else [])


@pytest.mark.parametrize(
    "line_template",
    ['password = "{v}"', "PASSWORD: '{v}'", 'hasło="{v}"', "api_key = '{v}'"],
)
def test_generic_assignment_keyword_case_insensitive(line_template, rng):
    # Arrange
    value = fs.random_password(rng, 12)
    # Act
    findings = _generic_findings(line_template.format(v=value))
    # Assert
    assert [f.secret for f in findings] == [value]


def test_generic_assignment_requires_matching_quotes(rng):
    # Arrange: cudzysłów otwierający inny niż zamykający
    line = f"password = \"{fs.random_password(rng, 12)}'"
    # Act / Assert
    assert _generic_findings(line) == []
