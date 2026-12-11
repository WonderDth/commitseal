"""F1 — reguły wykrywania (TC-01, TC-02, TC-06).

Wszystkie klucze to fałszywki z `tests.helpers.fake_secrets` (budowane w runtime).
"""

import re

import pytest

from commitseal.rules import RULES, RULES_BY_ID, RuleKind
from commitseal.scanner import scan_text
from tests.helpers import fake_secrets as fs

VENDOR_IDS = [
    "AWS_ACCESS_KEY", "GITHUB_TOKEN", "SLACK_TOKEN", "STRIPE_LIVE_KEY", "PRIVATE_KEY",
]
GENERIC_IDS = ["GENERIC_ASSIGNMENT", "HIGH_ENTROPY"]

VALID_BUILDERS = {
    "AWS_ACCESS_KEY": fs.aws_access_key,
    "GITHUB_TOKEN": fs.github_token,
    "SLACK_TOKEN": fs.slack_token,
    "STRIPE_LIVE_KEY": fs.stripe_live_key,
    "PRIVATE_KEY": lambda rng: fs.private_key_header(),
}


def _vendor_match(rule_id, line):
    """Zwraca dopasowany fragment reguły albo None."""
    match = RULES_BY_ID[rule_id].pattern.search(line)
    return match.group(0) if match else None


# ---------------------------------------------------------------- katalog reguł


def test_rule_catalogue_matches_specification():
    # Act
    kinds = {rule.rule_id: rule.kind for rule in RULES}
    # Assert — jedno źródło prawdy: dokładnie 7 reguł o właściwych typach
    assert kinds == {
        **{rule_id: RuleKind.VENDOR for rule_id in VENDOR_IDS},
        **{rule_id: RuleKind.GENERIC for rule_id in GENERIC_IDS},
    }


def test_rule_kind_labels_are_polish():
    # Assert
    assert RuleKind.VENDOR.value == "DOSTAWCA"
    assert RuleKind.GENERIC.value == "GENERYCZNE"


# Kwantyfikator stosowany do grupy, która sama zawiera kwantyfikator: (a+)+, (a*)*, (a+){2,}
_NESTED_QUANTIFIER = re.compile(r"\([^()]*[+*}][^()]*\)[+*{]")


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule.rule_id)
def test_rule_patterns_have_no_nested_quantifiers(rule):
    # Act
    nested = _NESTED_QUANTIFIER.search(rule.pattern.pattern)
    # Assert — wzorce liniowe (ryzyko ReDoS, R5)
    assert nested is None


# ---------------------------------------------------------------- TC-01


@pytest.mark.parametrize("rule_id", VENDOR_IDS)
def test_vendor_rule_detects_valid_example(rule_id, rng):
    # Arrange
    key = VALID_BUILDERS[rule_id](rng)
    line = f"value = {key}"
    # Act
    matched = _vendor_match(rule_id, line)
    # Assert — dopasowanie obejmuje dokładnie cały klucz
    assert matched == key


@pytest.mark.parametrize(
    ("rule_id", "builder"),
    [
        ("AWS_ACCESS_KEY", lambda rng: fs.aws_access_key(rng, prefix="ASIA")),
        *[("GITHUB_TOKEN", lambda rng, k=k: fs.github_token(rng, kind=k)) for k in "pousr"],
        *[("SLACK_TOKEN", lambda rng, k=k: fs.slack_token(rng, kind=k)) for k in "abprs"],
        ("STRIPE_LIVE_KEY", lambda rng: fs.stripe_live_key(rng, prefix="rk")),
        *[
            ("PRIVATE_KEY", lambda rng, k=k: fs.private_key_header(k))
            for k in ["", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED "]
        ],
    ],
)
def test_vendor_rule_detects_all_prefix_variants(rule_id, builder, rng):
    # Arrange
    key = builder(rng)
    # Act
    matched = _vendor_match(rule_id, f"x = {key}")
    # Assert
    assert matched == key


# ---------------------------------------------------------------- TC-02


def _too_short(rule_id, rng):
    return {
        "AWS_ACCESS_KEY": lambda: fs.aws_access_key(rng, body_len=15),
        "GITHUB_TOKEN": lambda: fs.github_token(rng, body_len=35),
        "SLACK_TOKEN": lambda: fs.slack_token(rng, body_len=9),
        "STRIPE_LIVE_KEY": lambda: fs.stripe_live_key(rng, body_len=23),
        # nagłówek z jednym myślnikiem za mało na końcu
        "PRIVATE_KEY": lambda: fs.private_key_header()[:-1],
    }[rule_id]()


def _wrong_case(rule_id, rng):
    key = VALID_BUILDERS[rule_id](rng)
    # AWS i PEM wymagają wielkich liter; pozostałe prefiksy — małych
    return key.lower() if rule_id in {"AWS_ACCESS_KEY", "PRIVATE_KEY"} else key.upper()


def _embedded(rule_id, rng):
    return "X" + VALID_BUILDERS[rule_id](rng)


@pytest.mark.parametrize(
    ("rule_id", "variant", "expected_match"),
    [
        *[(rule_id, "too_short", False) for rule_id in VENDOR_IDS],
        *[(rule_id, "wrong_case", False) for rule_id in VENDOR_IDS],
        *[(rule_id, "embedded", False) for rule_id in VENDOR_IDS if rule_id != "PRIVATE_KEY"],
        # Wzorzec PEM nie ma \b — nagłówek jest wykrywany także wewnątrz tekstu (pożądane).
        ("PRIVATE_KEY", "embedded", True),
    ],
)
def test_vendor_rule_invalid_variants(rule_id, variant, expected_match, rng):
    # Arrange
    builders = {"too_short": _too_short, "wrong_case": _wrong_case, "embedded": _embedded}
    text = builders[variant](rule_id, rng)
    # Act
    matched = _vendor_match(rule_id, f"x = {text}")
    # Assert
    assert (matched is not None) is expected_match


@pytest.mark.parametrize(
    ("rule_id", "builder", "expected_match"),
    [
        # Stała długość + \b na końcu → 1 znak za dużo psuje granicę słowa: brak dopasowania.
        ("AWS_ACCESS_KEY", lambda rng: fs.aws_access_key(rng, body_len=17), False),
        ("GITHUB_TOKEN", lambda rng: fs.github_token(rng, body_len=37), False),
        # Długość „co najmniej N” → dłuższy klucz nadal pasuje.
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


# ---------------------------------------------------------------- TC-06


def _generic_findings(line):
    return [f for f in scan_text(line) if f.rule_id == "GENERIC_ASSIGNMENT"]


@pytest.mark.parametrize(("length", "reported"), [(7, False), (8, True), (9, True)])
def test_generic_assignment_value_length(length, reported, rng):
    # Arrange
    value = fs.random_password(rng, length)
    line = f'password = "{value}"'
    # Act
    findings = _generic_findings(line)
    # Assert
    assert bool(findings) is reported
    if reported:
        assert findings[0].secret == value


@pytest.mark.parametrize(
    "keyword",
    [
        "password", "PASSWORD", "Password", "passwd", "pwd", "secret", "api_key", "APIKEY",
        "token", "haslo", "hasło", "HASŁO",
    ],
)
@pytest.mark.parametrize("template", ['{k} = "{v}"', "{k}: '{v}'", '{k}="{v}"'])
def test_generic_assignment_keyword_case_insensitive(keyword, template, rng):
    # Arrange
    value = fs.random_password(rng, 12)
    line = template.format(k=keyword, v=value)
    # Act
    findings = _generic_findings(line)
    # Assert
    assert [f.secret for f in findings] == [value]


def test_generic_assignment_requires_matching_quotes(rng):
    # Arrange — cudzysłów otwierający ≠ zamykający (wsteczne odwołanie \2)
    line = f"password = \"{fs.random_password(rng, 12)}'"
    # Act
    findings = _generic_findings(line)
    # Assert
    assert findings == []


def test_generic_assignment_column_points_at_value(rng):
    # Arrange
    value = fs.random_password(rng, 12)
    line = f'password = "{value}"'
    # Act
    finding = _generic_findings(line)[0]
    # Assert — kolumna od 1, wskazuje pierwszy znak wartości
    assert finding.column == line.index(value) + 1
