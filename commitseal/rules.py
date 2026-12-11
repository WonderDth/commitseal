"""F1 — reguły wykrywania sekretów. JEDNO źródło prawdy o regułach.

Dodanie reguły = dopisanie jednego wpisu do RULES (REQ-07).
Wszystkie wzorce są liniowe (brak zagnieżdżonych kwantyfikatorów) — ochrona przed ReDoS (R5).
"""

import re
from dataclasses import dataclass
from enum import Enum


class RuleKind(str, Enum):
    """Typ reguły — decyduje o polityce (F6)."""

    VENDOR = "DOSTAWCA"       # ścisły format klucza konkretnego dostawcy, wysoka precyzja
    GENERIC = "GENERYCZNE"    # heurystyka, niższa precyzja


@dataclass(frozen=True)
class Rule:
    """Pojedyncza reguła: identyfikator, typ, wzorzec i numer grupy z sekretem."""

    rule_id: str
    kind: RuleKind
    pattern: re.Pattern[str]
    description: str
    secret_group: int = 0


RULES: tuple[Rule, ...] = (
    Rule(
        "AWS_ACCESS_KEY", RuleKind.VENDOR,
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "Identyfikator klucza dostępu AWS",
    ),
    Rule(
        "GITHUB_TOKEN", RuleKind.VENDOR,
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
        "Token GitHub",
    ),
    Rule(
        "SLACK_TOKEN", RuleKind.VENDOR,
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
        "Token Slack",
    ),
    Rule(
        "STRIPE_LIVE_KEY", RuleKind.VENDOR,
        re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{24,}\b"),
        "Produkcyjny klucz Stripe",
    ),
    Rule(
        "PRIVATE_KEY", RuleKind.VENDOR,
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
        "Klucz prywatny (PEM)",
    ),
    Rule(
        "GENERIC_ASSIGNMENT", RuleKind.GENERIC,
        re.compile(
            r"""(?i)\b(password|passwd|pwd|secret|api_key|apikey|token|haslo|hasło)\b"""
            r"""\s*[:=]\s*(["'])([^"'\r\n]*)\2"""
        ),
        "Hasło lub sekret przypisany w kodzie",
        secret_group=3,
    ),
    Rule(
        "HIGH_ENTROPY", RuleKind.GENERIC,
        re.compile(r"[A-Za-z0-9+/=_\-]{20,}"),
        "Ciąg o wysokiej entropii (prawdopodobnie losowy klucz)",
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.rule_id: rule for rule in RULES}
VENDOR_RULES: tuple[Rule, ...] = tuple(r for r in RULES if r.kind is RuleKind.VENDOR)
GENERIC_ASSIGNMENT = RULES_BY_ID["GENERIC_ASSIGNMENT"]
HIGH_ENTROPY = RULES_BY_ID["HIGH_ENTROPY"]
PRIVATE_KEY = RULES_BY_ID["PRIVATE_KEY"]
