"""F6 — polityka: tablica decyzyjna BLOCK / WARN / IGNORE."""

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from enum import Enum

from commitseal.baseline import fingerprint
from commitseal.rules import RuleKind
from commitseal.scanner import Finding


class Verdict(str, Enum):
    """Werdykt dla znaleziska."""

    BLOCK = "BLOCK"
    WARN = "WARN"
    IGNORE = "IGNORE"


SEVERITY = {RuleKind.VENDOR: "HIGH", RuleKind.GENERIC: "MEDIUM"}


def decide(kind: RuleKind, in_baseline: bool, has_marker: bool, strict: bool) -> Verdict:
    """Tablica decyzyjna F6 (TD1..TD7).

    Znacznik inline nie działa dla kluczy dostawców (TD2) — za łatwo go nadużyć;
    wyjątek dla klucza dostawcy wymaga baseline z uzasadnieniem.
    """
    if in_baseline:                      # TD3, TD7
        return Verdict.IGNORE
    if kind is RuleKind.VENDOR:          # TD1, TD2
        return Verdict.BLOCK
    if has_marker:                       # TD6
        return Verdict.IGNORE
    return Verdict.BLOCK if strict else Verdict.WARN   # TD5 / TD4


def remediation_hint(kind: RuleKind, has_marker: bool, fp: str) -> str:
    """Instrukcja naprawy (REQ-06) z gotową komendą baseline."""
    accept_cmd = f'python -m commitseal baseline accept {fp} --reason "<uzasadnienie>"'
    if kind is RuleKind.VENDOR:
        prefix = (
            "znacznik commitseal:ignore nie działa dla kluczy dostawców; " if has_marker else ""
        )
        return (
            f"{prefix}usuń klucz i unieważnij go u dostawcy, przenieś do zmiennej "
            f"środowiskowej; świadomy wyjątek: {accept_cmd}"
        )
    return (
        "przenieś wartość do zmiennej środowiskowej; jeśli to nie sekret: dopisz komentarz "
        f"commitseal:ignore albo {accept_cmd}"
    )


@dataclass(frozen=True)
class EvaluatedFinding:
    """Znalezisko z fingerprintem i werdyktem polityki."""

    finding: Finding
    fingerprint: str
    verdict: Verdict

    @property
    def severity(self) -> str:
        return SEVERITY[self.finding.kind]

    @property
    def masked(self) -> str:
        return self.finding.masked

    @property
    def hint(self) -> str:
        return remediation_hint(self.finding.kind, self.finding.ignore_marker, self.fingerprint)


def evaluate(
    findings: Iterable[Finding], accepted: Collection[str], strict: bool
) -> list[EvaluatedFinding]:
    """Nadaje werdykt każdemu znalezisku."""
    result = []
    for finding in findings:
        fp = fingerprint(finding.rule_id, finding.secret)
        verdict = decide(finding.kind, fp in accepted, finding.ignore_marker, strict)
        result.append(EvaluatedFinding(finding, fp, verdict))
    return result


def has_blocking(items: Iterable[EvaluatedFinding]) -> bool:
    """Czy commit ma zostać zablokowany (co najmniej jedno BLOCK)."""
    return any(item.verdict is Verdict.BLOCK for item in items)
