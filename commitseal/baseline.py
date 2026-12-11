"""F7 — baseline: świadomie zaakceptowane wyjątki.

W pliku zapisujemy tylko fingerprint (skrót), nigdy samego sekretu (ryzyko R10).
"""

import hashlib
import json
import re
from collections.abc import Collection, Iterable
from dataclasses import asdict, dataclass
from datetime import date
from enum import Enum
from pathlib import Path

from commitseal.errors import BaselineError
from commitseal.scanner import Finding

DEFAULT_BASELINE_FILE = ".commitseal-baseline.json"
FINGERPRINT_LENGTH = 16
FORMAT_VERSION = 1
_FINGERPRINT_RE = re.compile(rf"[0-9a-f]{{{FINGERPRINT_LENGTH}}}")
_ENTRY_FIELDS = ("fingerprint", "rule_id", "path", "reason", "added")


class FindingState(str, Enum):
    """Stan znaleziska względem baseline."""

    NEW = "NOWE"
    ACCEPTED = "ZAAKCEPTOWANE"
    STALE = "NIEAKTUALNE"


@dataclass(frozen=True)
class BaselineEntry:
    """Wpis baseline: fingerprint, reguła, ścieżka, wymagane uzasadnienie, data dodania."""

    fingerprint: str
    rule_id: str
    path: str
    reason: str
    added: str


@dataclass(frozen=True)
class Baseline:
    """Niemutowalny zbiór wpisów (posortowanych po fingerprincie)."""

    entries: tuple[BaselineEntry, ...] = ()

    @property
    def fingerprints(self) -> frozenset[str]:
        return frozenset(entry.fingerprint for entry in self.entries)


def fingerprint(rule_id: str, secret: str) -> str:
    """sha256("<rule_id>:<sekret>") → pierwsze 16 znaków hex."""
    digest = hashlib.sha256(f"{rule_id}:{secret}".encode()).hexdigest()
    return digest[:FINGERPRINT_LENGTH]


def accept(
    baseline: Baseline,
    findings: Iterable[Finding],
    target: str,
    reason: str | None,
    today: date,
) -> Baseline:
    """NOWE → ZAAKCEPTOWANE. Bez uzasadnienia lub dla nieznanego fingerprintu — odmowa."""
    if reason is None or not reason.strip():
        raise BaselineError("wymagane uzasadnienie wyjątku: --reason \"…\"")
    match = next((f for f in findings if fingerprint(f.rule_id, f.secret) == target), None)
    if match is None:
        raise BaselineError(f"nieznany fingerprint {target}: brak takiego znaleziska w skanie")
    if target in baseline.fingerprints:
        return baseline
    entry = BaselineEntry(target, match.rule_id, match.path, reason.strip(), today.isoformat())
    entries = sorted((*baseline.entries, entry), key=lambda e: e.fingerprint)
    return Baseline(tuple(entries))


def classify(baseline: Baseline, current: Collection[str]) -> dict[str, FindingState]:
    """Stany: bieżące znaleziska (NOWE / ZAAKCEPTOWANE) i wpisy bez znaleziska (NIEAKTUALNE)."""
    accepted = baseline.fingerprints
    states = {
        fp: FindingState.ACCEPTED if fp in accepted else FindingState.NEW for fp in current
    }
    for fp in accepted - set(current):
        states[fp] = FindingState.STALE
    return states


def audit(baseline: Baseline, current: Collection[str]) -> list[BaselineEntry]:
    """Wpisy NIEAKTUALNE — sekret zniknął z kodu albo zmienił wartość."""
    present = set(current)
    return [entry for entry in baseline.entries if entry.fingerprint not in present]


# ---------------------------------------------------------------- plik


def _parse_entry(raw: object) -> BaselineEntry:
    if not isinstance(raw, dict) or not all(isinstance(raw.get(k), str) for k in _ENTRY_FIELDS):
        raise BaselineError(f"wpis baseline musi mieć pola tekstowe: {', '.join(_ENTRY_FIELDS)}")
    if not _FINGERPRINT_RE.fullmatch(raw["fingerprint"]):
        raise BaselineError(f"niepoprawny fingerprint w baseline: {raw['fingerprint']!r}")
    if not raw["reason"].strip():
        raise BaselineError(f"wpis {raw['fingerprint']} nie ma uzasadnienia")
    return BaselineEntry(**{key: raw[key] for key in _ENTRY_FIELDS})


def load_baseline(path: str | Path) -> Baseline:
    """Wczytuje baseline. Brak pliku = pusty baseline; zepsuty plik = błąd (fail-closed)."""
    path = Path(path)
    if not path.exists():
        return Baseline()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BaselineError(f"nie można odczytać {path}: niepoprawny JSON") from exc
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise BaselineError(f"{path}: oczekiwano obiektu z listą 'entries'")
    entries = sorted((_parse_entry(raw) for raw in data["entries"]), key=lambda e: e.fingerprint)
    return Baseline(tuple(entries))


def save_baseline(baseline: Baseline, path: str | Path) -> None:
    """Zapisuje baseline jako czytelny JSON (deterministyczna kolejność)."""
    data = {"version": FORMAT_VERSION, "entries": [asdict(e) for e in baseline.entries]}
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    Path(path).write_text(text, encoding="utf-8")
