"""F4 — skanowanie tekstu, bajtów, plików i katalogów."""

import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from commitseal.config import (
    BINARY_SNIFF_BYTES,
    DEFAULT_SETTINGS,
    GENERIC_MIN_VALUE_LENGTH,
    IGNORE_MARKER,
    SKIPPED_DIRS,
    ScanSettings,
)
from commitseal.entropy import is_high_entropy, shannon_entropy
from commitseal.filters import contains_data_uri, is_excluded_token, is_placeholder
from commitseal.masking import mask_secret
from commitseal.rules import GENERIC_ASSIGNMENT, HIGH_ENTROPY, VENDOR_RULES, Rule, RuleKind

BOM = "﻿"
DEFAULT_TEXT_PATH = "<tekst>"


class FileStatus(str, Enum):
    """Wynik obsługi pliku."""

    SCANNED = "SCANNED"
    SKIPPED_BINARY = "SKIPPED_BINARY"
    SKIPPED_TOO_LARGE = "SKIPPED_TOO_LARGE"


@dataclass(frozen=True)
class Finding:
    """Znalezisko. Pole `secret` jest ukryte w repr — nie wycieknie przez logi (R2)."""

    path: str
    line: int
    column: int
    rule_id: str
    kind: RuleKind
    secret: str = field(repr=False)
    ignore_marker: bool = False

    @property
    def masked(self) -> str:
        """Zamaskowana postać sekretu (F5)."""
        return mask_secret(self.secret, self.rule_id)


@dataclass(frozen=True)
class ScanResult:
    """Wynik skanu jednego pliku."""

    path: str
    status: FileStatus
    findings: tuple[Finding, ...] = ()


@dataclass(frozen=True)
class _Match:
    rule: Rule
    start: int
    end: int
    secret: str


# ---------------------------------------------------------------- linie i tekst


def _overlaps(start: int, end: int, taken: list[tuple[int, int]]) -> bool:
    return any(start < t_end and t_start < end for t_start, t_end in taken)


def _vendor_matches(line: str) -> list[_Match]:
    return [
        _Match(rule, m.start(), m.end(), m.group(0))
        for rule in VENDOR_RULES
        for m in rule.pattern.finditer(line)
    ]


def _generic_matches(line: str, taken: list[tuple[int, int]]) -> list[_Match]:
    group = GENERIC_ASSIGNMENT.secret_group
    result = []
    for m in GENERIC_ASSIGNMENT.pattern.finditer(line):
        value, start, end = m.group(group), m.start(group), m.end(group)
        reportable = len(value) >= GENERIC_MIN_VALUE_LENGTH and not is_placeholder(value)
        if reportable and not _overlaps(start, end, taken):
            result.append(_Match(GENERIC_ASSIGNMENT, start, end, value))
    return result


def _entropy_matches(
    line: str, taken: list[tuple[int, int]], threshold: float
) -> list[_Match]:
    if contains_data_uri(line):
        return []
    result = []
    for m in HIGH_ENTROPY.pattern.finditer(line):
        token = m.group(0)
        if _overlaps(m.start(), m.end(), taken) or is_excluded_token(token):
            continue
        if is_high_entropy(shannon_entropy(token), len(token), threshold):
            result.append(_Match(HIGH_ENTROPY, m.start(), m.end(), token))
    return result


def scan_line(
    line: str, line_no: int, path: str, settings: ScanSettings = DEFAULT_SETTINGS
) -> list[Finding]:
    """Skanuje jedną linię. Fragment złapany przez regułę dostawcy nie jest zgłaszany
    drugi raz przez reguły generyczne; wartość przypisania — drugi raz przez entropię."""
    matches = _vendor_matches(line)
    taken = [(m.start, m.end) for m in matches]
    generic = _generic_matches(line, taken)
    matches += generic
    taken += [(m.start, m.end) for m in generic]
    matches += _entropy_matches(line, taken, settings.entropy_threshold)
    has_marker = IGNORE_MARKER in line
    return [
        Finding(path, line_no, m.start + 1, m.rule.rule_id, m.rule.kind, m.secret, has_marker)
        for m in sorted(matches, key=lambda m: m.start)
    ]


def scan_text(
    text: str, path: str = DEFAULT_TEXT_PATH, settings: ScanSettings = DEFAULT_SETTINGS
) -> list[Finding]:
    """Skanuje tekst. Linie dzielone po \\n (CRLF obsłużone), numeracja od 1, BOM pomijany."""
    if text.startswith(BOM):
        text = text[len(BOM):]
    findings: list[Finding] = []
    for line_no, line in enumerate(text.split("\n"), start=1):
        findings += scan_line(line.removesuffix("\r"), line_no, path, settings)
    return findings


# ---------------------------------------------------------------- bajty i pliki


def is_binary(data: bytes) -> bool:
    """Plik binarny = bajt NUL w pierwszych BINARY_SNIFF_BYTES bajtach."""
    return b"\x00" in data[:BINARY_SNIFF_BYTES]


def scan_bytes(
    data: bytes, path: str, settings: ScanSettings = DEFAULT_SETTINGS
) -> ScanResult:
    """Skanuje zawartość pliku.

    Dekodowanie UTF-8 z errors='replace' — np. plik w cp1250 nie przerywa skanu.
    """
    if len(data) > settings.max_file_bytes:
        return ScanResult(path, FileStatus.SKIPPED_TOO_LARGE)
    if is_binary(data):
        return ScanResult(path, FileStatus.SKIPPED_BINARY)
    text = data.decode("utf-8-sig", errors="replace")
    return ScanResult(path, FileStatus.SCANNED, tuple(scan_text(text, path, settings)))


def scan_file(path: str | Path, settings: ScanSettings = DEFAULT_SETTINGS) -> ScanResult:
    """Skanuje plik z dysku. Zbyt duży plik nie jest w ogóle wczytywany."""
    path = Path(path)
    if path.stat().st_size > settings.max_file_bytes:
        return ScanResult(str(path), FileStatus.SKIPPED_TOO_LARGE)
    return scan_bytes(path.read_bytes(), str(path), settings)


def _walk(root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        # modyfikacja w miejscu: os.walk nie wejdzie do pomijanych katalogów
        dirnames[:] = sorted(d for d in dirnames if d not in SKIPPED_DIRS)
        for name in sorted(filenames):
            candidate = Path(dirpath) / name
            if not candidate.is_symlink():
                yield candidate


def iter_files(paths: Iterable[str | Path]) -> Iterator[Path]:
    """Pliki do skanu: podane pliki wprost, katalogi rekurencyjnie (bez SKIPPED_DIRS i dowiązań)."""
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            yield from _walk(path)
        else:
            yield path


def scan_paths(
    paths: Iterable[str | Path], settings: ScanSettings = DEFAULT_SETTINGS
) -> list[ScanResult]:
    """Skanuje wszystkie pliki spod podanych ścieżek."""
    return [scan_file(path, settings) for path in iter_files(paths)]
