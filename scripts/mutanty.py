#!/usr/bin/env python3
"""Ręczne testowanie mutacyjne (REQ-07: mutation score ≥ 80%).

Każdy mutant to DOKŁADNA podmiana fragmentu tekstu w kopii projektu w katalogu tymczasowym.
Skrypt sprawdza, że oryginalny fragment występuje w pliku dokładnie raz (inaczej błąd),
a potem dla każdego mutanta uruchamia `python -m pytest -x -q -m "not perf"`.
Mutant „zabity” = testy wykryły zmianę (kod ≠ 0); „ocalały” = wszystkie testy przeszły.

Użycie:
    python scripts/mutanty.py --verify                       # tylko sprawdź fragmenty
    python scripts/mutanty.py --output docs/wyniki_surowe/mutanty_przebieg1.md
"""

import argparse
import os
import re
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COPIED = ("commitseal", "tests", "features", "pyproject.toml")
PYTEST_ARGS = ["-m", "pytest", "-x", "-q", "-m", "not perf", "-p", "no:cacheprovider", "-rf"]
TIMEOUT_S = 300
MIN_SCORE = 0.80


@dataclass(frozen=True)
class Mutant:
    """Mutant: plik, oryginalny fragment, podmiana, kategoria i opis."""

    mutant_id: str
    path: str
    original: str
    replacement: str
    category: str
    description: str


MUTANTS = (
    Mutant("M1", "commitseal/entropy.py",
           "round(entropy, ENTROPY_PRECISION) >= threshold",
           "round(entropy, ENTROPY_PRECISION) > threshold",
           "próg >= → >", "entropia równa progowi przestaje być zgłaszana"),
    Mutant("M2", "commitseal/config.py",
           "MIN_ENTROPY_TOKEN_LENGTH = 20", "MIN_ENTROPY_TOKEN_LENGTH = 21",
           "min. długość 20 → 21", "token 20-znakowy pomijany"),
    Mutant("M3", "commitseal/config.py",
           "MASK_VISIBLE_CHARS = 4", "MASK_VISIBLE_CHARS = 6",
           "maska 4 → 6 znaków", "maska ujawnia 6 znaków sekretu (REQ-03)"),
    Mutant("M4", "commitseal/cli.py",
           "EXIT_ERROR = 2", "EXIT_ERROR = 0",
           "kod błędu 2 → 0", "fail-open: błąd narzędzia przepuszcza commit (R6)"),
    Mutant("M5", "commitseal/policy.py",
           "    if kind is RuleKind.VENDOR:          # TD1, TD2\n        return Verdict.BLOCK\n",
           "    if kind is RuleKind.VENDOR and has_marker:\n        return Verdict.IGNORE\n"
           "    if kind is RuleKind.VENDOR:\n        return Verdict.BLOCK\n",
           "wiersz TD2 → IGNORE", "znacznik inline wycisza klucz dostawcy"),
    Mutant("M6", "commitseal/config.py",
           "BINARY_SNIFF_BYTES = 8192", "BINARY_SNIFF_BYTES = 8191",
           "okno binarne 8192 → 8191", "NUL na indeksie 8191 nie oznacza binarnego"),
    Mutant("M7", "commitseal/scanner.py",
           "if len(data) > settings.max_file_bytes:", "if len(data) >= settings.max_file_bytes:",
           "limit rozmiaru > → >=", "plik dokładnie 1 MiB pomijany (bajty z indeksu)"),
    Mutant("M8", "commitseal/scanner.py",
           "if path.stat().st_size > settings.max_file_bytes:",
           "if path.stat().st_size >= settings.max_file_bytes:",
           "limit rozmiaru > → >=", "plik dokładnie 1 MiB pomijany (plik z dysku)"),
    Mutant("M9", "commitseal/scanner.py",
           "reportable = len(value) >= GENERIC_MIN_VALUE_LENGTH and not is_placeholder(value)",
           "reportable = len(value) >= GENERIC_MIN_VALUE_LENGTH",
           "usunięcie sprawdzania placeholderów", "placeholdery zgłaszane jako hasła"),
    Mutant("M10", "commitseal/cli.py",
           "scanner.scan_bytes(gitio.read_staged(path, runner), path, settings)",
           "scanner.scan_bytes(Path(path).read_bytes(), path, settings)",
           "skan z dysku zamiast git show :path", "working tree zamiast indeksu (R4)"),
    Mutant("M11", "commitseal/baseline.py",
           'hashlib.sha256(f"{rule_id}:{secret}".encode())',
           'hashlib.sha256(f"{secret}".encode())',
           "fingerprint bez rule_id", "ten sam sekret w dwóch regułach = jeden wpis"),
    Mutant("M12", "commitseal/config.py",
           '{".git", "node_modules",', '{"node_modules",',
           "brak pomijania .git", "skaner wchodzi do katalogu .git"),
    Mutant("M13", "commitseal/masking.py",
           'if length >= MASK_MIN_LENGTH_TO_REVEAL else ""', 'if length >= 0 else ""',
           "maska krótkich sekretów", "krótki sekret (< 8) ujawnia 4 znaki"),
    Mutant("M14", "commitseal/cli.py",
           "commit zablokowany (kod 2)\",\n            file=ctx.err,\n        )\n"
           "        return EXIT_ERROR",
           "commit zablokowany (kod 2)\",\n            file=ctx.err,\n        )\n"
           "        return EXIT_OK",
           "kod błędu 2 → 0", "nieobsłużony wyjątek kończy się kodem 0 (fail-open)"),
    Mutant("M15", "commitseal/policy.py",
           "return Verdict.BLOCK if strict else Verdict.WARN", "return Verdict.WARN",
           "tablica decyzyjna TD5", "--strict nie blokuje reguł generycznych"),
    Mutant("M16", "commitseal/filters.py",
           r'_DATA_URI = re.compile(r"\bdata:', r'_DATA_URI = re.compile(r"data:',
           "wykluczenie data URI", "„metadata:” traktowane jak data URI (FN)"),
    Mutant("M17", "commitseal/scanner.py",
           "in_private_key = not line.strip().startswith(PEM_END_MARK)",
           "in_private_key = True",
           "stan bloku PEM (D-01)", "po stopce PEM skaner nadal pomija linie"),
    Mutant("M18", "commitseal/config.py",
           "if not math.isfinite(value) or value <= 0:",
           "if not math.isfinite(value) or value < 0:",
           "walidacja konfiguracji", "próg entropii 0 akceptowany"),
    Mutant("M19", "commitseal/baseline.py",
           'if not raw["reason"].strip():', "if False:",
           "walidacja baseline", "wpis baseline bez uzasadnienia akceptowany"),
    Mutant("M20", "commitseal/filters.py",
           "return sum(map(len, parts)) / len(parts) >= WORD_LIKE_MIN_AVG_PART",
           "return sum(map(len, parts)) / len(parts) > WORD_LIKE_MIN_AVG_PART",
           "próg filtra słów >= → > (D-03)", "token na granicy 4,5 nie jest „słowem”"),
    Mutant("M21", "commitseal/gitio.py",
           '"--diff-filter=ACM"', '"--diff-filter=ACMD"',
           "filtr plików staged", "usunięte pliki trafiają do skanu indeksu"),
    Mutant("M22", "commitseal/gitio.py",
           "if hook.exists() and not force:", "if False:",
           "install-hook bez --force", "nadpisanie cudzego hooka bez pytania"),
)


def verify(mutants: tuple[Mutant, ...]) -> None:
    """Każdy oryginalny fragment musi wystąpić dokładnie raz (inaczej mutant niejednoznaczny)."""
    for m in mutants:
        count = (ROOT / m.path).read_text(encoding="utf-8").count(m.original)
        if count != 1:
            raise SystemExit(f"{m.mutant_id}: fragment występuje {count} razy w {m.path}")


def _copy_project(target: Path) -> None:
    for name in COPIED:
        source = ROOT / name
        if source.is_dir():
            shutil.copytree(source, target / name,
                            ignore=shutil.ignore_patterns("__pycache__", ".hypothesis"))
        else:
            shutil.copy2(source, target / name)


def _run_tests(workdir: Path) -> tuple[str, str]:
    env = {**os.environ, "PYTHONPATH": str(workdir), "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        completed = subprocess.run(  # nosec B603
            [sys.executable, *PYTEST_ARGS], cwd=workdir, env=env,
            capture_output=True, text=True, timeout=TIMEOUT_S, check=False,
        )
    except subprocess.TimeoutExpired:
        return "killed", "przekroczony czas"
    if completed.returncode == 0:
        return "survived", "—"
    failed = re.search(r"^FAILED (\S+)", completed.stdout, re.MULTILINE)
    return "killed", failed.group(1) if failed else f"kod {completed.returncode} (błąd)"


def run_mutant(mutant: Mutant | None) -> tuple[str, str]:
    """Kopia projektu → (opcjonalnie) mutacja → pytest. None = przebieg kontrolny bez mutacji."""
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        _copy_project(workdir)
        if mutant is not None:
            path = workdir / mutant.path
            text = path.read_text(encoding="utf-8")
            path.write_text(text.replace(mutant.original, mutant.replacement, 1), encoding="utf-8")
        return _run_tests(workdir)


def _report(rows: list[tuple[Mutant, str, str]], seconds: float) -> str:
    killed = sum(status == "killed" for _, status, _ in rows)
    score = killed / len(rows)
    lines = [
        f"# Testowanie mutacyjne — {datetime.now():%Y-%m-%d %H:%M}",
        "",
        f"Komenda dla każdego mutanta: `python {' '.join(PYTEST_ARGS)}` (kopia projektu w tmp).",
        "",
        "| ID | Plik | Kategoria | Co zmienia | Wynik | Pierwszy test, który zabił |",
        "|---|---|---|---|---|---|",
    ]
    for m, status, test in rows:
        label = "zabity" if status == "killed" else "**OCALAŁY**"
        lines.append(f"| {m.mutant_id} | `{m.path}` | {m.category} | {m.description} | "
                     f"{label} | `{test}` |")
    lines += [
        "",
        f"**Mutation score: {killed}/{len(rows)} = {score:.1%}** "
        f"(kryterium REQ-07: ≥ {MIN_SCORE:.0%} → {'PASS' if score >= MIN_SCORE else 'FAIL'}). "
        f"Czas: {seconds:.0f} s.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--verify", action="store_true", help="tylko sprawdź fragmenty")
    parser.add_argument("--output", type=Path, help="zapisz tabelę Markdown")
    args = parser.parse_args(argv)

    verify(MUTANTS)
    if args.verify:
        print(f"OK: {len(MUTANTS)} mutantów, każdy fragment występuje dokładnie raz")
        return 0
    status, detail = run_mutant(None)
    if status != "survived":
        raise SystemExit(f"Testy nie przechodzą bez mutacji ({detail}) — przerwano")
    start, rows = time.perf_counter(), []
    for mutant in MUTANTS:
        status, test = run_mutant(mutant)
        print(f"{mutant.mutant_id:<4} {status:<9} {test}", flush=True)
        rows.append((mutant, status, test))
    report = _report(rows, time.perf_counter() - start)
    print(report)
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
