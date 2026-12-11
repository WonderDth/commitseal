#!/usr/bin/env python3
"""Benchmark REQ-04: skan 2000 plików / ~10 MB przez CLI (`python -m commitseal scan`).

Korpus plików generowany w katalogu tymczasowym (seed 2026), ~1% plików zawiera fałszywy klucz.
5 przebiegów, raportowana mediana i maksimum czasu ściennego całego procesu (z uruchomieniem
interpretera — tak jak w hooku) oraz opis sprzętu.

Użycie: python scripts/benchmark.py --output docs/wyniki_surowe/benchmark.txt
"""

import argparse
import json
import os
import platform
import random
import statistics
import subprocess  # nosec B404 — lista argumentów, bez powłoki
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.helpers import fake_secrets as fs  # noqa: E402

SEED = 2026
FILE_COUNT = 2000
FILE_BYTES = 5_120            # 2000 × 5 KiB ≈ 10 MB
SECRET_EVERY = 100            # co setny plik zawiera fałszywy klucz AWS
RUNS = 5
LIMIT_SECONDS = 5.0           # kryterium akceptacji REQ-04

WORDS = (
    "user account order invoice payment customer report revenue region service upload "
    "config manager handler request response session cache queue worker retry limit value"
).split()


def _code_line(rng: random.Random) -> str:
    name = "_".join(rng.choice(WORDS) for _ in range(rng.randint(1, 3)))
    templates = (
        f"    {name} = compute_{rng.choice(WORDS)}({rng.randint(0, 999)})",
        f"def {name}(self, {rng.choice(WORDS)}):",
        f"    # {' '.join(rng.choice(WORDS) for _ in range(rng.randint(3, 10)))}",
        f"    return self.{name}.get('{rng.choice(WORDS)}', None)",
        "",
    )
    return rng.choice(templates)


def _file_content(rng: random.Random, index: int) -> str:
    lines, size = [], 0
    if index % SECRET_EVERY == 0:
        lines.append(f"AWS_KEY = '{fs.aws_access_key(rng)}'")
    while size < FILE_BYTES:
        line = _code_line(rng)
        lines.append(line)
        size += len(line) + 1
    return "\n".join(lines)[:FILE_BYTES]


def build_tree(root: Path) -> int:
    """Tworzy pliki w podkatalogach; zwraca łączny rozmiar w bajtach."""
    rng = random.Random(SEED)
    total = 0
    for i in range(FILE_COUNT):
        directory = root / f"pkg{i // 100:02d}"
        directory.mkdir(exist_ok=True)
        data = _file_content(rng, i).encode("utf-8")
        (directory / f"module_{i:04d}.py").write_bytes(data)
        total += len(data)
    return total


def _cpu_model() -> str:
    if sys.platform == "darwin":
        try:
            completed = subprocess.run(  # nosec B603 B607 — stała lista argumentów
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True, text=True, check=True,
            )
            return completed.stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            pass
    return platform.processor() or "nieznany"


def run_once(target: Path, baseline: Path) -> tuple[float, dict]:
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    command = [sys.executable, "-m", "commitseal", "scan", "--format", "json",
               "--baseline", str(baseline), str(target)]
    start = time.perf_counter()
    completed = subprocess.run(  # nosec B603 — lista argumentów, bez powłoki
        command, capture_output=True, text=True, check=False, env=env
    )
    elapsed = time.perf_counter() - start
    if completed.returncode not in (0, 1):
        raise RuntimeError(f"CLI zakończyło się kodem {completed.returncode}: {completed.stderr}")
    return elapsed, json.loads(completed.stdout)["summary"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--output", type=Path, help="zapisz raport tekstowy")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "repo"
        target.mkdir()
        total_bytes = build_tree(target)
        timings, summary = [], {}
        for _ in range(RUNS):
            elapsed, summary = run_once(target, Path(tmp) / "brak-baseline.json")
            timings.append(elapsed)

    median = statistics.median(timings)
    lines = [
        f"# Benchmark REQ-04 — {datetime.now():%Y-%m-%d %H:%M}",
        "Komenda: python -m commitseal scan --format json <katalog>  "
        f"(proces CLI, {RUNS} przebiegów)",
        f"Dane: {FILE_COUNT} plików, {total_bytes} B "
        f"({total_bytes / 1_000_000:.2f} MB), seed {SEED}",
        f"Wynik skanu: przeskanowane {summary['files_scanned']}, BLOCK {summary['block']}, "
        f"WARN {summary['warn']}, pominięte {len(summary['skipped'])}",
        "Czasy [s]: " + ", ".join(f"{t:.3f}" for t in timings),
        f"Mediana: {median:.3f} s   Maksimum: {max(timings):.3f} s   Limit KA: {LIMIT_SECONDS} s",
        f"REQ-04 (2000 plików / ~10 MB ≤ {LIMIT_SECONDS} s, mediana): "
        f"{'PASS' if median <= LIMIT_SECONDS else 'FAIL'}",
        "",
        "## Sprzęt i środowisko",
        f"System: {platform.platform()}",
        f"Architektura: {platform.machine()}",
        f"CPU: {_cpu_model()} ({os.cpu_count()} rdzeni logicznych)",
        f"Python: {platform.python_version()} ({platform.python_implementation()})",
    ]
    report = "\n".join(lines) + "\n"
    print(report, end="")
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
