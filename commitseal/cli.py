"""Interfejs wiersza poleceń i kody wyjścia 0 / 1 / 2 (fail-closed)."""

import argparse
import json
import os
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import TextIO

from commitseal import baseline as bl
from commitseal import gitio, scanner
from commitseal.config import ScanSettings, load_settings
from commitseal.errors import CommitSealError
from commitseal.policy import EvaluatedFinding, Verdict, evaluate, has_blocking
from commitseal.scanner import FileStatus, Finding, ScanResult

EXIT_OK = 0
EXIT_BLOCKED = 1
EXIT_ERROR = 2

TEXT_SECTIONS = ((Verdict.BLOCK, "Zablokowane (BLOCK)"), (Verdict.WARN, "Ostrzeżenia (WARN)"))


@dataclass(frozen=True)
class Context:
    """Zależności wstrzykiwane do CLI (testowalność)."""

    environ: Mapping[str, str]
    runner: gitio.GitRunner
    out: TextIO
    err: TextIO
    today: date


class _ParseExit(Exception):
    def __init__(self, code: int):
        super().__init__(code)
        self.code = code


# Parser


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("paths", nargs="*", help="pliki lub katalogi (domyślnie: .)")
    parser.add_argument(
        "--baseline", default=bl.DEFAULT_BASELINE_FILE, help="plik zaakceptowanych wyjątków"
    )


def build_parser() -> argparse.ArgumentParser:
    """Definicja komend: scan, baseline accept|audit, install-hook."""
    parser = argparse.ArgumentParser(
        prog="commitseal", description="Blokuje commit, gdy w zmianach jest sekret."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="skanuje pliki lub indeks Git")
    _add_common(scan)
    scan.add_argument("--staged", action="store_true", help="skanuj pliki z indeksu Git")
    scan.add_argument("--strict", action="store_true", help="reguły generyczne też blokują")
    scan.add_argument("--format", choices=["text", "json"], default="text")

    baseline = commands.add_parser("baseline", help="zarządzanie wyjątkami")
    actions = baseline.add_subparsers(dest="baseline_command", required=True)
    accept = actions.add_parser("accept", help="akceptuje znalezisko z uzasadnieniem")
    accept.add_argument("fingerprint")
    accept.add_argument("--reason", help="wymagane uzasadnienie wyjątku")
    _add_common(accept)
    audit = actions.add_parser("audit", help="pokazuje nieaktualne wpisy")
    _add_common(audit)

    hook = commands.add_parser("install-hook", help="instaluje hook pre-commit")
    hook.add_argument("--force", action="store_true", help="nadpisz istniejący hook")
    return parser


def _parse(argv: Sequence[str] | None, ctx: Context) -> argparse.Namespace:
    parser = build_parser()
    with redirect_stdout(ctx.out), redirect_stderr(ctx.err):
        try:
            args, extras = parser.parse_known_args(argv)
            # argparse w Pythonie 3.11 (i starszym) nie przypisuje do `paths` ścieżek po opcji, np.
            # `baseline accept FP --reason R app.py` (D-04), więc dopisujemy je ręcznie.
            if extras and hasattr(args, "paths") and not any(e.startswith("-") for e in extras):
                args.paths = [*args.paths, *extras]
            elif extras:
                parser.error(f"unrecognized arguments: {' '.join(extras)}")
            return args
        except SystemExit as exc:
            raise _ParseExit(exc.code if isinstance(exc.code, int) else EXIT_ERROR) from exc


# Zbieranie wyników


def _scan_staged(settings: ScanSettings, runner: gitio.GitRunner) -> list[ScanResult]:
    return [
        scanner.scan_bytes(gitio.read_staged(path, runner), path, settings)
        for path in gitio.list_staged_paths(runner)
    ]


def _scan_given_paths(paths: list[str], settings: ScanSettings) -> list[ScanResult]:
    targets = paths or ["."]
    missing = [p for p in targets if not Path(p).exists()]
    if missing:
        raise CommitSealError(f"nie znaleziono ścieżki: {', '.join(missing)}")
    return scanner.scan_paths(targets, settings)


def _collect(args: argparse.Namespace, settings: ScanSettings, ctx: Context) -> list[ScanResult]:
    if getattr(args, "staged", False):
        if args.paths:
            raise CommitSealError("opcji --staged nie łączy się ze ścieżkami")
        return _scan_staged(settings, ctx.runner)
    return _scan_given_paths(args.paths, settings)


def _all_findings(results: list[ScanResult]) -> list[Finding]:
    return [finding for result in results for finding in result.findings]


# Raport


def format_finding(item: EvaluatedFinding) -> str:
    """Linia komunikatu ze ścieżką, pozycją, regułą, maską i instrukcją (REQ-06)."""
    f = item.finding
    return f"{f.path}:{f.line}:{f.column}  [{f.rule_id}]  {item.masked}  → {item.hint}"


def _summary(results: list[ScanResult], items: list[EvaluatedFinding], known: frozenset) -> dict:
    counts = Counter(item.verdict for item in items)
    return {
        "files_scanned": sum(r.status is FileStatus.SCANNED for r in results),
        "block": counts[Verdict.BLOCK],
        "warn": counts[Verdict.WARN],
        "ignore": counts[Verdict.IGNORE],
        "known": sum(item.fingerprint in known for item in items),
        "skipped": [
            {"path": r.path, "status": r.status.value}
            for r in results
            if r.status is not FileStatus.SCANNED
        ],
        "exit_code": EXIT_BLOCKED if has_blocking(items) else EXIT_OK,
    }


def _report_json(items: list[EvaluatedFinding], summary: dict, out: TextIO) -> None:
    findings = [
        {
            "path": i.finding.path,
            "line": i.finding.line,
            "column": i.finding.column,
            "rule_id": i.finding.rule_id,
            "severity": i.severity,
            "verdict": i.verdict.value,
            "masked": i.masked,
            "fingerprint": i.fingerprint,
        }
        for i in items
    ]
    json.dump({"findings": findings, "summary": summary}, out, ensure_ascii=False, indent=2)
    out.write("\n")


def _report_text(items: list[EvaluatedFinding], summary: dict, out: TextIO) -> None:
    for skipped in summary["skipped"]:
        if skipped["status"] == FileStatus.SKIPPED_TOO_LARGE.value:
            print(
                f"OSTRZEŻENIE: {skipped['path']}  [SKIPPED_TOO_LARGE]  plik większy niż limit "
                "— NIE został przeskanowany",
                file=out,
            )
    for verdict, title in TEXT_SECTIONS:
        selected = [item for item in items if item.verdict is verdict]
        if selected:
            print(f"{title}:", file=out)
            for item in selected:
                print(format_finding(item), file=out)
    outcome = "COMMIT ZABLOKOWANY" if summary["exit_code"] == EXIT_BLOCKED else "OK"
    print(
        f"CommitSeal: plików przeskanowanych {summary['files_scanned']}, "
        f"BLOCK {summary['block']}, WARN {summary['warn']}, IGNORE {summary['ignore']} "
        f"(znane z baseline: {summary['known']}), pominiętych {len(summary['skipped'])}. "
        f"Wynik: {outcome}",
        file=out,
    )


# Komendy


def _cmd_scan(args: argparse.Namespace, ctx: Context) -> int:
    settings = load_settings(ctx.environ)
    baseline = bl.load_baseline(args.baseline)
    results = _collect(args, settings, ctx)
    items = evaluate(_all_findings(results), baseline.fingerprints, args.strict)
    summary = _summary(results, items, baseline.fingerprints)
    report = _report_json if args.format == "json" else _report_text
    report(items, summary, ctx.out)
    return summary["exit_code"]


def _cmd_accept(args: argparse.Namespace, ctx: Context) -> int:
    settings = load_settings(ctx.environ)
    baseline = bl.load_baseline(args.baseline)
    findings = _all_findings(_collect(args, settings, ctx))
    updated = bl.accept(baseline, findings, args.fingerprint, args.reason, ctx.today)
    bl.save_baseline(updated, args.baseline)
    print(f"Zaakceptowano {args.fingerprint} — wpis zapisany w {args.baseline}", file=ctx.out)
    return EXIT_OK


def _cmd_audit(args: argparse.Namespace, ctx: Context) -> int:
    settings = load_settings(ctx.environ)
    baseline = bl.load_baseline(args.baseline)
    findings = _all_findings(_collect(args, settings, ctx))
    current = {bl.fingerprint(f.rule_id, f.secret) for f in findings}
    stale = bl.audit(baseline, current)
    for entry in stale:
        print(
            f"{bl.FindingState.STALE.value}  {entry.fingerprint}  [{entry.rule_id}]  "
            f"{entry.path}  (dodano {entry.added}: {entry.reason})",
            file=ctx.out,
        )
    print(f"Wpisów nieaktualnych: {len(stale)} (można je usunąć z {args.baseline})", file=ctx.out)
    return EXIT_OK


def _cmd_install_hook(args: argparse.Namespace, ctx: Context) -> int:
    hook = gitio.install_pre_commit_hook(ctx.runner, force=args.force)
    print(f"Zainstalowano hook: {hook}", file=ctx.out)
    return EXIT_OK


def _dispatch(args: argparse.Namespace, ctx: Context) -> int:
    if args.command == "scan":
        return _cmd_scan(args, ctx)
    if args.command == "install-hook":
        return _cmd_install_hook(args, ctx)
    if args.baseline_command == "accept":
        return _cmd_accept(args, ctx)
    return _cmd_audit(args, ctx)


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    runner: gitio.GitRunner | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    today: date | None = None,
) -> int:
    """Punkt wejścia CLI; każdy błąd kończy się kodem 2, więc hook blokuje commit."""
    ctx = Context(
        environ=os.environ if environ is None else environ,
        runner=runner or gitio.default_runner,
        out=stdout or sys.stdout,
        err=stderr or sys.stderr,
        today=today or date.today(),
    )
    try:
        return _dispatch(_parse(argv, ctx), ctx)
    except _ParseExit as exc:
        return exc.code
    except CommitSealError as exc:
        print(f"CommitSeal: błąd: {exc} — commit zablokowany (kod 2)", file=ctx.err)
        return EXIT_ERROR
    except Exception as exc:  # fail-closed: każdy nieobsłużony wyjątek blokuje commit
        # Treści wyjątku nie wypisujemy, bo mogłaby zawierać fragment pliku z sekretem.
        print(
            f"CommitSeal: błąd wewnętrzny ({type(exc).__name__}) — commit zablokowany (kod 2)",
            file=ctx.err,
        )
        return EXIT_ERROR
