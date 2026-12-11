"""BDD (pytest-bdd): tablica decyzyjna F6 jako Scenario Outline, kroki wywołują prawdziwe CLI.

Pakiet `pytest-bdd` jest opcjonalny (`requirements-optional.txt`) — bez niego moduł jest pomijany.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("pytest_bdd")

from pytest_bdd import given, parsers, scenarios, then, when  # noqa: E402

from tests.helpers import fake_secrets as fs  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parents[2]
YES = "tak"

scenarios("../../features/polityka.feature")


def run_cli(workdir, *args):
    """`python -m commitseal ...` jako osobny proces (prawdziwe CLI)."""
    env = {**os.environ, "PYTHONPATH": str(PROJECT_ROOT), "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [sys.executable, "-m", "commitseal", *args],
        cwd=workdir, env=env, capture_output=True, text=True, check=False,
    )


@pytest.fixture
def ctx(tmp_path, rng):
    return {"dir": tmp_path, "rng": rng, "file": tmp_path / "app.py"}


@given(parsers.parse('plik z sekretem typu "{typ}"'))
def secret_line(ctx, typ):
    rng = ctx["rng"]
    if typ == "DOSTAWCA":
        ctx["line"] = f"KEY = {fs.aws_access_key(rng)}"
    else:
        ctx["line"] = f'password = "{fs.random_password(rng, 12)}"'  # commitseal:ignore


@given(parsers.parse('znacznik commitseal:ignore w linii: "{znacznik}"'))
def ignore_marker(ctx, znacznik):
    marker = "  # commitseal:ignore" if znacznik == YES else ""
    ctx["file"].write_text(ctx["line"] + marker + "\n", encoding="utf-8")


@given(parsers.parse('sekret zaakceptowany w baseline: "{baseline}"'))
def baseline_entry(ctx, baseline):
    if baseline != YES:
        return
    scan = run_cli(ctx["dir"], "scan", "app.py", "--format", "json")
    (finding,) = json.loads(scan.stdout)["findings"]
    accepted = run_cli(
        ctx["dir"], "baseline", "accept", finding["fingerprint"], "--reason", "scenariusz BDD",
        "app.py",
    )
    assert accepted.returncode == 0, accepted.stderr


@when(parsers.parse('uruchamiam skan CLI z opcją strict: "{strict}"'))
def run_scan(ctx, strict):
    args = ["scan", "app.py", "--format", "json"] + (["--strict"] if strict == YES else [])
    ctx["result"] = run_cli(ctx["dir"], *args)


@then(parsers.parse('werdykt to "{werdykt}"'))
def verdict_is(ctx, werdykt):
    (finding,) = json.loads(ctx["result"].stdout)["findings"]
    assert finding["verdict"] == werdykt


@then(parsers.parse("kod wyjścia to {kod:d}"))
def exit_code_is(ctx, kod):
    assert ctx["result"].returncode == kod, ctx["result"].stderr
