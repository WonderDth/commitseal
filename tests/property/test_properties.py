"""Testy własności (Hypothesis) — REQ-03 (poufność) i REQ-05 (odporność). TC-19.

Liczby przykładów: scan_text 600 + scan_bytes 600 (≥ 1000 łącznie), maskowanie 2 × 500.
"""

import io
import json
import math
import string
import tempfile
from datetime import date
from pathlib import Path

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from commitseal import cli
from commitseal.entropy import shannon_entropy
from commitseal.masking import mask_secret
from commitseal.scanner import FileStatus, scan_bytes, scan_text

FUZZ_EXAMPLES = 600
MASK_EXAMPLES = 500
OUTPUT_EXAMPLES = 200

# Tekst bez bajtu NUL (NUL = plik binarny, nie byłoby czego skanować)
TEXT_WITHOUT_NUL = st.text(
    alphabet=st.characters(blacklist_characters="\x00", blacklist_categories=("Cs",)),
    max_size=200,
)


# ---------------------------------------------------------------- REQ-05: odporność


@settings(max_examples=FUZZ_EXAMPLES, deadline=None)
@given(text=st.text(max_size=2000))
def test_scan_text_never_raises(text):
    # Act
    findings = scan_text(text)
    # Assert — brak wyjątku i spójne pozycje znalezisk
    line_count = text.count("\n") + 1
    for finding in findings:
        assert 1 <= finding.line <= line_count
        assert finding.column >= 1


@settings(max_examples=FUZZ_EXAMPLES, deadline=None)
@given(data=st.binary(max_size=4000))
def test_scan_bytes_never_raises(data):
    # Act
    result = scan_bytes(data, "fuzz.bin")
    # Assert
    assert result.status in set(FileStatus)
    if result.status is not FileStatus.SCANNED:
        assert result.findings == ()


# ---------------------------------------------------------------- REQ-03: maskowanie


@settings(max_examples=MASK_EXAMPLES, deadline=None)
@given(secret=st.text(min_size=0, max_size=80), tail_seed=st.randoms(use_true_random=False))
def test_mask_depends_only_on_prefix_and_length(secret, tail_seed):
    # Arrange — inny sekret z tymi samymi 4 pierwszymi znakami i tą samą długością
    tail_len = max(len(secret) - 4, 0)
    other_tail = "".join(tail_seed.choice(string.printable) for _ in range(tail_len))
    other = secret[:4] + other_tail
    # Act / Assert — maska nie niesie ŻADNEJ informacji o secret[4:]
    assert mask_secret(secret) == mask_secret(other)


@settings(max_examples=MASK_EXAMPLES, deadline=None)
@given(secret=st.text(min_size=5, max_size=80))
def test_mask_never_reveals_tail(secret):
    # Arrange — wykluczamy zbieg okoliczności, w którym ogon jest przypadkiem fragmentem
    # stałego szablonu maski (np. sekret „aaaaaaaa” → maska „aaaa…(8 znaków)”)
    template = f"{secret[:4]}…({len(secret)} znaków)"
    assume(secret[4:] not in template)
    # Act
    masked = mask_secret(secret)
    # Assert
    assert secret[4:] not in masked
    assert f"({len(secret)} znaków)" in masked


AWS_BODY = st.text(alphabet=string.ascii_uppercase + string.digits, min_size=16, max_size=16)


@settings(
    max_examples=OUTPUT_EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(
    prefix=st.sampled_from(["AKIA", "ASIA"]),
    body=AWS_BODY,
    before=TEXT_WITHOUT_NUL,
    after=TEXT_WITHOUT_NUL,
    output_format=st.sampled_from(["text", "json"]),
)
def test_full_cli_output_never_contains_key_tail(prefix, body, before, after, output_format):
    # Arrange — klucz AWS w dowolnym otoczeniu (separator gwarantuje granicę słowa)
    key = prefix + body
    content = f"{before} = {key} {after}\n"
    out, err = io.StringIO(), io.StringIO()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "plik.txt"
        path.write_text(content, encoding="utf-8")
        # Act
        code = cli.main(
            ["scan", str(path), "--format", output_format, "--baseline", str(Path(tmp) / "b.json")],
            environ={}, stdout=out, stderr=err, today=date(2026, 12, 11),
        )
    output = out.getvalue() + err.getvalue()
    # Assert — klucz wykryty (BLOCK), a jego ogon nigdzie się nie pojawia
    assert code == 1
    assert key[4:] not in output
    if output_format == "json":
        assert any(f["rule_id"] == "AWS_ACCESS_KEY" for f in json.loads(out.getvalue())["findings"])


# ---------------------------------------------------------------- F2: entropia


@settings(max_examples=MASK_EXAMPLES, deadline=None)
@given(text=st.text(max_size=300))
def test_entropy_bounds(text):
    # Act
    entropy = shannon_entropy(text)
    # Assert — 0 ≤ H(s) ≤ log2(liczba różnych znaków)
    distinct = len(set(text))
    upper = math.log2(distinct) if distinct else 0.0
    assert 0.0 <= entropy <= upper + 1e-9
