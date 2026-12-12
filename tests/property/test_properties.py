"""Testy własności (Hypothesis) dla REQ-03 (poufność) i REQ-05 (odporność); maskowanie w TC-05."""

import io
import string
import tempfile
from datetime import date
from pathlib import Path

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from commitseal import cli
from commitseal.masking import mask_secret
from commitseal.scanner import FileStatus, scan_bytes

FUZZ_EXAMPLES = 1000
MASK_EXAMPLES = 500
OUTPUT_EXAMPLES = 200

TEXT_WITHOUT_NUL = st.text(
    alphabet=st.characters(blacklist_characters="\x00", blacklist_categories=("Cs",)),
    max_size=200,
)


@settings(max_examples=FUZZ_EXAMPLES, deadline=None)
@given(data=st.binary(max_size=4000))
def test_scan_bytes_never_raises(data):
    # Act
    result = scan_bytes(data, "fuzz.bin")
    # Assert: dowolne bajty nie powodują wyjątku
    assert result.status in set(FileStatus)


@settings(max_examples=MASK_EXAMPLES, deadline=None)
@given(secret=st.text(min_size=5, max_size=80))
def test_mask_never_reveals_tail(secret):
    # Arrange: pomijamy zbieg okoliczności, gdy ogon jest fragmentem stałego szablonu maski
    assume(secret[4:] not in f"{secret[:4]}…({len(secret)} znaków)")
    # Act
    masked = mask_secret(secret)
    # Assert
    assert secret[4:] not in masked


@settings(max_examples=OUTPUT_EXAMPLES, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    body=st.text(alphabet=string.ascii_uppercase + string.digits, min_size=16, max_size=16),
    before=TEXT_WITHOUT_NUL,
    after=TEXT_WITHOUT_NUL,
    output_format=st.sampled_from(["text", "json"]),
)
def test_full_cli_output_never_contains_key_tail(body, before, after, output_format):
    # Arrange: klucz AWS w dowolnym otoczeniu
    key = "AKIA" + body
    out, err = io.StringIO(), io.StringIO()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "plik.txt"
        path.write_text(f"{before} = {key} {after}\n", encoding="utf-8")
        # Act
        code = cli.main(
            ["scan", str(path), "--format", output_format, "--baseline", str(Path(tmp) / "b.json")],
            environ={}, stdout=out, stderr=err, today=date(2026, 12, 11),
        )
    # Assert: klucz zablokowany, a jego ogon nie pojawia się w wyjściu
    assert code == 1
    assert key[4:] not in out.getvalue() + err.getvalue()
