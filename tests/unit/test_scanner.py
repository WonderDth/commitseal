"""F4 — skaner tekstu, bajtów i plików (TC-08, TC-09, TC-10)."""

import pytest

from commitseal.config import BINARY_SNIFF_BYTES, MAX_FILE_BYTES, SKIPPED_DIRS, ScanSettings
from commitseal.scanner import (
    FileStatus,
    iter_files,
    scan_bytes,
    scan_file,
    scan_paths,
    scan_text,
)
from tests.helpers import fake_secrets as fs


def _ids(findings):
    return [f.rule_id for f in findings]


# ---------------------------------------------------------------- tekst


def test_empty_text_has_no_findings():
    # Act / Assert
    assert scan_text("") == []


def test_empty_bytes_are_scanned_without_findings():
    # Act
    result = scan_bytes(b"", "pusty.txt")
    # Assert
    assert result.status is FileStatus.SCANNED
    assert result.findings == ()


def test_line_and_column_are_one_based(rng):
    # Arrange
    key = fs.aws_access_key(rng)
    text = f"import os\nx = {key}\n"
    # Act
    (finding,) = scan_text(text, "app.py")
    # Assert
    assert (finding.path, finding.line, finding.column) == ("app.py", 2, 5)
    assert finding.rule_id == "AWS_ACCESS_KEY"
    assert finding.secret == key


def test_multiple_findings_in_one_line(rng):
    # Arrange
    aws, gh = fs.aws_access_key(rng), fs.github_token(rng)
    # Act
    findings = scan_text(f"a = {aws}; b = {gh}")
    # Assert
    assert _ids(findings) == ["AWS_ACCESS_KEY", "GITHUB_TOKEN"]


def test_high_entropy_token_is_reported(rng):
    # Arrange
    token = fs.high_entropy_token(rng)
    # Act
    findings = scan_text(f"value = {token}")
    # Assert
    assert [(f.rule_id, f.secret) for f in findings] == [("HIGH_ENTROPY", token)]


def test_entropy_threshold_comes_from_settings(rng):
    # Arrange — token o entropii dokładnie 5.0
    token = fs.high_entropy_token(rng, 32)
    settings = ScanSettings(entropy_threshold=5.1)
    # Act
    findings = scan_text(f"value = {token}", settings=settings)
    # Assert
    assert findings == []


def test_generic_value_is_not_reported_again_as_high_entropy(rng):
    # Arrange
    token = fs.high_entropy_token(rng)
    # Act
    findings = scan_text(f'secret = "{token}"')
    # Assert
    assert _ids(findings) == ["GENERIC_ASSIGNMENT"]


@pytest.mark.parametrize(
    ("builder", "rule_id"),
    [
        (fs.github_token, "GITHUB_TOKEN"),
        (lambda rng: fs.stripe_live_key(rng, body_len=32), "STRIPE_LIVE_KEY"),
    ],
)
def test_vendor_match_is_not_reported_again_by_generic_rules(builder, rule_id, rng):
    # Arrange
    key = builder(rng)
    # Act
    findings = scan_text(f'token = "{key}"')
    # Assert
    assert _ids(findings) == [rule_id]


def test_private_key_block_reports_header_only(rng):
    # Arrange
    block = fs.private_key_block(rng)
    # Act
    findings = scan_text(block)
    # Assert — linie base64 z treścią klucza nie są osobnymi znaleziskami
    assert _ids(findings) == ["PRIVATE_KEY"]
    assert findings[0].masked == fs.private_key_header()


def test_private_key_in_single_line_json_reports_header_only(rng):
    # Arrange — PEM zapisany w jednej linii z „\\n” (np. plik JSON z kluczem konta usługi)
    block = fs.private_key_block(rng).replace("\n", "\\n")
    # Act
    findings = scan_text(f'{{"private_key": "{block}"}}')
    # Assert
    assert _ids(findings) == ["PRIVATE_KEY"]


def test_detection_resumes_after_private_key_block(rng):
    # Arrange
    token = fs.high_entropy_token(rng)
    text = fs.private_key_block(rng, lines=2) + f"\nvalue = {token}\n"
    # Act
    findings = scan_text(text)
    # Assert — linie: 1 nagłówek, 2–3 treść, 4 stopka, 5 token
    assert [(f.rule_id, f.line) for f in findings] == [("PRIVATE_KEY", 1), ("HIGH_ENTROPY", 5)]


def test_bare_token_right_after_pem_footer_is_reported(rng):
    # Arrange — zabicie mutanta M17: linia z samym tokenem (wygląda jak base64) tuż po stopce
    token = fs.high_entropy_token(rng)
    text = fs.private_key_block(rng, lines=2) + f"\n{token}\n"
    # Act
    findings = scan_text(text)
    # Assert — stopka kończy blok, więc token w linii 5 jest zgłoszony
    assert [(f.rule_id, f.line) for f in findings] == [("PRIVATE_KEY", 1), ("HIGH_ENTROPY", 5)]


def test_header_without_footer_does_not_hide_later_secrets(rng):
    # Arrange — sam nagłówek (np. w kodzie sprawdzającym format), potem zwykły kod
    token = fs.high_entropy_token(rng)
    text = f"HEADER = '{fs.private_key_header()}'\nprint(HEADER)\nvalue = {token}\n"
    # Act
    findings = scan_text(text)
    # Assert
    assert _ids(findings) == ["PRIVATE_KEY", "HIGH_ENTROPY"]


def test_ignore_marker_is_detected(rng):
    # Arrange
    key = fs.aws_access_key(rng)
    # Act
    (finding,) = scan_text(f"x = {key}  # commitseal:ignore")
    # Assert
    assert finding.ignore_marker is True


def test_finding_repr_does_not_leak_secret(rng):
    # Arrange
    key = fs.aws_access_key(rng)
    (finding,) = scan_text(f"x = {key}")
    # Act
    text = repr(finding) + str(finding)
    # Assert
    assert key[4:] not in text
    assert finding.masked == key[:4] + "…(20 znaków)"


# ---------------------------------------------------------------- TC-08 binaria


def _key_line(rng):
    return f"\nx = {fs.aws_access_key(rng)}\n".encode()


def test_binary_window_constant():
    # Assert
    assert BINARY_SNIFF_BYTES == 8192


@pytest.mark.parametrize(
    ("nul_index", "expected_status"),
    [
        (0, FileStatus.SKIPPED_BINARY),
        (8191, FileStatus.SKIPPED_BINARY),
        (8192, FileStatus.SCANNED),
    ],
)
def test_binary_detection_window(nul_index, expected_status, rng):
    # Arrange
    data = b"a" * nul_index + b"\x00" + _key_line(rng)
    # Act
    result = scan_bytes(data, "plik.bin")
    # Assert
    assert result.status is expected_status
    expected_ids = ["AWS_ACCESS_KEY"] if expected_status is FileStatus.SCANNED else []
    assert _ids(result.findings) == expected_ids


# ---------------------------------------------------------------- TC-09 rozmiar


def _payload_of_size(size, rng):
    head = _key_line(rng)
    return head + b" " * (size - len(head))


def test_size_limit_constant():
    # Assert
    assert MAX_FILE_BYTES == 1_048_576


@pytest.mark.parametrize(
    ("size", "expected_status"),
    [
        (1_048_575, FileStatus.SCANNED),
        (1_048_576, FileStatus.SCANNED),
        (1_048_577, FileStatus.SKIPPED_TOO_LARGE),
    ],
)
def test_size_limit_boundary(size, expected_status, rng, tmp_path):
    # Arrange
    path = tmp_path / "duzy.txt"
    path.write_bytes(_payload_of_size(size, rng))
    # Act
    from_file = scan_file(path)
    from_bytes = scan_bytes(path.read_bytes(), str(path))
    # Assert
    assert from_file.status is expected_status
    assert from_bytes.status is expected_status
    assert bool(from_file.findings) is (expected_status is FileStatus.SCANNED)


def test_size_limit_comes_from_settings(rng):
    # Arrange
    settings = ScanSettings(max_file_bytes=10)
    # Act
    result = scan_bytes(_key_line(rng), "x.txt", settings=settings)
    # Assert
    assert result.status is FileStatus.SKIPPED_TOO_LARGE


# ---------------------------------------------------------------- TC-10 kodowania


def test_encodings_line_and_column_bom(rng):
    # Arrange
    key = fs.aws_access_key(rng)
    data = b"\xef\xbb\xbf" + f"x = {key}\n".encode()
    # Act
    (finding,) = scan_bytes(data, "bom.txt").findings
    # Assert — BOM nie przesuwa kolumny
    assert (finding.line, finding.column) == (1, 5)


def test_encodings_line_and_column_crlf(rng):
    # Arrange
    key = fs.aws_access_key(rng)
    data = f"a\r\nb\r\nx = {key}\r\n".encode()
    # Act
    (finding,) = scan_bytes(data, "crlf.txt").findings
    # Assert
    assert (finding.line, finding.column) == (3, 5)
    assert finding.secret == key


def test_encodings_line_and_column_cp1250(rng):
    # Arrange — plik w cp1250 nie jest poprawnym UTF-8
    key = fs.aws_access_key(rng)
    data = f"zażółć gęślą jaźń\nx = {key}\n".encode("cp1250")
    # Act
    result = scan_bytes(data, "pl.txt")
    # Assert — brak wyjątku, poprawny numer linii
    assert result.status is FileStatus.SCANNED
    assert [(f.rule_id, f.line, f.column) for f in result.findings] == [
        ("AWS_ACCESS_KEY", 2, 5)
    ]


# ---------------------------------------------------------------- katalogi


def test_skipped_dirs_constant():
    # Assert
    assert SKIPPED_DIRS == {
        ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    }


@pytest.mark.parametrize("skipped", sorted(SKIPPED_DIRS))
def test_iter_files_skips_directory(skipped, tmp_path):
    # Arrange
    (tmp_path / skipped).mkdir()
    (tmp_path / skipped / "ukryty.txt").write_text("x")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x")
    # Act
    files = list(iter_files([tmp_path]))
    # Assert
    assert files == [tmp_path / "src" / "app.py"]


def test_iter_files_accepts_single_file(tmp_path):
    # Arrange
    path = tmp_path / "a.txt"
    path.write_text("x")
    # Act / Assert
    assert list(iter_files([path])) == [path]


def test_scan_paths_reports_each_file(rng, tmp_path):
    # Arrange
    (tmp_path / "czysty.txt").write_text("nic tu nie ma\n")
    (tmp_path / "klucz.txt").write_text(f"x = {fs.aws_access_key(rng)}\n")
    # Act
    results = scan_paths([tmp_path])
    # Assert
    summary = {r.path.rsplit("/", 1)[-1]: _ids(r.findings) for r in results}
    assert summary == {"czysty.txt": [], "klucz.txt": ["AWS_ACCESS_KEY"]}
