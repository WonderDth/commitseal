"""Skaner tekstu, bajtów i plików (TC-08, TC-09, TC-10) oraz regresja D-01."""

import pytest

from commitseal.scanner import FileStatus, iter_files, scan_bytes, scan_file, scan_text
from tests.helpers import fake_secrets as fs


def _ids(findings):
    return [f.rule_id for f in findings]


def _key_line(rng):
    return f"\nx = {fs.aws_access_key(rng)}\n".encode()


def test_line_and_column_are_one_based(rng):
    # Arrange
    key = fs.aws_access_key(rng)
    # Act
    (finding,) = scan_text(f"import os\nx = {key}\n", "app.py")
    # Assert
    assert (finding.path, finding.line, finding.column) == ("app.py", 2, 5)
    assert finding.secret == key


def test_high_entropy_token_is_reported(rng):
    # Arrange
    token = fs.high_entropy_token(rng)
    # Act
    findings = scan_text(f"value = {token}")
    # Assert
    assert [(f.rule_id, f.secret) for f in findings] == [("HIGH_ENTROPY", token)]


def test_generic_value_is_not_reported_again_as_high_entropy(rng):
    # Arrange
    token = fs.high_entropy_token(rng)
    # Act / Assert: jeden sekret, jedno znalezisko
    assert _ids(scan_text(f'secret = "{token}"')) == ["GENERIC_ASSIGNMENT"]


def test_ignore_marker_is_detected(rng):
    # Act
    (finding,) = scan_text(f"x = {fs.aws_access_key(rng)}  # commitseal:ignore")
    # Assert
    assert finding.ignore_marker is True


def test_finding_repr_does_not_leak_secret(rng):
    # Arrange
    key = fs.aws_access_key(rng)
    (finding,) = scan_text(f"x = {key}")
    # Act / Assert: R2, repr i maska nie zawierają ogona sekretu
    assert key[4:] not in repr(finding)
    assert finding.masked == key[:4] + "…(20 znaków)"


def test_private_key_block_reports_header_only(rng):
    # Act
    findings = scan_text(fs.private_key_block(rng))
    # Assert: D-01, linie base64 z treścią klucza nie są osobnymi znaleziskami
    assert _ids(findings) == ["PRIVATE_KEY"]


def test_detection_resumes_after_private_key_block(rng):
    # Arrange
    token = fs.high_entropy_token(rng)
    text = fs.private_key_block(rng, lines=2) + f"\nvalue = {token}\n"
    # Act
    findings = scan_text(text)
    # Assert: linie 1 nagłówek, 2-3 treść, 4 stopka, 5 token
    assert [(f.rule_id, f.line) for f in findings] == [("PRIVATE_KEY", 1), ("HIGH_ENTROPY", 5)]


def test_header_without_footer_does_not_hide_later_secrets(rng):
    # Arrange: sam nagłówek, a potem zwykły kod
    token = fs.high_entropy_token(rng)
    text = f"HEADER = '{fs.private_key_header()}'\nprint(HEADER)\nvalue = {token}\n"
    # Act / Assert
    assert _ids(scan_text(text)) == ["PRIVATE_KEY", "HIGH_ENTROPY"]


@pytest.mark.parametrize(
    ("nul_index", "expected_status"),
    [(8191, FileStatus.SKIPPED_BINARY), (8192, FileStatus.SCANNED)],
)
def test_binary_detection_window(nul_index, expected_status, rng):
    # Arrange
    data = b"a" * nul_index + b"\x00" + _key_line(rng)
    # Act
    result = scan_bytes(data, "plik.bin")
    # Assert
    assert result.status is expected_status
    assert bool(result.findings) is (expected_status is FileStatus.SCANNED)


@pytest.mark.parametrize(
    ("size", "expected_status"),
    [(1_048_576, FileStatus.SCANNED), (1_048_577, FileStatus.SKIPPED_TOO_LARGE)],
)
def test_size_limit_boundary(size, expected_status, rng, tmp_path):
    # Arrange
    head = _key_line(rng)
    path = tmp_path / "duzy.txt"
    path.write_bytes(head + b" " * (size - len(head)))
    # Act
    result = scan_file(path)
    # Assert
    assert result.status is expected_status


@pytest.mark.parametrize(
    ("encode", "expected_line", "expected_column"),
    [
        (lambda key: b"\xef\xbb\xbf" + f"x = {key}\n".encode(), 1, 5),
        (lambda key: f"a\r\nb\r\nx = {key}\r\n".encode(), 3, 5),
        (lambda key: f"zażółć gęślą jaźń\nx = {key}\n".encode("cp1250"), 2, 5),
    ],
    ids=["bom", "crlf", "cp1250"],
)
def test_encodings_line_and_column(encode, expected_line, expected_column, rng):
    # Arrange
    key = fs.aws_access_key(rng)
    # Act
    result = scan_bytes(encode(key), "plik.txt")
    # Assert: brak wyjątku i poprawna pozycja
    assert [(f.line, f.column, f.secret) for f in result.findings] == [
        (expected_line, expected_column, key)
    ]


@pytest.mark.parametrize("skipped", [".git", "node_modules"])
def test_iter_files_skips_directory(skipped, tmp_path):
    # Arrange
    (tmp_path / skipped).mkdir()
    (tmp_path / skipped / "ukryty.txt").write_text("x")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x")
    # Act / Assert
    assert list(iter_files([tmp_path])) == [tmp_path / "src" / "app.py"]
