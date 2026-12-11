"""Smoke test szkieletu: pakiet się importuje i ma wersję."""

import commitseal


def test_pakiet_ma_wersje():
    # Arrange / Act
    version = commitseal.__version__
    # Assert
    assert version == "0.1.0"
