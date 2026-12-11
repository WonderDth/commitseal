"""Wspólne fixtury testów."""

import pytest

from tests.helpers import fake_secrets


@pytest.fixture
def rng():
    """Deterministyczny generator dla fałszywych sekretów (stały seed)."""
    return fake_secrets.make_rng()
