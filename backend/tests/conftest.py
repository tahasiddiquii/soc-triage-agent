from __future__ import annotations

import pytest

from soc.config import reset_settings


@pytest.fixture(autouse=True)
def _isolate_settings():
    reset_settings()
    yield
    reset_settings()
