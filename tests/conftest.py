import os

import pytest

os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")
# Tests never touch the network; live link checks are tested with fake lookups in test_live_check.py.
os.environ["SCAMSHIELD_LIVE_CHECKS"] = "0"


@pytest.fixture
def anyio_backend():
    return "asyncio"
