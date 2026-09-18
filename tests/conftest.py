import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import pytest


@pytest.fixture
def multi_vrf_config() -> str:
    return (ROOT / "examples" / "multi_vrf_router.cfg").read_text()


@pytest.fixture
def nat_config() -> str:
    return (ROOT / "examples" / "nat_vrf_router.cfg").read_text()


@pytest.fixture
def front_door_config() -> str:
    return (ROOT / "examples" / "front_door_router.cfg").read_text()
