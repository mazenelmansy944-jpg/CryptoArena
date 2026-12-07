"""pytest entry point — runs every scenario from selftest.py.

    python -m pytest -q
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import selftest  # noqa: E402


@pytest.mark.parametrize("case", selftest.TESTS, ids=[t["name"] for t in selftest.TESTS])
def test_scenario(case):
    case["fn"]()
