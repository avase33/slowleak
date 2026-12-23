# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "attacks"))


@pytest.fixture(scope="session")
def company():
    from company import index
    return index(1000)
