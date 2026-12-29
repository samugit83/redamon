"""The gate's tiers for the tests of a private plugin, by file name as for RedAmon's own.

A plugin's tests lie outside every folder whose conftest.py marks them, and `-m unit` leaves out a
test without a mark. redamon.sh loads this in the private section (PYTEST_PLUGINS=private_tiers).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from pytest_isolated import tier_of  # noqa: E402

_TIERS = {"unit", "integration", "live"}


def pytest_collection_modifyitems(items):
    for item in items:
        if not _TIERS & {mark.name for mark in item.iter_markers()}:
            item.add_marker(tier_of(item.path.name))
