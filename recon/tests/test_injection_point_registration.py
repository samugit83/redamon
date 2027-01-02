"""Injection Point Scan: pipeline and partial recon registration.

One Phase A key does five jobs (the combined_result key, the modules_executed
entry, the writer name, the phase_errors key and the _PHASE_FINDING_SOURCES
lookup); a typo in any of them fails silently, so each is pinned here.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import recon.main as rm
from recon import partial_recon
from recon.helpers.finding_sources import RECON_FINDING_SOURCES
from recon.injection_points import normalizers, scanner

KEY = "injection_point_scan"
MAIN_SRC = Path(rm.__file__).read_text(encoding="utf-8")
PARTIAL_SRC = Path(partial_recon.__file__).read_text(encoding="utf-8")


def test_one_name_everywhere():
    assert normalizers.SOURCE == KEY
    assert KEY in RECON_FINDING_SOURCES
    assert rm._PHASE_FINDING_SOURCES[KEY] == (KEY,)
    assert rm._WRITER_SOURCES[f"update_graph_from_{KEY}"] == KEY


def test_no_live_url_skips_it_by_its_own_switch():
    from recon.project_settings import DEFAULT_SETTINGS
    assert rm._LIVE_URL_PHASE_A[KEY] == "INJECTION_POINT_SCAN_ENABLED"
    assert DEFAULT_SETTINGS["INJECTION_POINT_SCAN_ENABLED"] is False
    # Turning the scan on turns its tests on.
    assert DEFAULT_SETTINGS["INJECTION_POINT_SCAN_PROBE_URL_FIELDS"] is True
    assert DEFAULT_SETTINGS["INJECTION_POINT_SCAN_PROBE_BODY_FIELDS"] is True


def test_the_legacy_path_never_prunes_it():
    """Domain discovery off never runs Phase A, so its findings are kept."""
    assert KEY not in rm._LEGACY_PATH_SOURCES


@pytest.mark.parametrize("settings_var,tools_var", [("_settings", "phase_a_tools"), ("settings", "ip_phase_a")])
def test_both_modes_register_the_isolated_wrapper(settings_var, tools_var):
    """Domain mode reads `_settings`, IP mode reads `settings`."""
    pattern = (rf"if {settings_var}\.get\('INJECTION_POINT_SCAN_ENABLED', False\):\s*\n"
               rf"\s*from recon\.injection_points\.scanner import run_injection_point_scan_isolated\s*\n"
               rf"\s*{tools_var}\['{KEY}'\] = run_injection_point_scan_isolated")
    assert re.search(pattern, MAIN_SRC), f"{tools_var} does not register {KEY}"


def test_the_wrapper_and_the_writer_exist():
    from graph_db import Neo4jClient
    from recon.injection_points.scanner import run_injection_point_scan_isolated
    assert callable(run_injection_point_scan_isolated)
    # _run_phase_a_fan_out queues f"update_graph_from_{key}" through getattr.
    assert callable(getattr(Neo4jClient, f"update_graph_from_{KEY}", None))


def test_stealth_keeps_the_labels_and_turns_both_tests_off():
    from recon.project_settings import DEFAULT_SETTINGS, apply_stealth_overrides
    on = {f"INJECTION_POINT_SCAN_{k}": True for k in ("ENABLED", "PROBE_URL_FIELDS", "PROBE_BODY_FIELDS")}
    quiet = apply_stealth_overrides({**DEFAULT_SETTINGS, **on, "STEALTH_MODE": True})
    assert [quiet[k] for k in on] == [True, False, False]


def test_the_numbers_have_the_bounds_and_defaults_of_the_settings_registry():
    registry = json.loads((Path(rm.__file__).parents[1] / "recon_settings" / "registry.json").read_text())["fields"]
    listed = {f["runtime_key"]: (f["bounds"]["min"], f["bounds"]["max"], f["default"])
              for f in registry.values() if f["tool"] == KEY and "bounds" in f}
    assert scanner.BOUNDS == listed


def test_partial_recon_knows_the_tool():
    from recon.partial_recon_modules.injection_point_scanning import run_injection_point_scan_partial
    assert callable(run_injection_point_scan_partial)
    assert partial_recon.PARTIAL_TOOL_SWITCHES["InjectionPointScan"] == (
        "INJECTION_POINT_SCAN_ENABLED", "INJECTION_POINT_SCAN_PROBE_URL_FIELDS",
        "INJECTION_POINT_SCAN_PROBE_BODY_FIELDS")
    assert re.search(r'tool_id == "InjectionPointScan":\s*\n\s*from recon\.partial_recon_modules\.'
                     r'injection_point_scanning import run_injection_point_scan_partial', PARTIAL_SRC)
