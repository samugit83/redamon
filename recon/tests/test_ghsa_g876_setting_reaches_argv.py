"""GHSA-g876-9pf6-hmwj: a text setting must never become a scanner option of its own."""
import re

import pytest

from recon.main_recon_modules.masscan_scan import build_masscan_command
from recon.main_recon_modules.nmap_scan import build_nmap_command

UPLOAD = "/app/recon/wordlists/p1/list.txt"


def _nmap(value):
    return build_nmap_command("192.0.2.10", "80", "/tmp/o.xml",
                              {"NMAP_TIMING_TEMPLATE": value, "NMAP_SCRIPT_SCAN": False}, roe_exclusions=False)


@pytest.mark.parametrize("value", [
    f"--script={UPLOAD}", f" --script={UPLOAD}", f"-iL{UPLOAD}", "--interactive", f"T3 --script={UPLOAD}",
    f"T3\n--script={UPLOAD}", "", "T9", "-T", "T33", "T\u0663", None, ["T4"]])
def test_nmap_timing_is_only_ever_a_timing_template(value):
    cmd = _nmap(value)
    assert not [a for a in cmd if UPLOAD in a or a == "--interactive"], cmd
    assert [a for a in cmd if a.startswith("-T")] == ["-T3"], cmd


@pytest.mark.parametrize("value,flag", [("T0", "-T0"), ("T2", "-T2"), ("4", "-T4"), (5, "-T5"), ("-T1", "-T1"), ("t4 ", "-T4")])
def test_nmap_timing_keeps_its_spellings(value, flag):
    assert flag in _nmap(value)


@pytest.mark.parametrize("value", [
    f"--conf={UPLOAD}", f" --conf={UPLOAD}", "-iL", "", None, "0", "65536", "100 --conf=x", "1e3", "\u0661\u0660"])
def test_masscan_top_ports_is_never_an_option(value):
    cmd = build_masscan_command("/tmp/t", "/tmp/o", {"MASSCAN_TOP_PORTS": value})
    assert cmd[cmd.index("--top-ports") + 1] == "1000"
    assert not [a for a in cmd if UPLOAD in a], cmd


@pytest.mark.parametrize("value,args", [("100", ["--top-ports", "100"]), (1000, ["--top-ports", "1000"]),
                                        ("Full", ["-p", "0-65535"])])
def test_masscan_top_ports_keeps_its_values(value, args):
    cmd = build_masscan_command("/tmp/t", "/tmp/o", {"MASSCAN_TOP_PORTS": value})
    assert [cmd[i:i + 2] for i in range(len(cmd)) if cmd[i] == args[0]] == [args]
    assert re.search(r"--rate", " ".join(cmd))
