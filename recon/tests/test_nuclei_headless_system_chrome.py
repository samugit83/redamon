"""Headless nuclei must use the image's chromium, not download a build.

go-rod has no linux/arm64 browser build to download, so `-headless` alone
kills both nuclei passes on arm64 with "can't find a browser binary for
your OS" even though the image ships chromium (#276).
"""
from __future__ import annotations

from recon.helpers.nuclei_helpers import build_nuclei_command


def _cmd(**kw):
    return build_nuclei_command(
        targets_file="/tmp/redamon/t.txt", output_file="/tmp/redamon/o.jsonl",
        docker_image="projectdiscovery/nuclei:latest", **kw)


class TestHeadlessSystemChrome:
    def test_headless_uses_system_chrome(self):
        cmd = _cmd(headless=True)
        assert "-headless" in cmd
        assert "-system-chrome" in cmd

    def test_no_headless_no_browser_flags(self):
        cmd = _cmd(headless=False)
        assert "-headless" not in cmd
        assert "-system-chrome" not in cmd
