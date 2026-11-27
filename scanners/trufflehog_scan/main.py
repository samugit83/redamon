#!/usr/bin/env python3
"""
RedAmon - Secret Multiscanner Entry Point
===============================================
Runs ONE TruffleHog source for one project and writes its findings to JSON.

This is the dirty half of the dirty/clean split: the container parses
attacker-controlled bytes (a malicious image layer, a hostile repo) with exactly
one source credential in env and nothing else — no Neo4j credentials, no scanner
API key, no HTTP call back to the webapp. Graph ingest is a separate clean step
performed by the orchestrator once this process exits.

Usage:
    TRUFFLEHOG_JOB=/run/job.json python trufflehog_scan/main.py
"""

import json
import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

try:
    from trufflehog_scan import detail_log
    from trufflehog_scan.job_config import load_job
    from trufflehog_scan.sources import get_source, redact
    from trufflehog_scan.trufflehog_runner import TrufflehogRunner
except ImportError:
    import detail_log
    from job_config import load_job
    from sources import get_source, redact
    from trufflehog_runner import TrufflehogRunner

#: TruffleHog's documented --log-level runs from 0 (info) to 5 (trace); 2 is what
#: its own hidden --debug sets (both checked against the 3.96.0 binary's --help).
VERBOSITY_FLAGS = {"verbose": "--log-level=2", "debug": "--log-level=5"}

#: The levels TruffleHog's JSON log uses at its default verbosity. Any other level
#: on its stderr was added by the raised verbosity.
_DEFAULT_LEVELS = {"info-0", "info", "warn", "warning", "error"}

_detail = logging.getLogger("trufflehog_scan.detail")


def _raised_verbosity_only(line: str) -> bool:
    text = line.strip()
    if not text.startswith("{"):
        return False
    try:
        record = json.loads(text)
    except ValueError:
        return False
    level = record.get("level") if isinstance(record, dict) else None
    return isinstance(level, str) and level.lower() not in _DEFAULT_LEVELS


class _DetailRunner(TrufflehogRunner):
    """A Verbose / Debug run: TruffleHog at its debug (or trace) verbosity, its whole
    log in scanner.log. Stdout stays what a normal run prints, which the live drawer
    streams and the orchestrator's phase patterns match."""

    def __init__(self, job, flag: str, **kwargs):
        super().__init__(job, **kwargs)
        self._flag = flag

    def build_commands(self) -> list[list[str]]:
        return [cmd + [self._flag] for cmd in super().build_commands()]

    def _log(self, message: str) -> None:
        suffix = " " + self._flag
        if message.startswith("[*] Running: ") and message.endswith(suffix):
            _detail.debug("%s", redact(message, self.env))
            message = message[:-len(suffix)]
        super()._log(message)

    def _on_stderr_line(self, line: str) -> bool:
        """Every line goes to scanner.log, redacted; the records only the raised
        verbosity writes stop there, so the end-of-run parsing sees what a normal
        run's stderr holds."""
        _detail.debug("%s", redact(line.rstrip("\n"), self.env))
        return not _raised_verbosity_only(line)


def _make_runner(job, detail: Optional[detail_log.Detail]):
    if detail is None or not detail.active:
        return TrufflehogRunner(job)
    return _DetailRunner(job, VERBOSITY_FLAGS[detail.level])


def run_trufflehog_scan(job, detail: Optional[detail_log.Detail] = None) -> dict:
    """Run one source and return a summary. Never raises for a config problem —
    the caller turns the returned ``error`` into a non-zero exit."""
    try:
        source = get_source(job.source)
    except KeyError as exc:
        return {"error": str(exc)}

    print("\n" + "=" * 70)
    print("           RedAmon - Secret Multiscanner")
    print("=" * 70)
    print(f"  Source:              {source.label} ({source.id})")
    print(f"  Project:             {job.project_id}")
    print(f"  Verification:        {'on' if job.verification_enabled else 'off'}")
    print(f"  Output:              {job.output_file}")
    print("=" * 70 + "\n")

    runner = _make_runner(job, detail)
    try:
        findings = runner.run()
    except ValueError as exc:
        return {"error": redact(str(exc))}

    print("\n" + "=" * 70)
    print("                    SCAN SUMMARY")
    print("=" * 70)
    print(f"  Total findings:      {runner.stats['total_findings']}")
    print(f"  Live (validated):    {runner.stats['validated']}")
    print(f"  Dead (rejected):     {runner.stats['rejected']}")
    print(f"  Verify errors:       {runner.stats['verify_error']}")
    print(f"  Never checked:       {runner.stats['unverified']}")
    print(f"  Assets scanned:      {runner.stats['assets_scanned']}")
    if runner.stats["detector_types"]:
        print("  Detector breakdown:")
        for det, count in sorted(runner.stats["detector_types"].items(), key=lambda x: -x[1]):
            print(f"    {det}: {count}")
    print("=" * 70 + "\n")

    return {
        "source": source.id,
        "target": runner.target,
        "findings_count": len(findings),
        "statistics": runner.stats,
        "output_file": runner.output_file,
    }


def main() -> int:
    # The findings file holds the secrets: only TruffleHog's log reaches the
    # detail folder, never its output.
    detail = detail_log.attach(("trufflehog_scan",))
    try:
        return _run_main(detail)
    finally:
        detail.close()


def _run_main(detail: detail_log.Detail) -> int:
    job = load_job()

    if not job.project_id:
        print("[!] ERROR: PROJECT_ID / job file project_id not set")
        return 1
    if not job.source:
        print("[!] ERROR: no source selected (set TRUFFLEHOG_SOURCE or the job file)")
        return 1

    start_time = datetime.now()
    try:
        results = run_trufflehog_scan(job, detail)
        if "error" in results:
            print(f"\n[!] Scan failed: {results['error']}")
            return 1
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        return 130
    except Exception as exc:
        print(f"\n[!] Unexpected error: {redact(str(exc))}")
        raise

    print(f"\n[*] Total scan time: {(datetime.now() - start_time).total_seconds():.2f} seconds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
