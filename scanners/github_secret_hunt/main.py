#!/usr/bin/env python3
"""
RedAmon - GitHub Secret Hunter Main Entry Point
=================================================
Orchestrates GitHub secret scanning using project settings from the webapp API.

Scans GitHub repositories, gists, and commit history for exposed secrets,
API keys, and credentials related to the target organization or user.

Usage:
    # Run via Docker (managed by recon orchestrator):
    # Container receives PROJECT_ID and WEBAPP_API_URL as environment variables

    # Or run standalone:
    PROJECT_ID=xxx WEBAPP_API_URL=http://localhost:3000 python github_secret_hunt/main.py
"""

import logging
import os
import signal
import sys
import json
from pathlib import Path
from datetime import datetime

# Add project root to path for imports
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Runtime parameters from environment variables (set by orchestrator)
PROJECT_ID = os.environ.get("PROJECT_ID", "")

# GitHub project settings (fetched from webapp API or defaults)
try:
    from github_secret_hunt.project_settings import get_setting, load_project_settings
except ImportError:
    from project_settings import get_setting, load_project_settings

try:
    from github_secret_hunt.github_secret_hunt import GitHubSecretHunter, redact_sample
except ImportError:
    from github_secret_hunt import GitHubSecretHunter, redact_sample

try:
    from github_secret_hunt import detail_log
except ImportError:
    import detail_log

_detail = logging.getLogger("github_secret_hunt.detail")

#: PyGithub logs every request on this logger at DEBUG. Importing PyGithub (2.10.0
#: in the shipped image) sets the parent "github" logger to INFO and adds a
#: StreamHandler on stderr to it, not a NullHandler.
_REQUESTER_LOGGER = "github.Requester"


def _request_line(record: logging.LogRecord) -> bool:
    """PyGithub's per-request DEBUG record holds the request headers and the whole
    response body: file contents, so secrets. Only the method, URL, status and
    rate-limit headers are written, and no DEBUG record of it reaches a handler."""
    if record.levelno > logging.DEBUG:
        return True
    try:
        verb, scheme, host, url, _sent, _body, status, headers, _output = record.args
        rate = " ".join(f"{k}={v}" for k, v in sorted((headers or {}).items())
                        if str(k).lower().startswith("x-ratelimit-")
                        or str(k).lower() == "retry-after")
        _detail.debug("%s %s://%s%s -> %s %s", verb, scheme, host, url, status, rate)
    except Exception:
        pass
    return False


def _log_matches(hunter) -> None:
    """Each match's redacted sample, at Debug. A finding also keeps `value`, the raw
    match, for the artifact: only redact_sample of it is ever logged."""
    add_finding = hunter._add_finding

    def _add_finding(finding_type, repo, path, secret_type, details=None, *args, **kwargs):
        value = (details or {}).get("sample") or (details or {}).get("value")
        _detail.debug("match %s %s in %s:%s%s", finding_type, secret_type, repo, path,
                      f" sample={redact_sample(str(value))}" if value else "")
        return add_finding(finding_type, repo, path, secret_type, details, *args, **kwargs)

    hunter._add_finding = _add_finding


def run_github_secret_hunt(project_id: str,
                           detail: "detail_log.Detail | None" = None) -> dict:
    """
    Run GitHub secret hunting with settings from the webapp API.

    Args:
        project_id: Project ID for output file naming and settings lookup
        detail: this run's Verbose / Debug detail, from main()

    Returns:
        Dictionary with scan results or error info
    """
    # Read scan settings from project settings (fetched from webapp API)
    token = get_setting('GITHUB_ACCESS_TOKEN', '')
    target = get_setting('GITHUB_TARGET_ORG', '')
    scan_members = get_setting('GITHUB_SCAN_MEMBERS', False)
    scan_gists = get_setting('GITHUB_SCAN_GISTS', True)
    scan_commits = get_setting('GITHUB_SCAN_COMMITS', True)
    max_commits = get_setting('GITHUB_MAX_COMMITS', 100)
    output_json = get_setting('GITHUB_OUTPUT_JSON', True)
    target_repos = get_setting('GITHUB_TARGET_REPOS', '')

    print("\n" + "=" * 70)
    print("           RedAmon - GitHub Secret Hunter")
    print("=" * 70)
    print(f"  Target Org/User: {target}")
    print(f"  Target Repos:    {target_repos or '(all)'}")
    print(f"  Scan Members:    {scan_members}")
    print(f"  Scan Gists:      {scan_gists}")
    print(f"  Scan Commits:    {scan_commits}")
    print(f"  Max Commits:     {max_commits}")
    print(f"  JSON Output:     {output_json}")
    print("=" * 70 + "\n")

    # Validate required settings
    if not token:
        print("[!] ERROR: GitHub access token not configured")
        print("[!] Set it in the project settings (Integrations → GitHub Secret Hunting)")
        return {"error": "GitHub access token not configured"}

    if not target:
        print("[!] ERROR: GitHub target organization/user not configured")
        print("[!] Set it in the project settings (Integrations → GitHub Secret Hunting)")
        return {"error": "GitHub target organization/user not configured"}

    # Build settings dict for the scanner
    settings = {
        'GITHUB_ACCESS_TOKEN': token,
        'GITHUB_TARGET_ORG': target,
        'GITHUB_SCAN_MEMBERS': scan_members,
        'GITHUB_SCAN_GISTS': scan_gists,
        'GITHUB_SCAN_COMMITS': scan_commits,
        'GITHUB_MAX_COMMITS': max_commits,
        'GITHUB_OUTPUT_JSON': output_json,
        'GITHUB_TARGET_REPOS': target_repos,
    }

    # Run the scanner
    print("[*] Initializing GitHub Secret Hunter...")
    hunter = GitHubSecretHunter(
        token=token,
        target=target,
        project_id=project_id,
        settings=settings,
    )
    if detail is not None and detail.debug:
        _log_matches(hunter)

    findings = hunter.run()

    # Update Neo4j graph database with findings
    user_id = os.environ.get("USER_ID", "")
    if hunter.output_file and Path(hunter.output_file).exists():
        try:
            from graph_db import Neo4jClient

            with open(hunter.output_file, 'r') as f:
                github_hunt_data = json.load(f)

            print("\n" + "=" * 50)
            print("[*] Updating Neo4j graph with GitHub Hunt results...")
            print("=" * 50)

            with Neo4jClient() as graph_client:
                if graph_client.verify_connection():
                    graph_stats = graph_client.update_graph_from_github_hunt(
                        github_hunt_data, user_id, project_id
                    )
                    print(f"[+] Graph database updated successfully")
                else:
                    print("[!] Could not connect to Neo4j - skipping graph update")
        except ImportError:
            print("[!] Neo4j client not available - skipping graph update")
        except Exception as e:
            print(f"[!] Graph DB update failed (non-fatal): {e}")

    return {
        "target": target,
        "findings_count": len(findings),
        "statistics": hunter.stats,
        "output_file": str(hunter.output_file),
    }


def _install_sigterm_handler():
    """Turn SIGTERM into the KeyboardInterrupt the scan loop already handles.

    Every stop reaches this container as SIGTERM: the orchestrator's stop
    endpoint, and its shutdown cleanup when the stack is restarted. Python's
    default SIGTERM handler exits on the spot, so neither the final save nor the
    graph write ran and an hour of scanning was discarded (observed 2026-08-20:
    14 repos, 799 findings, zero nodes). SIGINT was already handled, which hid
    it — Ctrl-C saved, a restart did not.

    KeyboardInterrupt rather than a custom exception on purpose: it is a
    BaseException, so it passes through the `except Exception: continue` guards
    in the per-file and per-commit loops instead of being swallowed.
    """
    def _raise(signum, frame):
        raise KeyboardInterrupt()

    try:
        signal.signal(signal.SIGTERM, _raise)
    except ValueError:
        pass  # not the main thread; the scan is single-threaded, so this is moot


def main():
    """Main entry point."""
    detail = detail_log.attach(("github_secret_hunt", "project_settings"),
                               debug_loggers=(_REQUESTER_LOGGER,))
    if detail.debug:
        requester = logging.getLogger(_REQUESTER_LOGGER)
        requester.addFilter(_request_line)
        detail.defer(lambda: requester.removeFilter(_request_line))
    try:
        return _run_main(detail)
    finally:
        detail.close()


def _run_main(detail):
    if not PROJECT_ID:
        print("[!] ERROR: PROJECT_ID environment variable not set")
        return 1

    _install_sigterm_handler()

    # Load per-project settings from webapp API (or use defaults)
    load_project_settings(PROJECT_ID)

    # Run the scan
    start_time = datetime.now()

    try:
        results = run_github_secret_hunt(project_id=PROJECT_ID, detail=detail)

        if "error" in results:
            print(f"\n[!] Scan failed: {results['error']}")
            return 1

    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        return 130
    except Exception as e:
        print(f"\n[!] Unexpected error: {e}")
        raise

    # Print duration
    duration = (datetime.now() - start_time).total_seconds()
    print(f"\n[*] Total scan time: {duration:.2f} seconds")

    return 0


if __name__ == "__main__":
    sys.exit(main())
