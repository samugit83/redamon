"""Partial recon entry point for the Injection Point Scan.

Runs recon.injection_points.scanner.run_injection_point_scan(), the entry the full
pipeline uses, against the fields the graph holds (SECTION_INPUT_MAP
[InjectionPointScan] = [BaseURL, Endpoint]) plus the URLs typed in the modal, whose
query strings bring fields and values of their own. Mirrors
route_exposure_scanning.py; a partial run never prunes.
"""
import os
import sys
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from recon.helpers import shutdown
from recon.partial_recon_modules.graph_builders import _build_injection_point_data_from_graph
from recon.partial_recon_modules.helpers import _scope_partial_urls, partial_settings, root_orgs, scope_roots
from recon.partial_recon_modules.route_exposure_scanning import _empty_recon_data, _graph_subdomains


def run_injection_point_scan_partial(config: dict) -> None:
    """Run a partial Injection Point Scan and merge its results into the graph.

    After a stop the tests end by themselves between two requests. The stopper waits for
    that and for the write, or it would end the process with the finished tests unsaved.
    """
    ended = threading.Event()
    shutdown.register_drain(lambda deadline: ended.wait(max(0.0, deadline - time.monotonic())))
    try:
        _run_partial(config)
    finally:
        ended.set()


def _run_partial(config: dict) -> None:
    from graph_db import Neo4jClient
    from recon.injection_points.scanner import run_injection_point_scan

    roots = scope_roots(config)
    user_id = os.environ.get("USER_ID", "")
    project_id = os.environ.get("PROJECT_ID", "")
    domain_groups = config.get("domain_groups")

    print("[*][Partial Recon] Loading project settings...")
    settings = partial_settings(config)
    # The run is explicit, whatever the project says. The test switches are not touched:
    # starting a partial run is no consent to send values.
    settings["INJECTION_POINT_SCAN_ENABLED"] = True
    for key, value in (config.get("settings_overrides") or {}).items():
        settings[key] = value

    user_targets = config.get("user_targets") or {}
    url_attach_to = user_targets.get("url_attach_to")
    # Already scope-filtered when the run started (filter_partial_user_input).
    user_urls = [u.strip() for u in user_targets.get("urls") or [] if u and u.strip()]

    print(f"\n{'=' * 50}")
    print("[*][Partial Recon] Injection Point Scan")
    print(f"[*][Partial Recon] Roots: {', '.join(roots)}")
    if user_urls:
        print(f"[+][Partial Recon] {len(user_urls)} custom URL(s) provided")
    print(f"{'=' * 50}\n")

    if config.get("include_graph_targets", True):
        print("[*][Partial Recon] Querying graph for targets (Endpoints, Parameters)...")
        recon_data = _build_injection_point_data_from_graph(roots, user_id, project_id,
                                                            settings=settings, domain_groups=domain_groups)
        graph_subdomains = _graph_subdomains(roots, user_id, project_id, domain_groups)
    else:
        print("[*][Partial Recon] Skipping graph targets (user opted out)")
        recon_data = _empty_recon_data(roots, settings)
        graph_subdomains = []

    resources = recon_data["resource_enum"]
    by_url, by_base = recon_data["http_probe"]["by_url"], resources["by_base_url"]
    graph_urls = list(by_url) + [b for b in by_base if b not in by_url]
    kept, scope_hosts = _scope_partial_urls(graph_urls, user_urls, graph_subdomains, settings,
                                            roots, domain_groups=domain_groups)
    recon_data["subdomains"] = scope_hosts
    for section in (by_url, by_base):
        for url in list(section):
            if url not in kept:
                section.pop(url)
    typed = _add_typed_urls(by_url, user_urls)

    if not by_url and not by_base:
        print("[!][InjectionPoints] No targets available (graph empty, no custom URLs).")
        print("[!][InjectionPoints] Enable 'Include graph targets' OR paste custom URLs in the modal.")
        return

    run_injection_point_scan(recon_data, settings)

    result = recon_data.get("injection_point_scan") or {}
    with Neo4jClient() as graph_client:
        graph_client.update_graph_from_injection_point_scan(recon_data, user_id, project_id, partial=True)
        if user_urls and not url_attach_to:
            produced = [f for f in result.get("findings") or [] if (f["baseurl"], f["path"]) in typed]
            _record_user_urls(graph_client, user_urls, roots, user_id, project_id, produced)

    summary = result.get("summary") or {}
    if summary and not summary.get("fields"):
        print("[!][InjectionPoints] None of these pages has an input field, so there is nothing to label.")
        print("[!][InjectionPoints] Run Resource Enumeration first, or paste URLs with a query string in the modal.")
        return
    if summary.get("format_unknown"):
        print(f"[*][Partial Recon][InjectionPoints] {summary['format_unknown']} route(s) have body fields and no "
              "known body format, so those fields cannot be tested. A full scan with this module on fills it in.")
    print(f"\n[+][Partial Recon][InjectionPoints] {summary.get('fields', 0)} field(s) labelled, "
          f"{summary.get('leads', 0)} lead(s), {summary.get('findings', 0)} proven finding(s).")


def _add_typed_urls(by_url: dict, user_urls: list) -> set:
    """Typed addresses as pages the prober saw: that is where the collector reads a query
    string from. Returns their (base URL, path) pairs."""
    typed = set()
    for url in user_urls:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            continue
        by_url.setdefault(url, {"url": url, "host": parts.hostname or "", "technologies": []})
        typed.add((f"{parts.scheme}://{parts.netloc}", parts.path or "/"))
    return typed


def _record_user_urls(graph_client, user_urls, roots, user_id, project_id, produced) -> None:
    """A UserInput node for the typed URLs, with what they PRODUCED."""
    user_input_id = f"userinput-injection-point-{uuid.uuid4().hex[:12]}"
    try:
        graph_client.create_user_input_node(
            domain=roots,
            user_input_data={"id": user_input_id, "input_type": "url", "values": user_urls,
                             "tool_id": "InjectionPointScan"},
            user_id=user_id, project_id=project_id, root_orgs=root_orgs(roots),
        )
        linked = graph_client.link_injection_point_user_input(user_input_id, produced, user_id, project_id)
        graph_client.update_user_input_status(user_input_id, "completed", {"findings": linked},
                                              user_id=user_id, project_id=project_id)
        print(f"[*][Partial Recon][InjectionPoints] Created UserInput node for {len(user_urls)} URL(s), "
              f"PRODUCED {linked} finding(s)")
    except Exception as e:  # noqa: BLE001
        print(f"[!][Partial Recon][InjectionPoints] Failed to record the UserInput node ({type(e).__name__})")
