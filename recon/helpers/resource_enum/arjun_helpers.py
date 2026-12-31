"""
RedAmon - Arjun Parameter Discovery Helpers for Resource Enumeration
=====================================================================
Active/passive HTTP parameter discovery using Arjun.
Tests common parameter names against endpoints to find hidden query/body
parameters (debug params, admin functionality, hidden API inputs).

Installed via pip (arjun>=2.2.7), runs as a subprocess.
"""

import json
import os
import signal
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Mapping, Optional, Set, Tuple
from urllib.parse import urlparse

from recon.helpers import request_pacer
from .classification import classify_endpoint, classify_parameter, infer_parameter_type


def arjun_binary_check() -> bool:
    """Check if arjun binary is available on PATH."""
    if shutil.which('arjun'):
        print("[✓][Arjun] arjun binary found")
        return True
    print("[!][Arjun] arjun binary not found in PATH")
    return False


def _run_arjun_method(target_urls: List[str], method: str, threads: int, timeout: int,
                      scan_timeout: int, *rest) -> Tuple[List[Dict], List[Dict]]:
    """One method over every URL: one Arjun run, or one per URL under a RoE ceiling.

    Arjun's first request to each URL takes no -d (stable_request), so within one
    run it lands right behind the last request to the URL before it. The runs
    share the time one run would have had.
    """
    if not request_pacer.ceiling():
        return _run_arjun_single_method(target_urls, method, threads, timeout, scan_timeout, *rest)
    results, external = [], []
    deadline = time.monotonic() + scan_timeout + 60
    for done, url in enumerate(target_urls):
        left = deadline - time.monotonic()
        if left <= 0:
            print(f"[!][Arjun/{method}] Time used up: {len(target_urls) - done} of {len(target_urls)} "
                  "URLs not scanned")
            from recon.helpers.resource_enum import tool_health
            tool_health.report_empty("arjun", tool_health.FAILURE, return_code=None,
                                     seeds=len(target_urls) - done, elapsed_s=scan_timeout + 60)
            break
        found, outside = _run_arjun_single_method([url], method, threads, timeout, scan_timeout, *rest,
                                                  budget_s=left)
        results.extend(found)
        external.extend(outside)
    return results, external


@request_pacer.tool_turn()
def _run_arjun_single_method(
    target_urls: List[str],
    method: str,
    threads: int,
    timeout: int,
    scan_timeout: int,
    chunk_size: int,
    rate_limit: int,
    stable: bool,
    passive: bool,
    disable_redirects: bool,
    custom_headers: List[str],
    allowed_hosts: Set[str],
    budget_s: Optional[float] = None,
) -> Tuple[List[Dict], List[Dict]]:
    """
    Run Arjun for a single HTTP method. Called in parallel by run_arjun_discovery().
    ``budget_s``: the most this process may take (default: scan_timeout + 60).

    Returns:
        Tuple of (results_list, external_domains_list)
    """
    tmp_dir = tempfile.mkdtemp(prefix="redamon_arjun_")
    results = []
    external_domains = []

    try:
        urls_file = os.path.join(tmp_dir, "urls.txt")
        output_file = os.path.join(tmp_dir, "results.json")

        with open(urls_file, 'w') as f:
            for url in target_urls:
                f.write(url + '\n')

        cmd = [
            'arjun',
            '-i', urls_file,
            '-oJ', output_file,
            '-m', method,
            '-t', str(threads),
            '-T', str(timeout),
            '-c', str(chunk_size),
        ]

        if request_pacer.ceiling():
            # -d makes Arjun send one at a time; --stable would replace it by a longer one.
            cmd.extend(['-d', f"{request_pacer.tool_delay_s():.3f}"])
        elif rate_limit > 0:
            cmd.extend(['--rate-limit', str(rate_limit)])
        if stable:
            cmd.append('--stable')
        if passive:
            cmd.append('--passive')
        if disable_redirects:
            cmd.append('--disable-redirects')

        # HTTP traffic capture (Phase 1): arjun uses python-requests, so route it
        # via HTTP(S)_PROXY env + carry the tag in --headers. Both are set ONLY in
        # the routing branch (§20.2 no-leak).
        _cap_url, _cap_token = (None, None)
        try:
            from helpers.proxy_routing import get_capture_routing
            _cap_url, _cap_token = get_capture_routing("arjun")
        except Exception:
            pass
        _hdrs = [h.strip() for h in custom_headers if h.strip()]
        if _cap_url and _cap_token:
            _hdrs.append(f"X-Redamon-Ctx: {_cap_token}")
        headers_str = '\n'.join(_hdrs)
        if headers_str:
            cmd.extend(['--headers', headers_str])

        print(f"[*][Arjun/{method}] Scanning {len(target_urls)} URLs...")

        env = os.environ.copy()
        if _cap_url and _cap_token:
            env["HTTP_PROXY"] = _cap_url
            env["HTTPS_PROXY"] = _cap_url

        from recon.helpers import tool_log
        from recon.helpers.resource_enum import tool_health
        started = time.time()
        stdout, stderr = "", ""
        timed_out = False
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )

        try:
            stdout, stderr = proc.communicate(timeout=budget_s or scan_timeout + 60)
        except subprocess.TimeoutExpired:
            timed_out = True
            # Graceful shutdown: SIGTERM first, give Arjun time to flush output
            try:
                proc.send_signal(signal.SIGTERM)
                proc.communicate(timeout=10)
            except (subprocess.TimeoutExpired, ProcessLookupError, OSError):
                # Process didn't exit gracefully or already dead — force kill
                try:
                    proc.kill()
                except (ProcessLookupError, OSError):
                    pass
                proc.communicate()
            print(f"[!][Arjun/{method}] Timed out after {scan_timeout}s — collecting partial results")
        else:
            if proc.returncode != 0 and stderr:
                stderr_lines = stderr.strip().split('\n')
                for line in stderr_lines[-3:]:
                    print(f"[!][Arjun/{method}] {line}")
        tool_log.record("arjun", cmd, rc=None if timed_out else proc.returncode,
                        duration_s=time.time() - started, stdout=stdout, stderr=stderr,
                        timed_out=timed_out, files=[output_file])

        # Parse output file (full results or partial after graceful shutdown)
        if not os.path.exists(output_file):
            if not timed_out:
                print(f"[-][Arjun/{method}] No parameters found")
            else:
                print(f"[-][Arjun/{method}] No partial results saved before timeout")
            # A crash also leaves no file: the exit code and stderr tell it apart.
            tool_health.check_empty("arjun", seeds=len(target_urls), return_code=proc.returncode,
                                    stderr=stderr, elapsed_s=time.time() - started,
                                    timed_out=timed_out)
            return [], []

        with open(output_file, 'r') as f:
            content = f.read().strip()
            if not content:
                if not timed_out:
                    print(f"[-][Arjun/{method}] No parameters found")
                else:
                    print(f"[-][Arjun/{method}] Output file empty after timeout")
                tool_health.check_empty("arjun", seeds=len(target_urls), return_code=proc.returncode,
                                        stderr=stderr, elapsed_s=time.time() - started,
                                        timed_out=timed_out)
                return [], []

        try:
            arjun_output = json.loads(content)
        except json.JSONDecodeError:
            if not timed_out:
                print(f"[!][Arjun/{method}] Failed to parse JSON output")
                return [], []
            # Arjun may have been killed mid-write — try to salvage truncated JSON
            try:
                # Close unclosed brackets and braces in correct order
                stack = []
                in_string = False
                escape_next = False
                for ch in content:
                    if escape_next:
                        escape_next = False
                        continue
                    if ch == '\\' and in_string:
                        escape_next = True
                        continue
                    if ch == '"':
                        in_string = not in_string
                        continue
                    if in_string:
                        continue
                    if ch in ('{', '['):
                        stack.append('}' if ch == '{' else ']')
                    elif ch in ('}', ']') and stack:
                        stack.pop()
                # Close unclosed string if truncated mid-value
                salvaged = content
                if in_string:
                    salvaged += '"'
                # Strip trailing comma before closing (e.g. '{"a": 1,' -> '{"a": 1}')
                salvaged = salvaged.rstrip().rstrip(',')
                salvaged += ''.join(reversed(stack))
                arjun_output = json.loads(salvaged)
                print(f"[*][Arjun/{method}] Recovered partial JSON output")
            except Exception as e:
                print(f"[!][Arjun/{method}] Failed to recover partial JSON: {e}")
                return [], []

        total_params = 0
        for url, url_data in arjun_output.items():
            params = url_data.get('params', [])
            discovered_method = url_data.get('method', method)

            if not params:
                continue

            try:
                parsed = urlparse(url)
                host = parsed.netloc.split(':')[0] if ':' in parsed.netloc else parsed.netloc
            except Exception:
                continue

            if allowed_hosts and host not in allowed_hosts:
                external_domains.append({
                    "domain": host,
                    "source": "arjun",
                    "url": url,
                })
                continue

            results.append({
                "url": url,
                "params": params,
                "method": discovered_method,
            })
            total_params += len(params)

        if timed_out and total_params > 0:
            print(f"[+][Arjun/{method}] Recovered {len(results)} URLs with params, {total_params} params from partial scan")
        elif timed_out:
            print(f"[-][Arjun/{method}] No parameters found before timeout")
        else:
            print(f"[+][Arjun/{method}] {len(results)} URLs with params, {total_params} params discovered")

    except Exception as e:
        print(f"[!][Arjun/{method}] Error: {e}")
    finally:
        try:
            shutil.rmtree(tmp_dir)
        except Exception:
            pass

    return results, external_domains


def run_arjun_discovery(
    target_urls: List[str],
    methods: List[str],
    threads: int,
    timeout: int,
    scan_timeout: int,
    chunk_size: int,
    rate_limit: int,
    stable: bool,
    passive: bool,
    disable_redirects: bool,
    custom_headers: List[str],
    allowed_hosts: Set[str],
    *,
    settings: Optional[Mapping] = None,
    recon_data: Optional[Mapping] = None,
) -> Tuple[List[Dict], Dict]:
    """
    Run Arjun parameter discovery against target URLs with multiple methods in parallel.

    Each method (GET, POST, JSON, XML) runs as a separate Arjun subprocess
    via ThreadPoolExecutor. Results from all methods are merged.

    Args:
        target_urls: Full endpoint URLs to test (e.g., https://example.com/api/users)
        methods: List of HTTP methods to test (GET, POST, JSON, XML)
        threads: Number of concurrent threads per Arjun process
        timeout: Per-request timeout in seconds
        scan_timeout: Overall scan timeout per method in seconds
        chunk_size: Number of parameters per request batch
        rate_limit: Max requests per second (0 = unlimited)
        stable: Enable stable mode (random delays for WAF evasion)
        passive: Use passive sources only (no active requests)
        disable_redirects: Do not follow HTTP redirects
        custom_headers: Custom HTTP headers to include
        allowed_hosts: Set of in-scope hostnames
        settings, recon_data: the run's. With RoE exclusions or in IP mode
            redirects are not followed. With ``recon_data`` (the full
            pipeline) the URLs also go through the target admission gate; a
            partial run's graph and typed URLs were admitted before.

    Returns:
        Tuple of (results_list, metadata_dict)
    """
    from recon.helpers.target_admission import admission_context, admit_urls
    if recon_data is not None:
        # The crawlers' endpoints can name any host they saw; Arjun resolves
        # each one itself.
        target_urls, _ = admit_urls(settings, recon_data, list(target_urls or []), module="arjun")
    if not target_urls:
        print("[-][Arjun] No target URLs provided")
        return [], {"external_domains": []}
    contained = (admission_context(settings, recon_data).active
                 or bool((settings or {}).get("IP_MODE")))
    if not disable_redirects and contained:
        # Arjun's first request to each URL follows redirects and then sends
        # every GET and POST to the URL it landed on, so an admitted host's
        # 302 hands Arjun a host the run refused. Arjun has no same-host mode.
        disable_redirects = True
        print("[*][Arjun] Redirects not followed: RoE exclusions or the IP target list are in force")

    if not methods:
        methods = ['GET']

    print(f"\n[*][Arjun] Starting parameter discovery on {len(target_urls)} endpoints")
    workers = 1 if request_pacer.ceiling() else len(methods)
    print(f"[*][Arjun] Methods: {', '.join(methods)} ({'parallel' if workers > 1 else 'one at a time'})")
    if request_pacer.ceiling():
        print(f"[*][Arjun] Paced to the {request_pacer.ceiling():g} rps RoE ceiling: "
              f"{request_pacer.tool_delay_s():.3f}s between requests")
    if passive:
        print("[*][Arjun] Mode: PASSIVE (CommonCrawl/OTX/WaybackMachine only)")

    all_results = []
    all_external_domains = []

    if len(methods) == 1:
        # Single method — run directly, no thread overhead
        results, ext = _run_arjun_method(
            target_urls, methods[0], threads, timeout, scan_timeout,
            chunk_size, rate_limit, stable, passive, disable_redirects,
            custom_headers, allowed_hosts,
        )
        all_results.extend(results)
        all_external_domains.extend(ext)
    else:
        # Multiple methods: together, or one at a time under an RoE ceiling
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {}
            for method in methods:
                futures[method] = executor.submit(
                    _run_arjun_method,
                    target_urls, method, threads, timeout, scan_timeout,
                    chunk_size, rate_limit, stable, passive, disable_redirects,
                    custom_headers, allowed_hosts,
                )

            for method, future in futures.items():
                try:
                    # Queued methods wait for the ones before them.
                    results, ext = future.result(
                        timeout=(scan_timeout + 120) * (len(methods) if workers == 1 else 1))
                    all_results.extend(results)
                    all_external_domains.extend(ext)
                except Exception as e:
                    print(f"[!][Arjun/{method}] Failed: {e}")

    total_params = sum(len(r['params']) for r in all_results)
    print(f"[+][Arjun] Total: {len(all_results)} URLs with params, {total_params} params across {len(methods)} method(s)")
    if all_external_domains:
        print(f"[*][Arjun] Filtered {len(all_external_domains)} out-of-scope results")

    return all_results, {"external_domains": all_external_domains}


def merge_arjun_into_by_base_url(
    arjun_results: List[Dict],
    by_base_url: Dict,
) -> Tuple[Dict, Dict[str, int]]:
    """
    Merge Arjun parameter discovery results into existing by_base_url structure.

    Unlike Kiterunner/FFuf which discover endpoints, Arjun discovers **parameters**
    on endpoints. It enriches existing endpoints with new params AND creates new
    endpoints when the URL wasn't previously known.

    Args:
        arjun_results: List of result dicts from run_arjun_discovery()
        by_base_url: Existing by_base_url structure from crawlers/fuzzers

    Returns:
        Tuple of (updated by_base_url, merge stats)
    """
    stats = {
        "arjun_total": len(arjun_results),
        "arjun_new_endpoints": 0,
        "arjun_existing_enriched": 0,
        "arjun_params_discovered": 0,
    }

    for result in arjun_results:
        url = result.get('url', '')
        params = result.get('params', [])
        discovered_method = result.get('method', 'GET').upper()

        if not url or not params:
            continue

        # Parse URL into base_url + path
        try:
            parsed = urlparse(url)
            base = f"{parsed.scheme}://{parsed.netloc}"
            path = parsed.path or '/'
        except Exception:
            continue

        # Determine parameter position based on method
        if discovered_method in ('POST', 'JSON', 'XML'):
            param_position = 'body'
        else:
            param_position = 'query'

        # Initialize base URL if not exists
        if base not in by_base_url:
            by_base_url[base] = {
                'base_url': base,
                'endpoints': {},
                'summary': {
                    'total_endpoints': 0,
                    'total_parameters': 0,
                    'methods': {},
                    'categories': {}
                }
            }

        endpoints = by_base_url[base]['endpoints']
        new_params_count = 0

        if path in endpoints:
            # Endpoint exists — enrich with discovered parameters
            endpoint = endpoints[path]

            # Migrate sources field (backward compat)
            existing_sources = endpoint.get('sources', [])
            if not existing_sources:
                old_source = endpoint.get('source', '')
                if old_source:
                    existing_sources = [old_source]
            if 'arjun' not in existing_sources:
                existing_sources.append('arjun')
            endpoint['sources'] = existing_sources
            endpoint.pop('source', None)

            # Add method if not present
            if discovered_method not in endpoint.get('methods', []):
                endpoint.setdefault('methods', []).append(discovered_method)
                by_base_url[base]['summary']['methods'][discovered_method] = \
                    by_base_url[base]['summary']['methods'].get(discovered_method, 0) + 1

            # Add discovered parameters
            existing_param_names = {
                p['name'] for p in endpoint['parameters'].get(param_position, [])
            }

            for param_name in params:
                if param_name in existing_param_names:
                    continue  # Skip duplicate

                param_info = {
                    'name': param_name,
                    'type': infer_parameter_type(param_name, []),
                    'sample_values': [],
                    'category': classify_parameter(param_name),
                }
                endpoint['parameters'][param_position].append(param_info)
                new_params_count += 1
                existing_param_names.add(param_name)

            # Update parameter_count
            if 'parameter_count' in endpoint:
                endpoint['parameter_count'][param_position] = len(endpoint['parameters'][param_position])
                endpoint['parameter_count']['total'] = (
                    len(endpoint['parameters'].get('query', []))
                    + len(endpoint['parameters'].get('body', []))
                    + len(endpoint['parameters'].get('path', []))
                )

            # Update base URL summary
            by_base_url[base]['summary']['total_parameters'] += new_params_count

            if new_params_count > 0:
                stats["arjun_existing_enriched"] += 1

        else:
            # New endpoint from Arjun
            stats["arjun_new_endpoints"] += 1

            # Build parameter list
            param_list = []
            for param_name in params:
                param_info = {
                    'name': param_name,
                    'type': infer_parameter_type(param_name, []),
                    'sample_values': [],
                    'category': classify_parameter(param_name),
                }
                param_list.append(param_info)
                new_params_count += 1

            parameters = {'query': [], 'body': [], 'path': []}
            parameters[param_position] = param_list

            category = classify_endpoint(path, [discovered_method], parameters)

            endpoints[path] = {
                'methods': [discovered_method],
                'parameters': parameters,
                'sources': ['arjun'],
                'category': category,
                'parameter_count': {
                    'query': len(parameters['query']),
                    'body': len(parameters['body']),
                    'path': 0,
                    'total': len(param_list),
                },
            }

            # Update summary
            by_base_url[base]['summary']['total_endpoints'] += 1
            by_base_url[base]['summary']['total_parameters'] += new_params_count
            by_base_url[base]['summary']['methods'][discovered_method] = \
                by_base_url[base]['summary']['methods'].get(discovered_method, 0) + 1
            by_base_url[base]['summary']['categories'][category] = \
                by_base_url[base]['summary']['categories'].get(category, 0) + 1

        stats["arjun_params_discovered"] += new_params_count

    return by_base_url, stats
