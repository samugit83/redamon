"""
RedAmon - Nmap Scanner Module

Service version detection and NSE vulnerability scanning for discovered ports.
Runs AFTER the port_scan merge step, targeting only ports already found open
by Naabu/Masscan.

Features:
- Service version detection (-sV)
- NSE vulnerability script scanning (--script vuln)
- XML output for reliable structured parsing
- Extracts CVEs from NSE script output
- Normalized output with by_host, services_detected, nse_vulns
"""

import ipaddress
import json
import re
import subprocess
import shutil
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple
import sys

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# AI surface recon — regex nmap product/version strings for AI runtimes
from helpers.ai_signal_catalog import match_ai_nmap_version

from recon.helpers import request_pacer


# =============================================================================
# Prerequisites
# =============================================================================

def is_nmap_installed() -> bool:
    """Check if nmap binary is available."""
    return shutil.which("nmap") is not None


# nmap prints this and still exits 0 when --host-timeout fires; the host is then
# written without <ports>, so none of its previous NSE findings was re-checked.
_HOST_TIMEOUT_MARKER = "due to host timeout"


def normalize_ip(ip) -> str:
    """One spelling per address, so nmap's and the port scan's compare equal."""
    text = str(ip or "").strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.lower()


def nmap_scanned_ip(xml_path: str, target_ip: str) -> bool:
    """True only when the XML holds a completed scan of ``target_ip``.

    nmap exits 0 for a host it gave up on: a host timeout (``timedout="true"``),
    a host that looked down, or a target it could not route to (no <host> at
    all). An unreadable file is the same: nothing in it was re-checked.
    """
    try:
        root = ET.parse(xml_path).getroot()
    except (ET.ParseError, OSError):
        return False
    want = normalize_ip(target_ip)
    for host_elem in root.findall("host"):
        addresses = {normalize_ip(a.get("addr")) for a in host_elem.findall("address")
                     if a.get("addrtype") in ("ipv4", "ipv6")}
        if want not in addresses:
            continue
        if host_elem.get("timedout") == "true":
            return False
        status = host_elem.find("status")
        if status is not None and status.get("state") != "up":
            return False
        return host_elem.find("ports") is not None
    return False


def _keep_every_nse_finding(reason: str) -> None:
    """Record that this run re-checked no nmap_nse finding, so the prune keeps them all."""
    try:
        from recon.helpers import circuit_breaker
        circuit_breaker.note_degraded("nmap", sources=["nmap_nse"], reason=reason)
    except Exception:  # noqa: BLE001
        pass


def _keep_nse_findings_on(ips, payload: dict) -> None:
    """Record IPs nmap did not scan to completion: their nmap_nse findings are kept.

    Only nmap_nse's: the port scan found these IPs answering, and Nuclei and the
    other tools re-checked them, so their stale findings there are still pruned.
    """
    try:
        from recon.helpers import circuit_breaker
        nmap_scope = circuit_breaker.scope((), label="Nmap", unit="host(s)")
        for ip in sorted(ips):
            nmap_scope.note_host_skipped(ip)
        nmap_scope.finish("nmap", host_source="nmap_nse", payload=payload,
                          source_only_hosts=True)
    except Exception:  # noqa: BLE001
        pass


def _merge_key(host_key: str, ip: str, owners: Dict[str, str], preferred: Dict[str, str],
               contenders: Dict[str, List[str]]) -> str:
    """The by_host key for one IP's entry. Two IPs never share one.

    The primary hostname stays the key for the IP the port scan maps that
    hostname to (else the first such IP in scan order), so a unique hostname
    keeps today's key. Every other IP behind the same name is keyed by itself.
    """
    ips = contenders.get(host_key, [])
    if len(ips) > 1:
        owner = preferred.get(host_key)
        if owner not in ips:
            owner = ips[0]
        if normalize_ip(ip) != owner:
            host_key = ip
    if host_key in owners and owners[host_key] != normalize_ip(ip):
        host_key = f"{host_key} ({ip})"
    owners[host_key] = normalize_ip(ip)
    return host_key


# =============================================================================
# Target Preparation
# =============================================================================

def build_nmap_targets(recon_data: dict, settings: dict) -> Tuple[List[str], str, Dict[str, List[str]]]:
    """
    Extract IPs and discovered ports from recon_data['port_scan'].

    Nmap runs after port_scan merge, so it reads the merged port_scan results
    to determine which IPs and ports to probe for version/vuln info.

    Args:
        recon_data: Pipeline data containing port_scan results
        settings: Settings dictionary

    Returns:
        Tuple of (ip_list, port_string, ip_to_hostnames)
        where port_string is '21,22,80,3306,...'
    """
    port_scan = recon_data.get("port_scan", {})
    by_ip = port_scan.get("by_ip", {})
    by_host = port_scan.get("by_host", {})

    unique_ips: Set[str] = set()
    all_ports: Set[int] = set()
    ip_to_hostnames: Dict[str, List[str]] = {}

    # Collect from by_ip
    for ip, ip_data in by_ip.items():
        unique_ips.add(ip)
        for port in ip_data.get("ports", []):
            all_ports.add(int(port))
        hostnames = ip_data.get("hostnames", [])
        if hostnames:
            ip_to_hostnames.setdefault(ip, [])
            for h in hostnames:
                if h not in ip_to_hostnames[ip]:
                    ip_to_hostnames[ip].append(h)

    # Also collect from by_host to catch any hostname->IP mappings
    for hostname, host_data in by_host.items():
        ip = host_data.get("ip", "")
        if ip:
            unique_ips.add(ip)
            for port in host_data.get("ports", []):
                all_ports.add(int(port))
            ip_to_hostnames.setdefault(ip, [])
            if hostname not in ip_to_hostnames[ip]:
                ip_to_hostnames[ip].append(hostname)

    # Also pull from ip_to_hostnames stored in port_scan itself
    stored_map = port_scan.get("ip_to_hostnames", {})
    for ip, hostnames in stored_map.items():
        if ip in unique_ips:
            ip_to_hostnames.setdefault(ip, [])
            if isinstance(hostnames, list):
                for h in hostnames:
                    if h not in ip_to_hostnames[ip]:
                        ip_to_hostnames[ip].append(h)
            elif isinstance(hostnames, str) and hostnames not in ip_to_hostnames[ip]:
                ip_to_hostnames[ip].append(hostnames)

    ip_list = sorted(unique_ips)
    port_string = ",".join(str(p) for p in sorted(all_ports))

    # The port scan's map can carry addresses a passive source added, so the
    # RoE IP and CIDR exclusions are applied here too.
    from recon.helpers.target_admission import admit_ip_map
    ip_list, ip_to_hostnames, _ = admit_ip_map(settings, recon_data, ip_list, ip_to_hostnames,
                                               module="nmap")
    return ip_list, port_string, ip_to_hostnames


# =============================================================================
# Command Builder
# =============================================================================

#: The vuln scripts, less the one that follows a redirect to any host:
#: http-cross-domain-policy passes http.get a redirect_ok of its own (three
#: hops, no host rule). Every other vuln script keeps http.lua's default rule.
NSE_SCRIPTS_SAME_HOST = "vuln and not http-cross-domain-policy"


def nmap_timing_flag(value) -> str:
    """The -T argument for a stored timing template, T3 for anything that is not
    one. The value is an argument of its own, so passed on as it is, one such as
    `--script=<an uploaded file>` was an nmap option that runs code. Checked here
    as well as at the save: a row can be older than the save's check."""
    level = re.fullmatch(r"-?T?([0-5])", str(value).strip(), re.IGNORECASE)
    return f"-T{level.group(1)}" if level else "-T3"


def build_nmap_command(target_ip: str, ports: str, output_file: str, settings: dict,
                       roe_exclusions: Optional[bool] = None) -> List[str]:
    """
    Build nmap CLI command for a single target IP.

    Args:
        target_ip: IP address to scan
        ports: Comma-separated port list (e.g. '21,22,80,3306')
        output_file: Path for XML output (-oX)
        settings: Settings dictionary
        roe_exclusions: the Rules of Engagement exclude hosts (default: from
            ``settings``). The NSE http scripts then follow a redirect only on
            the target address, as in IP mode: an admitted address's 302 can
            name an excluded host (R-2).

    Returns:
        List of command arguments
    """
    if roe_exclusions is None:
        from recon.helpers.target_admission import admission_context
        roe_exclusions = bool(admission_context(settings).excluded)
    same_host = bool(settings.get('IP_MODE')) or roe_exclusions
    VERSION_DETECTION = settings.get('NMAP_VERSION_DETECTION', True)
    SCRIPT_SCAN = settings.get('NMAP_SCRIPT_SCAN', True)
    TIMING = settings.get('NMAP_TIMING_TEMPLATE', 'T3')
    HOST_TIMEOUT = settings.get('NMAP_HOST_TIMEOUT', 300)

    from recon.helpers.request_pacer import ceiling_rps
    ceiling = ceiling_rps(settings)

    cmd = ["nmap"]

    # No nmap option paces the requests of -sV or of a script. Under a RoE ceiling
    # the scripts do not run (D3: the vuln ones sent 215 requests in one second),
    # and -sV asks only its first questions: one request for a web server, about
    # six connections for a service it cannot name (141 at its own intensity 7).
    if VERSION_DETECTION:
        cmd.append("-sV")
        if ceiling:
            cmd.extend(["--version-intensity", "0"])

    # NSE vulnerability scripts
    if SCRIPT_SCAN and not ceiling:
        cmd.extend(["--script", NSE_SCRIPTS_SAME_HOST if same_host else "vuln"])

    # XML output
    cmd.extend(["-oX", output_file])

    # Ports
    if ports:
        cmd.extend(["-p", ports])

    cmd.append(nmap_timing_flag(TIMING))

    # Per-host timeout (ensure 's' suffix for seconds if value is numeric)
    if HOST_TIMEOUT:
        timeout_str = str(HOST_TIMEOUT)
        if timeout_str.isdigit():
            timeout_str = f"{timeout_str}s"
        cmd.extend(["--host-timeout", timeout_str])

    # The RoE ceiling as nmap's packet rate; the timing template alone does not
    # bound it. nmap applies --max-rate to its port and host-discovery probes,
    # not to the -sV traffic that follows them.
    if ceiling:
        cmd.extend(["--max-rate", f"{ceiling:g}"])

    # IP mode asks nothing about names unless its hostname mode records them,
    # and then only through the hostnames hook: without -n nmap sends a PTR
    # query for every target that answers. Its hostnames are not parsed.
    # Under RoE exclusions -n is what keeps NSE on the address: http.lua lets a
    # redirect reach any host in the domain of the target's PTR name, and only
    # with no name does it allow nothing but the same IP (nmap 7.93; --exclude
    # does not bind NSE).
    if same_host:
        cmd.append("-n")

    # Without -6 nmap skips an IPv6 target ("you have to use the -6 option"),
    # still exits 0 and lists it status="skipped", so it was never scanned.
    try:
        if ipaddress.ip_address(str(target_ip).strip()).version == 6:
            cmd.append("-6")
    except ValueError:
        pass

    # Target IP
    cmd.append(target_ip)

    return cmd


# =============================================================================
# XML Parsing
# =============================================================================

def parse_nmap_xml(xml_path: str, ip_to_hostnames: Dict[str, List[str]], settings: dict = None) -> Dict:
    """
    Parse Nmap XML output using xml.etree.ElementTree.

    Extracts host IP, port number, protocol, state, service product/version/cpe,
    and NSE script results including CVE extraction. A <hostscript> result is a
    finding with ``host_level: True`` on port 0.

    Args:
        xml_path: Path to Nmap XML output file
        ip_to_hostnames: Mapping of IP -> list of hostnames

    Returns:
        Dict with by_host, services_detected, nse_vulns, nmap_version
    """
    by_host: Dict = {}
    services_detected: List[Dict] = []
    nse_vulns: List[Dict] = []
    nmap_version = ""

    if not Path(xml_path).exists():
        return {
            "by_host": {},
            "services_detected": [],
            "nse_vulns": [],
            "nmap_version": "",
        }

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except ET.ParseError as e:
        print(f"[!][Nmap] Failed to parse XML: {e}")
        return {
            "by_host": {},
            "services_detected": [],
            "nse_vulns": [],
            "nmap_version": "",
        }

    # Extract nmap version from root attributes
    nmap_version = root.attrib.get("scanner", "nmap")
    nmap_version = root.attrib.get("version", nmap_version)

    def _nse_vuln(script_id: str, script_output: str, ip: str, port_num: int):
        """The finding one NSE script reported, or None when it reported none."""
        output_upper = script_output.upper()
        if "NOT VULNERABLE" in output_upper:
            return None
        if "LIKELY VULNERABLE" in output_upper:
            vuln_state = "LIKELY VULNERABLE"
        elif "VULNERABLE" in output_upper:
            vuln_state = "VULNERABLE"
        else:
            return None
        cves = re.findall(r'CVE-\d{4}-\d+', script_output)
        return {
            "host": ip,
            "ip": ip,
            "port": port_num,
            "script_id": script_id,
            "state": vuln_state,
            "output": script_output.strip(),
            "cve": cves[0] if cves else "",
        }

    # Process each host
    for host_elem in root.findall("host"):
        # Get IP address
        ip = ""
        for addr in host_elem.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr", "")
                break
        if not ip:
            # Try ipv6 as fallback
            for addr in host_elem.findall("address"):
                if addr.get("addrtype") == "ipv6":
                    ip = addr.get("addr", "")
                    break
        if not ip:
            continue

        # Determine hostname(s) for this IP
        hostnames = ip_to_hostnames.get(ip, [ip])
        primary_hostname = hostnames[0] if hostnames else ip

        ports_list: List[int] = []
        port_details: List[Dict] = []

        # Host-rule scripts (smb-vuln-ms17-010 and the other SMB checks of the
        # vuln category) report under <hostscript>, about the host and not one
        # port, so they are read before a host without <ports> is skipped.
        # Port 0 is their port key: the writer MERGEs on a non-null port_number.
        hostscript_elem = host_elem.find("hostscript")
        for script_elem in (hostscript_elem.findall("script")
                            if hostscript_elem is not None else []):
            script_id = script_elem.get("id", "")
            vuln = _nse_vuln(script_id, script_elem.get("output", ""), ip, 0) if script_id else None
            if vuln:
                vuln["host_level"] = True
                nse_vulns.append(vuln)

        # Process ports
        ports_elem = host_elem.find("ports")
        if ports_elem is None:
            continue

        for port_elem in ports_elem.findall("port"):
            protocol = port_elem.get("protocol", "tcp")
            port_num = int(port_elem.get("portid", "0"))

            # Check state -- skip non-open ports
            state_elem = port_elem.find("state")
            state = state_elem.get("state", "") if state_elem is not None else ""
            if state != "open":
                continue

            # Service info
            service_elem = port_elem.find("service")
            service_name = ""
            product = ""
            version = ""
            extrainfo = ""
            cpe = ""

            if service_elem is not None:
                service_name = service_elem.get("name", "")
                product = service_elem.get("product", "")
                version = service_elem.get("version", "")
                extrainfo = service_elem.get("extrainfo", "")
                cpe_elem = service_elem.find("cpe")
                if cpe_elem is not None and cpe_elem.text:
                    cpe = cpe_elem.text

            ports_list.append(port_num)

            port_detail = {
                "port": port_num,
                "protocol": protocol,
                "state": state,
                "service": service_name,
                "product": product,
                "version": version,
                "extrainfo": extrainfo,
                "cpe": cpe,
                "scripts": {},
            }

            # AI surface recon: match the product/version string against the
            # AI runtime catalogue (Ollama, vLLM, LiteLLM, TGI, Triton, …).
            # Gated by NMAP_AI_VERSION_REGEX_ENABLED. The matched runtime name
            # is stored on the port_detail so the mixin can promote it onto
            # the Service node.
            if settings is None or settings.get("NMAP_AI_VERSION_REGEX_ENABLED", True):
                ai_runtime = (
                    match_ai_nmap_version(product)
                    or match_ai_nmap_version(version)
                    or match_ai_nmap_version(extrainfo)
                )
                if ai_runtime:
                    port_detail["ai_runtime_version"] = ai_runtime

            # Track service detection
            if product:
                services_detected.append({
                    "product": product,
                    "version": version,
                    "port": port_num,
                    "host": primary_hostname,
                    "ip": ip,
                    "cpe": cpe,
                })

            # Process NSE scripts
            for script_elem in port_elem.findall("script"):
                script_id = script_elem.get("id", "")
                script_output = script_elem.get("output", "")

                if script_id:
                    port_detail["scripts"][script_id] = script_output
                    vuln = _nse_vuln(script_id, script_output, ip, port_num)
                    if vuln:
                        nse_vulns.append(vuln)

            port_details.append(port_detail)

        # Sort ports
        ports_list.sort()
        port_details.sort(key=lambda x: x["port"])

        # Store under primary hostname
        by_host[primary_hostname] = {
            "host": primary_hostname,
            "ip": ip,
            "ports": ports_list,
            "port_details": port_details,
        }

    return {
        "by_host": by_host,
        "services_detected": services_detected,
        "nse_vulns": nse_vulns,
        "nmap_version": nmap_version,
    }


# =============================================================================
# Main Scan Function
# =============================================================================

def run_nmap_scan(recon_data: dict, output_file: Path = None, settings: dict = None) -> dict:
    """
    Run Nmap scan on targets from port_scan merge results.

    Nmap runs after port discovery, targeting only IPs and ports already found
    open by Naabu/Masscan. This provides service version detection and NSE
    vulnerability scanning on known-open ports.

    Args:
        recon_data: Dictionary containing port_scan results
        output_file: Path to save enriched results (optional)
        settings: Settings dictionary from main.py

    Returns:
        Enriched recon_data with "nmap_scan" section added
    """
    print("\n" + "=" * 60)
    print("[*][Nmap] SERVICE & VULNERABILITY SCANNER")
    print("=" * 60)

    if settings is None:
        settings = {}

    if not settings.get('NMAP_ENABLED', True):
        print("[-][Nmap] Disabled -- skipping")
        return recon_data

    from recon.helpers import print_effective_settings
    print_effective_settings(
        "Nmap",
        settings,
        keys=[
            ("NMAP_ENABLED", "Toggle"),
            ("NMAP_VERSION_DETECTION", "Detection"),
            ("NMAP_SCRIPT_SCAN", "Detection"),
            ("NMAP_TIMING_TEMPLATE", "Timing"),
            ("NMAP_HOST_TIMEOUT", "Timing"),
            ("NMAP_TIMEOUT", "Timing"),
            ("NMAP_PARALLELISM", "Performance"),
        ],
    )

    NMAP_VERSION_DETECTION = settings.get('NMAP_VERSION_DETECTION', True)
    NMAP_SCRIPT_SCAN = settings.get('NMAP_SCRIPT_SCAN', True)
    NMAP_TIMING = settings.get('NMAP_TIMING_TEMPLATE', 'T3')
    NMAP_TIMEOUT = settings.get('NMAP_TIMEOUT', 600)
    NMAP_HOST_TIMEOUT = settings.get('NMAP_HOST_TIMEOUT', 300)

    if not is_nmap_installed():
        print("[!][Nmap] Binary not found. Ensure nmap is installed.")
        _keep_every_nse_finding("nmap binary not found")
        return recon_data

    # No port_scan section means the port scan failed or never ran, so nothing
    # was re-checked. One with no IPs is a port scan that found nothing open.
    port_scan = recon_data.get("port_scan", {})
    if not port_scan:
        print("[!][Nmap] No port_scan data found -- run port scanners first")
        _keep_every_nse_finding("no port scan data")
        return recon_data
    if not port_scan.get("by_ip"):
        print("[!][Nmap] No port_scan data found -- run port scanners first")
        return recon_data

    # Extract targets from port_scan
    print("[*][Nmap] Extracting targets from port_scan results...")
    ip_list, port_string, ip_to_hostnames = build_nmap_targets(recon_data, settings)

    if not ip_list:
        print("[!][Nmap] No IP targets found in port_scan data")
        return recon_data

    if not port_string:
        print("[!][Nmap] No open ports found in port_scan data")
        return recon_data

    print(f"[*][Nmap] Total IP targets: {len(ip_list)}")
    print(f"[*][Nmap] Ports to probe: {port_string}")
    print(f"[*][Nmap] Version detection: {NMAP_VERSION_DETECTION}")
    from recon.helpers.request_pacer import ceiling_rps
    ceiling = ceiling_rps(settings)
    if ceiling and NMAP_SCRIPT_SCAN:
        NMAP_SCRIPT_SCAN = False
        print(f"[-][Nmap] Script scan (vuln): not run, it cannot hold the {ceiling:g} rps RoE ceiling")
        _keep_every_nse_finding(f"nmap scripts not run: they cannot hold the {ceiling:g} rps RoE ceiling")
    else:
        print(f"[*][Nmap] Script scan (vuln): {NMAP_SCRIPT_SCAN}")
    print(f"[*][Nmap] Timing: {nmap_timing_flag(NMAP_TIMING)[1:]}")
    print(f"[*][Nmap] Host timeout: {NMAP_HOST_TIMEOUT}")

    nmap_parallelism = (settings or {}).get('NMAP_PARALLELISM', 5)
    # Each nmap process gets the whole RoE ceiling as its --max-rate, so two at
    # once would double it (D3): one IP at a time under a ceiling.
    if ceiling:
        nmap_parallelism = 1
        print("[*][Nmap] Parallelism: 1 IP at a time under the RoE ceiling")
    else:
        print(f"[*][Nmap] Parallelism: {nmap_parallelism} concurrent IPs")

    # A partial run's RoE can come in the recon dict (metadata.roe) only.
    from recon.helpers.target_admission import admission_context
    roe_exclusions = bool(admission_context(settings, recon_data).excluded)
    if roe_exclusions and NMAP_SCRIPT_SCAN:
        print("[*][Nmap] NSE redirects kept on the target address (-n, no http-cross-domain-policy): "
              "RoE exclusions are in force")

    scan_id = uuid.uuid4().hex[:12]
    scan_temp_dir = Path(f"/tmp/redamon/.nmap_scan_{scan_id}")
    scan_temp_dir.mkdir(parents=True, exist_ok=True)

    @request_pacer.tool_turn()
    def _scan_single_ip(target_ip, idx, total, port_string, nmap_timeout, output_dir):
        """Scan a single IP with nmap and return parsed results.

        None when nmap failed outright; otherwise a tuple whose last item says
        whether the IP was scanned to completion.
        """
        xml_output = str(output_dir / f"nmap_{idx}_{target_ip.replace(':', '_')}.xml")

        cmd = build_nmap_command(target_ip, port_string, xml_output, settings,
                                 roe_exclusions=roe_exclusions)

        print(f"[*][Nmap] Scanning {target_ip} ({idx}/{total})...")

        from recon.helpers import tool_log
        started = datetime.now()
        try:
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            stdout, stderr = process.communicate(timeout=nmap_timeout)
            tool_log.record("nmap", cmd, rc=process.returncode,
                            duration_s=(datetime.now() - started).total_seconds(),
                            stdout=stdout, stderr=stderr, files=[xml_output])

            if process.returncode != 0 and not Path(xml_output).exists():
                print(f"[!][Nmap] Scan failed for {target_ip}: {(stderr or '')[:200]}")
                return None

        except subprocess.TimeoutExpired:
            print(f"[!][Nmap] Scan timed out for {target_ip} after {nmap_timeout}s -- killing")
            try:
                process.kill()
                process.wait(timeout=10)
            except Exception:
                pass
            tool_log.record("nmap", cmd, rc=None,
                            duration_s=(datetime.now() - started).total_seconds(),
                            stdout=None, stderr=None, timed_out=True, files=[xml_output])
            return None
        except Exception as e:
            print(f"[!][Nmap] Error scanning {target_ip}: {e}")
            return None

        # Parse XML results for this target
        parsed = parse_nmap_xml(xml_output, ip_to_hostnames, settings=settings)

        hosts = list(parsed.get("by_host", {}).items())
        services = parsed.get("services_detected", [])
        vulns = parsed.get("nse_vulns", [])
        version = parsed.get("nmap_version", "")

        scanned = (_HOST_TIMEOUT_MARKER not in (stdout or "")
                   and nmap_scanned_ip(xml_output, target_ip))
        if not scanned:
            print(f"[!][Nmap] {target_ip} was not scanned to completion (host timeout, "
                  f"host down or unreadable output) -- its previous NSE findings are kept")

        return hosts, services, vulns, version, " ".join(cmd), scanned

    try:
        # Aggregate results across all target IPs
        merged_by_host: Dict = {}
        merged_services: List[Dict] = []
        merged_vulns: List[Dict] = []
        nmap_version = ""
        full_command = ""

        start_time = datetime.now()

        results_by_ip: Dict = {}
        max_workers = min(nmap_parallelism, len(ip_list))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(
                    _scan_single_ip, ip, idx, len(ip_list),
                    port_string, NMAP_TIMEOUT, scan_temp_dir
                ): ip
                for idx, ip in enumerate(ip_list, 1)
            }
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    results_by_ip[ip] = future.result()
                except Exception as e:
                    print(f"[!][Nmap] Error scanning {ip}: {e}")
                    results_by_ip[ip] = None

        # Merged in scan order, not completion order, so which IP keeps a
        # shared hostname as its key does not depend on thread timing.
        unscanned_ips = {ip for ip, result in results_by_ip.items()
                         if result is None or not result[-1]}
        preferred = {h: normalize_ip(d.get("ip"))
                     for h, d in (port_scan.get("by_host") or {}).items() if isinstance(d, dict)}
        contenders: Dict[str, List[str]] = {}
        for ip in ip_list:
            result = results_by_ip.get(ip)
            for host_key, _ in (result[0] if result else []):
                contenders.setdefault(host_key, []).append(normalize_ip(ip))
        owners: Dict[str, str] = {}

        for ip in ip_list:
            result = results_by_ip.get(ip)
            if result is None:
                continue
            hosts, services, vulns, version, cmd_str, _ = result

            if not full_command and cmd_str:
                full_command = cmd_str
            if not nmap_version and version:
                nmap_version = version

            for host_key, host_data in hosts:
                merged_by_host[_merge_key(host_key, ip, owners, preferred, contenders)] = host_data

            merged_services.extend(services)
            merged_vulns.extend(vulns)

        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()

        nmap_results = {
            "scan_metadata": {
                "scanner": "nmap",
                "scan_timestamp": start_time.isoformat(),
                "scan_duration_seconds": round(duration, 2),
                "nmap_version": nmap_version,
                "command": full_command,
                "total_targets": len(ip_list),
                "ports_scanned": port_string,
            },
            "by_host": merged_by_host,
            "services_detected": merged_services,
            "nse_vulns": merged_vulns,
            "summary": {
                "hosts_scanned": len(merged_by_host),
                "services_detected": len(merged_services),
                "nse_vulns_found": len(merged_vulns),
            },
        }

        print(f"[+][Nmap] Scan completed in {duration:.1f} seconds")
        print(f"[+][Nmap] Hosts scanned: {len(merged_by_host)}")
        print(f"[+][Nmap] Services detected: {len(merged_services)}")
        print(f"[+][Nmap] NSE vulnerabilities found: {len(merged_vulns)}")

        if merged_services:
            unique_products = set()
            for svc in merged_services:
                label = svc.get("product", "")
                ver = svc.get("version", "")
                if ver:
                    label = f"{label}/{ver}"
                if label:
                    unique_products.add(label)
            if unique_products:
                preview = ", ".join(sorted(unique_products)[:10])
                extra = f" (+{len(unique_products)-10} more)" if len(unique_products) > 10 else ""
                print(f"[+][Nmap] Services: {preview}{extra}")

        if merged_vulns:
            for vuln in merged_vulns:
                cve_tag = f" ({vuln['cve']})" if vuln.get("cve") else ""
                print(f"[+][Nmap] VULN: {vuln['script_id']} on {vuln['host']}:{vuln['port']}{cve_tag}")

        if unscanned_ips:
            _keep_nse_findings_on(unscanned_ips, nmap_results)

        recon_data["nmap_scan"] = nmap_results

        if output_file:
            with open(output_file, 'w') as f:
                json.dump(recon_data, f, indent=2, default=str)
            print(f"[+][Nmap] Results saved to {output_file}")

        return recon_data

    except Exception as e:
        print(f"[!][Nmap] Error during scan: {e}")
        _keep_every_nse_finding("the nmap scan failed")
        return recon_data
    finally:
        try:
            if scan_temp_dir.exists():
                for f in scan_temp_dir.iterdir():
                    f.unlink()
                scan_temp_dir.rmdir()
        except Exception:
            pass


