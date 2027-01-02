"""
RedAmon - HTTP Probing Module + Banner Grabbing

Multi-purpose HTTP toolkit for probing and technology detection.
Uses Docker for consistent environment and no installation required.

Also includes banner grabbing for non-HTTP services (SSH, FTP, SMTP, etc.)
to detect service versions on ports that HTTP probing cannot handle.

Features:
- HTTP status code, headers, and body extraction
- Technology detection (Wappalyzer-based)
- SSL/TLS certificate information
- Favicon and JARM fingerprinting
- CDN and ASN detection
- Response body hashing
- Banner grabbing for non-HTTP ports (SSH, FTP, SMTP, MySQL, etc.)
"""

import ipaddress
import json
import math
import subprocess
import shutil
import os
import socket
import ssl
import re
import uuid
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Set, Tuple, Optional
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys

# Add project root to path for imports
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# AI surface recon — header / favicon / title catalogues
# NOTE: import the module (not the names) so favicon-hash test patching of
# AI_FAVICON_HASHES propagates through. The module-attribute access pattern
# `_ai_catalog.AI_FAVICON_HASHES` always reads the current dict object.
from helpers.system_resolvers import system_resolvers
from helpers import ai_signal_catalog as _ai_catalog
from helpers.ai_signal_catalog import (
    AI_HEADER_PATTERNS,
    match_ai_title,
    match_ai_body_fingerprint,
)
from recon.helpers import request_pacer, tool_log

# Settings are passed from main.py to avoid multiple database queries


def _annotate_ai_http_signals(url_entry: dict, settings: dict | None) -> dict:
    """Apply AI surface recon to a per-URL entry built by ``parse_httpx_output``.

    Mutates ``url_entry`` in place by setting any of:

      - ``is_ai_framework_detected: True`` and ``ai_framework_name`` when any
        captured response header matches the AI header catalogue
      - ``ai_frontend_product_guess`` when the favicon mmh3 hash matches a
        known AI frontend (Open WebUI, LibreChat, Gradio, …) — favicon wins
        over title when both fire
      - ``ai_framework_name`` (category-tagged via the helper return) is also
        promoted to a Technology MERGE in the graph mixin

    Each of the four sub-features is gated by its own toggle. Returns a
    summary dict describing which signals fired (used for log counters and
    test introspection). No-op when ``settings`` is None.
    """
    fired = {"header": None, "favicon": None, "title": None, "wappalyzer": None}
    if settings is None:
        return fired

    # ---- Header signature scan -------------------------------------------------
    if settings.get("HTTP_PROBE_AI_HEADER_SCAN_ENABLED", True):
        headers = url_entry.get("headers")
        header_names: list[str] = []
        if isinstance(headers, dict):
            header_names = list(headers.keys())
        elif isinstance(headers, str):
            # httpx sometimes stores headers as a single CRLF-joined string.
            for line in headers.split("\n"):
                if ":" in line:
                    header_names.append(line.split(":", 1)[0].strip())

        # Normalise header names for matching: httpx (and the recon's parser)
        # converts HTTP header names from dash-form (`x-vllm-cache-hit`) to
        # underscore-form (`x_vllm_cache_hit`) when serialising. The catalog
        # regexes use the standard dash-form, so we normalise back to dashes
        # before matching. Without this the AI header hook silently never
        # fires in production (caught in scan #3 graph audit).
        normalised_header_names = [n.replace("_", "-") for n in header_names]

        # Iterate patterns in catalogue order (not header order). The plan's
        # "first-wins" rule is deterministic by AI_HEADER_PATTERNS position —
        # runtime markers (vllm/tgi/…) outrank framework markers (langchain)
        # which outrank proxy/sdk-client markers. Iterating header dict order
        # would make the priority depend on httpx's serialisation.
        for pattern, framework, category in AI_HEADER_PATTERNS:
            if any(pattern.search(name) for name in normalised_header_names):
                url_entry["is_ai_framework_detected"] = True
                url_entry["ai_framework_name"] = framework
                url_entry["ai_framework_category"] = category
                fired["header"] = framework
                break

    # ---- Favicon hash lookup ---------------------------------------------------
    # Favicon wins over title when both fire — it's the stronger structural
    # signal — so we evaluate it first and let title only fill the field if
    # favicon didn't already.
    if settings.get("HTTP_PROBE_AI_FAVICON_HASH_ENABLED", True):
        favicon = url_entry.get("favicon_hash")
        favicon_int: int | None = None
        if isinstance(favicon, int):
            favicon_int = favicon
        elif isinstance(favicon, str):
            try:
                favicon_int = int(favicon)
            except (TypeError, ValueError):
                favicon_int = None
        if favicon_int is not None:
            # Module-attribute access so monkey-patched catalogue is picked up
            product = _ai_catalog.AI_FAVICON_HASHES.get(favicon_int)
            if product:
                url_entry["ai_frontend_product_guess"] = product
                fired["favicon"] = product

    # ---- Title regex catalogue -------------------------------------------------
    if settings.get("HTTP_PROBE_AI_TITLE_DETECTION_ENABLED", True):
        title_product = match_ai_title(url_entry.get("title") or "")
        if title_product and "ai_frontend_product_guess" not in url_entry:
            url_entry["ai_frontend_product_guess"] = title_product
            fired["title"] = title_product

    # When any of the three signals tagged a frontend product but no header
    # match supplied a category, default the BaseURL category to ai-frontend
    # so the mixin can MERGE the Technology with the right classification.
    if url_entry.get("ai_frontend_product_guess") and "ai_framework_category" not in url_entry:
        url_entry["ai_framework_category"] = "ai-frontend"
        url_entry.setdefault("ai_framework_name", url_entry["ai_frontend_product_guess"])
        url_entry["is_ai_framework_detected"] = True

    # ---- Wappalyzer AI body fingerprints ---------------------------------------
    # Lightweight Wappalyzer-style regex catalogue against the captured response
    # body (LangChain JS globals, Gradio <gradio-app> tag, TGI /generate_stream,
    # vllm_session cookie literal, etc.). Only runs if the toggle is on AND
    # httpx captured the body. Skipped on very large bodies to bound cost.
    if settings.get("HTTP_PROBE_AI_WAPPALYZER_ENABLED", True):
        body = url_entry.get("body") or ""
        # 512 KB cap — fingerprint regexes are anchored on early markers so a
        # truncated body still catches them; an enormous body would otherwise
        # dominate the per-URL annotation cost.
        if body and len(body) <= 512 * 1024:
            match = match_ai_body_fingerprint(body)
            if match is not None:
                framework, category = match
                # Body fingerprint is a corroborating signal — it sets the
                # framework / category fields ONLY when header/favicon/title
                # haven't already won. This keeps the strongest signal's
                # provenance intact.
                if "ai_framework_name" not in url_entry:
                    url_entry["ai_framework_name"] = framework
                    url_entry["ai_framework_category"] = category
                    url_entry["is_ai_framework_detected"] = True
                fired["wappalyzer"] = framework
            else:
                fired["wappalyzer"] = None
        else:
            fired["wappalyzer"] = None
    else:
        fired["wappalyzer"] = None

    return fired


# =============================================================================
# Docker Helper Functions
# =============================================================================

def is_docker_installed() -> bool:
    """Check if Docker is installed."""
    return shutil.which("docker") is not None


def is_docker_running() -> bool:
    """Check if Docker daemon is running."""
    try:
        result = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=10
        )
        return result.returncode == 0
    except Exception:
        return False


def pull_httpx_docker_image(docker_image: str) -> bool:
    """Pull the httpx Docker image if not present."""
    print(f"[*][httpx] Checking Docker image: {docker_image}")

    # `image inspect`, not `images -q`, which matches no repo@sha256 reference.
    result = subprocess.run(
        ["docker", "image", "inspect", docker_image],
        capture_output=True,
        text=True
    )

    if result.returncode == 0:
        print(f"[✓][httpx] Image already available")
        return True

    print(f"[*][httpx] Pulling image (this may take a moment)...")
    result = subprocess.run(
        ["docker", "pull", docker_image],
        capture_output=True,
        text=True,
        timeout=300
    )

    if result.returncode == 0:
        print(f"[✓][httpx] Image pulled successfully")
        return True
    else:
        print(f"[!][httpx] Failed to pull image: {result.stderr[:200]}")
        return False


# =============================================================================
# Banner Grabbing for Non-HTTP Services
# =============================================================================

# Service probes - sent to trigger banner responses
SERVICE_PROBES = {
    21: b"",              # FTP - sends banner immediately
    22: b"",              # SSH - sends banner immediately
    23: b"",              # Telnet - sends banner
    25: b"EHLO probe\r\n", # SMTP
    110: b"",             # POP3
    143: b"",             # IMAP
    465: b"EHLO probe\r\n", # SMTPS
    587: b"EHLO probe\r\n", # Submission
    993: b"",             # IMAPS
    995: b"",             # POP3S
    3306: b"",            # MySQL
    5432: b"\x00\x00\x00\x08\x04\xd2\x16\x2f",  # PostgreSQL cancel request
    5900: b"",            # VNC
    6379: b"INFO\r\n",    # Redis
    11211: b"version\r\n", # Memcached
    27017: b"",           # MongoDB
    "default": b"",
}

# Service identification patterns
SERVICE_PATTERNS = [
    # SSH
    (r"SSH-[\d.]+-(\S+)", "ssh", lambda m: m.group(1)),
    (r"OpenSSH[_\s]*([\d.p]+)", "ssh", lambda m: f"OpenSSH {m.group(1)}"),
    (r"dropbear[_\s]*([\d.]+)?", "ssh", lambda m: f"Dropbear {m.group(1) or ''}".strip()),
    
    # FTP and SMTP both greet with 220, so the greeting is anchored at the
    # start and the product decides; a bare 220 is decided by the port in
    # identify_service (_BARE_220).
    (r"^220[- ].*vsftpd\s*([\d.]+)?", "ftp", lambda m: f"vsFTPd {m.group(1) or ''}".strip()),
    (r"^220[- ].*ProFTPD\s*([\d.]+)?", "ftp", lambda m: f"ProFTPD {m.group(1) or ''}".strip()),
    (r"^220[- ].*Pure-FTPd", "ftp", lambda m: "Pure-FTPd"),
    (r"^220[- ].*FileZilla", "ftp", lambda m: "FileZilla FTP"),
    (r"^220[- ].*Microsoft FTP", "ftp", lambda m: "Microsoft FTP"),
    (r"^220[- ].*Postfix", "smtp", lambda m: "Postfix"),
    (r"^220[- ].*Sendmail", "smtp", lambda m: "Sendmail"),
    (r"^220[- ].*Exim\s*([\d.]+)?", "smtp", lambda m: f"Exim {m.group(1) or ''}".strip()),
    (r"^220[- ].*Microsoft ESMTP", "smtp", lambda m: "Microsoft Exchange"),
    (r"^220[- ].*ESMTP", "smtp", lambda m: "SMTP"),
    
    # POP3/IMAP
    (r"\+OK.*Dovecot", "pop3", lambda m: "Dovecot POP3"),
    (r"\+OK", "pop3", lambda m: "POP3"),
    (r"\* OK.*Dovecot", "imap", lambda m: "Dovecot IMAP"),
    (r"\* OK", "imap", lambda m: "IMAP"),
    
    # Databases
    (r"(\d+\.\d+\.\d+).*?mysql", "mysql", lambda m: f"MySQL/{m.group(1)}"),
    (r"(\d+\.\d+\.\d+)-MariaDB", "mysql", lambda m: f"MariaDB/{m.group(1)}"),
    (r"mysql|MariaDB", "mysql", lambda m: "MySQL/MariaDB"),
    (r"PostgreSQL", "postgresql", lambda m: "PostgreSQL"),
    (r"redis_version:([\d.]+)", "redis", lambda m: f"Redis {m.group(1)}"),
    (r"-ERR.*Redis", "redis", lambda m: "Redis"),
    (r"MongoDB|mongod|It looks like you are trying to access MongoDB", "mongodb", lambda m: "MongoDB"),

    # VNC
    (r"RFB\s*([\d.]+)", "vnc", lambda m: f"VNC (RFB {m.group(1)})"),
    
    # Memcached
    (r"VERSION\s*([\d.]+)", "memcached", lambda m: f"Memcached {m.group(1)}"),
    
    # Telnet
    (r"login:", "telnet", lambda m: "Telnet"),
]


def grab_banner(host: str, port: int, timeout: float = 5.0, use_ssl: bool = False, max_length: int = 500) -> Optional[str]:
    """
    Connect to a host:port and grab the service banner.

    Args:
        host: Target hostname or IP
        port: Target port
        timeout: Connection timeout in seconds
        use_ssl: Whether to use SSL/TLS
        max_length: Maximum banner length to return

    Returns:
        Banner string or None if failed
    """

    try:
        # The banner grab connects in-process, so its connections share the
        # RoE ceiling's clock with recon's other requests (inert with none).
        request_pacer.acquire()
        # Picks the address family from the target, so an IPv6 address connects too.
        sock = socket.create_connection((host, port), timeout=timeout)

        # Wrap with SSL if needed
        if use_ssl:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)

        # Get probe for this port
        probe = SERVICE_PROBES.get(port, SERVICE_PROBES["default"])

        banner = b""

        # First try to receive (many services send banner immediately)
        try:
            sock.settimeout(3.0)
            banner = sock.recv(1024)
        except socket.timeout:
            pass

        # If no banner and we have a probe, send it
        if not banner and probe:
            try:
                sock.send(probe)
                sock.settimeout(timeout)
                banner = sock.recv(1024)
            except:
                pass

        sock.close()

        if banner:
            return banner.decode('utf-8', errors='replace').strip()[:max_length]

        return None

    except Exception:
        return None


# A greeting that names no product: FTP and SMTP both open with 220.
_BARE_220 = re.compile(r"220[- ]")
_SMTP_PORTS = {25, 465, 587, 2525}
_FTP_PORTS = {21, 990}


def identify_service(banner: str, port: int) -> Dict:
    """
    Identify service from banner using pattern matching.
    """
    if not banner:
        return {"service": "unknown", "version": None, "confidence": "none"}
    
    for pattern, service, extractor in SERVICE_PATTERNS:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            try:
                version_info = extractor(match)
                return {
                    "service": service,
                    "version": version_info,
                    "confidence": "high"
                }
            except:
                return {"service": service, "version": None, "confidence": "medium"}

    if _BARE_220.match(banner):
        if port in _SMTP_PORTS:
            return {"service": "smtp", "version": "SMTP", "confidence": "medium"}
        if port in _FTP_PORTS or re.search(r"\bftp\b", banner, re.IGNORECASE):
            return {"service": "ftp", "version": "FTP", "confidence": "medium"}

    return {"service": "unknown", "version": None, "banner_hint": banner[:100], "confidence": "low"}


def grab_banner_for_target(target: tuple, timeout: float = 5, max_length: int = 500) -> Dict:
    """Grab banner for a single target (used for parallel execution)."""
    host, port, original_host = target

    # Try regular connection first
    banner = grab_banner(host, port, timeout, use_ssl=False, max_length=max_length)

    # If port looks like SSL and no banner, try SSL
    ssl_ports = {993, 995, 465, 636, 990}
    if not banner and port in ssl_ports:
        banner = grab_banner(host, port, timeout, use_ssl=True, max_length=max_length)

    service_info = identify_service(banner, port)

    return {
        "host": original_host,
        "ip": host if host != original_host else None,
        "port": port,
        "banner": banner,
        "service": service_info["service"],
        "version": service_info.get("version"),
        "confidence": service_info.get("confidence", "none")
    }


def _admit_banner_targets(targets: List[tuple], recon_data: dict, settings: dict) -> List[tuple]:
    """The ``(address, port, host)`` targets the RoE lets the banner grab reach.

    It connects to each address itself, and by_host can hold one a passive
    source or a partial run's graph rows added, so the RoE IP and CIDR
    exclusions apply here as they do at httpx. Inert with no exclusion.
    """
    from recon.helpers.target_admission import admission_context, admit_targets
    if not admission_context(settings, recon_data).active:
        return targets
    names: Dict[str, List[str]] = {}
    ips: List[str] = []
    for address, _port, host in targets:
        if is_ip(host):
            ips.append(address)
        else:
            known = names.setdefault(host, [])
            if address != host and address not in known:
                known.append(address)
    adm = admit_targets(settings, recon_data, names=names, ips=ips, module="banner_grab")
    reachable = {**adm.names, **adm.split}

    def admitted(address: str, host: str) -> bool:
        if is_ip(host):
            return address in adm.ips
        if address == host:
            # No address known: the connect resolves the name itself.
            return host in adm.names
        return address in reachable.get(host, ())

    return [t for t in targets if admitted(t[0], t[2])]


def _one_grab_per_address(targets: List[tuple]) -> List[tuple]:
    """IP mode: one connection per address and port (design §5.3). A PTR name
    kept beside its address reaches the same socket, so the address's own
    entry is grabbed and the name takes its banner. Order kept."""
    chosen: Dict[tuple, tuple] = {}
    for target in targets:
        address, port, host = target
        key = (_canonical_ip(address), port)
        held = chosen.get(key)
        if held is None or (host == address and held[2] != held[0]):
            chosen[key] = target
    return [t for t in targets if chosen.get((_canonical_ip(t[0]), t[1])) is t]


def run_banner_grab(recon_data: dict, settings: dict = None) -> Dict:
    """
    Run banner grabbing on non-HTTP ports from naabu results.

    Args:
        recon_data: Dictionary containing naabu/DNS data
        settings: Settings dictionary from main.py

    Returns:
        Dictionary with banner grabbing results
    """
    if settings is None:
        settings = {}

    # Extract settings from passed dict
    BANNER_GRAB_ENABLED = settings.get('BANNER_GRAB_ENABLED', True)
    BANNER_GRAB_TIMEOUT = settings.get('BANNER_GRAB_TIMEOUT', 5)
    BANNER_GRAB_THREADS = settings.get('BANNER_GRAB_THREADS', 20)
    BANNER_GRAB_MAX_LENGTH = settings.get('BANNER_GRAB_MAX_LENGTH', 500)

    if not BANNER_GRAB_ENABLED:
        return {}

    naabu_data = recon_data.get("port_scan", {})
    if not naabu_data:
        return {}

    by_host = naabu_data.get("by_host", {})
    if not by_host:
        return {}

    # Build target list for non-HTTP ports. A domain run's name on several
    # addresses lists every address's ports, each detail naming its own: the
    # connect goes there, never to the name's first address. A detail with no
    # `ip` (IP mode, older rows) is on the entry's address.
    targets = []
    for hostname, host_data in by_host.items():
        ip = host_data.get("ip", hostname)
        pairs = [(d.get("ip") or ip, d.get("port"))
                 for d in host_data.get("port_details") or [] if isinstance(d, dict)]
        if any(isinstance(d, dict) and d.get("ip") for d in host_data.get("port_details") or []):
            listed = {port for _, port in pairs}
            pairs += [(ip, port) for port in host_data.get("ports", []) if port not in listed]
        else:
            pairs = [(ip, port) for port in host_data.get("ports", [])]

        for address, port in pairs:
            # Web ports are httpx's; a plaintext connect there only waits.
            if port in BANNER_GRAB_SKIP_PORTS:
                continue
            targets.append((address, port, hostname))

    targets = _admit_banner_targets(targets, recon_data, settings)
    ip_mode = bool((recon_data.get("metadata") or {}).get("ip_mode"))
    if ip_mode:
        targets = _one_grab_per_address(targets)
    if not targets:
        return {}

    print(f"\n[*][httpx] Banner grabbing for non-HTTP ports...")
    print(f"[*][httpx] Ports to probe: {len(targets)}")
    print(f"[*][httpx] Threads: {BANNER_GRAB_THREADS}")
    
    start_time = datetime.now()
    results = []
    
    with ThreadPoolExecutor(max_workers=BANNER_GRAB_THREADS) as executor:
        futures = {executor.submit(grab_banner_for_target, t, BANNER_GRAB_TIMEOUT, BANNER_GRAB_MAX_LENGTH): t for t in targets}
        
        for future in as_completed(futures):
            try:
                result = future.result()
                results.append(result)
                
                if result.get("banner"):
                    service = result.get("version") or result.get("service") or "unknown"
                    print(f"[+][httpx] {result['host']}:{result['port']} - {service}")
            except Exception:
                pass
    
    duration = (datetime.now() - start_time).total_seconds()
    
    # Build results structure
    banner_results = {
        "scan_metadata": {
            "scan_timestamp": start_time.isoformat(),
            "scan_duration_seconds": round(duration, 2),
            "total_ports_scanned": len(targets),
            "banners_retrieved": len([r for r in results if r.get("banner")])
        },
        "by_host": {},
        "services_found": {}
    }
    
    # Organize by host
    for result in results:
        host = result["host"]
        port = result["port"]
        
        if host not in banner_results["by_host"]:
            banner_results["by_host"][host] = {"host": host, "ports": {}}
        
        banner_results["by_host"][host]["ports"][port] = {
            "port": port,
            "banner": result.get("banner"),
            "service": result.get("service"),
            "version": result.get("version"),
            "confidence": result.get("confidence")
        }
        
        # Track services
        service = result.get("service", "unknown")
        if service != "unknown":
            if service not in banner_results["services_found"]:
                banner_results["services_found"][service] = []
            banner_results["services_found"][service].append({
                "host": host,
                "port": port,
                "version": result.get("version")
            })
    
    # Also enrich naabu port_details with banner info. In IP mode a name grabbed
    # through its address's entry takes that banner.
    for host, host_data in naabu_data.get("by_host", {}).items():
        if "port_details" in host_data:
            address = _canonical_ip(str(host_data.get("ip", host)))
            for port_detail in host_data["port_details"]:
                port = port_detail.get("port")
                own = _canonical_ip(str(port_detail["ip"])) if port_detail.get("ip") else None
                for result in results:
                    reached = _canonical_ip(str(result.get("ip") or result["host"]))
                    if own is not None and reached != own:
                        continue
                    if result["port"] == port and (
                            result["host"] == host
                            or (ip_mode and reached == address)):
                        if result.get("banner"):
                            port_detail["banner"] = result["banner"]
                        if result.get("version"):
                            port_detail["version"] = result["version"]
                        break
    
    banners_found = banner_results["scan_metadata"]["banners_retrieved"]
    print(f"[✓][httpx] Banner grab complete: {banners_found}/{len(targets)} banners retrieved")
    
    return banner_results


# =============================================================================
# Target Building from Naabu Results
# =============================================================================

# Port classification shared by the URL builders below.
HTTPS_PORTS = {443, 8443, 4443, 9443, 8843}
HTTP_PORTS = {80, 8080, 8000, 8888, 8008, 3000, 5000, 9000}
# The ports the banner grab leaves to httpx: every web port above, plus 9090
# and 8800, common web ports in neither set (httpx tries them over both schemes).
BANNER_GRAB_SKIP_PORTS = HTTP_PORTS | HTTPS_PORTS | {9090, 8800}


def parse_port_spec(spec) -> Set[int]:
    """Parse a naabu-style port spec ("80,443,8080-8090") into a set of ints.

    Returns an empty set for blank / "full" / "all" / unparseable input, which
    callers interpret as "no custom-port restriction".
    """
    ports: Set[int] = set()
    if not spec:
        return ports
    spec = str(spec).strip().lower()
    if spec in ("full", "all", "-"):
        return ports  # treat as "no restriction" — top-ports style scan
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            try:
                lo_s, hi_s = part.split("-", 1)
                lo, hi = int(lo_s), int(hi_s)
            except ValueError:
                continue
            if 0 <= lo <= hi <= 65535:
                ports.update(range(lo, hi + 1))
        else:
            try:
                p = int(part)
            except ValueError:
                continue
            if 0 <= p <= 65535:
                ports.add(p)
    return ports


def url_port(url: str) -> int:
    """Extract the effective port from a URL, defaulting by scheme (80/443).

    Returns -1 when the URL can't be parsed.
    """
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return -1
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return -1
    if port is not None:
        return port
    return 443 if scheme == "https" else 80


def _url_authority(host: str) -> str:
    """``host`` as a URL's authority needs it: an IPv6 literal in brackets
    (B-12; unbracketed, ``https://2001:db8::1:8443`` names no port at all)."""
    try:
        if ipaddress.ip_address(host).version == 6:
            return f"[{host}]"
    except ValueError:
        pass
    return host


def _urls_for_host_ports(host: str, ports) -> List[str]:
    """Build candidate http/https URLs for ``host`` across ``ports`` using the
    same protocol heuristic as :func:`build_targets_from_naabu`."""
    urls: List[str] = []
    host = _url_authority(host)
    for port in sorted(set(ports)):
        if port == 443:
            urls.append(f"https://{host}")
        elif port == 80:
            urls.append(f"http://{host}")
        elif port in HTTPS_PORTS:
            urls.append(f"https://{host}:{port}")
        elif port in HTTP_PORTS:
            urls.append(f"http://{host}:{port}")
        else:
            # Unknown port — try both protocols
            urls.append(f"http://{host}:{port}")
            urls.append(f"https://{host}:{port}")
    return urls


def apply_custom_port_scope(urls: List[str], settings: dict = None) -> Tuple[List[str], int, Set[int]]:
    """Drop URLs whose port falls outside ``NAABU_CUSTOM_PORTS``.

    This is the hard scope guard for the full ("Start Recon") pipeline: when the
    user explicitly scopes the scan to a set of ports, httpx must never probe a
    URL on any other port — even if an upstream source (naabu ``by_host`` or the
    DNS fallback) leaked one.

    The guard is a no-op when:
      - no custom ports are configured (top-ports style scan), or
      - ``HTTPX_ENFORCE_CUSTOM_PORT_SCOPE`` is False (partial recon, which scopes
        ports via its own modal injection into ``by_host``).

    Returns ``(kept_urls, dropped_count, custom_ports)``. ``kept_urls`` is the
    input list unchanged when the guard is a no-op.
    """
    settings = settings or {}
    custom_ports = parse_port_spec(settings.get("NAABU_CUSTOM_PORTS", ""))
    if not custom_ports or not settings.get("HTTPX_ENFORCE_CUSTOM_PORT_SCOPE", True):
        return urls, 0, custom_ports
    kept = [u for u in urls if url_port(u) in custom_ports]
    return kept, len(urls) - len(kept), custom_ports


def build_targets_from_naabu(recon_data: dict, settings: dict = None) -> List[str]:
    """
    Build HTTP/HTTPS URLs from Naabu port scan results.

    Args:
        recon_data: Dictionary containing naabu scan results
        settings: Optional settings dict. When ``NAABU_CUSTOM_PORTS`` is set,
            the DNS fallback honors those ports instead of a hardcoded guess
            list, so a custom-port scan never manufactures out-of-scope URLs.

    Returns:
        List of URLs to probe (e.g., ["http://example.com", "https://example.com:8443"])
    """
    urls = []
    naabu_data = recon_data.get("port_scan", {})

    # Common HTTPS ports
    https_ports = HTTPS_PORTS
    # Common HTTP ports
    http_ports = HTTP_PORTS

    if naabu_data:
        for key, data in naabu_data.get("by_host", {}).items():
            host = _url_authority(key)
            for port_info in data.get("port_details", []):
                port = port_info.get("port")
                service = port_info.get("service", "").lower()

                if not port:
                    continue

                # Determine protocol based on port and service
                if port == 443 or "https" in service or "ssl" in service or "tls" in service:
                    url = f"https://{host}" if port == 443 else f"https://{host}:{port}"
                    urls.append(url)
                elif port == 80 or "http" in service:
                    url = f"http://{host}" if port == 80 else f"http://{host}:{port}"
                    urls.append(url)
                elif port in https_ports:
                    # Known HTTPS ports
                    urls.append(f"https://{host}:{port}")
                elif port in http_ports:
                    # Known HTTP ports
                    urls.append(f"http://{host}:{port}")
                else:
                    # Unknown port - try both protocols
                    urls.append(f"http://{host}:{port}")
                    urls.append(f"https://{host}:{port}")

    # Fallback: build from DNS data if no naabu results
    if not urls:
        urls = build_targets_from_dns(recon_data, settings)

    return list(set(urls))


def build_targets_from_dns(recon_data: dict, settings: dict = None) -> List[str]:
    """
    Fallback: Build URLs from DNS data when naabu results are not available.

    When ``NAABU_CUSTOM_PORTS`` is configured, probe ONLY those ports — the
    user explicitly scoped the scan, so the fallback must not invent
    out-of-scope ports (e.g. 443/9000). Otherwise probe default ports
    (80, 443) plus common non-standard HTTP ports that firewalls/rate-limiting
    may cause naabu to miss.

    Returns:
        List of URLs to probe
    """
    urls = []
    dns_data = recon_data.get("dns", {})

    custom_ports = parse_port_spec((settings or {}).get("NAABU_CUSTOM_PORTS", ""))

    if custom_ports:
        # Honor the user's explicit port scope — probe exactly those ports.
        def _add_host(host: str) -> None:
            urls.extend(_urls_for_host_ports(host, custom_ports))
    else:
        # Common non-standard HTTP ports to try when port scan has no results
        extra_http_ports = [8080, 8000, 8888, 3000, 5000, 9000]
        extra_https_ports = [8443, 4443, 9443]

        def _add_host(host: str) -> None:
            host = _url_authority(host)
            urls.append(f"http://{host}")
            urls.append(f"https://{host}")
            for port in extra_http_ports:
                urls.append(f"http://{host}:{port}")
            for port in extra_https_ports:
                urls.append(f"https://{host}:{port}")

    # Add root domain, only when it is a target (a legacy file keeps it)
    from recon.helpers.recon_scope import recon_scope
    domain = recon_data.get("domain", "")
    if domain and recon_scope(recon_data).include_root:
        domain_dns = dns_data.get("domain", {})
        if domain_dns.get("ips", {}).get("ipv4") or domain_dns.get("ips", {}).get("ipv6"):
            _add_host(domain)

    # Add subdomains
    metadata = recon_data.get("metadata", {})
    ip_mode = metadata.get("ip_mode", False)
    subdomains_dns = dns_data.get("subdomains", {})
    for subdomain, sub_data in subdomains_dns.items():
        if sub_data.get("has_records", False):
            if ip_mode and sub_data.get("is_mock", False):
                # In IP mode, mock subdomain names aren't valid hostnames.
                # Use the actual IP address instead.
                actual_ip = sub_data.get("actual_ip", "")
                if actual_ip:
                    _add_host(actual_ip)
                    continue
                # Fallback: extract IPs from dns data
                ips = sub_data.get("ips", {})
                for ip in (ips.get("ipv4", []) or []) + (ips.get("ipv6", []) or []):
                    _add_host(ip)
            else:
                _add_host(subdomain)

    return urls


# =============================================================================
# httpx Command Builder
# =============================================================================

def get_host_path(container_path: str) -> str:
    """
    Convert container path to host path for Docker-in-Docker volume mounts.

    When running inside a container with mounted volumes, sibling containers
    need host paths, not container paths.

    /tmp/redamon is mounted to the same path inside and outside, so no translation needed.
    """
    # /tmp/redamon paths are the same inside and outside the container
    if container_path.startswith("/tmp/redamon"):
        return container_path

    host_output_path = os.environ.get("HOST_RECON_OUTPUT_PATH", "")
    container_output_path = "/app/recon/output"

    if host_output_path and container_path.startswith(container_output_path):
        return container_path.replace(container_output_path, host_output_path, 1)
    return container_path


def httpx_budget(url_count: int, threads: int, timeout: int, retries: int,
                 delay: float = 0.0) -> int:
    """Worst-case seconds for one httpx run (after hakrawler_job_budget).

    httpx works through the URLs `threads` at a time, each taking up to
    `timeout * (retries + 1)`, plus `delay` seconds between URLs (its -delay,
    set under the RoE ceiling) and 60s of startup/parse slack. The old
    `url_count * timeout` was ~2.8h for 1,000 URLs, so it never fired and a hung
    probe ran for hours.
    """
    per_url = max(1, int(timeout)) * (max(0, int(retries)) + 1)
    waves = math.ceil(max(0, int(url_count)) / max(1, int(threads)))
    return waves * per_url + math.ceil(max(0, int(url_count)) * max(0.0, float(delay))) + 60


def httpx_ceiling_pacing(settings: dict) -> Optional[dict]:
    """httpx's flags under the RoE ceiling C, or None with no ceiling.

    httpx (v1.12) holds -rl in fixed one-second windows (projectdiscovery/ratelimit:
    a window's tokens can all go out at its start, so two windows' worth can land
    within one second) and counts only each URL's main request: its retries, its
    redirect hops, the favicon fetch and JARM's ten handshakes take no token, and
    `-t 1` still keeps two URLs in flight. So under a ceiling: one thread, no
    retries, -rl at half the ceiling (at least 1, never above the project's rate),
    2/C seconds between URLs, and no favicon or JARM probe (``drop``), whose
    requests no setting can count. On a loopback lab at C = 2 that took the
    busiest second from 7 connections to 2; redirect hops still take no token.
    """
    ceiling = request_pacer.ceiling_rps(settings)
    if not ceiling:
        return None
    rate = max(1, math.floor(ceiling / 2))
    configured = settings.get('HTTPX_RATE_LIMIT', 50)
    if isinstance(configured, (int, float)) and not isinstance(configured, bool) and configured > 0:
        rate = max(1, min(rate, int(configured)))
    drop = [probe for probe, key in (("jarm", 'HTTPX_PROBE_JARM'), ("favicon", 'HTTPX_PROBE_FAVICON'))
            if settings.get(key, True)]
    return {"ceiling": ceiling, "threads": 1, "retries": 0, "rate_limit": rate,
            "delay_ms": math.ceil(2000 / ceiling), "drop": drop}


_FINGERPRINT_LABELS = {"jarm": "JARM", "favicon": "favicon"}


def _note_fingerprints_not_collected(pacing: dict, url_count: int) -> None:
    """Log and record, as a coverage gap, the probes the ceiling turned off.

    A URL with no JARM or favicon hash from this run was not fingerprinted,
    which is not the same as having none: the gap (sources ``httpx_jarm``,
    ``httpx_favicon``) says so, and the graph writers keep the hashes an
    earlier run stored, since they skip absent values. A probe the project
    itself turned off is not a gap. Never raises.
    """
    drop = pacing.get("drop") or []
    if not drop:
        return
    ceiling = f"{pacing['ceiling']:g} rps RoE ceiling"
    print(f"[-][httpx] {' and '.join(_FINGERPRINT_LABELS[p] for p in drop)} not collected while "
          f"the {ceiling} is in force: httpx's limiter does not count their requests")
    try:
        from recon.helpers import circuit_breaker
        circuit_breaker.note_degraded("http_probe", entries=[
            {"source": f"httpx_{p}", "reason": f"not collected under the {ceiling}",
             "skipped": url_count} for p in drop])
    except Exception:  # noqa: BLE001
        pass


def _stop_httpx_at_budget(process, container: str, budget: int, url_count: int) -> None:
    """Stop an httpx run that outlived its budget and note the cut. Never raises.

    The URLs it never reached were not re-checked, so the http_probe source is
    left out of the finding prune for this run.
    """
    try:
        process.kill()
    except Exception:  # noqa: BLE001
        pass
    # process.kill() reaps the docker CLI, not the daemon-owned container;
    # kill it by name so the probe actually stops.
    try:
        subprocess.run(["docker", "kill", container],
                       capture_output=True, text=True, timeout=15, check=False)
    except Exception as _kill_err:  # noqa: BLE001
        print(f"[!][httpx] failed to kill container: {type(_kill_err).__name__}")
    print(f"[!][httpx] Probe hit its {budget}s budget over {url_count} URL(s) "
          f"- stopping it; downstream phases run on what it found")
    try:
        from recon.helpers import circuit_breaker
        circuit_breaker.note_degraded("http_probe", sources=["http_probe"],
                                      reason="httpx runtime budget reached")
    except Exception:  # noqa: BLE001
        pass


def _probe_failed(recon_data: dict, reason: str, detail: str = "") -> dict:
    """httpx could not run, so it checked nothing. Never raises.

    Returning without an ``http_probe`` payload looked like "no live URL" to
    the pipeline, which then ran its scanners on no URL and pruned their
    findings as gone. The phase error tells the live-URL gate why nothing was
    probed (`should_skip_active_scans`), and the http_probe source is kept.
    ``detail`` (stderr, an exception message) may name a target, so it stays
    out of the coverage record.
    """
    error = f"{reason}: {detail}" if detail else reason
    print(f"[!][httpx] {error} - nothing was probed; earlier findings are kept")
    recon_data.setdefault("metadata", {}).setdefault("phase_errors", {})["http_probe"] = error
    try:
        from recon.helpers import circuit_breaker
        circuit_breaker.note_degraded("http_probe", sources=["http_probe"],
                                      reason=f"httpx failed: {reason}")
    except Exception:  # noqa: BLE001
        pass
    return recon_data


def build_httpx_command(targets_file: str, output_file: str, settings: dict,
                        probe_hosts: List[str] = None, container_name: str = None,
                        ip_mode: Optional[bool] = None) -> List[str]:
    """
    Build the Docker command for running httpx.

    Args:
        targets_file: Path to file containing URLs (one per line)
        output_file: Path for JSON output
        settings: Settings dictionary from main.py
        ip_mode: the run is an IP-mode one (default: ``settings["IP_MODE"]``).
            Its targets are addresses, so httpx stays on them: redirects only
            on the same host (-fhr), and no -tls-probe, which sends requests
            to the names a certificate lists (B-05, B-06).
        Under RoE exclusions (``settings``) the same two limits as IP mode:
        an admitted host's redirect, or its certificate's names, can lead to an
        excluded host, and httpx requests it before any check (R-2).

    Returns:
        List of command arguments
    """
    if ip_mode is None:
        ip_mode = bool(settings.get('IP_MODE'))
    from recon.helpers.target_admission import admission_context
    roe_exclusions = bool(admission_context(settings).excluded)
    # Extract settings from passed dict
    HTTPX_DOCKER_IMAGE = settings.get('HTTPX_DOCKER_IMAGE', 'projectdiscovery/httpx@sha256:f8275a7c6aaec187249df9eaf4ad9196f4677adfc6a51a47b4aaa1d4db4f8ffc')
    HTTPX_THREADS = settings.get('HTTPX_THREADS', 50)
    HTTPX_TIMEOUT = settings.get('HTTPX_TIMEOUT', 10)
    HTTPX_RETRIES = settings.get('HTTPX_RETRIES', 2)
    HTTPX_RATE_LIMIT = settings.get('HTTPX_RATE_LIMIT', 50)
    HTTPX_FOLLOW_REDIRECTS = settings.get('HTTPX_FOLLOW_REDIRECTS', True)
    HTTPX_MAX_REDIRECTS = settings.get('HTTPX_MAX_REDIRECTS', 10)
    HTTPX_PROBE_STATUS_CODE = settings.get('HTTPX_PROBE_STATUS_CODE', True)
    HTTPX_PROBE_CONTENT_LENGTH = settings.get('HTTPX_PROBE_CONTENT_LENGTH', True)
    HTTPX_PROBE_CONTENT_TYPE = settings.get('HTTPX_PROBE_CONTENT_TYPE', True)
    HTTPX_PROBE_TITLE = settings.get('HTTPX_PROBE_TITLE', True)
    HTTPX_PROBE_SERVER = settings.get('HTTPX_PROBE_SERVER', True)
    HTTPX_PROBE_RESPONSE_TIME = settings.get('HTTPX_PROBE_RESPONSE_TIME', True)
    HTTPX_PROBE_WORD_COUNT = settings.get('HTTPX_PROBE_WORD_COUNT', True)
    HTTPX_PROBE_LINE_COUNT = settings.get('HTTPX_PROBE_LINE_COUNT', True)
    HTTPX_PROBE_TECH_DETECT = settings.get('HTTPX_PROBE_TECH_DETECT', True)
    HTTPX_PROBE_IP = settings.get('HTTPX_PROBE_IP', True)
    HTTPX_PROBE_CNAME = settings.get('HTTPX_PROBE_CNAME', True)
    HTTPX_PROBE_TLS_INFO = settings.get('HTTPX_PROBE_TLS_INFO', True)
    HTTPX_PROBE_TLS_GRAB = settings.get('HTTPX_PROBE_TLS_GRAB', True)
    HTTPX_PROBE_FAVICON = settings.get('HTTPX_PROBE_FAVICON', True)
    HTTPX_PROBE_JARM = settings.get('HTTPX_PROBE_JARM', True)
    HTTPX_PROBE_HASH = settings.get('HTTPX_PROBE_HASH', 'sha256')
    HTTPX_INCLUDE_RESPONSE = settings.get('HTTPX_INCLUDE_RESPONSE', True)
    HTTPX_INCLUDE_RESPONSE_HEADERS = settings.get('HTTPX_INCLUDE_RESPONSE_HEADERS', True)
    HTTPX_PROBE_ASN = settings.get('HTTPX_PROBE_ASN', True)
    HTTPX_PROBE_CDN = settings.get('HTTPX_PROBE_CDN', True)
    HTTPX_PATHS = settings.get('HTTPX_PATHS', [])
    HTTPX_CUSTOM_HEADERS = settings.get('HTTPX_CUSTOM_HEADERS', [])
    # Authenticated-session profile. The scope check MUST run against the hosts
    # this command will actually probe (`probe_hosts`), not against the project's
    # configured scope: httpx applies one -H set to the whole targets file, which
    # includes every discovered subdomain, so checking the configured list would
    # send the session to hosts that were never scope-checked. No probe_hosts =>
    # no auth (fail closed).
    from recon.helpers.auth_profile import merge_auth_headers_ex as _merge_auth_ex
    HTTPX_CUSTOM_HEADERS, _has_auth = _merge_auth_ex(HTTPX_CUSTOM_HEADERS, settings,
                                                     probe_hosts or [])
    HTTPX_MATCH_CODES = settings.get('HTTPX_MATCH_CODES', [])
    HTTPX_FILTER_CODES = settings.get('HTTPX_FILTER_CODES', [])
    pacing = httpx_ceiling_pacing(settings)
    if pacing:
        HTTPX_THREADS = pacing["threads"]
        HTTPX_RETRIES = pacing["retries"]
        HTTPX_RATE_LIMIT = pacing["rate_limit"]
        HTTPX_PROBE_FAVICON = HTTPX_PROBE_JARM = False

    # Convert container paths to host paths for sibling container volume mounts
    targets_host_path = get_host_path(str(Path(targets_file).parent))
    output_host_path = get_host_path(str(Path(output_file).parent))

    targets_filename = Path(targets_file).name
    output_filename = Path(output_file).name

    # Build Docker command
    cmd = [
        "docker", "run", "--rm",
        # --net=host so httpx can reach loopback targets (e.g. local test labs
        # at 127.0.0.1). Without it, the spawned httpx container runs on the
        # default Docker bridge where 127.0.0.1 == httpx itself, not the host.
        # Real-world public scans still work — host network can route to any
        # external IP. Same pattern naabu uses.
        "--net=host",
    ]
    # A name so the budget watchdog can `docker kill` this exact container
    # instead of only the docker CLI (which leaves the daemon-owned httpx
    # running). The caller passes a per-run uuid.
    if container_name:
        cmd.extend(["--name", container_name])
    cmd.extend([
        # Note: Don't use -i (interactive) when reading from file, causes deadlock
        "-v", f"{targets_host_path}:/targets:ro",
        "-v", f"{output_host_path}:/output",
    ])

    # Add image
    cmd.append(HTTPX_DOCKER_IMAGE)

    # Input/Output
    cmd.extend(["-l", f"/targets/{targets_filename}"])
    cmd.extend(["-o", f"/output/{output_filename}"])
    cmd.append("-json")
    cmd.append("-silent")
    cmd.append("-nc")  # No color

    # Performance settings
    cmd.extend(["-t", str(HTTPX_THREADS)])
    cmd.extend(["-timeout", str(HTTPX_TIMEOUT)])
    cmd.extend(["-retries", str(HTTPX_RETRIES)])

    if HTTPX_RATE_LIMIT > 0:
        cmd.extend(["-rl", str(HTTPX_RATE_LIMIT)])
    if pacing:
        cmd.extend(["-delay", f"{pacing['delay_ms']}ms"])

    # Redirect handling. httpx re-sends its -H set to whatever host a redirect
    # names, so with a session attached -fhr (same-host only) keeps redirect
    # coverage without handing the credentials to an off-scope host.
    if HTTPX_FOLLOW_REDIRECTS:
        cmd.append("-fhr" if _has_auth or ip_mode or roe_exclusions else "-fr")
        cmd.extend(["-maxr", str(HTTPX_MAX_REDIRECTS)])

    # Probing options
    if HTTPX_PROBE_STATUS_CODE:
        cmd.append("-sc")
    if HTTPX_PROBE_CONTENT_LENGTH:
        cmd.append("-cl")
    if HTTPX_PROBE_CONTENT_TYPE:
        cmd.append("-ct")
    if HTTPX_PROBE_TITLE:
        cmd.append("-title")
    if HTTPX_PROBE_SERVER:
        cmd.append("-server")
    if HTTPX_PROBE_RESPONSE_TIME:
        cmd.append("-rt")
    if HTTPX_PROBE_WORD_COUNT:
        cmd.append("-wc")
    if HTTPX_PROBE_LINE_COUNT:
        cmd.append("-lc")

    # Technology detection
    if HTTPX_PROBE_TECH_DETECT:
        cmd.append("-td")

    # Network info
    if HTTPX_PROBE_IP:
        cmd.append("-ip")
    if HTTPX_PROBE_CNAME:
        cmd.append("-cname")

    # TLS info
    if HTTPX_PROBE_TLS_INFO and not ip_mode and not roe_exclusions:
        cmd.append("-tls-probe")
    if HTTPX_PROBE_TLS_GRAB:
        cmd.append("-tls-grab")

    # Fingerprinting
    if HTTPX_PROBE_FAVICON:
        cmd.append("-favicon")
    if HTTPX_PROBE_JARM:
        cmd.append("-jarm")
    if HTTPX_PROBE_HASH:
        cmd.extend(["-hash", HTTPX_PROBE_HASH])

    # Response inclusion
    if HTTPX_INCLUDE_RESPONSE:
        cmd.append("-irr")  # include-response (headers + body)
    if HTTPX_INCLUDE_RESPONSE_HEADERS:
        cmd.append("-irh")  # include-response-header

    # ASN and CDN
    if HTTPX_PROBE_ASN:
        cmd.append("-asn")
    if HTTPX_PROBE_CDN:
        cmd.append("-cdn")

    # Additional paths
    # httpx's `-path` flag is single-value (last wins) when repeated, but
    # accepts a comma-separated string for multiple paths. Repeating the
    # flag silently collapses to the last path — a pre-existing bug that
    # broke every multi-path scan, including the AI surface lab's
    # /header/* + /title/* showroom. Join with commas so all paths probe.
    if HTTPX_PATHS:
        cmd.extend(["-path", ",".join(HTTPX_PATHS)])

    # Resolve as the DNS step did (recon/helpers/system_resolvers.py).
    resolvers = system_resolvers()
    if resolvers:
        cmd.extend(["-r", ",".join(resolvers)])

    # Custom headers
    if HTTPX_CUSTOM_HEADERS:
        for header in HTTPX_CUSTOM_HEADERS:
            cmd.extend(["-H", header])

    # Status code filters
    if HTTPX_MATCH_CODES:
        cmd.extend(["-mc", ",".join(HTTPX_MATCH_CODES)])
    if HTTPX_FILTER_CODES:
        cmd.extend(["-fc", ",".join(HTTPX_FILTER_CODES)])

    return cmd


# =============================================================================
# Result Parsing
# =============================================================================

#: httpx fields (both spellings) that describe the last page of a redirect
#: chain, dropped when that page is off scope.
_FOREIGN_PAGE_FIELDS = frozenset({
    "title", "tech", "technologies", "webserver", "server", "favicon", "hash",
    "content_type", "content-type", "content_length", "content-length",
    "words", "word-count", "lines", "line-count", "header", "body",
    "tls", "tls-grab", "tls_version", "subject_cn", "subject_an", "issuer_org",
})


def _redirect_chain(chain_codes, status_code) -> Optional[List[int]]:
    """The status of each hop, first to last; one hop when nothing redirected."""
    chain = []
    for code in chain_codes or []:
        try:
            chain.append(int(code))
        except (TypeError, ValueError):
            continue
    if not chain and isinstance(status_code, int):
        chain = [status_code]
    return chain or None


def parse_httpx_output(output_file: str, root_domain=None, allowed_hosts: list = None, settings: dict = None,
                       *, exact: bool = False, include_root: bool = True, run_addresses=()) -> Dict:
    """
    Parse httpx JSON Lines output into structured format.

    Args:
        output_file: Path to httpx JSON Lines output file
        root_domain: Target root domain for filtering redirects (e.g., "vulnweb.com")
                    If provided, URLs that redirect outside this domain are excluded.
        allowed_hosts: List of specific allowed hostnames (from filtered mode).
                      If provided, only URLs matching these exact hosts are included.
                      If None (full discovery mode), any host within root_domain is allowed.
        settings: Optional settings dict; when provided, AI surface recon
                  annotation runs against each captured URL entry (gated by
                  HTTP_PROBE_AI_HEADER_SCAN_ENABLED / FAVICON_HASH_ENABLED /
                  TITLE_DETECTION_ENABLED / WAPPALYZER_ENABLED).
        exact, include_root: passed to is_host_in_scope (an EXACT group's list
                  is authoritative even when empty; the root needs Include Root).
        run_addresses: the run's own addresses (``_run_addresses``); an IP
                  literal outside them is out of scope like a foreign name.

    Returns:
        Structured dictionary with by_url, by_host, technologies_found, and summary
    """
    by_url = {}
    by_host = {}
    technologies_found = {}
    servers_found = {}
    filtered_count = 0  # Track URLs filtered out due to domain/host mismatch
    run_addresses = frozenset(_canonical_ip(a) for a in run_addresses or () if isinstance(a, str))
    external_domain_entries = []  # Collect out-of-scope domains for situational awareness
    ai_summary: dict = {}  # AI surface recon counters: {header_matches, favicon_matches, title_matches, wappalyzer_matches}

    if not Path(output_file).exists():
        return {
            "by_url": {},
            "by_host": {},
            "technologies_found": {},
            "summary": {}
        }

    with open(output_file, 'r') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            url = entry.get("url", "")
            if not url:
                continue

            # `url` is the URL httpx was asked for; with -fr the page it
            # describes (title, tech, server, favicon, body) is the LAST hop.
            host = extract_host_from_url(url)
            final_url = entry.get("final_url") or url
            final_host = extract_host_from_url(final_url)

            # Filter URLs outside target scope
            # In filtered mode: only allow specific hosts from SUBDOMAIN_LIST
            # In full discovery mode: allow any host within root_domain scope
            # Also check the original input URL host (httpx may follow redirects to a different host)
            in_scope = lambda h: is_host_in_scope(  # noqa: E731
                h, root_domain, allowed_hosts, exact=exact, include_root=include_root,
                run_addresses=run_addresses)
            if root_domain and not in_scope(host):
                input_url = entry.get("input", "")
                input_host = extract_host_from_url(input_url) if input_url else ""
                if not input_host or not in_scope(input_host):
                    filtered_count += 1
                    # Collect external domain data for situational awareness
                    if host:
                        external_domain_entries.append({
                            "domain": host,
                            "source": "http_probe_redirect",
                            "url": url,
                            "redirect_from_url": input_url,
                            "status_code": entry.get("status_code") or entry.get("status-code"),
                            "title": entry.get("title"),
                            "server": entry.get("webserver") or entry.get("server"),
                        })
                    continue

            # The target is live and redirects away: keep the entry, but the
            # last page is someone else's (a third-party IdP), so nothing it
            # shows may be credited to the target.
            redirected_off_scope = bool(root_domain and final_host and not in_scope(final_host))
            if redirected_off_scope:
                external_domain_entries.append({
                    "domain": final_host,
                    "source": "http_probe_redirect",
                    "url": final_url,
                    # Kept above through `input` when `url` is itself the last hop.
                    "redirect_from_url": url if in_scope(host) else (entry.get("input") or url),
                    "status_code": entry.get("status_code") or entry.get("status-code"),
                    "title": entry.get("title"),
                    "server": entry.get("webserver") or entry.get("server"),
                })
                # TLS goes too: Go's client reports the final connection's
                # certificate. JARM, the IP, CNAME, ASN and CDN are measured on
                # the requested host and stay.
                entry = {k: v for k, v in entry.items() if k not in _FOREIGN_PAGE_FIELDS}

            # Extract status code (tracking deferred until after by_url dedup)
            status_code = entry.get("status_code") or entry.get("status-code")

            # Build URL entry
            url_entry = {
                "url": url,
                "host": host,
                "status_code": status_code,
                "content_length": entry.get("content_length") or entry.get("content-length"),
                "content_type": entry.get("content_type") or entry.get("content-type"),
                "title": entry.get("title"),
                "server": entry.get("webserver") or entry.get("server"),
                "response_time_ms": entry.get("response_time") or entry.get("response-time"),
                "word_count": entry.get("words") or entry.get("word-count"),
                "line_count": entry.get("lines") or entry.get("line-count"),
                "technologies": entry.get("tech") or entry.get("technologies") or [],
                "ip": entry.get("host") if entry.get("host") and is_ip(entry.get("host")) else entry.get("a", [None])[0] if entry.get("a") else None,
                "cname": entry.get("cname"),
                "cdn": entry.get("cdn_name") or entry.get("cdn-name"),
                "is_cdn": bool(entry.get("cdn") or entry.get("cdn_name")),
                "asn": entry.get("asn"),
            }
            # status_code is the LAST hop's: rank on first_status_code.
            chain = _redirect_chain(entry.get("chain_status_codes"), status_code)
            url_entry.update({
                "final_url": final_url,
                "first_status_code": chain[0] if chain else None,
                "redirect_chain_codes": chain,
                "redirected_off_host": bool(final_host and host and final_host.lower() != host.lower()),
            })

            # TLS information
            #
            # httpx runs the tlsx library for -tls-grab, so this object already
            # carries the SHA-256 fingerprint and the same expired/self_signed/
            # mismatched/wildcard verdicts tlsx reports. Keeping only the
            # descriptive fields left self-signed permanently UNKNOWN on the five
            # HTTPS ports and forced a surrogate cert_key for a certificate whose
            # true fingerprint was sitting in the same payload -- so the cert on
            # :443 never converged with the same cert tlsx saw on :993.
            tls_data = entry.get("tls") or entry.get("tls-grab") or {}
            if tls_data or entry.get("tls_version"):
                fp = tls_data.get("fingerprint_hash")
                fp = fp if isinstance(fp, dict) else {}
                issuer_dn = tls_data.get("issuer_dn")
                issuer_cn = tls_data.get("issuer_cn")
                url_entry["tls"] = {
                    # httpx names it `tls_version` INSIDE the tls object; the
                    # top-level key it was read from does not exist, so version
                    # was None on every probe and tls_weak_version never fired.
                    "version": (tls_data.get("version") or tls_data.get("tls_version")
                                or entry.get("tls_version")),
                    "cipher": tls_data.get("cipher"),
                    "certificate": {
                        "subject_cn": tls_data.get("subject_cn") or entry.get("subject_cn"),
                        "subject_dn": tls_data.get("subject_dn"),
                        "subject_org": tls_data.get("subject_org"),
                        # Must mirror the tlsx writer's precedence (issuer_dn or
                        # issuer_cn): both sources now land on ONE Certificate
                        # node, and a different `issuer` would flip the property
                        # depending on which scanner wrote last.
                        "issuer": (issuer_dn or issuer_cn
                                   or tls_data.get("issuer_org") or entry.get("issuer_org")),
                        "issuer_dn": issuer_dn,
                        "issuer_cn": issuer_cn,
                        "issuer_org": tls_data.get("issuer_org"),
                        "serial": tls_data.get("serial"),
                        "not_before": tls_data.get("not_before"),
                        "not_after": tls_data.get("not_after"),
                        "san": tls_data.get("subject_an") or entry.get("subject_an") or [],
                        "fingerprint_sha256": fp.get("sha256"),
                        "expired": tls_data.get("expired"),
                        "self_signed": tls_data.get("self_signed"),
                        "mismatched": tls_data.get("mismatched"),
                        "wildcard": tls_data.get("wildcard_certificate"),
                    }
                }

            # Fingerprinting
            if entry.get("favicon"):
                url_entry["favicon_hash"] = entry.get("favicon")
            if entry.get("jarm"):
                url_entry["jarm"] = entry.get("jarm")
            if entry.get("hash"):
                url_entry["body_hash"] = entry.get("hash")

            # Response headers
            if entry.get("header"):
                url_entry["headers"] = entry.get("header")

            # Response body (if included)
            if entry.get("body"):
                url_entry["body"] = entry.get("body")

            # AI surface recon: annotate header / favicon / title / wappalyzer
            ai_fired = _annotate_ai_http_signals(url_entry, settings)
            if ai_fired.get("header"):
                ai_summary["header_matches"] = ai_summary.get("header_matches", 0) + 1
            if ai_fired.get("favicon"):
                ai_summary["favicon_matches"] = ai_summary.get("favicon_matches", 0) + 1
            if ai_fired.get("title"):
                ai_summary["title_matches"] = ai_summary.get("title_matches", 0) + 1
            if ai_fired.get("wappalyzer"):
                ai_summary["wappalyzer_matches"] = ai_summary.get("wappalyzer_matches", 0) + 1

            # A page that says what it is only in its title (a login form at
            # `/`, Grafana at `/app`): its category, path rule first, read from
            # the last hop, whose title httpx kept. A label, never a finding.
            try:
                from recon.helpers.resource_enum.classification import endpoint_category
                from urllib.parse import urlsplit as _urlsplit
                _hop = str(url_entry.get("final_url") or url)
                _cat = endpoint_category(_urlsplit(_hop).path or "/", ["GET"], {}, url_entry.get("title"))
                if _cat != "other":
                    url_entry["category"] = _cat
            except Exception:  # noqa: BLE001 - a label must never cost the probe
                pass

            # Add to by_url
            by_url[url] = url_entry

            # Track technologies
            techs = url_entry.get("technologies", [])
            if isinstance(techs, list):
                for tech in techs:
                    if tech:
                        if tech not in technologies_found:
                            technologies_found[tech] = []
                        if url not in technologies_found[tech]:
                            technologies_found[tech].append(url)

            # Track servers
            server = url_entry.get("server")
            if server:
                if server not in servers_found:
                    servers_found[server] = []
                if url not in servers_found[server]:
                    servers_found[server].append(url)

            # Build by_host entry
            if host:
                if host not in by_host:
                    by_host[host] = {
                        "hostname": host,
                        "urls": [],
                        "live_urls": [],
                        "technologies": set(),
                        "servers": set(),
                        "status_codes": set()
                    }

                by_host[host]["urls"].append(url)

                # Only track as live if status code exists and not an error
                if status_code and status_code < 500:
                    by_host[host]["live_urls"].append(url)

                for tech in techs:
                    if tech:
                        by_host[host]["technologies"].add(tech)

                if server:
                    by_host[host]["servers"].add(server)

                if status_code:
                    by_host[host]["status_codes"].add(status_code)

    # Convert sets to lists for JSON serialization
    for host in by_host:
        by_host[host]["technologies"] = sorted(list(by_host[host]["technologies"]))
        by_host[host]["servers"] = sorted(list(by_host[host]["servers"]))
        by_host[host]["status_codes"] = sorted(list(by_host[host]["status_codes"]))

    # Build status code counts from deduplicated by_url (not raw httpx lines)
    status_codes = {}
    for url_info in by_url.values():
        sc = url_info.get("status_code")
        if sc:
            sc_str = str(sc)
            status_codes[sc_str] = status_codes.get(sc_str, 0) + 1

    # Build summary
    summary = {
        "total_urls_probed": len(by_url),
        "live_urls": len([u for u in by_url.values() if u.get("status_code") and u["status_code"] < 500]),
        "total_hosts": len(by_host),
        "by_status_code": status_codes,
        "unique_technologies": sorted(list(technologies_found.keys())),
        "technology_count": len(technologies_found),
        "unique_servers": sorted(list(servers_found.keys())),
        "server_count": len(servers_found),
        "cdn_hosts": len([h for h in by_host.values() if any(
            by_url.get(u, {}).get("is_cdn") for u in h.get("urls", [])
        )]),
        "filtered_out_of_scope": filtered_count,  # URLs filtered due to redirect outside target domain
        # AI surface recon counters (zero when settings is None / toggles off)
        "ai_header_matches":     ai_summary.get("header_matches", 0),
        "ai_favicon_matches":    ai_summary.get("favicon_matches", 0),
        "ai_title_matches":      ai_summary.get("title_matches", 0),
        "ai_wappalyzer_matches": ai_summary.get("wappalyzer_matches", 0),
    }

    return {
        "by_url": by_url,
        "by_host": by_host,
        "technologies_found": technologies_found,
        "servers_found": servers_found,
        "summary": summary,
        "external_domains": external_domain_entries,
    }


def extract_host_from_url(url: str) -> str:
    """The URL's host as written, without port or userinfo. An IPv6 literal
    comes back bare (``2001:db8::10``), the form the graph keys an IP by."""
    try:
        netloc = urlsplit(url).netloc.rpartition("@")[2]
        if netloc.startswith("["):
            return netloc[1:].partition("]")[0]
        return netloc.partition(":")[0]
    except Exception:  # noqa: BLE001 - httpx output is untrusted; no URL, no host
        return ""


def httpx_scope_roots(recon_data: dict):
    """The root(s) a probe result must fall under to be kept.

    A partial run over a Domain batch carries every root it covers in
    recon_data["domains"], and a result under any of them is in scope; anything
    else has the one root domain.
    """
    roots = [r for r in (recon_data.get("domains") or []) if r]
    if roots:
        return roots
    return recon_data.get("domain", "") or (recon_data.get("metadata") or {}).get("root_domain", "")


def is_host_in_scope(host: str, root_domain, allowed_hosts: list = None, *,
                     exact: bool = False, include_root: bool = True,
                     run_addresses=()) -> bool:
    """
    Check if a hostname is within the target scope.
    
    If allowed_hosts is provided (filtered mode), only those specific hosts are allowed.
    If allowed_hosts is None/empty (full discovery mode), any subdomain of root_domain is allowed.
    
    Args:
        host: The hostname to check
        root_domain: The target root domain, or a list of them: a partial run
                     over a Domain batch probes several roots at once.
        allowed_hosts: List of specific allowed hostnames (from SUBDOMAIN_LIST filter).
                      If None or empty, allows any host within root_domain scope.
        exact: the list is an EXACT group's whole scope, so an empty one allows
               nothing (rather than falling back to the root's subdomains).
        include_root: whether a root itself is a target; False keeps only its
               strict subdomains (§4.6).
        run_addresses: the run's own addresses (``_run_addresses``), in
               canonical form. Outside filtered mode an IP literal is in scope
               only as one of them: a redirect to someone else's address is not
               the target's page.

    Returns:
        True if host is in scope, False otherwise
    """
    roots = [root_domain] if isinstance(root_domain, str) else list(root_domain or [])
    roots = [r.lower().strip() for r in roots if r and r.strip()]
    if not host or not roots:
        return False

    host = host.lower().strip()

    # If allowed_hosts is specified (filtered mode), check against that list first.
    # This must come before the root_domain scope check because in IP-mode the
    # root_domain is a fake placeholder that real hostnames will never match.
    if allowed_hosts or exact:
        allowed_set = {h.lower().strip() for h in allowed_hosts or []}
        return host in allowed_set

    if is_ip(host):
        return _canonical_ip(host) in run_addresses

    # Check if host is within the root domain scope
    return any((host == root and include_root) or host.endswith(f".{root}") for root in roots)


def _canonical_ip(value: str) -> str:
    """One spelling per address (``2001:DB8:0::10`` is ``2001:db8::10``)."""
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        return value


def _run_addresses(recon_data: dict, urls: List[str], settings: dict = None) -> frozenset:
    """The addresses an IP-literal httpx result may carry and still be the
    target's: every address the run resolved or port-scanned and every IP it
    asked httpx to probe, less those the RoE excludes. Canonical form."""
    from recon.helpers.target_admission import admit_targets, known_addresses
    found = {a for addrs in known_addresses(recon_data).values() for a in addrs}
    port_scan = recon_data.get("port_scan") or {}
    found.update(port_scan.get("by_ip") or {})
    found.update(h for h in (port_scan.get("by_host") or {}) if is_ip(h))
    found.update(str(a) for a in (recon_data.get("metadata") or {}).get("expanded_ips") or [] if a)
    found.update(h for h in (extract_host_from_url(u) for u in urls) if is_ip(h))
    found = sorted({_canonical_ip(a) for a in found if isinstance(a, str) and a})
    return frozenset(admit_targets(settings, recon_data, ips=found, module="httpx", record=False).ips)


def is_ip(value: str) -> bool:
    """Check if a string is an IP address."""
    if not value:
        return False
    import re
    ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    ipv6_pattern = r'^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$'
    return bool(re.match(ipv4_pattern, value) or re.match(ipv6_pattern, value))


# =============================================================================
# Wappalyzer Technology Enhancement
# =============================================================================

def download_wappalyzer_database(settings: dict = None) -> Optional[str]:
    """
    Download the latest Wappalyzer technologies database from npm/unpkg CDN.

    The python-Wappalyzer library is archived (Sept 2020) with an outdated database.
    This function downloads the latest fingerprints from the Wappalyzer npm package,
    which contains ~4000 technology fingerprints split into alphabetical files.

    Args:
        settings: Settings dictionary from main.py

    Returns:
        Path to downloaded technologies.json file, or None if download fails
    """
    import requests
    import time

    if settings is None:
        settings = {}

    # Extract settings from passed dict
    WAPPALYZER_AUTO_UPDATE = settings.get('WAPPALYZER_AUTO_UPDATE', True)
    WAPPALYZER_CACHE_TTL_HOURS = settings.get('WAPPALYZER_CACHE_TTL_HOURS', 24)
    WAPPALYZER_NPM_VERSION = settings.get('WAPPALYZER_NPM_VERSION', '6.10.56')
    # Wappalyzer URLs and paths (files are at root, not in /src/)
    WAPPALYZER_BASE_URL = f"https://unpkg.com/wappalyzer@{WAPPALYZER_NPM_VERSION}"
    WAPPALYZER_CATEGORIES_URL = f"{WAPPALYZER_BASE_URL}/categories.json"
    WAPPALYZER_CACHE_DIR = Path(__file__).parent / "data" / "wappalyzer_cache"
    WAPPALYZER_CACHE_FILE = WAPPALYZER_CACHE_DIR / "technologies.json"

    if not WAPPALYZER_AUTO_UPDATE:
        return None

    # Ensure cache directory exists
    os.makedirs(WAPPALYZER_CACHE_DIR, exist_ok=True)

    # Check if cache exists and is fresh
    if os.path.exists(WAPPALYZER_CACHE_FILE) and WAPPALYZER_CACHE_TTL_HOURS > 0:
        file_age_hours = (time.time() - os.path.getmtime(WAPPALYZER_CACHE_FILE)) / 3600
        if file_age_hours < WAPPALYZER_CACHE_TTL_HOURS:
            # Load cached file to get tech count
            try:
                with open(WAPPALYZER_CACHE_FILE, 'r') as f:
                    cached_data = json.load(f)
                tech_count = len(cached_data.get('technologies', {}))
                print(f"[*][httpx] Using cached Wappalyzer DB ({tech_count} technologies, {file_age_hours:.1f}h old)")
            except:
                print(f"[*][httpx] Using cached Wappalyzer DB ({file_age_hours:.1f}h old)")
            return str(WAPPALYZER_CACHE_FILE)

    print("[*][httpx] Downloading latest Wappalyzer technologies database...")

    try:
        # Download categories
        print("[*][httpx] Downloading categories...", end=" ", flush=True)
        categories_resp = requests.get(WAPPALYZER_CATEGORIES_URL, timeout=10)
        categories_resp.raise_for_status()
        categories_data = categories_resp.json()
        print("OK")

        # Download and merge all technology files (_.json, a.json through z.json)
        technologies_data = {}
        tech_files = ['_'] + list('abcdefghijklmnopqrstuvwxyz')

        print("[*][httpx] Downloading technologies: ", end="", flush=True)
        for letter in tech_files:
            url = f"{WAPPALYZER_BASE_URL}/technologies/{letter}.json"
            try:
                resp = requests.get(url, timeout=5)
                if resp.status_code == 200:
                    tech_data = resp.json()
                    technologies_data.update(tech_data)
                    print(letter, end="", flush=True)
            except Exception:
                print(".", end="", flush=True)
        print(" Done")

        if not technologies_data:
            raise Exception("No technology data downloaded")

        # Normalize technologies for compatibility with python-Wappalyzer
        # The library expects strings, but newer DB has lists in some fields
        def normalize_tech(tech_data):
            """Convert list patterns to strings for python-Wappalyzer compatibility."""
            normalized = {}
            for key, value in tech_data.items():
                if isinstance(value, list):
                    # Convert list to first item if it's a pattern list
                    if key in ['headers', 'meta', 'cookies']:
                        # These should be dicts
                        if all(isinstance(v, dict) for v in value):
                            merged = {}
                            for item in value:
                                merged.update(item)
                            normalized[key] = merged
                        else:
                            normalized[key] = value[0] if value else ""
                    else:
                        normalized[key] = value
                elif isinstance(value, dict):
                    # Recursively normalize nested dicts (headers, meta, etc.)
                    norm_dict = {}
                    for k, v in value.items():
                        if isinstance(v, list):
                            norm_dict[k] = v[0] if v else ""
                        else:
                            norm_dict[k] = v
                    normalized[key] = norm_dict
                else:
                    normalized[key] = value
            return normalized

        normalized_technologies = {}
        for name, data in technologies_data.items():
            normalized_technologies[name] = normalize_tech(data)

        # Combine into the format expected by python-Wappalyzer
        combined_data = {
            "categories": categories_data,
            "technologies": normalized_technologies
        }

        # Save to cache
        with open(WAPPALYZER_CACHE_FILE, 'w') as f:
            json.dump(combined_data, f)

        tech_count = len(technologies_data)
        print(f"[✓][httpx] Downloaded {tech_count} technology fingerprints")
        return str(WAPPALYZER_CACHE_FILE)

    except requests.exceptions.RequestException as e:
        print(f"[!][httpx] Failed to download Wappalyzer DB: {e}")
        # Fall back to cached version if available
        if os.path.exists(WAPPALYZER_CACHE_FILE):
            print("[*][httpx] Using previously cached database")
            return str(WAPPALYZER_CACHE_FILE)
        print("[*][httpx] Will use bundled (outdated) database")
        return None
    except Exception as e:
        print(f"[!][httpx] Error processing Wappalyzer DB: {e}")
        if os.path.exists(WAPPALYZER_CACHE_FILE):
            print("[*][httpx] Using previously cached database")
            return str(WAPPALYZER_CACHE_FILE)
        return None


def enhance_with_wappalyzer(httpx_results: Dict, settings: dict = None) -> Dict:
    """
    Enhance httpx technology detection with Wappalyzer's full pattern database.
    Uses existing HTML from httpx (no additional HTTP requests needed).

    Args:
        httpx_results: Dictionary containing httpx scan results with HTML bodies
        settings: Settings dictionary from main.py

    Returns:
        Enhanced httpx_results with additional technologies and wappalyzer section
    """
    if settings is None:
        settings = {}

    # Extract settings from passed dict
    WAPPALYZER_ENABLED = settings.get('WAPPALYZER_ENABLED', True)
    WAPPALYZER_MIN_CONFIDENCE = settings.get('WAPPALYZER_MIN_CONFIDENCE', 50)
    WAPPALYZER_REQUIRE_HTML = settings.get('WAPPALYZER_REQUIRE_HTML', True)

    if not WAPPALYZER_ENABLED:
        return httpx_results

    try:
        from Wappalyzer import Wappalyzer, WebPage
    except ImportError:
        print("[!][httpx] Wappalyzer not installed - skipping enhancement")
        print("[*][httpx] Install with: pip install python-Wappalyzer")
        return httpx_results

    print("\n[*][httpx] Enhancing technology detection with Wappalyzer...")

    # Try to get latest database, fall back to bundled if unavailable
    technologies_file = download_wappalyzer_database(settings)
    if technologies_file:
        wappalyzer = Wappalyzer.latest(technologies_file=technologies_file)
    else:
        wappalyzer = Wappalyzer.latest()

    wappalyzer_data = {
        "scan_metadata": {
            "scan_timestamp": datetime.now().isoformat(),
            "min_confidence": WAPPALYZER_MIN_CONFIDENCE,
            "urls_analyzed": 0,
            "new_technologies_found": 0,
        },
        "by_url": {},
        "new_technologies": {},  # Techs found by Wappalyzer but NOT httpx
        "all_technologies": {},  # Full Wappalyzer data with versions/categories
        "summary": {}
    }

    urls_analyzed = 0
    new_tech_count = 0

    for url, url_data in httpx_results.get("by_url", {}).items():
        html = url_data.get("body", "")
        headers = url_data.get("headers", {})

        # Check if HTML is required
        if WAPPALYZER_REQUIRE_HTML and not html:
            continue
        
        # Skip if no HTML and require_html is True
        if not html:
            continue
        
        try:
            # Convert headers dict to format expected by WebPage
            # IMPORTANT: httpx stores headers with underscores (x_powered_by)
            # but Wappalyzer expects dashes (x-powered-by)
            headers_dict = {}
            if isinstance(headers, dict):
                for key, value in headers.items():
                    # Convert underscores to dashes for Wappalyzer compatibility
                    corrected_key = key.replace('_', '-')
                    headers_dict[corrected_key] = value
            elif isinstance(headers, str):
                # Parse header string if needed
                for line in headers.split('\n'):
                    if ':' in line:
                        key, value = line.split(':', 1)
                        headers_dict[key.strip()] = value.strip()
            
            # Analyze with Wappalyzer (using existing HTML - no HTTP request)
            # Use direct constructor instead of new_from_url() to avoid making HTTP requests
            webpage = WebPage(url, html=html, headers=headers_dict)
            # Returns dict: {'TechName': {'versions': [...], 'categories': [...]}, ...}
            wap_results = wappalyzer.analyze_with_versions_and_categories(webpage)
            
            urls_analyzed += 1
            httpx_techs = set(url_data.get("technologies", []))
            # Also check for versioned httpx techs (e.g., "Nginx:1.19.0" -> "Nginx")
            httpx_tech_names = set(t.split(':')[0] for t in httpx_techs)
            
            # Process each detected technology (dict format)
            url_techs = []
            for tech_name, tech_data in wap_results.items():
                # Get confidence level for this technology
                confidence = wappalyzer.get_confidence(tech_name)
                # Handle case where confidence is a list or not available
                if isinstance(confidence, list):
                    confidence = confidence[0] if confidence else 100
                elif not confidence:
                    confidence = 100  # Default to 100 if not available
                
                # Filter by minimum confidence threshold
                if confidence < WAPPALYZER_MIN_CONFIDENCE:
                    continue
                
                versions = tech_data.get('versions', [])
                categories = tech_data.get('categories', [])
                # Get the first version if available
                version = versions[0] if versions else None
                
                tech_entry = {
                    "name": tech_name,
                    "version": version,
                    "categories": categories,
                    "versions_all": versions,
                    "confidence": confidence
                }
                url_techs.append(tech_entry)
                
                # Track by technology name
                if tech_name not in wappalyzer_data["all_technologies"]:
                    wappalyzer_data["all_technologies"][tech_name] = {
                        "name": tech_name,
                        "versions_found": set(),
                        "categories": set(),
                        "urls": [],
                        "confidence": confidence
                    }
                
                for v in versions:
                    wappalyzer_data["all_technologies"][tech_name]["versions_found"].add(v)
                wappalyzer_data["all_technologies"][tech_name]["categories"].update(categories)
                wappalyzer_data["all_technologies"][tech_name]["urls"].append(url)
                # Update confidence if higher
                if confidence > wappalyzer_data["all_technologies"][tech_name]["confidence"]:
                    wappalyzer_data["all_technologies"][tech_name]["confidence"] = confidence
                
                # Check if this is NEW (not found by httpx)
                if tech_name not in httpx_tech_names:
                    new_tech_count += 1
                    if tech_name not in wappalyzer_data["new_technologies"]:
                        wappalyzer_data["new_technologies"][tech_name] = []
                    wappalyzer_data["new_technologies"][tech_name].append(url)
                    
                    # MERGE: Add new technology to httpx results
                    if "technologies" not in url_data:
                        url_data["technologies"] = []
                    # Add with version if available
                    tech_str = f"{tech_name}:{version}" if version else tech_name
                    if tech_str not in url_data["technologies"] and tech_name not in url_data["technologies"]:
                        url_data["technologies"].append(tech_str)
                
            
            wappalyzer_data["by_url"][url] = url_techs
            
            # Update by_host technologies
            host = url_data.get("host", "")
            if host and host in httpx_results.get("by_host", {}):
                host_data = httpx_results["by_host"][host]
                wap_tech_names = set(wap_results.keys())
                if isinstance(host_data.get("technologies"), list):
                    host_data["technologies"] = list(set(host_data["technologies"]) | wap_tech_names)
                else:
                    host_data["technologies"] = list(wap_tech_names)
            
        except Exception as e:
            # Silently continue on errors (Wappalyzer can fail on malformed HTML)
            continue
    
    # Convert sets to lists for JSON serialization
    for tech_name, tech_data in wappalyzer_data["all_technologies"].items():
        tech_data["versions_found"] = list(tech_data["versions_found"])
        tech_data["categories"] = list(tech_data["categories"])
    
    # Build summary
    wappalyzer_data["scan_metadata"]["urls_analyzed"] = urls_analyzed
    wappalyzer_data["scan_metadata"]["new_technologies_found"] = len(wappalyzer_data["new_technologies"])

    wappalyzer_data["summary"] = {
        "urls_analyzed": urls_analyzed,
        "total_technologies": len(wappalyzer_data["all_technologies"]),
        "new_technologies": len(wappalyzer_data["new_technologies"]),
        "httpx_missed": list(wappalyzer_data["new_technologies"].keys()),
    }
    
    # Add wappalyzer section to httpx_results
    httpx_results["wappalyzer"] = wappalyzer_data
    
    # Update summary technologies count
    if "summary" in httpx_results:
        all_techs = set()
        for url_data in httpx_results.get("by_url", {}).values():
            all_techs.update(url_data.get("technologies", []))
        httpx_results["summary"]["unique_technologies"] = sorted(list(all_techs))
        httpx_results["summary"]["technology_count"] = len(all_techs)
        httpx_results["summary"]["wappalyzer_additions"] = len(wappalyzer_data["new_technologies"])
    
    # Print summary
    if urls_analyzed > 0:
        print(f"[✓][httpx] Wappalyzer enhancement complete")
        print(f"[*][httpx] URLs analyzed: {urls_analyzed}")
        print(f"[*][httpx] New technologies found: {len(wappalyzer_data['new_technologies'])}")
        if wappalyzer_data["new_technologies"]:
            new_techs_list = list(wappalyzer_data["new_technologies"].keys())[:10]
            print(f"[*][httpx] New techs: {', '.join(new_techs_list)}" +
                  ("..." if len(wappalyzer_data["new_technologies"]) > 10 else ""))
    
    return httpx_results


# =============================================================================
# File Ownership Handling
# =============================================================================

def get_real_user_ids() -> tuple:
    """Get the real user/group IDs (handles sudo)."""
    sudo_uid = os.environ.get('SUDO_UID')
    sudo_gid = os.environ.get('SUDO_GID')

    if sudo_uid and sudo_gid:
        return (int(sudo_uid), int(sudo_gid))
    return (os.getuid(), os.getgid())


def fix_file_ownership(file_path: Path) -> None:
    """Fix file ownership for files created by Docker (as root)."""
    try:
        uid, gid = get_real_user_ids()
        os.chown(str(file_path), uid, gid)
    except Exception:
        pass


# =============================================================================
# Main Scan Function
# =============================================================================

def run_http_probe(recon_data: dict, output_file: Path = None, settings: dict = None) -> dict:
    """
    Run httpx HTTP probing on targets.

    Args:
        recon_data: Dictionary containing naabu/DNS data
        output_file: Path to save enriched results (optional)
        settings: Settings dictionary from main.py

    Returns:
        Enriched recon_data with "http_probe" section added
    """
    print("\n" + "="*60)
    print("[*][httpx] HTTPX HTTP PROBER")
    print("="*60)

    # Use passed settings or empty dict as fallback
    if settings is None:
        settings = {}

    from recon.helpers import print_effective_settings
    print_effective_settings(
        "httpx",
        settings,
        keys=[
            ("HTTPX_DOCKER_IMAGE", "Image"),
            ("HTTPX_THREADS", "Performance"),
            ("HTTPX_TIMEOUT", "Performance"),
            ("HTTPX_RETRIES", "Performance"),
            ("HTTPX_RATE_LIMIT", "Performance"),
            ("HTTPX_FOLLOW_REDIRECTS", "Redirects"),
            ("HTTPX_MAX_REDIRECTS", "Redirects"),
            ("HTTPX_PROBE_STATUS_CODE", "Probes"),
            ("HTTPX_PROBE_CONTENT_LENGTH", "Probes"),
            ("HTTPX_PROBE_CONTENT_TYPE", "Probes"),
            ("HTTPX_PROBE_TITLE", "Probes"),
            ("HTTPX_PROBE_SERVER", "Probes"),
            ("HTTPX_PROBE_RESPONSE_TIME", "Probes"),
            ("HTTPX_PROBE_WORD_COUNT", "Probes"),
            ("HTTPX_PROBE_LINE_COUNT", "Probes"),
            ("HTTPX_PROBE_TECH_DETECT", "Tech detection"),
            ("HTTPX_PROBE_IP", "Network"),
            ("HTTPX_PROBE_CNAME", "Network"),
            ("HTTPX_PROBE_TLS_INFO", "TLS"),
            ("HTTPX_PROBE_TLS_GRAB", "TLS"),
            ("HTTPX_PROBE_FAVICON", "Fingerprinting"),
            ("HTTPX_PROBE_JARM", "Fingerprinting"),
            ("HTTPX_PROBE_HASH", "Fingerprinting"),
            ("HTTPX_INCLUDE_RESPONSE", "Response"),
            ("HTTPX_INCLUDE_RESPONSE_HEADERS", "Response"),
            ("HTTPX_PROBE_ASN", "ASN/CDN"),
            ("HTTPX_PROBE_CDN", "ASN/CDN"),
            ("HTTPX_PATHS", "Advanced"),
            ("HTTPX_CUSTOM_HEADERS", "Advanced"),
            ("HTTPX_MATCH_CODES", "Advanced"),
            ("HTTPX_FILTER_CODES", "Advanced"),
            ("WAPPALYZER_ENABLED", "Wappalyzer enrichment"),
            ("WAPPALYZER_MIN_CONFIDENCE", "Wappalyzer enrichment"),
            ("WAPPALYZER_REQUIRE_HTML", "Wappalyzer enrichment"),
            ("WAPPALYZER_AUTO_UPDATE", "Wappalyzer enrichment"),
            ("WAPPALYZER_CACHE_TTL_HOURS", "Wappalyzer enrichment"),
            ("WAPPALYZER_NPM_VERSION", "Wappalyzer enrichment"),
            ("BANNER_GRAB_ENABLED", "Banner grabbing"),
            ("BANNER_GRAB_TIMEOUT", "Banner grabbing"),
            ("BANNER_GRAB_THREADS", "Banner grabbing"),
            ("BANNER_GRAB_MAX_LENGTH", "Banner grabbing"),
        ],
    )

    # Extract settings from passed dict
    HTTPX_DOCKER_IMAGE = settings.get('HTTPX_DOCKER_IMAGE', 'projectdiscovery/httpx@sha256:f8275a7c6aaec187249df9eaf4ad9196f4677adfc6a51a47b4aaa1d4db4f8ffc')
    HTTPX_THREADS = settings.get('HTTPX_THREADS', 50)
    HTTPX_TIMEOUT = settings.get('HTTPX_TIMEOUT', 10)
    HTTPX_RATE_LIMIT = settings.get('HTTPX_RATE_LIMIT', 50)
    HTTPX_FOLLOW_REDIRECTS = settings.get('HTTPX_FOLLOW_REDIRECTS', True)
    HTTPX_PROBE_TECH_DETECT = settings.get('HTTPX_PROBE_TECH_DETECT', True)
    HTTPX_PROBE_TLS_INFO = settings.get('HTTPX_PROBE_TLS_INFO', True)
    HTTPX_INCLUDE_RESPONSE = settings.get('HTTPX_INCLUDE_RESPONSE', True)
    BANNER_GRAB_ENABLED = settings.get('BANNER_GRAB_ENABLED', True)

    # This probe's outcome replaces an earlier one's: the legacy path reloads
    # the previous run's file, phase errors and all.
    ((recon_data.get("metadata") or {}).get("phase_errors") or {}).pop("http_probe", None)

    # Check Docker
    if not is_docker_installed():
        print("[!][httpx] Docker is not installed. Please install Docker first.")
        return _probe_failed(recon_data, "Docker is not installed")

    if not is_docker_running():
        print("[!][httpx] Docker daemon is not running. Please start Docker.")
        return _probe_failed(recon_data, "Docker daemon is not running")

    # Pull image if needed
    if not pull_httpx_docker_image(HTTPX_DOCKER_IMAGE):
        print("[!][httpx] Failed to get httpx Docker image")
        return _probe_failed(recon_data, "httpx Docker image unavailable")

    # Build target URLs
    print("\n[*][httpx] Building target URLs...")

    # Prefer naabu results, fallback to DNS
    if recon_data.get("port_scan"):
        urls = build_targets_from_naabu(recon_data, settings)
        # build_targets_from_naabu falls back to DNS internally if no ports found
        has_ports = bool(recon_data["port_scan"].get("by_host"))
        if has_ports:
            print(f"[*][httpx] Built {len(urls)} URLs from Naabu port scan results")
        else:
            print(f"[*][httpx] Built {len(urls)} URLs from DNS fallback (Naabu found no open ports)")
    else:
        urls = build_targets_from_dns(recon_data, settings)
        print(f"[*][httpx] Built {len(urls)} URLs from DNS data (no Naabu results)")

    # Hard port-scope guard: when the user set custom ports, never probe a URL
    # whose port falls outside that set — belt-and-suspenders even if an
    # upstream source (naabu by_host, DNS fallback) leaked an out-of-scope port.
    urls, dropped, custom_ports = apply_custom_port_scope(urls, settings)
    if dropped:
        print(f"[*][httpx] Custom-port scope active {sorted(custom_ports)} — "
              f"dropped {dropped} out-of-scope URL(s)")

    # httpx resolves each name itself: a host the RoE excludes, by name or by
    # any address it resolved to, never reaches targets.txt.
    from recon.helpers.target_admission import admit_urls
    urls, _ = admit_urls(settings, recon_data, urls, module="httpx")

    if not urls:
        print("[!][httpx] No URLs to probe")
        return recon_data

    # Create temp directory for scan files
    # Use /tmp/redamon to avoid spaces in paths (snap Docker issue). One dir per
    # run: concurrent scans share /tmp/redamon, and the cleanup below empties it.
    scan_temp_dir = Path(f"/tmp/redamon/.httpx_temp_{uuid.uuid4().hex[:12]}")
    scan_temp_dir.mkdir(parents=True, exist_ok=True)

    try:
        # Write targets file
        targets_file = scan_temp_dir / "targets.txt"
        with open(targets_file, 'w') as f:
            for url in urls:
                f.write(f"{url}\n")

        # Set output file
        httpx_output = scan_temp_dir / "httpx_output.json"

        # Build and run command
        # The auth scope is checked against the hosts actually in targets.txt.
        from urllib.parse import urlparse as _urlparse
        _probe_hosts = sorted({h for h in (_urlparse(u).hostname for u in urls) if h})
        httpx_container = f"redamon-httpx-{uuid.uuid4().hex[:12]}"
        # The builder reads IP mode from IP_MODE; a recon dict that says IP mode
        # (a partial run's builder) decides it too.
        ip_mode = bool((recon_data.get("metadata") or {}).get("ip_mode") or settings.get("IP_MODE"))
        cmd_settings = {**settings, "IP_MODE": True} if ip_mode and not settings.get("IP_MODE") else settings
        # A partial run's RoE can come in the recon dict (metadata.roe) only;
        # the builder reads it from its settings.
        from recon.helpers.target_admission import admission_context
        excluded = admission_context(settings, recon_data).excluded
        roe_exclusions = bool(excluded)
        if roe_exclusions and not admission_context(cmd_settings).excluded:
            cmd_settings = {**cmd_settings, "ROE_ENABLED": True, "ROE_EXCLUDED_HOSTS": list(excluded)}
        cmd = build_httpx_command(str(targets_file), str(httpx_output), cmd_settings,
                                  probe_hosts=_probe_hosts, container_name=httpx_container)

        pacing = httpx_ceiling_pacing(cmd_settings)
        print(f"\n[*][httpx] Starting httpx probe...")
        print(f"[*][httpx] URLs to probe: {len(urls)}")
        print(f"[*][httpx] Threads: {pacing['threads'] if pacing else HTTPX_THREADS}")
        print(f"[*][httpx] Timeout: {HTTPX_TIMEOUT}s")
        print(f"[*][httpx] Rate limit: {pacing['rate_limit'] if pacing else HTTPX_RATE_LIMIT} req/s")
        print(f"[*][httpx] Follow redirects: {HTTPX_FOLLOW_REDIRECTS}")
        if HTTPX_FOLLOW_REDIRECTS and roe_exclusions:
            print("[*][httpx] Redirects followed on the same host only: RoE exclusions are in force")
        if pacing:
            caveat = ("; its redirect hops take no token of httpx's limiter and can exceed it"
                      if HTTPX_FOLLOW_REDIRECTS else "")
            print(f"[*][httpx] Paced to the {pacing['ceiling']:g} rps RoE ceiling: one URL at a time, "
                  f"-rl {pacing['rate_limit']}, -delay {pacing['delay_ms']}ms, no retries{caveat}")
            _note_fingerprints_not_collected(pacing, len(urls))

        if HTTPX_PROBE_TECH_DETECT:
            print(f"[*][httpx] Technology detection: enabled")
        if HTTPX_PROBE_TLS_INFO and ip_mode:
            print(f"[-][httpx] TLS probing: off in IP mode (it would request the certificate's names)")
        elif HTTPX_PROBE_TLS_INFO and roe_exclusions:
            print("[-][httpx] TLS probing: off while RoE exclusions are in force "
                  "(it would request the certificate's names)")
        elif HTTPX_PROBE_TLS_INFO:
            print(f"[*][httpx] TLS probing: enabled")
        if HTTPX_INCLUDE_RESPONSE:
            print(f"[*][httpx] Response body: included")
        print(f"[*][httpx] Banner grabbing: {BANNER_GRAB_ENABLED}")

        start_time = datetime.now()

        if pacing:
            safety_timeout = httpx_budget(len(urls), pacing["threads"], HTTPX_TIMEOUT,
                                          pacing["retries"], delay=pacing["delay_ms"] / 1000)
        else:
            safety_timeout = httpx_budget(len(urls), HTTPX_THREADS, HTTPX_TIMEOUT,
                                          settings.get('HTTPX_RETRIES', 2))
        timed_out = False
        stdout = ""
        with request_pacer.tool_turn():
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            try:
                stdout, stderr = process.communicate(timeout=safety_timeout)
            except subprocess.TimeoutExpired:
                # httpx streams one JSON line per URL into the bind-mounted output,
                # so what it probed before the budget ran out is parsed below like
                # a finished run; the parser skips a line cut off mid-write.
                timed_out = True
                stderr = ""
                _stop_httpx_at_budget(process, httpx_container, safety_timeout, len(urls))

        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        tool_log.record("httpx", cmd, rc=None if timed_out else process.returncode,
                        duration_s=duration, stdout=stdout, stderr=stderr,
                        timed_out=timed_out, files=[str(httpx_output)])

        if timed_out and not httpx_output.exists():
            print("[!][httpx] Nothing was written before the budget ran out")
            return _probe_failed(recon_data, "httpx stopped at its runtime budget")

        if process.returncode != 0 and not httpx_output.exists():
            print(f"[!][httpx] Probe failed: {stderr[:200] if stderr else 'Unknown error'}")
            return _probe_failed(recon_data, f"httpx exited {process.returncode}",
                                 (stderr or "")[:200])

        # Parse results (filter URLs outside target scope)
        print(f"\n[*][httpx] Parsing results...")
        root_domain = recon_data.get("domain", "") or recon_data.get("metadata", {}).get("root_domain", "")
        scope_roots = httpx_scope_roots(recon_data)
        
        # Get allowed hosts for filtering (from SUBDOMAIN_LIST filter)
        # In filtered mode: subdomain_filter contains the explicit list of allowed hosts
        # In full discovery mode (subdomain_filter empty): allow any host in root_domain scope
        metadata = recon_data.get("metadata", {})
        filtered_mode = metadata.get("filtered_mode", False)
        allowed_hosts = None
        from recon.helpers.recon_scope import recon_scope
        scope = recon_scope(recon_data)
        # An EXACT group keeps exactly its list, even an empty one; an
        # ENUMERATE group keeps its root only with Include Root. IP mode and a
        # legacy file (no scope_mode) keep the old rule.
        exact = scope.exact and not scope.ip_mode
        if exact:
            allowed_hosts = scope.targets()
            print(f"[*][httpx] Filtering to the group's hosts: {', '.join(allowed_hosts) or 'none'}")
        elif filtered_mode:
            # Use the subdomain_filter which contains the full subdomain names
            allowed_hosts = metadata.get("subdomain_filter", [])
            if allowed_hosts:
                print(f"[*][httpx] Filtering to allowed hosts: {', '.join(allowed_hosts)}")

        results = parse_httpx_output(str(httpx_output), root_domain=scope_roots, allowed_hosts=allowed_hosts,
                                     settings=settings, exact=exact,
                                     include_root=scope.include_root or scope.mode is None,
                                     run_addresses=_run_addresses(recon_data, urls, settings))

        # Log if any URLs were filtered out
        filtered_count = results.get("summary", {}).get("filtered_out_of_scope", 0)
        if filtered_count > 0:
            print(f"[*][httpx] Filtered {filtered_count} URL(s) outside target scope")

        # Log AI surface recon hit counts
        ai_summary = results.get("summary", {})
        if any(ai_summary.get(k) for k in ("ai_header_matches", "ai_favicon_matches", "ai_title_matches", "ai_wappalyzer_matches")):
            print(
                f"[+][httpx] AI surface matches — "
                f"headers={ai_summary.get('ai_header_matches', 0)}, "
                f"favicons={ai_summary.get('ai_favicon_matches', 0)}, "
                f"titles={ai_summary.get('ai_title_matches', 0)}, "
                f"wappalyzer={ai_summary.get('ai_wappalyzer_matches', 0)}"
            )

        # Build final structure
        httpx_results = {
            "scan_metadata": {
                "scan_timestamp": start_time.isoformat(),
                "scan_duration_seconds": round(duration, 2),
                "docker_image": HTTPX_DOCKER_IMAGE,
                "threads": HTTPX_THREADS,
                "timeout": HTTPX_TIMEOUT,
                "rate_limit": HTTPX_RATE_LIMIT,
                "follow_redirects": HTTPX_FOLLOW_REDIRECTS,
                "tech_detection": HTTPX_PROBE_TECH_DETECT,
                "tls_probing": HTTPX_PROBE_TLS_INFO,
                "response_included": HTTPX_INCLUDE_RESPONSE,
                "proxy_used": False,
                "total_urls_probed": len(urls),
                "stopped_at_budget": timed_out,
                "root_domain_filter": root_domain,
                "filtered_mode": filtered_mode,
                "allowed_hosts_filter": allowed_hosts  # Specific hosts allowed (None = all in scope)
            },
            "by_url": results["by_url"],
            "by_host": results["by_host"],
            "technologies_found": results["technologies_found"],
            "servers_found": results.get("servers_found", {}),
            "summary": results["summary"],
            # Read by main._aggregate_external_domains (ExternalDomain nodes).
            "external_domains": results.get("external_domains", []),
        }

        # Print summary
        summary = results["summary"]
        print(f"\n[✓][httpx] Probe completed in {duration:.1f} seconds")
        print(f"[*][httpx] URLs probed: {summary['total_urls_probed']}")
        print(f"[*][httpx] Live URLs: {summary['live_urls']}")
        print(f"[*][httpx] Unique hosts: {summary['total_hosts']}")

        if summary.get('technology_count', 0) > 0:
            print(f"[*][httpx] Technologies detected: {summary['technology_count']}")
            techs = summary.get('unique_technologies', [])[:10]
            if techs:
                print(f"[*][httpx] {', '.join(techs)}" + ("..." if len(summary.get('unique_technologies', [])) > 10 else ""))

        if summary.get('by_status_code'):
            codes = summary['by_status_code']
            code_str = ", ".join([f"{k}:{v}" for k, v in sorted(codes.items())[:5]])
            print(f"[*][httpx] Status codes: {code_str}")

        # Enhance with Wappalyzer (uses existing HTML from httpx)
        httpx_results = enhance_with_wappalyzer(httpx_results, settings)

        # HTTP traffic capture (Phase 0): persist full request/response transactions
        # to the /traffic store BEFORE the bodies are dropped below. No-op unless
        # CAPTURE_PROXY_ENABLED is on; best-effort (never breaks the scan).
        try:
            from helpers.traffic_capture import capture_httpx_transactions
            capture_httpx_transactions(httpx_results, settings)
        except Exception as _capture_err:  # noqa: BLE001
            print(f"[!][traffic-capture] skipped: {_capture_err}")

        # Page-type labels on Jev: here because it reads the bodies dropped just below.
        # Its own guard, because an exception reaching the except at the end of this
        # function would discard the whole probe result.
        if settings.get('AI_IN_PIPELINE') and settings.get('HTTPX_JEV_PAGE_TYPE'):
            try:
                from recon.helpers.ai_planner.page_type import run_for_probe
                run_for_probe(httpx_results, settings, recon_data)
            except Exception as _page_type_err:  # noqa: BLE001
                print(f"[!][PageType-Jev] Skipped ({type(_page_type_err).__name__}).")

        # Remove body from results to keep JSON small (already used for analysis)
        for url_data in httpx_results.get("by_url", {}).values():
            url_data.pop("body", None)

        # Add to recon_data
        recon_data["http_probe"] = httpx_results

        # Run banner grabbing for non-HTTP ports
        if BANNER_GRAB_ENABLED and recon_data.get("port_scan"):
            banner_results = run_banner_grab(recon_data, settings)
            if banner_results:
                recon_data["banner_grab"] = banner_results

        # Save incrementally
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(recon_data, f, indent=2, default=str)
            fix_file_ownership(output_file)
            print(f"\n[✓][httpx] Results saved to {output_file}")

        return recon_data

    except Exception as e:
        print(f"[!][httpx] Error during probe: {e}")
        return _probe_failed(recon_data, f"httpx error ({type(e).__name__})", str(e))
    finally:
        # Cleanup temp files
        try:
            if scan_temp_dir.exists():
                for f in scan_temp_dir.iterdir():
                    f.unlink()
                scan_temp_dir.rmdir()
        except Exception:
            pass


# =============================================================================
# Standalone Entry Point
# =============================================================================

def enrich_recon_file(recon_file: Path) -> dict:
    """
    Enrich an existing recon JSON file with httpx probe results.

    Args:
        recon_file: Path to existing recon JSON file

    Returns:
        Enriched recon data
    """
    # Load settings for standalone usage
    from recon.project_settings import get_settings
    settings = get_settings()

    print(f"\n[*][httpx] Loading recon file: {recon_file}")

    with open(recon_file, 'r') as f:
        recon_data = json.load(f)

    enriched = run_http_probe(recon_data, output_file=recon_file, settings=settings)

    return enriched
