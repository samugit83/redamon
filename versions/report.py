#!/usr/bin/env python3
"""Print what this checkout pins: every image, tool, download and lock, by group.

    ./versions/report.py                  the table
    ./versions/report.py --group kali     one group (images, gvm, recon-tools, agent, recon, scanners, kali)
    ./versions/report.py --json           pins.json's pins, for a script
    ./versions/report.py --kali-drift     the Kali packages that differ from kali-packages.lock in the built image
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PINS = ROOT / "versions" / "pins.json"
GROUP_ORDER = ["images", "gvm", "recon-tools", "agent", "recon", "scanners", "kali"]
GROUP_TITLE = {
    "images": "Base and service images",
    "gvm": "GVM / OpenVAS (pulled by tag: Greenbone's registry keeps no old digest)",
    "recon-tools": "Recon tool images (run docker-in-docker)",
    "agent": "Agent image",
    "recon": "Recon image",
    "scanners": "Scanner images",
    "kali": "Kali sandbox",
}


def short(pin: dict) -> str:
    values = pin["values"]
    if pin["kind"] in ("image", "base-image"):
        tag = pin["track"].split()[1].rsplit("/", 1)[-1]
        return f"{tag} @{values['digest'][7:19]}"
    if pin["kind"] == "floating-image":
        return f"{pin['track'].split()[1].rsplit('/', 1)[-1]} (not pinned)"
    if "version" in values:
        out = values["version"]
        if "commit" in values:
            out += f" ({values['commit'][:12]})"
        return out
    if "commit" in values:
        return values["commit"][:12]
    if "digest" in values:
        return values["digest"][:19]
    if "sha256" in values:
        return "sha256:" + values["sha256"][:12]
    return ", ".join(f"{k}={v}" for k, v in values.items())


def kali_drift(tag: str) -> int:
    ref = f"redamon-kali-sandbox:{tag}"
    proc = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "cat", ref,
                           "/etc/redamon/kali-apt-drift.txt"], capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"{ref} has no drift file (not built, or built before the pins)", file=sys.stderr)
        return 1
    lines = [l for l in proc.stdout.splitlines() if l.strip() and not l.startswith("#")]
    if not lines:
        print(f"{ref} installs exactly mcp/kali-sandbox/kali-packages.lock")
        return 0
    print(f"{ref}: {len(lines)} packages differ from mcp/kali-sandbox/kali-packages.lock "
          f"('+' installed now, '-' in the lock):")
    print("\n".join(lines))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--group", choices=GROUP_ORDER)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--kali-drift", action="store_true")
    ap.add_argument("--tag", default="latest")
    a = ap.parse_args()
    if a.kali_drift:
        return kali_drift(a.tag)
    doc = json.loads(PINS.read_text())
    pins = doc["pins"]
    if a.json:
        print(json.dumps({k: {"kind": v["kind"], "group": v["group"], "values": v["values"]} for k, v in pins.items()
                          if not a.group or v["group"] == a.group}, indent=2))
        return 0
    version = (ROOT / "VERSION").read_text().strip() if (ROOT / "VERSION").exists() else "?"
    snap = pins.get("apt:debian-snapshot", {}).get("values", {}).get("version", "?")
    print(f"RedAmon {version}: {len(pins)} pins, {len(doc['locks'])} Python locks, Debian snapshot {snap}")
    print("Source of truth: versions/pins.json. Check: ./redamon.sh verify. How to move a pin: "
          "docs/readmes/README.VERSIONS.md\n")
    for group in GROUP_ORDER:
        if a.group and group != a.group:
            continue
        rows = [(k, v) for k, v in pins.items() if v["group"] == group]
        if not rows:
            continue
        print(GROUP_TITLE[group])
        for k, v in rows:
            print(f"  {k:38} {short(v):40} {v['what'][:64]}")
        print()
    if not a.group:
        print("Python locks")
        for name, spec in doc["locks"].items():
            path = ROOT / spec["out"]
            count = path.read_text().count("==") if path.exists() else 0
            tag = " (frozen)" if spec.get("frozen") else ""
            print(f"  {name:22} {count:4} packages  Python {spec['python']:8} {spec['out']}{tag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
