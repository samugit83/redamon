"""Download every Assetnote list (automated, manual, technologies) whose real size is <= 5 MiB.
Index: data/*.json of the assetnote/wordlists clone. Writes raw/files/assetnote/<group>/<name>.

  python3 -I fetch_assetnote.py <assetnote-clone> <out-dir>
"""
import json
import os
import re
import subprocess
import sys
import urllib.request

LIMIT = 5 * 1024 * 1024
SKIP_MANUAL_RAFT = True  # raft-* copies of SecLists: taken from SecLists itself
GROUPS = ("automated", "manual", "technologies")
UA = {"User-Agent": "wordlist-catalog-research"}


def dest_for(out: str, group: str, name: str, url: str) -> str | None:
    """Where a row may be written, or None. The name and the URL come from third-party JSON: a
    name with a path in it would write outside the work dir, and urllib also opens file:// URLs."""
    if group not in GROUPS or not url.startswith("https://"):
        return None
    if not name or name in (".", "..") or os.path.basename(name) != name or "\\" in name or "\0" in name:
        return None
    return os.path.join(out, group, name)


def rows(gitdir: str):
    for group in GROUPS:
        data = json.loads(subprocess.run(["git", "-C", gitdir, "show", f"HEAD:data/{group}.json"],
                                         capture_output=True, check=True).stdout)["data"]
        for r in data:
            m = re.search(r"href='([^']+)'", r.get("Download", ""))
            if m:
                yield group, str(r.get("Filename", "")), m.group(1).replace("/./", "/")


def main(gitdir: str, out: str) -> None:
    log = []
    for group, name, url in rows(gitdir):
        if SKIP_MANUAL_RAFT and group == "manual" and name.startswith("raft-"):
            log.append(f"skip-raft {group}/{name}")
            continue
        dest = dest_for(out, group, name, url)
        if dest is None:
            log.append(f"refused {group}/{name!r} {url!r}")
            continue
        try:
            size = int(urllib.request.urlopen(urllib.request.Request(url, method="HEAD", headers=UA),
                                              timeout=30).headers.get("Content-Length", "0"))
        except Exception as e:  # noqa: BLE001 - one unreachable list is logged, the rest go on
            log.append(f"head-fail {group}/{name} {e}")
            continue
        if size == 0 or size > LIMIT:
            log.append(f"too-big-or-empty {group}/{name} {size}")
            continue
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as resp:
            body = resp.read(LIMIT + 1)
        if len(body) > LIMIT:  # the HEAD size understated it: never keep a cut-off list
            log.append(f"too-big {group}/{name} >{LIMIT}")
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as fh:
            fh.write(body)
        log.append(f"ok {group}/{name} {size} {url}")
    with open(os.path.join(out, "_fetch.log"), "w") as fh:
        fh.write("\n".join(log) + "\n")
    print("\n".join(log))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
