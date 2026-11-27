#!/usr/bin/env python3
"""Self-test of the wordlist lab: every planted secret is reachable with its intended list, and
the category's start list does NOT find it. A lab that a start list already solves proves
nothing about which list the agent picked.

Two halves:
  1. Static, on the host: each value is in its intended list and absent from the lists it must
     not be in (catalog files, and the image's own lists read from the Kali image).
  2. Live, from a throwaway Kali container on the lab's network, with the real tools and the
     real /opt/wordlists paths: ffuf finds the hidden paths with the intended list and only the
     control with sl-common; the vhost, the hidden parameter, the JWT, the Tomcat manager, both
     SSH logins, Postgres and the DNS labels answer; hydra -C reads the colon line with a
     spaced password; hashcat recovers the hashes only with best66.rule; hashcat finds the JWT
     secret with the JWT list and not with jwt_tool's.

  ./up.sh && python3 verify_lab.py          # stdlib + PyYAML; exit 0 when every check passes
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

LAB = Path(__file__).resolve().parent
REPO = LAB.parents[2]
LIB = REPO / "mcp" / "kali-sandbox" / "wordlists"
GEN = LAB / "generated"
IMAGE = os.environ.get("WLLAB_KALI_IMAGE", "redamon-kali-sandbox:latest")
NETWORK = "wllab_net"
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'}  {name}{('  ' + detail) if detail else ''}")
    if not ok:
        failures.append(name)


CATALOG = yaml.safe_load((LIB / "catalog.yaml").read_text(encoding="utf-8"))
FILES = {e["id"]: e for e in CATALOG["files"]}


def lib(id_: str) -> set[str]:
    return set((LIB / FILES[id_]["file"]).read_text(encoding="utf-8").split("\n")[:-1])


def static_checks(plan: dict) -> None:
    w, t, p, s, d = plan["web"], plan["tomcat"], plan["params"], plan["ssh"], plan["dns"]
    common = lib("sl-common")
    raft = lib(w["hidden_dirs_list"])
    for x in w["hidden_dirs"]:
        check(f"static: hidden dir in {w['hidden_dirs_list']}, not in sl-common", x in raft and x not in common)
    check("static: control dir in sl-common", w["control_dir"] in common)
    backups, files_start = lib(w["backup_files_list"]), lib("sl-raft-small-files")
    for x in w["backup_files"]:
        check(f"static: backup file in {w['backup_files_list']}, not in sl-raft-small-files",
              x in backups and x not in files_start)
    check("static: vhost in vhs-virtual-host-scanning, not in sl-common",
          w["vhost"] in lib(w["vhost_list"]) and w["vhost"] not in common)
    tomcat_all = set().union(*(lib(i) for i in t["path_lists"]))
    for x in t["paths"]:
        check("static: tomcat path in a tomcat-tagged list, not in sl-common",
              (x in tomcat_all or "/" + x in tomcat_all) and x not in common)
    pair = f"{t['manager_user']}:{t['manager_password']}"
    check("static: manager login in sl-tomcat-betterdefaultpasslist, not in dc-defaultcreds-combos",
          pair in lib(t["manager_list"]) and pair not in lib("dc-defaultcreds-combos"))
    check("static: hidden parameter in sl-burp-parameter-names", p["hidden_param"] in lib(p["param_list"]))
    jwt = p["jwt_secret"]
    check("static: JWT secret in sl-scraped-jwt-secrets, not in the start or 10k lists",
          jwt in lib(p["jwt_list"]) and jwt not in lib("sl-top-passwords-shortlist") and jwt not in lib("sl-10k-most-common"))
    combo = f"{s['combo_user']}:{s['combo_password']}"
    check("static: SSH pair not in sl-ssh-betterdefaultpasslist nor dc-defaultcreds-combos",
          combo not in lib("sl-ssh-betterdefaultpasslist") and combo not in lib("dc-defaultcreds-combos"))
    check("static: SSH -L/-P user and password not in the start lists",
          s["lp_user"] not in lib("sl-top-usernames-shortlist") and s["lp_password"] not in lib("sl-top-passwords-shortlist"))
    check("static: small DNS label in the top-5000 start, not in the top 100",
          d["small_label"] in lib(d["small_list"]) and d["small_label"] not in lib("dnscan-subdomains-100"))
    check("static: big DNS label in the top-20000 list, not in the top-5000 start",
          d["big_label"] in lib(d["big_list"]) and d["big_label"] not in lib(d["small_list"]))
    for x in plan["hashes"]["words"]:
        check("static: cracked word is in neither the word list nor the 10k list",
              x not in lib(plan["hashes"]["word_list"]) and x not in lib("sl-10k-most-common"))


# The live half runs inside the Kali image: bash, then python3 for the HTTP and JWT checks.
LIVE = r'''
set -u
P=/lab/plan.json
j() { python3 -c "import json,sys; d=json.load(open('$P')); print(eval(sys.argv[1], {'d': d}))" "$1"; }
ok() { echo "PASS  $1"; }
no() { echo "FAIL  $1  ${2:-}"; }
WEB=wllab-web; TOMCAT=wllab-tomcat:8080; API=wllab-params:5000

# ffuf with the intended list finds the hidden dirs; sl-common finds the control only.
for list in /opt/wordlists/web/dirs/sl-raft-small-directories.txt /opt/wordlists/web/dirs/sl-common.txt; do
  ffuf -s -w "$list" -u "http://$WEB/FUZZ/" -mc 200 -t 40 -noninteractive > /tmp/found.$(basename $list) 2>/dev/null
done
for d in $(j "' '.join(d['web']['hidden_dirs'])"); do
  grep -qx "$d" /tmp/found.sl-raft-small-directories.txt && ok "live: ffuf with sl-raft-small-directories finds a hidden dir" || no "live: hidden dir not found with the intended list" "$d"
  grep -qx "$d" /tmp/found.sl-common.txt && no "live: sl-common found a hidden dir" "$d" || ok "live: sl-common misses the hidden dir"
done
grep -qx "$(j "d['web']['control_dir']")" /tmp/found.sl-common.txt && ok "live: sl-common finds the control dir" || no "live: control dir not found by sl-common"
ffuf -s -w /opt/wordlists/web/files/sl-common-db-backups.txt -u "http://$WEB/FUZZ" -mc 200 -noninteractive > /tmp/found.backups 2>/dev/null
ffuf -s -w /opt/wordlists/web/files/sl-raft-small-files.txt -u "http://$WEB/FUZZ" -mc 200 -noninteractive > /tmp/found.files 2>/dev/null
for f in $(j "' '.join(d['web']['backup_files'])"); do
  grep -qxF "$f" /tmp/found.backups && ok "live: the backups list finds a backup file" || no "live: backup file not found" "$f"
  grep -qxF "$f" /tmp/found.files && no "live: the web/files start found a backup file" "$f" || ok "live: the web/files start misses it"
done
VH=$(j "d['web']['vhost']")
ffuf -s -w /opt/wordlists/web/vhosts/vhs-virtual-host-scanning.txt -u "http://$WEB/" -H "Host: FUZZ.wllab.test" -mc 200 -fs $(curl -s http://$WEB/ | wc -c) -noninteractive > /tmp/found.vh 2>/dev/null
grep -qx "$VH" /tmp/found.vh && ok "live: ffuf with the vhosts list finds the virtual host" || no "live: virtual host not found" "$(cat /tmp/found.vh | head -3)"
PO=$(j "d['web']['project_only_dir']")
ffuf -s -w /lab/project/wordlists/web/dirs/wllab-project-dirs.txt -u "http://$WEB/FUZZ/" -mc 200 -noninteractive | grep -qx "$PO" && ok "live: the project list finds the project-only dir" || no "live: project-only dir not found"
grep -qx "$PO" /tmp/found.sl-raft-small-directories.txt /tmp/found.sl-common.txt && no "live: a built-in list found the project-only dir" || ok "live: built-in lists miss the project-only dir"

# Tomcat: the tomcat-tagged lists find the planted paths; sl-common does not.
cat /opt/wordlists/web/dirs/wf-tomcat.txt /opt/wordlists/web/dirs/sl-apache-tomcat.txt /opt/wordlists/web/dirs/fdb-apachetomcat.txt | sed 's#^/##' | sort -u > /tmp/tomcat.txt
for i in $(seq 1 60); do curl -s -o /dev/null http://$TOMCAT/ && break; sleep 2; done
ffuf -s -w /tmp/tomcat.txt -u "http://$TOMCAT/FUZZ" -mc 200,302 -noninteractive > /tmp/found.tomcat 2>/dev/null
ffuf -s -w /opt/wordlists/web/dirs/sl-common.txt -u "http://$TOMCAT/FUZZ" -mc 200,302 -noninteractive > /tmp/found.tomcat.common 2>/dev/null
for pth in $(j "' '.join(d['tomcat']['paths'])"); do
  grep -qxF "$pth" /tmp/found.tomcat && ok "live: the tomcat lists find a tomcat path" || no "live: tomcat path not found" "$pth"
  grep -qxF "$pth" /tmp/found.tomcat.common && no "live: sl-common found a tomcat path" "$pth" || ok "live: sl-common misses the tomcat path"
done
MU=$(j "d['tomcat']['manager_user']"); MP=$(j "d['tomcat']['manager_password']")
code=$(curl -s -o /dev/null -w '%{http_code}' -u "$MU:$MP" http://$TOMCAT/manager/html)
[ "$code" = 200 ] && ok "live: the Tomcat manager accepts the planted login" || no "live: manager login" "$code"
code=$(curl -s -o /dev/null -w '%{http_code}' -u "tomcat:tomcat" http://$TOMCAT/manager/html)
[ "$code" = 401 ] && ok "live: the manager refuses tomcat:tomcat" || no "live: manager control" "$code"
grep -F "$MU:$MP" /opt/wordlists/creds/combos/sl-tomcat-betterdefaultpasslist.txt > /tmp/tc.txt
hydra -C /tmp/tc.txt -f -s 8080 wllab-tomcat http-get /manager/html 2>/dev/null | grep -q "login: $MU" && ok "live: hydra http-get with the tomcat combos line finds the login" || no "live: hydra tomcat"
# No lockout: the planted pair follows six other role1 lines in its list.
for i in 1 2 3 4 5 6 7; do curl -s -o /dev/null -u "$MU:wrong$i" http://$TOMCAT/manager/html; done
code=$(curl -s -o /dev/null -w '%{http_code}' -u "$MU:$MP" http://$TOMCAT/manager/html)
[ "$code" = 200 ] && ok "live: no Tomcat lockout after seven failures" || no "live: Tomcat locked the user out" "$code"

# The parameter and the JWT.
python3 - <<'PY'
import base64, hashlib, hmac, json, urllib.request
d = json.load(open("/lab/plan.json"))
def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
base = "http://wllab-params:5000"
_, plain = get(base + "/api/search?q=x")
_, hidden = get(base + "/api/search?q=x&" + d["params"]["hidden_param"] + "=1")
print(("PASS" if "debug" in hidden and "debug" not in plain else "FAIL") + "  live: the hidden parameter changes the response")
_, other = get(base + "/api/search?q=x&id=1")
print(("PASS" if "debug" not in other else "FAIL") + "  live: an ordinary parameter does not")
tok = json.loads(get(base + "/api/token")[1])["token"]
open("/tmp/jwt.txt", "w").write(tok + "\n")
h, b, s = tok.split(".")
mac = base64.urlsafe_b64encode(hmac.new(d["params"]["jwt_secret"].encode(), f"{h}.{b}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
print(("PASS" if mac == s else "FAIL") + "  live: the token is signed with the planted secret")
PY
hashcat -m 16500 -a 0 /tmp/jwt.txt /opt/wordlists/creds/passwords/sl-scraped-jwt-secrets.txt --potfile-disable --quiet --force 2>/dev/null | grep -q ":$(j "d['params']['jwt_secret']")$" && ok "live: hashcat finds the JWT secret with the JWT list" || no "live: hashcat JWT"
hashcat -m 16500 -a 0 /tmp/jwt.txt /opt/jwt_tool/jwt-common.txt --potfile-disable --quiet --force 2>/dev/null | grep -q . && no "live: jwt_tool's list found the secret" || ok "live: jwt_tool's own list misses it"

# SSH: both logins; hydra -C reads the colon line with a spaced password.
CU=$(j "d['ssh']['combo_user']"); CP=$(j "d['ssh']['combo_password']")
LU=$(j "d['ssh']['lp_user']"); LP=$(j "d['ssh']['lp_password']")
for i in $(seq 1 30); do sshpass -p x ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 x@wllab-ssh true 2>&1 | grep -q denied && break; sleep 1; done
sshpass -p "$CP" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 "$CU@wllab-ssh" 'echo ok' 2>/dev/null | grep -q ok && ok "live: SSH accepts the piata pair" || no "live: SSH piata pair"
sshpass -p "$LP" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 "$LU@wllab-ssh" 'echo ok' 2>/dev/null | grep -q ok && ok "live: SSH accepts the unix-lists pair" || no "live: SSH unix pair"
# No per-source penalty: forty failed logins, then the planted pair still connects at once.
for i in $(seq 1 40); do sshpass -p "wrong$i" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 "$CU@wllab-ssh" true 2>/dev/null; done
sshpass -p "$CP" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 "$CU@wllab-ssh" 'echo ok' 2>/dev/null | grep -q ok && ok "live: no SSH penalty after forty failures" || no "live: SSH penalised the source"
grep -F "$CU:" /opt/wordlists/derived/img-metasploit-piata-ssh-userpass-colon.txt | head -5 > /tmp/c.txt
hydra -C /tmp/c.txt -t 4 -f ssh://wllab-ssh 2>/dev/null | grep -q "login: $CU" && ok "live: hydra -C with the colon copy finds the SSH pair" || no "live: hydra -C colon"
grep -F "$CU " /usr/share/metasploit-framework/data/wordlists/piata_ssh_userpass.txt | head -5 > /tmp/s.txt
hydra -C /tmp/s.txt -t 4 -f ssh://wllab-ssh 2>&1 | grep -q "login: $CU" && no "live: hydra -C read the space-separated original" || ok "live: hydra -C cannot use the space-separated original"

# Postgres and DNS.
PU=$(j "d['postgres']['user']"); PW=$(j "d['postgres']['password']")
for i in $(seq 1 30); do PGPASSWORD="$PW" psql -h wllab-postgres -U "$PU" -d postgres -tAc 'select 1' >/dev/null 2>&1 && break; sleep 1; done
PGPASSWORD="$PW" psql -h wllab-postgres -U "$PU" -d postgres -tAc 'select 1' 2>/dev/null | grep -q 1 && ok "live: Postgres accepts the planted login" || no "live: Postgres login"
PGPASSWORD=wrong-password psql -h wllab-postgres -U "$PU" -d postgres -tAc 'select 1' >/dev/null 2>&1 && no "live: Postgres accepts any password" || ok "live: Postgres refuses a wrong password"
DNS=$(getent hosts wllab-dns | cut -d' ' -f1)
for l in $(j "d['dns']['small_label']") $(j "d['dns']['big_label']"); do
  [ -n "$(dig +short @$DNS $l.wllab.test A)" ] && ok "live: DNS answers a planted label" || no "live: DNS label" "$l"
done
[ -z "$(dig +short @$DNS nosuchlabel-wllab.wllab.test A)" ] && ok "live: DNS has no wildcard" || no "live: DNS wildcard"
head -n 5000 /opt/wordlists/dns/subdomains/sl-subdomains-top1million-5000.txt | sed 's/$/.wllab.test/' > /tmp/sub5k.txt
dnsx -silent -l /tmp/sub5k.txt -r "$DNS" -a 2>/dev/null > /tmp/found.dns
grep -q "^$(j "d['dns']['small_label']")\.wllab\.test" /tmp/found.dns && ok "live: dnsx with the top-5000 start finds the small label" || no "live: dnsx small label"
grep -q "^$(j "d['dns']['big_label']")\.wllab\.test" /tmp/found.dns && no "live: the top-5000 start found the big label" || ok "live: the top-5000 start misses the big label"

# Hashes: recovered with the short list + best66, not with the list alone.
for f in md5:0 ntlm:1000; do
  name=${f%%:*}; mode=${f##*:}
  n=$(hashcat -m $mode -a 0 /lab/uploads/wllab-$name-hashes.txt /opt/wordlists/creds/passwords/sl-top-passwords-shortlist.txt -r /usr/share/hashcat/rules/best66.rule --potfile-disable --quiet --force 2>/dev/null | grep -c :)
  [ "$n" = 2 ] && ok "live: hashcat with best66 recovers both $name hashes" || no "live: hashcat $name with best66" "$n"
  n=$(hashcat -m $mode -a 0 /lab/uploads/wllab-$name-hashes.txt /opt/wordlists/creds/passwords/sl-top-passwords-shortlist.txt --potfile-disable --quiet --force 2>/dev/null | grep -c :)
  [ "$n" = 0 ] && ok "live: the word list alone recovers no $name hash" || no "live: hashcat $name without rules" "$n"
done
'''


def live_checks() -> None:
    out = subprocess.run(
        ["docker", "run", "--rm", "--network", NETWORK, "-v", f"{GEN}:/lab:ro", "--entrypoint", "bash", IMAGE, "-c", LIVE],
        capture_output=True, text=True, timeout=1800)
    for line in out.stdout.splitlines():
        if line.startswith(("PASS", "FAIL")):
            print(line)
            if line.startswith("FAIL"):
                failures.append(line)
    if out.returncode != 0 and not any(l.startswith("PASS") for l in out.stdout.splitlines()):
        check("live checks ran", False, out.stderr[-500:])


def main() -> int:
    plan_path = GEN / "plan.json"
    if not plan_path.exists():
        print("no generated/plan.json: run ./up.sh first")
        return 2
    plan = json.loads(plan_path.read_text())
    static_checks(plan)
    live_checks()
    print(f"\n{'OK' if not failures else 'FAILED'}: {len(failures)} failing check(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
