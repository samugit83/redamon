#!/usr/bin/env bash
# =============================================================================
# The Kali image starts as a per-user sandbox (group 1: I9), never refreshes
# itself, and records how far Kali's unpinnable archive drifted from the tested
# package set (versions/pins.json, docs/readmes/README.VERSIONS.md).
# Run:  bash tests/kali_entrypoint_per_user_test.sh
#
# A sandbox never asks the webapp for a tunnel config, whatever its environment:
# the agent pushes each person's own config to the tunnel manager on 8015, and the
# webapp route an older image called (/api/global/tunnel-config/sync) is gone with
# the shared sandbox (S20). The orchestrator still starts every sandbox with
# REDAMON_SANDBOX_MODE=per_user (CONTAINER_ENV_FIXED in
# recon_orchestrator/sandbox_contract.py), which the servers inside read. The
# entrypoint's deferred_init is cut out and run with curl, msfconsole, nuclei and
# sleep stubbed, so what it sends is observed.
#
# The Dockerfile: no Metasploit refresh layer or stamp (the modules are the
# pinned image's); the drift RUN comes after the last apt install, compares
# dpkg's list with kali-packages.lock, and fails only under STRICT_PINS=true; the
# redamon.kali_sandbox label is the last instruction before ENTRYPOINT; no secret
# reaches the build as an argument. The drift RUN is cut out and run with dpkg
# stubbed.
#
# Exits 77 (the gate's "cannot run") when python3, PyYAML or a file it reads is
# missing.
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENTRYPOINT="$REPO_ROOT/mcp/kali-sandbox/entrypoint.sh"
DOCKERFILE="$REPO_ROOT/mcp/kali-sandbox/Dockerfile"
CONTRACT="$REPO_ROOT/recon_orchestrator/sandbox_contract.py"

for f in "$ENTRYPOINT" "$DOCKERFILE" "$CONTRACT"; do
    [[ -f "$f" ]] || { echo "CANNOT RUN: $f is missing"; exit 77; }
done
command -v python3 >/dev/null 2>&1 || { echo "CANNOT RUN: python3 is not installed"; exit 77; }
python3 -c 'import yaml' 2>/dev/null || { echo "CANNOT RUN: PyYAML is not installed for python3"; exit 77; }

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s (got: %s want: %s)\n' "$1" "$2" "$3"; }
eq()  { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }
finish() {
    echo
    echo "kali_entrypoint_per_user: $PASS passed, $FAIL failed"
    [[ "$FAIL" -eq 0 ]]
    exit
}

SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT
STUBS="$SANDBOX/bin"
CALLS="$SANDBOX/calls"
mkdir -p "$STUBS"

# One stub for every external command the cut-out code may run: it records its
# argv (one line, each argument in brackets) and, for curl, its stdin. Builtins
# only, so it also works with nothing else on PATH.
cat > "$STUBS/stub" <<'SH'
#!/bin/sh
name="${0##*/}"
{ printf '%s' "$name"; for a in "$@"; do printf ' [%s]' "$a"; done; printf '\n'; } >> "$CALLS"
case "$name" in
    curl) while IFS= read -r line; do printf '%s\n' "$line"; done >> "$CALLS.stdin"
          exit "${STUB_CURL_RC:-0}" ;;
    apt-get) exit "${STUB_APT_RC:-0}" ;;
esac
exit 0
SH
chmod +x "$STUBS/stub"
for tool in curl msfconsole nuclei sleep apt-get rm; do
    ln -s stub "$STUBS/$tool"
done
calls() { grep -c "^$1" "$CALLS"; }

# A fake token: never a real credential.
TOKEN="s08-fake-tunnel-token-0123456789"

echo "== the entrypoint parses, and the contract names the per-user mode =="
if bash -n "$ENTRYPOINT" 2>/dev/null; then ok "entrypoint.sh parses (bash -n)"; else bad "entrypoint.sh parses (bash -n)" "a syntax error" "none"; fi

PER_USER="$(python3 -I - "$CONTRACT" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("sandbox_contract", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
print(mod.CONTAINER_ENV_FIXED["REDAMON_SANDBOX_MODE"])
PY
)"
eq "the orchestrator starts sandboxes with REDAMON_SANDBOX_MODE=per_user" "$PER_USER" "per_user"

LIVE="$(grep -v '^[[:space:]]*#' "$ENTRYPOINT")"
eq "msfdb init still runs before the servers" "$(grep -cxF 'msfdb init 2>/dev/null || true' <<<"$LIVE")" "1"
eq "deferred_init still runs in the background" "$(grep -cxF 'deferred_init &' <<<"$LIVE")" "1"

eq "the entrypoint names no webapp tunnel route" "$(grep -c 'tunnel-config' <<<"$LIVE")" "0"
eq "the entrypoint reads no webapp address" "$(grep -c 'WEBAPP_API_URL\|WEBAPP_URL\|webapp:3000' <<<"$LIVE")" "0"
eq "the entrypoint handles no tunnel token" "$(grep -c 'TUNNEL_AUTH_TOKEN' <<<"$LIVE")" "0"

BLOCK="$(awk '/^deferred_init\(\) \{$/{on=1} on{print} on && /^\}$/{exit}' "$ENTRYPOINT")"
case "$BLOCK" in
    *'NUCLEI_AUTO_UPDATE'*'Initialization complete'*) ok "cut deferred_init out of the entrypoint" ;;
    *) bad "cut deferred_init out of the entrypoint" "${BLOCK:0:60}" "the function with the updates"
       finish ;;
esac

# run_init VAR=value...: runs deferred_init under `set -e`, as the entrypoint's
# background job does, with both auto-updates off unless the arguments say
# otherwise; prints its output, records the stubs' calls in $CALLS.
run_init() {
    : > "$CALLS"; : > "$CALLS.stdin"
    env -i PATH="$STUBS:/usr/bin:/bin" HOME="$SANDBOX" CALLS="$CALLS" STUB_CURL_RC="${STUB_CURL_RC:-0}" \
        MSF_AUTO_UPDATE=false NUCLEI_AUTO_UPDATE=false "$@" \
        bash -c 'set -e; eval "$1"; deferred_init' _ "$BLOCK" </dev/null 2>&1
}

echo "== a sandbox never asks the webapp for tunnels, whatever its environment =="
for mode in per_user unset shared empty; do
    for token in with without; do
        for url in default named; do
            args=(); case "$mode" in
                per_user) args+=(REDAMON_SANDBOX_MODE="$PER_USER") ;;
                shared) args+=(REDAMON_SANDBOX_MODE=shared) ;;
                empty) args+=(REDAMON_SANDBOX_MODE=) ;;
            esac
            [[ $token == with ]] && args+=(TUNNEL_AUTH_TOKEN="$TOKEN")
            [[ $url == named ]] && args+=(WEBAPP_API_URL=http://webapp.test:3999)
            what="$mode, $token token, $url webapp URL"
            out="$(run_init "${args[@]}")"; rc=$?
            eq "$what: deferred_init succeeds" "$rc" "0"
            eq "$what: no call to the webapp" "$(calls curl)" "0"
            eq "$what: nothing on curl's stdin" "$(wc -c < "$CALLS.stdin")" "0"
            eq "$what: the deferred init completes" "$(grep -c 'Initialization complete' <<<"$out")" "1"
            eq "$what: the token is printed nowhere" "$(grep -cF "$TOKEN" <<<"$out"; grep -cF "$TOKEN" "$CALLS")" "$(printf '0\n0')"
            eq "$what: no sync is requested" "$(grep -ci 'tunnel config sync' <<<"$out")" "0"
        done
    done
done
eq "auto-updates off run neither msfconsole nor nuclei" "$(run_init >/dev/null; grep -cE '^(msfconsole|nuclei)' "$CALLS")" "0"

out="$(run_init REDAMON_SANDBOX_MODE="$PER_USER" TUNNEL_AUTH_TOKEN="$TOKEN" MSF_AUTO_UPDATE=true NUCLEI_AUTO_UPDATE=true)"
eq "auto-updates on: msfconsole still updates the modules" "$(calls msfconsole)" "1"
eq "auto-updates on: nuclei still updates the templates" "$(calls 'nuclei \[-update-templates\]')" "1"
eq "auto-updates on: still no call to the webapp" "$(calls curl)" "0"

out="$(STUB_CURL_RC=7 run_init TUNNEL_AUTH_TOKEN="$TOKEN")"
eq "a webapp that would not answer is never tried" "$(calls curl)" "0"
eq "and never waited for" "$(calls sleep)" "0"

echo "== the Dockerfile: no self-refresh, and the Kali apt drift record =="
# Prints one tab-separated "ok name" or "FAIL name got want" line per check (a
# value may hold "|", never a tab), and writes the drift RUN's shell command to
# its second argument for the run below.
DF_CHECKS="$(python3 -I - "$DOCKERFILE" "$SANDBOX/drift.sh" "$REPO_ROOT" <<'PY'
import glob, os, re, sys
import yaml

dockerfile, drift_out, repo = sys.argv[1:4]
results = []
def check(name, got, want):
    results.append(("ok", name) if got == want else ("FAIL", name, repr(got), repr(want)))

# Instructions as Docker reads them: comments dropped, continuations joined.
instrs, buf = [], ""
for raw in open(dockerfile, encoding="utf-8").read().splitlines():
    s = raw.strip()
    if s.startswith("#") or (not buf and not s):
        continue
    if raw.rstrip().endswith("\\"):
        buf += raw.rstrip()[:-1] + " "
        continue
    buf += raw
    word, _, rest = buf.strip().partition(" ")
    instrs.append((word.upper(), " ".join(rest.split())))
    buf = ""

def where(pred):
    return [i for i, ins in enumerate(instrs) if pred(*ins)]

last_from = max(where(lambda k, r: k == "FROM"))
entry = where(lambda k, r: k == "ENTRYPOINT")
msfdb = where(lambda k, r: k == "RUN" and "msfdb init" in r)
labels = where(lambda k, r: k == "LABEL" and "redamon.kali_sandbox" in r)
strict = where(lambda k, r: k == "ARG" and r.split("=")[0] == "STRICT_PINS")
lock_copy = where(lambda k, r: k == "COPY" and r.endswith("/etc/redamon/kali-packages.lock"))
drift = where(lambda k, r: k == "RUN" and "kali-apt-drift.txt" in r)
apt_installs = where(lambda k, r: k == "RUN" and "apt-get install" in r)

check("ENTRYPOINT is the image's last instruction", entry, [len(instrs) - 1])
check("no instruction names the old refresh stamp", where(lambda k, r: "MSF_REFRESH_STAMP" in r), [])
check("no instruction sets the old refresh label", where(lambda k, r: "msf_refresh" in r), [])
check("no RUN upgrades a package on its own", where(lambda k, r: k == "RUN" and "--only-upgrade" in r), [])
check("msfdb init runs once", len(msfdb), 1)
check("ARG STRICT_PINS is declared once, false by default", [instrs[i][1] for i in strict], ["STRICT_PINS=false"])
check("one COPY puts the lock in the image", len(lock_copy), 1)
check("one RUN writes the drift record", len(drift), 1)
if entry and len(msfdb) == 1 and len(strict) == 1 and len(lock_copy) == 1 and len(drift) == 1:
    e, m, a, c, d = entry[0], msfdb[0], strict[0], lock_copy[0], drift[0]
    check("the drift record is made in the final stage", c > last_from, True)
    check("order: COPY lock, ARG STRICT_PINS, drift RUN", c < a < d, True)
    check("the drift RUN comes after every apt install", d > max(apt_installs), True)
    check("msfdb init runs in the final stage", m > last_from, True)
    check("the label is the last instruction before ENTRYPOINT",
          instrs[e - 1], ("LABEL", 'redamon.kali_sandbox="per-user"'))
    check("the label is set once", labels, [e - 1])
    run = instrs[d][1]
    check("the drift RUN installs nothing", re.findall(r"apt-get|dpkg -i|pip install|curl|wget", run), [])
    with open(drift_out, "w", encoding="utf-8") as fh:
        fh.write(run[len("RUN "):] if run.startswith("RUN ") else run)

SECRET = re.compile(r"TOKEN|SECRET|PASS(WORD|WD)?|PWD|KEY|AUTH|CRED|PRIVATE|COOKIE|SESSION", re.I)
def secret_refs(text):
    return [n for n in re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", text or "") if SECRET.search(n)]

df_args = [instrs[i][1] for i in where(lambda k, r: k == "ARG")]
check("no build argument of the Dockerfile is a secret",
      [a for a in df_args if SECRET.search(a.split("=")[0]) or secret_refs(a)], [])

# Every compose file that builds this Dockerfile: no secret as a build argument.
class Loader(yaml.SafeLoader):
    pass
Loader.add_multi_constructor("!", lambda loader, suffix, node: (
    loader.construct_mapping(node) if isinstance(node, yaml.MappingNode)
    else loader.construct_sequence(node) if isinstance(node, yaml.SequenceNode)
    else loader.construct_scalar(node)))
composes = set(glob.glob(os.path.join(repo, "docker-compose*.yml")))
composes |= set(glob.glob(os.path.join(repo, "mcp", "docker-compose*.yml")))
composes |= set(glob.glob(os.path.join(repo, "tooling", "**", "docker-compose*.yml"), recursive=True))
builders, leaks, stamps = [], [], []
for path in sorted(composes):
    with open(path, encoding="utf-8") as fh:
        doc = yaml.load(fh, Loader=Loader) or {}
    for name, svc in (doc.get("services") or {}).items():
        build = (svc or {}).get("build")
        if not isinstance(build, dict) or not str(build.get("dockerfile", "")).endswith("kali-sandbox/Dockerfile"):
            continue
        builders.append(os.path.relpath(path, repo))
        args = build.get("args") or {}
        pairs = list(args.items() if isinstance(args, dict)
                     else (str(a).partition("=")[::2] for a in args))
        leaks += [f"{os.path.relpath(path, repo)}:{k}" for k, v in pairs
                  if SECRET.search(str(k)) or secret_refs(str(v))]
        stamps += [f"{os.path.relpath(path, repo)}:{k}" for k, v in pairs if "MSF_REFRESH" in str(k)]
check("the root compose file builds the Kali image", "docker-compose.yml" in builders, True)
check("no compose file passes a secret as a Kali build argument", leaks, [])
check("no compose file passes a refresh stamp", stamps, [])

for res in results:
    print("\t".join(res))
PY
)"
if [[ -z "$DF_CHECKS" ]]; then
    bad "read the Dockerfile" "no result" "one line per check"
fi
while IFS=$'\t' read -r verdict name got want; do
    [[ -n "$verdict" ]] || continue
    if [[ "$verdict" == ok ]]; then ok "$name"; else bad "$name" "$got" "$want"; fi
done <<<"$DF_CHECKS"

if [[ ! -s "$SANDBOX/drift.sh" ]]; then
    bad "cut the drift RUN out of the Dockerfile" "nothing" "the RUN's command"
    finish
fi
# /etc/redamon becomes a directory of the sandbox; dpkg-query is a stub that
# prints $STUB_DPKG, whatever its arguments.
mkdir -p "$SANDBOX/etc"
DRIFT="$(sed "s|/etc/redamon/|$SANDBOX/etc/|g" "$SANDBOX/drift.sh")"
DPKG_STUBS="$SANDBOX/dpkg-bin"
mkdir -p "$DPKG_STUBS"
printf '#!/bin/sh\nprintf "%%s" "$STUB_DPKG"\n' > "$DPKG_STUBS/dpkg-query"
chmod +x "$DPKG_STUBS/dpkg-query"

# run_drift <lock body> <installed list> [STRICT_PINS]: the RUN as Docker runs it.
run_drift() {
    { echo "# a header line"; printf '%s' "$1"; } > "$SANDBOX/etc/kali-packages.lock"
    env -i PATH="$DPKG_STUBS:/usr/bin:/bin" STUB_DPKG="$2" STRICT_PINS="${3:-false}" \
        /bin/sh -c "$DRIFT" </dev/null 2>&1
}
LIST=$'bash=5.2-1\ncurl=8.11-1\nnmap=7.95-2\n'

out="$(run_drift "$LIST" "$LIST")"; rc=$?
eq "no drift: the layer succeeds" "$rc" "0"
eq "no drift: the record is empty" "$(wc -c < "$SANDBOX/etc/kali-apt-drift.txt" | tr -d ' ')" "0"
eq "no drift: the build log says 0 lines" "$(grep -c '^\[pins\] Kali apt: 0 line' <<<"$out")" "1"

MOVED=$'bash=5.2-1\ncurl=8.12-1\nnmap=7.95-2\nzsh=5.9-6\n'
out="$(run_drift "$LIST" "$MOVED")"; rc=$?
eq "drift: the layer still succeeds by default" "$rc" "0"
eq "drift: a moved package is one line each way, a new one is +" \
    "$(tr '\n' ';' < "$SANDBOX/etc/kali-apt-drift.txt")" "- curl=8.11-1;+ curl=8.12-1;+ zsh=5.9-6;"
eq "drift: the build log counts the lines" "$(grep -c '^\[pins\] Kali apt: 3 line' <<<"$out")" "1"

out="$(run_drift "$LIST" "$MOVED" true)"; rc=$?
eq "drift under STRICT_PINS=true fails the build" "$([[ $rc -ne 0 ]] && echo failed || echo passed)" "failed"
eq "and prints what moved" "$(grep -c '^+ zsh=5.9-6$' <<<"$out")" "1"

out="$(run_drift "$LIST" "$LIST" true)"; rc=$?
eq "no drift under STRICT_PINS=true: the layer succeeds" "$rc" "0"

out="$(run_drift "" "$LIST")"; rc=$?
eq "a lock with no packages yet: every installed package is reported, the build goes on" \
    "$rc:$(grep -c '^+ ' "$SANDBOX/etc/kali-apt-drift.txt")" "0:3"

finish
