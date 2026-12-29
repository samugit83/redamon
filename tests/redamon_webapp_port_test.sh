#!/usr/bin/env bash
# =============================================================================
# WEBAPP_PORT moves everything that reaches the webapp through its host port.
# Run:  bash tests/redamon_webapp_port_test.sh
#
# The spawned scan containers run on the host network and fetch their settings
# from SPAWNED_WEBAPP_API_URL, with the run's credential. It was fixed at
# localhost:3000: with WEBAPP_PORT changed (the wiki's answer to a port already
# in use) every scan failed at its first request, and the credential went to
# whatever else listened on 3000. redamon.sh printed the same fixed address.
# Hermetic: `docker compose config` resolves the file without a daemon.
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s (got: %s want: %s)\n' "$1" "$2" "$3"; }
eq()  { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if ! docker compose version >/dev/null 2>&1; then
    echo "CANNOT RUN docker compose is not available"
    exit 77
fi

echo "== the scans reach the webapp on the port it is published on =="
# The variables the file refuses to resolve without (${NAME:?...}), as placeholders.
required="$(grep -oE '\$\{[A-Z0-9_]+:\?' "$REPO_ROOT/docker-compose.yml" | tr -d '${:?' | sort -u | sed 's/$/=placeholder/')"
# resolved <.env line, or "">: "<published port> <spawned scans' url>"
resolved() {
    printf '%s\n' "$required" "$1" > "$TMP/env"
    env -u WEBAPP_PORT docker compose --env-file "$TMP/env" --project-directory "$REPO_ROOT" \
        -f "$REPO_ROOT/docker-compose.yml" config --format json 2>/dev/null | python3 -c '
import json, sys
s = json.load(sys.stdin)["services"]
print(s["webapp"]["ports"][0]["published"], s["recon-orchestrator"]["environment"]["SPAWNED_WEBAPP_API_URL"])'
}
eq "by default, 3000"            "$(resolved "")"                  "3000 http://localhost:3000"
eq "with a blank value, 3000"    "$(resolved "WEBAPP_PORT=")"      "3000 http://localhost:3000"
eq "with WEBAPP_PORT=13000"      "$(resolved "WEBAPP_PORT=13000")" "13000 http://localhost:13000"

echo "== redamon.sh names the address the webapp is on =="
webapp_url() {   # webapp_url <.env content> [environment assignment]
    printf '%b' "$1" > "$TMP/.env"
    ( cd "$REPO_ROOT" && env -u WEBAPP_PORT ${2:+"$2"} ENVDIR="$TMP" bash -c '
        source ./redamon.sh
        set -euo pipefail
        SCRIPT_DIR="$ENVDIR"
        _webapp_url' 2>/dev/null )
}
eq "no line in .env"                       "$(webapp_url "")"                                "http://localhost:3000"
eq "a blank value"                         "$(webapp_url "WEBAPP_PORT=\n")"                  "http://localhost:3000"
eq "a port in .env"                        "$(webapp_url "WEBAPP_PORT=13000\n")"             "http://localhost:13000"
eq "the last line wins, as in compose"     "$(webapp_url "WEBAPP_PORT=1\nWEBAPP_PORT=2\n")"  "http://localhost:2"
eq "quotes and a comment are dropped"      "$(webapp_url "WEBAPP_PORT=\"3001\" # taken\n")"  "http://localhost:3001"
eq "the environment wins, as in compose"   "$(webapp_url "WEBAPP_PORT=13000\n" WEBAPP_PORT=3100)" "http://localhost:3100"
rm -f "$TMP/.env"
eq "no .env at all" "$( cd "$REPO_ROOT" && env -u WEBAPP_PORT ENVDIR="$TMP" bash -c '
        source ./redamon.sh; set -euo pipefail; SCRIPT_DIR="$ENVDIR"; _webapp_url' 2>/dev/null )" "http://localhost:3000"
eq "no message prints a fixed localhost:3000" \
   "$(grep -nE '^[^#]*localhost:3000' "$REPO_ROOT/redamon.sh")" ""

echo
echo "passed: $PASS  failed: $FAIL"
[[ $FAIL -eq 0 ]]
