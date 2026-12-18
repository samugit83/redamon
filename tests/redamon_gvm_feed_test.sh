#!/usr/bin/env bash
# =============================================================================
# Issue #268: gvmd's first import of the VT feed, and what left it without the
# memory it needs or hid that it never finished.
#
#   1. `install --gvm` sized the stack at dispatch, before it wrote .gvm-enabled.
#      A first install started GVM on the compose fallbacks, sized every other
#      service as if GVM were not there, wrote a .env block without GVM, and ran
#      the RAM gate without GVM's services, so a host too small for GVM passed it.
#      (The allocator's floor for gvmd itself is in redamon_governor_test.sh.)
#   2. `status` showed a running gvmd while the kernel killed its import at the
#      memory cap, over and over, and the VT table stayed empty.
#
# Hermetic: cmd_install runs with every function it calls stubbed except the
# sizing and the gate, and with docker, git and curl replaced; status reads a
# stubbed docker. Nothing here reaches a daemon or the network.
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
export REPO_ROOT W

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s (got: %s want: %s)\n' "$1" "$2" "$3"; }
eq()  { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "$2" "*$3*"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else bad "$1" "$2" "no '$3'"; fi; }
# The floor the allocator gives gvmd, read from the script under test.
MIN="$(grep -m1 '^_GVMD_MIN_MB=' "$REPO_ROOT/redamon.sh" | cut -d= -f2)"
[[ "$MIN" =~ ^[0-9]+$ ]] || { echo "  CANNOT RUN  no _GVMD_MIN_MB in redamon.sh"; exit 77; }

# --- the install harness ------------------------------------------------------
# The functions that must run for real: the sizing, the gate and the profile tests
# they read. Every other function cmd_install calls is replaced by a recorder, so a
# call added to cmd_install later is stubbed too instead of reaching Docker.
cat > "$W/harness.sh" <<'HARNESS'
# shellcheck disable=SC1091
source "$REPO_ROOT/redamon.sh"
set +e
SCRIPT_DIR="$W/repo"
GVM_FLAG_FILE="$SCRIPT_DIR/.gvm-enabled"
KBASE_FLAG_FILE="$SCRIPT_DIR/.kbase-enabled"
KBASE_DISABLED_FLAG_FILE="$SCRIPT_DIR/.kbase-disabled"
LEGACY_SKIPKBASE_FLAG_FILE="$SCRIPT_DIR/.skipkbase"
GPU_ENABLED_FLAG_FILE="$SCRIPT_DIR/.gpu-enabled"
GPU_DISABLED_FLAG_FILE="$SCRIPT_DIR/.gpu-disabled"
UPDATE_PENDING_FILE="$SCRIPT_DIR/.update-pending"
HOST_LAN_IP=192.0.2.10
LOG="$W/calls.log"

# What the stack would start with at each recorded call: the GVM and agent limits
# in this shell (compose gives them priority) and in the .env block.
snapshot() {
    printf '%s shell:GVMD_MEM=%s shell:AGENT_MEM=%s env:GVMD_MEM=%s env:KB_REFRESH_MEM=%s\n' "$1" \
        "${GVMD_MEM:-}" "${AGENT_MEM:-}" \
        "$(grep -m1 '^GVMD_MEM=' "$SCRIPT_DIR/.env" 2>/dev/null | cut -d= -f2)" \
        "$(grep -m1 '^KB_REFRESH_MEM=' "$SCRIPT_DIR/.env" 2>/dev/null | cut -d= -f2)" >> "$LOG"
}
REAL=" export_resource_caps preflight_ram_gate is_gvm_enabled is_kbase_enabled is_kb_enabled
       info warn error success snapshot "
for fn in $(declare -f cmd_install | grep -oE '[A-Za-z_][A-Za-z0-9_]*' | sort -u); do
    declare -F "$fn" >/dev/null || continue
    [[ "$fn" == cmd_install || "$REAL" == *" $fn "* ]] && continue
    eval "$fn() { snapshot '$fn'; }"
done
docker() { snapshot "docker $*"; return 0; }
git()    { snapshot "git $*"; return 0; }
curl()   { snapshot "curl $*"; return 1; }
detect_build_resources() { BUILD_MEM_MB="$STUB_MEM"; BUILD_RES_SOURCE=stub; BUILD_NCPU=8; BUILD_RES_DETECTED=1; }
_swap_total_mb() { printf '0'; }
info() { echo "INFO $*"; }; warn() { echo "WARN $*"; }; error() { echo "ERROR $*"; }; success() { :; }
HARNESS

# run_install <MemTotal MB> <cmd_install args...>: the dispatch's own sizing pass,
# then cmd_install, as `./redamon.sh install ...` runs them. Sets RC and OUT.
run_install() {
    local mem="$1"; shift
    : > "$W/calls.log"
    OUT="$( (
        # shellcheck disable=SC1091
        source "$W/harness.sh"
        set -euo pipefail
        STUB_MEM="$mem"
        export_resource_caps
        cmd_install "$@"
    ) 2>&1 </dev/null)"; RC=$?
}
# The first recorded call whose name matches <regex>.
call() { grep -m1 -E "^($1)( |$)" "$W/calls.log" || true; }
field() { grep -oE "(^| )$1=[^ ]*" <<< "$2" | head -n1 | cut -d= -f2; }
fresh_repo() { rm -rf "$W/repo"; mkdir -p "$W/repo"; }

echo "== install --gvm sizes the stack with GVM in it =="
fresh_repo
run_install 31736 --gvm --cpu
eq "install --gvm on a 32 GB host finishes" "$RC" "0"
up="$(call 'gvm_up_or_diagnose|docker compose up')"
if [[ -z "$up" ]]; then
    bad "install --gvm starts the stack" "no compose up recorded" "a compose up"
else
    shell_gvmd="$(field shell:GVMD_MEM "$up")"
    env_gvmd="$(field env:GVMD_MEM "$up")"
    if [[ -n "$shell_gvmd" && "${shell_gvmd%m}" -ge "$MIN" ]]; then
        ok "gvmd starts with its sized limit, not the compose fallback ($shell_gvmd)"
    else
        bad "gvmd starts with its sized limit" "${shell_gvmd:-<unset>}" ">= ${MIN}m"
    fi
    eq "the .env block already holds that limit when the stack starts" "$env_gvmd" "$shell_gvmd"
    with_gvm_agent="$(field shell:AGENT_MEM "$up")"
fi
build="$(call compose_build)"
eq "the images are built after the sizing (GVMD_MEM is set)" \
    "$([[ -n "$(field shell:GVMD_MEM "$build")" ]] && echo set || echo unset)" "set"

echo "== the other services are sized with GVM counted =="
fresh_repo
run_install 31736 --cpu
up="$(call 'gvm_up_or_diagnose|docker compose up')"
without_gvm_agent="$(field shell:AGENT_MEM "$up")"
eq "install without --gvm writes no GVM limit" "$(field env:GVMD_MEM "$up")" ""
if [[ -n "${with_gvm_agent:-}" && -n "$without_gvm_agent" \
      && "${with_gvm_agent%m}" -lt "${without_gvm_agent%m}" ]]; then
    ok "GVM's weight is taken from the others (agent ${without_gvm_agent} -> ${with_gvm_agent})"
else
    bad "GVM's weight is taken from the others" "${without_gvm_agent:-?} -> ${with_gvm_agent:-?}" "smaller with GVM"
fi

# Switching GVM off: the marker from the earlier install is gone and so is its block.
mkdir -p "$W/repo"; : > "$W/repo/.gvm-enabled"
run_install 31736 --cpu
eq "install without --gvm over a GVM install drops GVM from the block" \
    "$(grep -c '^GVMD_MEM=' "$W/repo/.env")" "0"
eq "and removes the marker" "$([[ -e "$W/repo/.gvm-enabled" ]] && echo present || echo gone)" "gone"

echo "== --kbase is sized too =="
fresh_repo
run_install 31736 --gvm --kbase --cpu
up="$(call 'gvm_up_or_diagnose|docker compose up')"
if [[ -n "$(field env:KB_REFRESH_MEM "$up")" ]]; then
    ok "install --kbase writes KB_REFRESH_MEM before the stack starts"
else
    bad "install --kbase writes KB_REFRESH_MEM before the stack starts" "<unset>" "a size"
fi

echo "== the RAM gate counts the profile the install runs =="
# 8 GB holds the core services but not GVM's on top (README: ~6.1 GB core,
# ~9.4 GB with OpenVAS). Gated before the markers, --gvm passed this host.
fresh_repo
run_install 8192 --gvm --cpu
eq "install --gvm on an 8 GB host is refused" "$RC" "1"
has "it says why" "$OUT" "Insufficient memory"
eq "nothing is built for a refused install" "$(call compose_build)" ""
fresh_repo
run_install 8192 --cpu
eq "the same host installs without --gvm" "$RC" "0"
if [[ -n "$(call compose_build)" ]]; then ok "and builds"; else bad "and builds" "no build" "compose_build"; fi

# --- status ---------------------------------------------------------------------
echo "== status says whether gvmd imported the VT feed =="
cat > "$W/status.sh" <<'STATUS'
# shellcheck disable=SC1091
source "$REPO_ROOT/redamon.sh"
set +e
SCRIPT_DIR="$W/repo"
is_gvm_enabled() { [[ "${STUB_GVM:-1}" == 1 ]]; }
docker() {
    case "$*" in
        "inspect -f "*" redamon-gvm-gvmd")
            [[ "${STUB_STATE:-running}" == absent ]] && return 1
            echo "${STUB_STATE:-running} ${STUB_CAP:-$(( MIN * 1048576 ))}" ;;
        "exec redamon-gvm-postgres psql "*)
            [[ "${STUB_VTS:-0}" == fail ]] && { echo "psql: relation \"nvts\" does not exist" >&2; return 1; }
            echo "${STUB_VTS:-0}" ;;
        "exec redamon-gvm-gvmd sh -c "*)
            [[ "${STUB_KILLS:-0}" == fail ]] && return 1
            if [[ "${STUB_CGROUP:-2}" == 1 ]]; then
                printf 'oom_kill_disable 0\nunder_oom 0\noom_kill %s\n' "${STUB_KILLS:-0}"
            else
                printf 'low 0\nhigh 0\nmax 12\noom %s\noom_kill %s\noom_group_kill 0\n' "${STUB_KILLS:-0}" "${STUB_KILLS:-0}"
            fi ;;
        *) return 1 ;;
    esac
}
STATUS
status() {  # env assignments before the call pick the stubbed state; sets RC and OUT
    OUT="$( (
        # shellcheck disable=SC1091
        source "$W/status.sh"
        set -euo pipefail
        _status_gvm_feed_report
    ) 2>&1 </dev/null)"; RC=$?
    OUT="$(sed 's/\x1b\[[0-9;]*m//g' <<< "$OUT")"
}
GIB=1073741824
fresh_repo

STUB_VTS=196727 status
has "imported: the VT count is shown" "$OUT" "196727 VTs imported"

STUB_VTS=0 STUB_KILLS=0 STUB_CAP=$(( MIN * 1048576 )) status
has "0 VTs, no kill, enough memory: on its way" "$OUT" "0 VTs imported so far"
hasnt "and not reported as stuck" "$OUT" "NOT imported"

# The #268 state: 2710m on a 32 GB host without swap, killed at the cap.
STUB_VTS=0 STUB_KILLS=3 STUB_CAP=$(( 2710 * 1048576 )) status
has "killed at the cap: reported as stuck" "$OUT" "VT feed NOT imported"
has "with the kill count and the cap" "$OUT" "killed gvmd 3 time(s) at its memory cap (2710MB)"
has "a cap from before the floor: up applies it" "$OUT" "Run ./redamon.sh up: it recreates gvmd with at least ${MIN}MB"
eq "status itself succeeds" "$RC" "0"

STUB_VTS=0 STUB_KILLS=0 STUB_CAP=$(( 2710 * 1048576 )) status
has "a cap below the floor is flagged before the first kill" "$OUT" "VT feed will not import"

# A feed that outgrew the floor: the cap was the floor, and it was still killed.
# The advice is 1.5x the cap that failed, rounded up to whole GB.
STUB_VTS=0 STUB_KILLS=2 STUB_CAP=$(( MIN * 1048576 )) status
has "killed at the floor: raise it above the floor" "$OUT" "Add GVMD_MEM=$(( (MIN * 3 / 2 + 1023) / 1024 ))g to .env, outside the memory governor's block"

printf 'GVMD_MEM=3g\n' > "$W/repo/.env"
STUB_VTS=0 STUB_KILLS=1 STUB_CAP=$(( 3 * GIB )) status
has "an operator's pin is named, not overridden" "$OUT" "GVMD_MEM is pinned in .env at 3g: raise it to 5g"
rm -f "$W/repo/.env"

STUB_VTS=0 STUB_KILLS=4 STUB_CGROUP=1 STUB_CAP=$(( 2 * GIB )) status
has "cgroup v1 kill counter is read" "$OUT" "killed gvmd 4 time(s)"

STUB_VTS=fail status
has "a database not created yet is not reported as stuck" "$OUT" "cannot be read yet"
eq "and status does not abort under set -e" "$RC" "0"

STUB_VTS=0 STUB_KILLS=fail STUB_CAP=$(( MIN * 1048576 )) status
has "an unreadable kill counter falls back to 'on its way'" "$OUT" "0 VTs imported so far"
eq "and status does not abort" "$RC" "0"

STUB_STATE=exited status
eq "a stopped gvmd adds nothing (the container table shows it)" "$OUT" ""
STUB_STATE=absent status
eq "no gvmd container adds nothing" "$OUT" ""
STUB_GVM=0 status
eq "GVM off adds nothing" "$OUT" ""

status_body="$(sed -n '/^cmd_status()/,/^}/p' "$REPO_ROOT/redamon.sh")"
has "cmd_status runs the GVM feed report" "$status_body" "_status_gvm_feed_report"

echo "== the compose fallback holds the import too =="
# Used when redamon.sh cannot read the host's RAM (the allocator then exports
# nothing). Here, not in redamon_governor_test.sh: that suite also runs under
# bash 3.2 with redamon.sh alone.
fallback="$(grep -oE 'GVMD_MEM:-[0-9]+[mMgG]' "$REPO_ROOT/docker-compose.yml" | head -n1)"
fallback="${fallback#GVMD_MEM:-}"
case "$fallback" in
    *[gG]) fallback_mb=$(( ${fallback%?} * 1024 )) ;;
    *[mM]) fallback_mb="${fallback%?}" ;;
    *)     fallback_mb=0 ;;
esac
if [[ "$fallback_mb" -ge "$MIN" ]]; then
    ok "docker-compose.yml falls back to GVMD_MEM=$fallback (>= ${MIN}m)"
else
    bad "docker-compose.yml's GVMD_MEM fallback holds the import" "${fallback:-<none>}" ">= ${MIN}m"
fi

echo
echo "RESULT: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]] || exit 1
