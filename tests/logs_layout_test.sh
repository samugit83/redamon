#!/usr/bin/env bash
# =============================================================================
# redamon.sh and the logs root, ./logs (Logs Management, phase 1). The orchestrator
# and the agent mount it at /redamon-logs and give what they write to its owner, so:
#   - install, update, up and up dev make logs/{projects,system,unassigned} as the
#     person running the script BEFORE their first `docker compose up` (the plugin
#     resources' `up --no-start` included): Docker would otherwise create the missing
#     bind source as root;
#   - a folder that cannot be made warns and never stops the command;
#   - purge removes ./logs (_purge_logs, with the sudo fallback of the Kali sandbox
#     output) and names the logs in its warning;
#   - clean and down keep ./logs.
# Run:  bash tests/logs_layout_test.sh
#
# The real cmd_* functions run against a stubbed `docker` (a bash function that logs
# each call with whether the three folders exist at that moment), stubbed git and
# compose_build, and no-op stand-ins for the helpers that need a daemon or the
# network, as tests/redamon_plugins_lifecycle_test.sh does. SCRIPT_DIR and every path
# redamon.sh derives from it at source time point into a temporary folder. cmd_purge
# is never run: it removes /tmp/redamon scratch folders of a live stack; its calls are
# read from `declare -f`. Exits 77 (the gate's "cannot run") when redamon.sh is missing.
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -f "$REPO_ROOT/redamon.sh" ]] || { echo "CANNOT RUN: $REPO_ROOT/redamon.sh is missing"; exit 77; }

# shellcheck disable=SC1090
source "$REPO_ROOT/redamon.sh"
set +e

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s (got: %s want: %s)\n' "$1" "$2" "$3"; }
eq()  { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }
has()   { if grep -qF -- "$2" <<<"$3"; then ok "$1"; else bad "$1" "absent" "$2"; fi; }
hasnt() { if grep -qF -- "$2" <<<"$3"; then bad "$1" "present" "absent: $2"; else ok "$1"; fi; }
section() { printf '\n== %s ==\n' "$1"; }

# A space in the path on purpose: checkouts live in such directories.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/redamon logs.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
SCRIPT_DIR="$WORK"
# Resolved from SCRIPT_DIR when redamon.sh was sourced: re-pointed so no command run
# here touches the checkout's own marker files.
VERSION_FILE="$WORK/VERSION"
GVM_FLAG_FILE="$WORK/.gvm-enabled"
GPU_ENABLED_FLAG_FILE="$WORK/.gpu-enabled"
GPU_DISABLED_FLAG_FILE="$WORK/.gpu-disabled"
TORCH_VARIANT_MARKER="$WORK/.torch-variant"
KBASE_FLAG_FILE="$WORK/.kbase-enabled"
KBASE_DISABLED_FLAG_FILE="$WORK/.kbase-disabled"
LEGACY_SKIPKBASE_FLAG_FILE="$WORK/.skipkbase"
UPDATE_PENDING_FILE="$WORK/.update-pending"
KB_CONFIG_YAML="$WORK/kb_config.yaml"
OLD_PAGE_CACHE_MARKER="$WORK/.tradecraft-cache-removed"
CALLS="$WORK/calls.log"
MSGS="$WORK/messages.log"
EXTERNAL="$WORK/external.log"
LOGS="$WORK/logs"

# Anything that escapes the stubs (xargs, a subshell's PATH lookup) reaches these,
# never the daemon, the network or root.
mkdir -p "$WORK/bin"
for tool in docker curl sudo; do
    printf '#!/bin/sh\necho "%s $*" >> "%s"\nexit 0\n' "$tool" "$EXTERNAL" > "$WORK/bin/$tool"
    chmod +x "$WORK/bin/$tool"
done
export PATH="$WORK/bin:$PATH"

info()    { echo "INFO $*" >> "$MSGS"; }
success() { echo "OK $*" >> "$MSGS"; }
warn()    { echo "WARN $*" >> "$MSGS"; }
error()   { echo "ERROR $*" >> "$MSGS"; }
print_banner() { :; }
logs_state() {
    if [[ -d "$LOGS/projects" && -d "$LOGS/system" && -d "$LOGS/unassigned" ]]; then echo yes; else echo no; fi
}
record() { echo "$* | LOGS=$(logs_state)" >> "$CALLS"; }

# --- stubs: the daemon side --------------------------------------------------
docker() {
    record "docker $*"
    case "$1" in
        version) [[ "$*" == *Server.Version* ]] && echo "29.8.0"; return 0 ;;
        image)
            # The Kali image refreshed today: update's daily Metasploit refresh
            # (_kali_msf_refresh) has nothing to build here.
            [[ "${2:-}" == inspect && "$*" == *redamon.msf_refresh* ]] && date -u +%Y%m%d
            return 0 ;;
        inspect)
            [[ "$*" == *NetworkSettings.Networks* ]] && printf '%s\n' redamon-network redamon-plugins-edge
            return 0 ;;
    esac
    [[ "$1" == compose && "$*" == *"ps -q webapp"* ]] && echo webapp-id
    return 0
}
compose_build() { record "compose_build $*"; return 0; }
git() {
    case "$*" in
        *"rev-parse HEAD"*) echo "newhead" ;;
        *"diff --name-only"*) echo "docker-compose.yml" ;;
        *) : ;;
    esac
    return 0
}
_update_pull() { record "PULL"; }
exec() { record "EXEC $*"; exit 0; }
for fn in _migrate_reorg_layout _migrate_legacy_kbase_flag _kb_export_env _gpu_export_env \
          check_prerequisites setup_zram ensure_tool_images ensure_volume_ownership ensure_osv_db \
          ensure_sca_intel ensure_db_secrets ensure_gvm_secret pull_gvm_images ensure_admin \
          ensure_capture_proxy_running _reconcile_capture_if_running export_version \
          _assert_checkout_writable _warn_root_owned_runtime_files reconcile_gvm_admin_password \
          prune_stale_build_cache export_resource_caps _restore_runtime_tracked_files \
          ensure_wiki_checkout _sandbox_stop_all_post remove_spawned_containers \
          _retire_shared_kali remove_redamon_images; do
    eval "$fn() { :; }"
done
preflight_ram_gate() { return 0; }
preflight_disk_gate() { return 0; }
ensure_core_images() { return 0; }
verify_core_running() { return 0; }
_service_running() { return 0; }
is_gvm_enabled() { return 1; }
is_kb_enabled() { return 1; }
get_version() { echo "6.0.0"; }

fresh() {
    : > "$CALLS"; : > "$MSGS"
    command rm -rf "$LOGS"
    printf '%s\n' "INTERNAL_API_KEY=$(printf 'a%.0s' {1..64})" \
        "PLUGIN_RUNNER_KEY=$(printf 'b%.0s' {1..64})" \
        "PLUGIN_CALL_TOKEN_SECRET=$(printf 'c%.0s' {1..64})" > "$WORK/.env"
    unset COMPOSE_FILE PLUGINS_FAIL_REASON REDAMON_UPDATE_FROM
    PLUGINS_READY=false; PLUGINS_COMPOSE_ARGS=""; GPU_COMPOSE_ARGS=""; PLUGINS_IMAGE_REBUILT=false
    command rm -f "$UPDATE_PENDING_FILE"
}
# Every compose `up`: the plain core one (`docker compose up -d ...`), the dev one
# (`docker compose -f ... up -d`) and the plugin resources' `up --no-start`.
compose_ups() { grep -E '^docker compose( .*)? up( |$)' "$CALLS"; }
n() { wc -l | tr -d ' '; }

# The matcher itself, on the shapes the commands log.
for line in "docker compose up -d webapp agent | LOGS=no" \
            "docker compose up -d --no-deps recon-orchestrator agent | LOGS=no" \
            "docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d | LOGS=no" \
            "docker compose --profile plugins up --no-start --no-deps plugin-runner | LOGS=no"; do
    eq "compose_ups sees: ${line%% |*}" "$(CALLS=<(echo "$line") compose_ups | n)" "1"
done
eq "compose_ups ignores a build" "$(CALLS=<(echo "docker compose build agent | LOGS=no") compose_ups | n)" "0"

# =============================================================================
section "install, update, up and up dev make the three folders before any compose up"
# <label> <the core up it must log> <command...>
check_cmd() {
    local label="$1" core="$2"; shift 2
    fresh
    ( "$@" ) >/dev/null 2>&1 </dev/null; rc=$?
    eq "$label exits 0" "$rc" "0"
    eq "$label leaves logs/projects, logs/system and logs/unassigned" "$(logs_state)" "yes"
    has "$label runs its core up (the check below means something)" "$core" "$(compose_ups)"
    eq "$label: no compose up runs before the folders exist" "$(compose_ups | grep -c 'LOGS=no')" "0"
    [[ -O "$LOGS" && -O "$LOGS/projects" ]] && ok "$label: the folders belong to the person running it" \
        || bad "$label: owner" "another user" "$(id -un)"
}
update_pulled()  { REDAMON_UPDATE_FROM=oldhead cmd_update; }
check_cmd "up" "docker compose up -d " cmd_up
check_cmd "up dev" "-f docker-compose.dev.yml" cmd_up_dev
check_cmd "install" "docker compose up -d --force-recreate" cmd_install
check_cmd "update (the pulled copy)" "docker compose up -d " update_pulled
# Nothing new to pull: update still applies .env to the running services, a compose up.
check_cmd "update (already up to date)" "docker compose up -d --no-deps" cmd_update
has "update (already up to date) took that path" "Already up to date" "$(cat "$MSGS")"

section "an existing ./logs is kept as it is"
fresh
mkdir -p "$LOGS/projects/p1/recon"
echo "kept line" > "$LOGS/projects/p1/recon/20261126T000000Z_run.log"
( cmd_up ) >/dev/null 2>&1 </dev/null
eq "up keeps a saved log" "$(cat "$LOGS/projects/p1/recon/20261126T000000Z_run.log" 2>/dev/null)" "kept line"
eq "and adds the missing folders" "$(logs_state)" "yes"

section "a folder that cannot be made warns and never stops the command"
fresh
: > "$LOGS"       # a file where the folder should be
( set -e; ensure_logs_dir ) >/dev/null 2>&1; rc=$?
eq "ensure_logs_dir returns 0 under set -e" "$rc" "0"
eq "one warning names the folder" "$(grep '^WARN' "$MSGS" | grep -cF "$LOGS")" "1"
fresh
: > "$LOGS"
( set -e; cmd_up ) >/dev/null 2>&1 </dev/null; rc=$?
eq "up still starts the stack" "$rc:$([[ $(compose_ups | n) -gt 0 ]] && echo up)" "0:up"
command rm -f "$LOGS"

# =============================================================================
section "purge removes ./logs"
fresh
mkdir -p "$LOGS/projects/p1/agent/session_x" "$LOGS/system/agent" "$LOGS/unassigned/agent"
echo x > "$LOGS/projects/p1/agent/session_x/session.log"
( _purge_logs ) >/dev/null 2>&1; rc=$?
eq "_purge_logs returns 0" "$rc" "0"
eq "./logs is gone" "$([[ -e "$LOGS" ]] && echo present || echo absent)" "absent"
eq "no sudo when a plain rm works" "$(grep -c 'sudo' "$CALLS")" "0"

fresh
( _purge_logs ) >/dev/null 2>&1; rc=$?
eq "no ./logs: nothing to do, still 0" "$rc:$(grep -c 'sudo' "$CALLS")" "0:0"

section "root-owned logs: the same sudo fallback as the Kali sandbox output"
fresh
mkdir -p "$LOGS/projects/p1/recon"
RM_FAILS=1
rm() { if [[ "${RM_FAILS:-0}" == 1 ]]; then return 1; fi; command rm "$@"; }
sudo() { record "sudo $*"; RM_FAILS=0 "$@"; }
( _purge_logs ) >/dev/null 2>&1
eq "sudo removes exactly ./logs" "$(grep '^sudo' "$CALLS" | cut -d'|' -f1 | sed 's/ *$//')" "sudo rm -rf -- $LOGS"
eq "./logs is gone" "$([[ -e "$LOGS" ]] && echo present || echo absent)" "absent"
has "and it says why it elevates" "Root-owned logs" "$(cat "$MSGS")"
fresh
mkdir -p "$LOGS/projects"
sudo() { record "sudo $*"; return 1; }
( _purge_logs ) >/dev/null 2>&1; rc=$?
eq "a refused sudo still returns 0" "$rc" "0"
has "and names the manual command" "sudo rm -rf $LOGS" "$(cat "$MSGS")"
unset -f rm sudo
command rm -rf "$LOGS"

section "cmd_purge calls it after every writer is gone, and says so up front"
purge_body="$(declare -f cmd_purge)"
eq "cmd_purge calls _purge_logs once" "$(grep -c '_purge_logs' <<<"$purge_body")" "1"
down_at="$(grep -nE 'docker compose .*down' <<<"$purge_body" | head -n1 | cut -d: -f1)"
spawned_at="$(grep -n 'remove_spawned_containers' <<<"$purge_body" | tail -n1 | cut -d: -f1)"
logs_at="$(grep -n '_purge_logs' <<<"$purge_body" | head -n1 | cut -d: -f1)"
[[ -n "$down_at" && -n "$logs_at" && "$down_at" -lt "$logs_at" ]] && ok "after compose down (no agent writes any more)" \
    || bad "purge order" "down=$down_at logs=$logs_at" "down first"
[[ -n "$spawned_at" && "$spawned_at" -lt "$logs_at" ]] && ok "after the spawned containers are removed" \
    || bad "purge order" "spawned=$spawned_at logs=$logs_at" "spawned first"
confirm_at="$(grep -n "read -erp" <<<"$purge_body" | head -n1 | cut -d: -f1)"
warn_line="$(grep -n 'warn .*logs' <<<"$purge_body" | head -n1)"
has "the warning names ./logs" "./logs" "$warn_line"
[[ -n "$confirm_at" && "${warn_line%%:*}" -lt "$confirm_at" ]] && ok "before the confirmation prompt" \
    || bad "warning order" "warn=${warn_line%%:*} confirm=$confirm_at" "warning first"

# =============================================================================
section "clean and down keep ./logs"
for cmd in cmd_down cmd_clean; do
    fresh
    mkdir -p "$LOGS/projects/p1/recon"
    echo "kept line" > "$LOGS/projects/p1/recon/20261126T000000Z_run.log"
    ( "$cmd" ) >/dev/null 2>&1 <<<"y"; rc=$?
    eq "$cmd exits 0" "$rc" "0"
    has "$cmd runs its compose down (the check below means something)" "down" "$(grep -E '^docker compose ' "$CALLS")"
    eq "$cmd keeps a saved log" "$(cat "$LOGS/projects/p1/recon/20261126T000000Z_run.log" 2>/dev/null)" "kept line"
    body="$(declare -f "$cmd")"
    hasnt "$cmd never calls _purge_logs" "_purge_logs" "$body"
    eq "$cmd removes nothing named logs" "$(grep -E '\brm\b' <<<"$body" | grep -c 'logs')" "0"
done

# =============================================================================
section "nothing but a read-only docker info went past the function stubs"
# The disk check calls `docker info` through `timeout`, which the function stub cannot
# catch; the PATH stand-in answers it. Anything else here is a stub this suite lacks.
eq "no other external docker, curl or sudo call" \
   "$(grep -cv '^docker info ' "$EXTERNAL" 2>/dev/null)" "0"

echo ""
echo "logs_layout_test: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
