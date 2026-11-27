#!/usr/bin/env bash
# =============================================================================
# redamon.sh and the logs root, ./logs (Logs Management, phase 1). The orchestrator
# and the agent mount it at /redamon-logs and give what they write to its owner, so:
#   - install, update, up and up dev make logs/{projects,system,unassigned} as the
#     person running the script BEFORE their first `docker compose up` (the plugin
#     resources' `up --no-start` included): Docker would otherwise create the missing
#     bind source as root;
#   - the same step makes agentic/mcp-data (the MCP preset data the agent mounts at
#     /app/logs) and moves mcp_memory.json and sandbox/ there from agentic/logs, once,
#     never over a name already there; whatever else agentic/logs holds (old agent
#     logs) is named in one notice and never deleted;
#   - a folder that cannot be made warns and never stops the command;
#   - purge removes ./logs (_purge_logs, with the sudo fallback of the Kali sandbox
#     output) and names the logs in its warning, and leaves agentic/mcp-data alone;
#   - clean and down keep ./logs and agentic/mcp-data.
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
MCPDATA="$WORK/agentic/mcp-data"
OLDLOGS="$WORK/agentic/logs"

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
    if [[ -d "$LOGS/projects" && -d "$LOGS/system" && -d "$LOGS/unassigned" && -d "$MCPDATA" ]]; then
        echo yes
    else
        echo no
    fi
}
mcp_state() { if [[ -e "$MCPDATA/mcp_memory.json" ]]; then echo moved; else echo no; fi; }
record() { echo "$* | LOGS=$(logs_state) | MCP=$(mcp_state)" >> "$CALLS"; }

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
    command rm -rf "$LOGS" "$WORK/agentic"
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
section "install, update, up and up dev make the four folders before any compose up"
# <label> <the core up it must log> <command...>
check_cmd() {
    local label="$1" core="$2"; shift 2
    fresh
    ( "$@" ) >/dev/null 2>&1 </dev/null; rc=$?
    eq "$label exits 0" "$rc" "0"
    eq "$label leaves logs/projects, logs/system, logs/unassigned and agentic/mcp-data" "$(logs_state)" "yes"
    has "$label runs its core up (the check below means something)" "$core" "$(compose_ups)"
    eq "$label: no compose up runs before the folders exist" "$(compose_ups | grep -c 'LOGS=no')" "0"
    [[ -O "$LOGS" && -O "$LOGS/projects" && -O "$MCPDATA" ]] && ok "$label: the folders belong to the person running it" \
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

fresh
mkdir -p "$OLDLOGS"
echo "memory" > "$OLDLOGS/mcp_memory.json"
: > "$MCPDATA"    # a file where agentic/mcp-data should be
( set -e; ensure_logs_dir ) >/dev/null 2>&1; rc=$?
eq "no agentic/mcp-data: ensure_logs_dir still returns 0 under set -e" "$rc" "0"
eq "one warning names agentic/mcp-data" "$(grep '^WARN' "$MSGS" | grep -cF "$MCPDATA")" "1"
eq "the logs root is still made" "$([[ -d $LOGS/projects && -d $LOGS/system && -d $LOGS/unassigned ]] && echo yes)" "yes"
eq "and nothing is moved" "$(cat "$OLDLOGS/mcp_memory.json")" "memory"
command rm -f "$MCPDATA"

# =============================================================================
section "the MCP preset data moves from agentic/logs to agentic/mcp-data before any compose up"
fresh
mkdir -p "$OLDLOGS/sandbox"
echo '{"memory": 1}' > "$OLDLOGS/mcp_memory.json"
echo "db bytes" > "$OLDLOGS/sandbox/target.db"
echo "an old log line" > "$OLDLOGS/agent.s1.log"
echo "an old hidden file" > "$OLDLOGS/.old-marker"
inode_of() { ls -di "$1" 2>/dev/null | awk '{print $1}'; }
memory_inode="$(inode_of "$OLDLOGS/mcp_memory.json")"
( cmd_up ) >/dev/null 2>&1 </dev/null; rc=$?
eq "up exits 0" "$rc" "0"
eq "mcp_memory.json is in agentic/mcp-data" "$(cat "$MCPDATA/mcp_memory.json" 2>/dev/null)" '{"memory": 1}'
eq "and sandbox/ with what it held" "$(cat "$MCPDATA/sandbox/target.db" 2>/dev/null)" "db bytes"
eq "moved, not copied: the same file" "$(inode_of "$MCPDATA/mcp_memory.json")" "$memory_inode"
eq "neither is left in agentic/logs" \
   "$([[ -e $OLDLOGS/mcp_memory.json || -e $OLDLOGS/sandbox ]] && echo left || echo gone)" "gone"
eq "the old logs are kept" "$(cat "$OLDLOGS/agent.s1.log"):$(cat "$OLDLOGS/.old-marker")" \
   "an old log line:an old hidden file"
eq "one line says what moved" \
   "$(grep -c '^INFO Moved the MCP preset data (mcp_memory.json sandbox) from agentic/logs to agentic/mcp-data$' "$MSGS")" "1"
eq "one notice says the old logs can be deleted" \
   "$(grep -c 'agentic/logs holds old agent logs RedAmon no longer reads.*can delete it' "$MSGS")" "1"
has "up runs a compose up (the check below means something)" "docker compose up" "$(compose_ups)"
eq "no compose up runs before the move" "$(compose_ups | grep -c 'MCP=no')" "0"

section "a second run is a no-op that deletes nothing"
: > "$MSGS"
( set -e; ensure_logs_dir ) >/dev/null 2>&1; rc=$?
eq "it returns 0" "$rc" "0"
eq "it moves nothing" "$(grep -c 'Moved the MCP preset data' "$MSGS")" "0"
eq "and warns of nothing" "$(grep -c '^WARN' "$MSGS")" "0"
eq "every file is where the first run left it" \
   "$(cat "$MCPDATA/mcp_memory.json"):$(cat "$MCPDATA/sandbox/target.db"):$(cat "$OLDLOGS/agent.s1.log")" \
   '{"memory": 1}:db bytes:an old log line'
eq "the notice is said again while the old logs are there" "$(grep -c 'holds old agent logs' "$MSGS")" "1"

section "a name already in agentic/mcp-data is never written over"
fresh
mkdir -p "$OLDLOGS" "$MCPDATA"
echo "older memory" > "$OLDLOGS/mcp_memory.json"
echo "current memory" > "$MCPDATA/mcp_memory.json"
( set -e; ensure_logs_dir ) >/dev/null 2>&1; rc=$?
eq "it returns 0" "$rc" "0"
eq "both copies are kept as they were" \
   "$(cat "$OLDLOGS/mcp_memory.json"):$(cat "$MCPDATA/mcp_memory.json")" "older memory:current memory"
eq "one warning names the one left behind" "$(grep '^WARN' "$MSGS" | grep -c 'agentic/logs/mcp_memory.json was not moved')" "1"
eq "no move is announced" "$(grep -c 'Moved the MCP preset data' "$MSGS")" "0"
eq "preset data alone is not called old logs" "$(grep -c 'holds old agent logs' "$MSGS")" "0"

section "only preset data in agentic/logs: the emptied folder stays, no notice"
fresh
mkdir -p "$OLDLOGS"
echo "memory" > "$OLDLOGS/mcp_memory.json"
( ensure_logs_dir ) >/dev/null 2>&1
eq "moved" "$(cat "$MCPDATA/mcp_memory.json" 2>/dev/null)" "memory"
eq "agentic/logs is kept, empty" "$([[ -d $OLDLOGS ]] && find "$OLDLOGS" -mindepth 1 | n)" "0"
eq "no old-logs notice" "$(grep -c 'holds old agent logs' "$MSGS")" "0"

section "no agentic/logs at all: agentic/mcp-data is made and nothing is said"
fresh
( ensure_logs_dir ) >/dev/null 2>&1
eq "agentic/mcp-data is made" "$([[ -d $MCPDATA ]] && echo made)" "made"
eq "agentic/logs is not created" "$([[ -e $OLDLOGS ]] && echo present || echo absent)" "absent"
eq "nothing is said" "$(n < "$MSGS")" "0"

section "a refused mv (agentic/logs made by Docker as root) moves as root in a throwaway container"
fresh
mkdir -p "$OLDLOGS/sandbox"
echo "memory" > "$OLDLOGS/mcp_memory.json"
echo "db bytes" > "$OLDLOGS/sandbox/target.db"
memory_inode="$(inode_of "$OLDLOGS/mcp_memory.json")"
(
    mv() { return 1; }
    # The container: its sh runs here, with /a standing for the mounted agentic folder.
    docker() {
        record "docker $*"
        [[ "$1" == run ]] || return 0
        local a=("$@") i
        for ((i = 0; i < ${#a[@]}; i++)); do
            [[ "${a[i]}" == -c ]] || continue
            sh -c "${a[i+1]}" sh "${a[i+3]/#\/a/$WORK/agentic}" "${a[i+4]/#\/a/$WORK/agentic}"
            return $?
        done
        return 1
    }
    set -e; ensure_logs_dir
) >/dev/null 2>&1; rc=$?
eq "it returns 0 under set -e" "$rc" "0"
eq "both are in agentic/mcp-data" "$(cat "$MCPDATA/mcp_memory.json" 2>/dev/null):$(cat "$MCPDATA/sandbox/target.db" 2>/dev/null)" "memory:db bytes"
eq "moved, not copied: the same file" "$(inode_of "$MCPDATA/mcp_memory.json")" "$memory_inode"
eq "neither is left in agentic/logs" \
   "$([[ -e $OLDLOGS/mcp_memory.json || -e $OLDLOGS/sandbox ]] && echo left || echo gone)" "gone"
runs="$(grep '^docker run ' "$CALLS")"
eq "one container per name" "$(n <<<"$runs")" "2"
has "as root" "-u root" "$runs"
has "with no network" "--network none" "$runs"
has "mounting only the agentic folder" "-v $WORK/agentic:/a alpine" "$runs"
eq "the move is announced" "$(grep -c '^INFO Moved the MCP preset data (mcp_memory.json sandbox)' "$MSGS")" "1"
eq "and nothing warns" "$(grep -c '^WARN' "$MSGS")" "0"

section "no container either (no alpine, no network): it warns with the command and never stops"
fresh
mkdir -p "$OLDLOGS/sandbox"
echo "memory" > "$OLDLOGS/mcp_memory.json"
(
    mv() { return 1; }
    docker() { record "docker $*"; [[ "$1" == run ]] && return 125; return 0; }
    set -e; ensure_logs_dir
) >/dev/null 2>&1; rc=$?
eq "it returns 0 under set -e" "$rc" "0"
eq "both are left where they were" "$(cat "$OLDLOGS/mcp_memory.json"):$([[ -d $OLDLOGS/sandbox ]] && echo dir)" "memory:dir"
eq "one warning each, naming the manual move" "$(grep '^WARN' "$MSGS" | grep -c 'sudo mv')" "2"
eq "no move is announced" "$(grep -c 'Moved the MCP preset data' "$MSGS")" "0"

section "a container that exits 0 without moving is not taken at its word"
fresh
mkdir -p "$OLDLOGS"
echo "memory" > "$OLDLOGS/mcp_memory.json"
( mv() { return 1; }; set -e; ensure_logs_dir ) >/dev/null 2>&1; rc=$?
eq "it returns 0 under set -e" "$rc" "0"
eq "the file is left where it was" "$(cat "$OLDLOGS/mcp_memory.json")" "memory"
eq "it warns with the manual move" "$(grep '^WARN' "$MSGS" | grep -c 'sudo mv')" "1"
eq "no move is announced" "$(grep -c 'Moved the MCP preset data' "$MSGS")" "0"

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
# The MCP preset data is the person's, like the knowledge base's downloaded sources.
hasnt "cmd_purge leaves agentic/mcp-data alone" "mcp-data" "$purge_body"
hasnt "and so does _purge_logs" "mcp-data" "$(declare -f _purge_logs)"

# =============================================================================
section "clean and down keep ./logs and agentic/mcp-data"
for cmd in cmd_down cmd_clean; do
    fresh
    mkdir -p "$LOGS/projects/p1/recon" "$MCPDATA"
    echo "kept line" > "$LOGS/projects/p1/recon/20261126T000000Z_run.log"
    echo "kept memory" > "$MCPDATA/mcp_memory.json"
    ( "$cmd" ) >/dev/null 2>&1 <<<"y"; rc=$?
    eq "$cmd exits 0" "$rc" "0"
    has "$cmd runs its compose down (the check below means something)" "down" "$(grep -E '^docker compose ' "$CALLS")"
    eq "$cmd keeps a saved log" "$(cat "$LOGS/projects/p1/recon/20261126T000000Z_run.log" 2>/dev/null)" "kept line"
    eq "$cmd keeps the MCP preset data" "$(cat "$MCPDATA/mcp_memory.json" 2>/dev/null)" "kept memory"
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
