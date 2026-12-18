#!/usr/bin/env bash
# =============================================================================
# A GVM image that cannot be pulled never stops RedAmon (issue #271).
#
# 8.0.5 pinned the GVM images by digest, and Greenbone's registry deleted those
# digests within days. pull_gvm_images then retried each 404 five times with the
# real error sent to /dev/null, blamed a Docker+Go bug, and called `exit 1`: the
# update stopped before it finished, every rerun stopped at the same place, and
# `./redamon.sh up` stopped before it started even the core services.
# Checked here:
#   pull_gvm_images    shows the registry's error; a "not found" is not retried;
#                      an "unexpected EOF" is, and only it gets the moby hint;
#                      it returns 1 and never exits, even under set -e
#   every call site    calls it as a condition, so set -e cannot turn it into an exit
#   cmd_up             starts the core services alone when the pull fails
#   cmd_update         finishes, with the core services, when the GVM pull fails
#
# Pure unit test: `docker` and the steps around the commands are bash functions.
# Run:  bash tests/redamon_gvm_pull_test.sh
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PASS=0; FAIL=0
pass() { PASS=$((PASS+1)); printf '  \033[0;32mPASS\033[0m %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); printf '  \033[0;31mFAIL\033[0m %s\n' "$1"; }
section() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }
has()  { if grep -qF -- "$2" <<< "$3"; then pass "$1"; else fail "$1 (no '$2' in: $3)"; fi; }
lacks() { if grep -qF -- "$2" <<< "$3"; then fail "$1 ('$2' in: $3)"; else pass "$1"; fi; }
eq()   { if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1 (got '$2', want '$3')"; fi; }

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
export TMP REPO_ROOT

# =============================================================================
section "pull_gvm_images"
cat > "$TMP/pull_stubs.sh" <<'STUBS'
# shellcheck disable=SC1090
source "$REPO_ROOT/redamon.sh"   # BASH_SOURCE guard blocks command dispatch
set +e
CALLS="$TMP/pull_calls"
sleep() { :; }
# The compose services: two loaders and the database have the gvm- prefix, gvmd not.
# $TMP/plan/<svc> holds one outcome per pull (ok, 404, eof); the last line repeats.
docker() {
  printf '%s\n' "$*" >> "$CALLS"
  case "$1 ${2:-} ${3:-}" in
    "compose config --services") printf 'gvm-vt\ngvm-postgres\nwebapp\ngvmd\n'; return 0 ;;
    "compose config --format")   printf '{}\n'; return 0 ;;
  esac
  if [[ "$1 ${2:-}" == "compose pull" ]]; then
    local n outcome
    n="$(grep -cxF "compose pull $3" "$CALLS")"
    outcome="$(sed -n "${n}p" "$TMP/plan/$3" 2>/dev/null)"
    [[ -n "$outcome" ]] || outcome="$(tail -n1 "$TMP/plan/$3" 2>/dev/null)"
    case "${outcome:-ok}" in
      ok)  echo " $3 Pulled"; return 0 ;;
      404) echo " $3 Error unknown: artifact community/$3@sha256:5eec not found"
           echo "Error response from daemon: unknown: artifact community/$3@sha256:5eec not found" >&2
           return 18 ;;
      eof) echo "Error response from daemon: unexpected EOF" >&2; return 1 ;;
    esac
  fi
  if [[ "$1 ${2:-}" == "image inspect" ]]; then
    [[ " ${PRESENT:-} " == *" ${3:-} "* ]]; return
  fi
  return 0
}
# pull_gvm_images reads each service's image from `docker compose config` with jq.
# It reads its stdin as jq does: one that does not can end the `echo | jq` pipe
# with SIGPIPE (141), which set -e and pipefail turn into an exit.
jq() { cat >/dev/null; local q="$2"; q="${q#.services.\"}"; echo "img/${q%%\"*}"; }
STUBS

plan() {  # plan <svc> <outcome...>
  mkdir -p "$TMP/plan"; printf '%s\n' "${@:2}" > "$TMP/plan/$1"
}
pull() {  # pull [force]: RC, OUT and the pulls per service
  : > "$TMP/pull_calls"
  OUT="$( ( source "$TMP/pull_stubs.sh"; set -euo pipefail; pull_gvm_images "$@" ) 2>&1 )"; RC=$?
}
pulls_of() { grep -cxF "compose pull $1" "$TMP/pull_calls"; }
reset_plans() { rm -rf "$TMP/plan"; }

reset_plans; pull true
eq "every image pulls: returns 0" "$RC" "0"
eq "gvm-vt pulled once" "$(pulls_of gvm-vt)" "1"
eq "gvm-postgres pulled once" "$(pulls_of gvm-postgres)" "1"
eq "gvmd, which has no gvm- prefix, pulled once" "$(pulls_of gvmd)" "1"
eq "a service that is not GVM is not pulled" "$(pulls_of webapp)" "0"
has "says so" "All GVM images pulled successfully." "$OUT"

reset_plans; plan gvm-vt 404; plan gvmd 404; pull true
eq "an image the registry no longer has: returns 1" "$RC" "1"
eq "a 'not found' is not retried" "$(pulls_of gvm-vt)" "1"
eq "the next image is still pulled" "$(pulls_of gvm-postgres)" "1"
has "names the images that failed" "Could not pull these GVM images: gvm-vt gvmd" "$OUT"
has "shows the registry's own error" "gvm-vt: Error response from daemon: unknown: artifact community/gvm-vt@sha256:5eec not found" "$OUT"
has "says a retry will not help" "retrying will not help" "$OUT"
has "and that update brings the current names" "./redamon.sh update brings the current image names" "$OUT"
lacks "no Docker+Go hint for a 404" "moby/moby#49513" "$OUT"
lacks "no retry line" "retrying:" "$OUT"

reset_plans; plan gvmd eof eof ok; pull true
eq "an 'unexpected EOF' that passes: returns 0" "$RC" "0"
eq "it is retried until it passes" "$(pulls_of gvmd)" "3"
has "each retry shows the error" "Pull failed for gvmd (attempt 2/5), retrying: Error response from daemon: unexpected EOF" "$OUT"

reset_plans; plan gvm-postgres eof; pull true
eq "an 'unexpected EOF' every time: returns 1" "$RC" "1"
eq "after five attempts" "$(pulls_of gvm-postgres)" "5"
has "the Docker+Go hint is shown for it" "moby/moby#49513" "$OUT"
lacks "and not the not-found line" "retrying will not help" "$OUT"

reset_plans; plan gvm-vt 404
OUT="$( ( source "$TMP/pull_stubs.sh"; set -euo pipefail
          if ! pull_gvm_images true; then echo "FALLBACK"; fi; echo "CONTINUED" ) 2>&1 )"
has "under set -e the caller's fallback runs" "FALLBACK" "$OUT"
has "and the caller goes on" "CONTINUED" "$OUT"

reset_plans
PRESENT="img/gvm-vt img/gvm-postgres img/gvmd" pull
eq "every image present: returns 0" "$RC" "0"
eq "and pulls nothing" "$(grep -c '^compose pull' "$TMP/pull_calls")" "0"
PRESENT="img/gvm-vt img/gvmd" pull
eq "one image missing: pulls" "$(pulls_of gvm-postgres)" "1"

# =============================================================================
section "every call site handles a failed pull"
# A bare call under redamon.sh's set -e is an exit at the first failed pull.
bare="$(grep -nE '(^|[^_[:alnum:]])pull_gvm_images([^_[:alnum:]]|$)' "$REPO_ROOT/redamon.sh" \
        | grep -vE '^[0-9]+:[[:space:]]*#' | grep -vE '^[0-9]+:pull_gvm_images\(\)' \
        | grep -vE '(if !? *|\|\| *|&& *!? *)pull_gvm_images|pull_gvm_images[^#]*\|\|' || true)"
eq "no bare pull_gvm_images call" "$bare" ""
for fn in cmd_install cmd_up cmd_up_dev cmd_update; do
  body="$(source "$REPO_ROOT/redamon.sh"; declare -f "$fn")"
  grep -q 'pull_gvm_images' <<< "$body" && pass "$fn pulls the GVM images" || fail "$fn: no pull_gvm_images"
done
for fn in cmd_install cmd_up cmd_up_dev; do
  body="$(source "$REPO_ROOT/redamon.sh"; declare -f "$fn")"
  has "$fn: says it starts without GVM" "_warn_starting_without_gvm" "$body"
done

# =============================================================================
# The real cmd_up and cmd_update, stubbed around them.
W="$TMP/cmd"; mkdir -p "$W"
export W
cat > "$W/stubs.sh" <<'STUBS'
# shellcheck disable=SC1090
source "$REPO_ROOT/redamon.sh"
set +e
SCRIPT_DIR="$W"
UPDATE_PENDING_FILE="$W/.update-pending"
LOG="$W/calls.log"
record() { echo "$*" >> "$LOG"; }
info()    { echo "INFO $*"; }
success() { echo "OK $*"; }
warn()    { echo "WARN $*"; }
error()   { echo "ERROR $*"; }
print_banner() { :; }
for fn in _assert_checkout_writable _warn_root_owned_runtime_files _migrate_reorg_layout \
          _migrate_legacy_kbase_flag _kb_export_env _gpu_export_env _gpu_compose_overlay \
          check_prerequisites require_plugin_engine _restore_runtime_tracked_files \
          preflight_ram_gate export_version ensure_auth_secrets ensure_wiki_checkout \
          mcp_server_preflight ensure_volume_ownership ensure_db_secrets ensure_gvm_secret \
          ensure_osv_db ensure_sca_intel _map_plugin_consumers _update_resume_hint \
          export_resource_caps reconcile_gvm_admin_password verify_core_running \
          _confirm_root _urlscan_backfill_once _old_page_cache_volume_remove_once \
          ensure_logs_dir _refuse_stale_images ensure_core_images setup_zram ensure_tool_images \
          _retire_shared_kali _ensure_pentest_net ensure_admin ensure_capture_proxy_running \
          _reconcile_capture_if_running _converge_running_core prune_dangling_images \
          _remove_unpinned_images_once preflight_disk_gate _plugins_build_runner _plugins_prepare \
          _update_preview _update_pending_base; do
    eval "$fn() { :; }"
done
plugins_converge() { :; }
compose_build() { record "compose_build $*"; return 0; }
is_gvm_enabled() { return 0; }
is_kb_enabled() { return 1; }
get_version() { echo "9.9.9"; }
_disk_free_gb() { echo 500; }
_disk_reserve_gb() { echo 10; }
_docker_disk_path() { echo /; }
_update_pull() { record "PULL"; return 0; }
git() {
    case "$*" in
        *"rev-parse HEAD"*) if [[ -n "${REDAMON_UPDATE_FROM:-}" ]]; then echo newhead; else echo oldhead; fi ;;
        *"diff --name-only"*) printf '%s\n' docker-compose.yml ;;
    esac
    return 0
}
exec() { record "EXEC $*"; exit 0; }
_service_running() { return 0; }
pull_gvm_images() { record "pull_gvm_images $*"; return "${STUB_GVM_PULL_RC:-0}"; }
gvm_up_or_diagnose() { record "gvm_up_or_diagnose $*"; return 0; }
docker() {
    record "docker $*"
    case "$1 ${2:-} ${3:-}" in
        "compose config --services") printf 'gvm-vt\ngvm-postgres\nwebapp\ngvmd\n' ;;
    esac
    return 0
}
STUBS

run() {  # run <cmd> <args...>; RC and OUT set
    : > "$W/calls.log"; rm -f "$W/.update-pending"
    OUT="$( (
        # shellcheck disable=SC1091
        source "$W/stubs.sh"; set -euo pipefail
        "$@"
    ) 2>&1 </dev/null)"; RC=$?
}
calls() { cat "$W/calls.log"; }
CORE_SERVICES="$(source "$REPO_ROOT/redamon.sh"; echo "$CORE_SERVICES")"

section "cmd_up"
STUB_GVM_PULL_RC=0 run cmd_up
eq "pull succeeds: exits 0" "$RC" "0"
has "GVM starts with the stack" "gvm_up_or_diagnose" "$(calls)"
STUB_GVM_PULL_RC=1 run cmd_up
eq "pull fails: exits 0" "$RC" "0"
has "the core services start" "docker compose up -d $CORE_SERVICES" "$(calls)"
lacks "GVM is not started" "gvm_up_or_diagnose" "$(calls)"
has "it says it starts without GVM" "WARN Starting without GVM" "$OUT"
has "and how to retry" "./redamon.sh up pulls the GVM images again." "$OUT"
has "the stack is announced ready" "RedAmon is ready!" "$OUT"

section "cmd_update, a release that changed docker-compose.yml"
STUB_GVM_PULL_RC=0 REDAMON_UPDATE_FROM=oldhead run cmd_update
eq "pull succeeds: exits 0" "$RC" "0"
has "the images are pulled again" "pull_gvm_images true" "$(calls)"
has "and GVM recreated on them" "gvm_up_or_diagnose --force-recreate" "$(calls)"
STUB_GVM_PULL_RC=1 REDAMON_UPDATE_FROM=oldhead run cmd_update
eq "pull fails: the update still exits 0" "$RC" "0"
has "the core services were recreated" "docker compose up -d $CORE_SERVICES" "$(calls)"
lacks "GVM is not recreated on images it does not have" "gvm_up_or_diagnose" "$(calls)"
has "it says GVM was not updated" "WARN GVM was not updated" "$OUT"
has "the update finishes" "OK Updated to v9.9.9!" "$OUT"
lacks "and does not say it stopped" "did NOT finish" "$OUT"
[[ -f "$W/.update-pending" ]] && fail "the pending marker is kept" || pass "the pending marker is cleared"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
