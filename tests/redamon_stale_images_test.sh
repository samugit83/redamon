#!/usr/bin/env bash
# =============================================================================
# Images older than the code. The orchestrator's code is mounted from the checkout,
# the webapp and agent are baked images: after an update that stopped past its
# `git pull`, or a manual pull, a restart runs the new orchestrator beside the old
# webapp. A webapp from before 7.8 mints no job credential, so every scan start
# came back 403 job_credential_missing, with nothing pointing at the cause.
#   - `up` refuses while an update's marker says the services were not restarted,
#     or while the webapp image's org.redamon.version label names another release;
#     a marker whose core services already run the update (a failed Kali build)
#     only warns, as do an unknown label and REDAMON_SKIP_IMAGE_CHECK=1; `up dev`
#     only warns;
#   - the re-exec'd update names the release it updates from (VERSION at the
#     pre-pull commit, not the already-pulled file), and a disk or RAM refusal
#     says the images are still that release and how to finish;
#   - the marker gains `core-current` once the core services run the new images;
#   - a re-exec'd update that stops for any reason it did not explain itself (a
#     failed build, a write `set -e` ends on) says last that it did not finish;
#   - `status` names a stopped update, or a webapp image of another release;
#   - nothing to pull, but a webapp image of an earlier release (a manual pull):
#     the update rebuilds from the commit that release started at, found in real
#     git history; a release not behind this checkout is refused with the rebuild;
#   - something pulled, but the webapp image is older than the release the update
#     starts from (a manual pull, then update): the same lookup widens the diff, and
#     a release not behind the start only warns;
#   - the recon image's entrypoint and package lock, and the broker's broker.py (its
#     container first, then its image), read out and compared with the checkout:
#     `update` rebuilds the one that differs, with or without something to pull,
#     and `status` names it.
#
# redamon.sh is sourced (its BASH_SOURCE guard stops the dispatch); the real
# cmd_up, cmd_up_dev and cmd_update run against a stubbed `docker`, `git` and
# `compose_build` under redamon.sh's own `set -euo pipefail`. The release lookup
# runs against a throwaway git repository. No Docker, no network.
# Run:  bash tests/redamon_stale_images_test.sh
# =============================================================================
set -uo pipefail

command -v git >/dev/null 2>&1 || { echo "CANNOT RUN: git is required"; exit 77; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0; FAIL=0
ok()    { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad()   { FAIL=$((FAIL+1)); printf '  FAIL %s (got: %s want: %s)\n' "$1" "$2" "$3"; }
eq()    { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }
has()   { if grep -qF -- "$2" <<<"$3"; then ok "$1"; else bad "$1" "absent" "$2"; fi; }
hasnt() { if grep -qF -- "$2" <<<"$3"; then bad "$1" "present" "absent: $2"; else ok "$1"; fi; }
section() { printf '\n== %s ==\n' "$1"; }

W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
export W REPO_ROOT

cat > "$W/stubs.sh" <<'STUBS'
# shellcheck disable=SC1091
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
for fn in _warn_root_owned_runtime_files _migrate_reorg_layout \
          _migrate_legacy_kbase_flag _kb_export_env _gpu_export_env _gpu_compose_overlay \
          check_prerequisites require_plugin_engine _restore_runtime_tracked_files \
          export_version ensure_logs_dir \
          ensure_wiki_checkout mcp_server_preflight ensure_volume_ownership ensure_db_secrets \
          ensure_gvm_secret ensure_osv_db ensure_sca_intel _map_plugin_consumers \
          export_resource_caps reconcile_gvm_admin_password verify_core_running \
          _confirm_root _urlscan_backfill_once _old_page_cache_volume_remove_once \
          ensure_core_images setup_zram ensure_tool_images _ensure_pentest_net \
          _retire_shared_kali _reconcile_capture_if_running \
          ensure_capture_proxy_running; do
    eval "$fn() { :; }"
done
preflight_ram_gate()  { record "RAM_GATE"; return "${STUB_RAM_RC:-0}"; }
preflight_disk_gate() { record "DISK_GATE"; return "${STUB_DISK_RC:-0}"; }
# `up` warns on a nearly full disk, and this suite reads its warnings.
_disk_free_gb() { echo 9999; }
# Both are called bare: a non-zero return ends the update under `set -e`, as the real
# `exit 1` and the real `touch` on an unwritable .env do.
_assert_checkout_writable() { record "WRITABLE_CHECK"; return "${STUB_WRITABLE_RC:-0}"; }
ensure_auth_secrets() { record "AUTH_SECRETS"; return "${STUB_SECRETS_RC:-0}"; }
_plugins_build_runner() { record "PLUGINS_BUILD"; }
_plugins_prepare() { record "PLUGINS_PREPARE"; }
_core_updater_build() { record "CORE_UPDATER_BUILD"; }
_core_updater_prepare() { record "CORE_UPDATER_PREPARE"; }
_core_updater_converge() { record "CORE_UPDATER_CONVERGE"; }
plugins_converge() { record "PLUGINS_CONVERGE"; return "${STUB_CONVERGE_RC:-0}"; }
_update_preview() { record "PREVIEW"; return "${STUB_PREVIEW_RC:-0}"; }
_update_apply_env() { record "APPLY_ENV"; }
_converge_running_core() { record "CONVERGE"; }
ensure_admin() { record "ENSURE_ADMIN"; }
is_gvm_enabled() { return 1; }
is_kb_enabled() { return 1; }
get_version() { echo "9.9.9"; }
_update_pull() { record "PULL"; }
_shared_kali_present() { return 1; }
git() {
    case "$*" in
        *"rev-parse HEAD"*) echo newhead ;;
        *"diff --name-only"*) printf '%s\n' ${STUB_CHANGED:-} ;;
        *"merge-base --is-ancestor"*) return "${STUB_ANCESTOR_RC:-0}" ;;
        *"show oldhead:VERSION"*) echo "9.9.7" ;;
        *"show relcommit:VERSION"*) echo "9.9.8" ;;
        *"log --full-history --reverse"*) printf '%s' "${STUB_RELEASE_LOG:-}" ;;
    esac
    return 0
}
# The re-exec of the pulled script: recorded, and the run ends there.
exec() { record "EXEC REDAMON_UPDATE_FROM=${REDAMON_UPDATE_FROM:-} $*"; exit 0; }
_service_running() { [[ " ${STUB_RUNNING:-postgres webapp agent} " == *" $1 "* ]]; }
docker() {
    record "docker $*"
    if [[ "$1 ${2:-}" == "image inspect" && "$*" == *org.redamon.version* ]]; then
        [[ "${*: -1}" == "${COMPOSE_PROJECT_NAME}-webapp" && "${STUB_WEBAPP_IMAGE:-1}" == 1 ]] || return 1
        printf '%s\n' "${STUB_LABEL-}"
    fi
    return 0
}
compose_build() {
    record "compose_build $*"
    local img
    for img in ${STUB_BUILD_FAILS:-}; do
        [[ " $* " == *" $img "* ]] && return 1
    done
    return 0
}
# The real check reads files out of images; its own section below runs it. Elsewhere
# the docker stub has no files, so it names nothing unless a test says what it finds.
if [[ -n "${STUB_STALE_BAKED+x}" ]]; then
    _stale_baked_services() { record "STALE_BAKED"; printf '%s' "$STUB_STALE_BAKED"; }
fi
STUBS

# run <function> [args...]: OUT and RC set; the marker is left as the test set it.
run() {
    : > "$W/calls.log"
    OUT="$( (
        # shellcheck disable=SC1091
        source "$W/stubs.sh"; set -euo pipefail
        "$@"
    ) 2>&1 </dev/null)"; RC=$?
}
# update [--pulled] [args]: cmd_update; --pulled runs the re-exec'd copy (the pull
# already happened, from `oldhead`). The marker is cleared first unless KEEP_MARKER=1.
update() {
    local from=""
    [[ "${1:-}" == --pulled ]] && { from=oldhead; shift; }
    [[ "${KEEP_MARKER:-0}" == 1 ]] || rm -f "$W/.update-pending"
    : > "$W/calls.log"
    OUT="$( (
        # shellcheck disable=SC1091
        source "$W/stubs.sh"; set -euo pipefail
        if [[ -n "$from" ]]; then export REDAMON_UPDATE_FROM="$from"; else unset REDAMON_UPDATE_FROM; fi
        cmd_update "$@"
    ) 2>&1 </dev/null)"; RC=$?
}
calls()   { cat "$W/calls.log"; }
count()   { grep -cE -- "$1" "$W/calls.log"; }
marker()  { if [[ -f "$W/.update-pending" ]]; then tr '\n' '|' < "$W/.update-pending"; else echo absent; fi; }
STARTED='^docker compose up -d'

export COMPOSE_PROJECT_NAME=staleimg
export STUB_LABEL=9.9.9 STUB_WEBAPP_IMAGE=1 STUB_CHANGED="" STUB_RUNNING="postgres webapp agent"
unset REDAMON_SKIP_IMAGE_CHECK

# =============================================================================
section "the webapp image's release"
for case in "9.9.9|9.9.9" "8.0.2|8.0.2" "7.10.1|7.10.1" "8.1.0-rc1|8.1.0-rc1" \
            "0.0.0|" "|" "<no value>|" "docker image inspect -f x|" "8|" "8.0.2;rm|"; do
    STUB_LABEL="${case%%|*}" run _webapp_image_version
    eq "label '${case%%|*}' reads as '${case#*|}'" "$OUT" "${case#*|}"
done
STUB_WEBAPP_IMAGE=0 run _webapp_image_version
eq "no webapp image: unknown" "$OUT" ""
has "it inspects this project's webapp image" "org.redamon.version" "$(grep -F 'image inspect' "$W/calls.log")"
has "by this project's name" "staleimg-webapp" "$(grep -F 'image inspect' "$W/calls.log")"

# =============================================================================
section "up over images of this release"
rm -f "$W/.update-pending"
run cmd_up
eq "up exits 0" "$RC" "0"
eq "and starts the stack" "$(count "$STARTED")" "1"
hasnt "without a warning" "WARN" "$OUT"
for label in 0.0.0 ""; do
    STUB_LABEL="$label" run cmd_up
    eq "an unknown release ('$label') starts it too" "$RC" "0"
done
STUB_WEBAPP_IMAGE=0 run cmd_up
eq "so does a missing image (ensure_core_images names that)" "$RC" "0"

# =============================================================================
section "up over a webapp image of another release (a manual git pull)"
STUB_LABEL=9.9.8 run cmd_up
[[ "$RC" -ne 0 ]] && ok "up refuses" || bad "up over an older webapp image" "exit 0" "non-zero"
eq "and starts nothing" "$(count "$STARTED")" "0"
has "naming both releases" "The webapp image was built for v9.9.8, but this checkout is v9.9.9" "$OUT"
has "and the fix" "Rebuild and start: ./redamon.sh update" "$OUT"
has "and the way past it" "REDAMON_SKIP_IMAGE_CHECK=1" "$OUT"
eq "before the RAM gate: its override must not lead here" "$(count '^RAM_GATE$')" "0"
STUB_LABEL=10.0.0 run cmd_up
[[ "$RC" -ne 0 ]] && ok "a newer image (an older checkout) is refused too" || bad "a newer image" "exit 0" "non-zero"
REDAMON_SKIP_IMAGE_CHECK=1 STUB_LABEL=9.9.8 run cmd_up
eq "REDAMON_SKIP_IMAGE_CHECK=1 starts it" "$RC" "0"
eq "it does start" "$(count "$STARTED")" "1"
printf 'REDAMON_SKIP_IMAGE_CHECK=1\n' > "$W/.env"
STUB_LABEL=9.9.8 run cmd_up
eq "so does REDAMON_SKIP_IMAGE_CHECK=1 in .env" "$RC" "0"
printf 'REDAMON_SKIP_IMAGE_CHECK=\n' > "$W/.env"
STUB_LABEL=9.9.8 run cmd_up
[[ "$RC" -ne 0 ]] && ok "an empty REDAMON_SKIP_IMAGE_CHECK= in .env still checks" || bad "an empty knob" "exit 0" "non-zero"
rm -f "$W/.env"

# =============================================================================
section "up after an update that stopped before restarting the services"
printf 'oldhead\n' > "$W/.update-pending"
run cmd_up
[[ "$RC" -ne 0 ]] && ok "up refuses" || bad "up over a stopped update" "exit 0" "non-zero"
eq "and starts nothing" "$(count "$STARTED")" "0"
has "saying the update stopped" "An update to v9.9.9 stopped before it restarted the services" "$OUT"
has "and how to finish it" "Finish the update: ./redamon.sh update" "$OUT"
eq "before the RAM gate" "$(count '^RAM_GATE$')" "0"
eq "the marker is left for the update to finish" "$(marker)" "oldhead|"
STUB_LABEL=9.9.9 run cmd_up
[[ "$RC" -ne 0 ]] && ok "even when the webapp image is current (the agent may not be)" || bad "a current webapp, stopped update" "exit 0" "non-zero"
REDAMON_SKIP_IMAGE_CHECK=1 run cmd_up
eq "REDAMON_SKIP_IMAGE_CHECK=1 starts it" "$RC" "0"
has "with the warning" "WARN An update stopped before it finished" "$OUT"

printf 'oldhead\ncore-current\n' > "$W/.update-pending"
run cmd_up
eq "a marker whose core services run the update: up starts" "$RC" "0"
has "warning what is left" "WARN An update did not finish: the core services run it" "$OUT"
has "and how to finish it" "Run ./redamon.sh update to finish it." "$OUT"
STUB_LABEL=9.9.8 run cmd_up
[[ "$RC" -ne 0 ]] && ok "but an older webapp image is still refused" || bad "core-current, older webapp" "exit 0" "non-zero"

printf 'oldhead\n' > "$W/.update-pending"
STUB_LABEL=9.9.8 run cmd_up_dev
eq "up dev only warns: its webapp runs from the source tree" "$RC" "0"
has "the warning" "WARN An update stopped before it finished" "$OUT"
rm -f "$W/.update-pending"

# =============================================================================
section "the re-exec'd update names the release it updates from"
STUB_CHANGED=webapp/src/app/page.tsx update --pulled
eq "a finished update exits 0" "$RC" "0"
has "the current release is the pre-pull one" "INFO Current version: v9.9.7" "$OUT"
has "and the update says from what to what" "INFO Updating v9.9.7 -> v9.9.9" "$OUT"
eq "the marker is gone" "$(marker)" "absent"

STUB_CHANGED=webapp/src/app/page.tsx STUB_DISK_RC=1 update --pulled
[[ "$RC" -ne 0 ]] && ok "a disk refusal ends non-zero" || bad "a disk refusal" "exit 0" "non-zero"
has "saying the images are still the old release" "the images are still v9.9.7" "$OUT"
hasnt "not that the new one is installed and running" "still installed and running" "$OUT"
has "with the way to finish" "run ./redamon.sh update" "$OUT"
eq "nothing is built" "$(count '^compose_build')" "0"
eq "the marker keeps the pre-pull commit, on its own" "$(marker)" "oldhead|"

STUB_RAM_RC=1 update --pulled
[[ "$RC" -ne 0 ]] && ok "a RAM refusal ends non-zero" || bad "a RAM refusal" "exit 0" "non-zero"
has "saying the images are still the old release" "the images are still v9.9.7" "$OUT"
has "with the way to finish" "run ./redamon.sh update" "$OUT"
eq "the marker keeps the pre-pull commit, on its own" "$(marker)" "oldhead|"
run cmd_up
[[ "$RC" -ne 0 ]] && ok "and up refuses until the update finishes" || bad "up after a RAM refusal" "exit 0" "non-zero"

# =============================================================================
section "the marker records when the core services run the new images"
STUB_CHANGED=webapp/src/app/page.tsx STUB_BUILD_FAILS=webapp update --pulled
[[ "$RC" -ne 0 ]] && ok "a webapp build that fails ends the update" || bad "a failed webapp build" "exit 0" "non-zero"
eq "the marker says nothing was restarted" "$(marker)" "oldhead|"
eq "and nothing was" "$(count "$STARTED")" "0"

STUB_CHANGED=webapp/src/app/page.tsx STUB_CONVERGE_RC=1 update --pulled
[[ "$RC" -ne 0 ]] && ok "plugin services that fail to converge end the update" || bad "a failed plugin convergence" "exit 0" "non-zero"
eq "after the core services were restarted" "$(count '^docker compose up -d --no-deps webapp$')" "1"
eq "so the marker says the core runs it" "$(marker)" "oldhead|core-current|"
run cmd_up
eq "and up starts" "$RC" "0"

printf 'oldhead\ncore-current\n' > "$W/.update-pending"
KEEP_MARKER=1 STUB_DISK_RC=1 STUB_CHANGED=webapp/src/app/page.tsx update --pulled
eq "a resumed update is unfinished again until it restarts them" "$(marker)" "oldhead|"

printf 'oldhead\ncore-current\n' > "$W/.update-pending"
KEEP_MARKER=1 update
has "the next update resumes from the marker's first line" "EXEC REDAMON_UPDATE_FROM=oldhead" "$(calls)"
hasnt "never from the whole file" "core-current" "$(grep '^EXEC' "$W/calls.log")"
rm -f "$W/.update-pending"

# =============================================================================
section "an update that stops after its pull says it did not finish"
# The field report: a root-owned .env stopped the re-exec'd copy on a bare `touch`, and
# the only output was touch's own line. The update looked finished, and `status` showed
# the new VERSION over three-week-old containers.
NOTICE="ERROR The update to v9.9.9 did NOT finish"
WEB=webapp/src/app/page.tsx
STUB_CHANGED=$WEB update --pulled
hasnt "a finished update says nothing of it" "did NOT finish" "$OUT"

STUB_CHANGED=$WEB STUB_SECRETS_RC=1 update --pulled
[[ "$RC" -ne 0 ]] && ok "a write that fails under set -e ends the update" || bad "a failed .env write" "exit 0" "non-zero"
has "saying the code and the services are on different releases" \
    "$NOTICE: the code is v9.9.9, but the services still run v9.9.7." "$OUT"
has "and how to finish it" "run ./redamon.sh update again: it finishes this update." "$OUT"
[[ "$(tail -n1 <<<"$OUT")" == *"it finishes this update."* ]] \
    && ok "as the last thing it prints" || bad "the notice's place" "$(tail -n1 <<<"$OUT")" "the last line"
eq "nothing is built" "$(count '^compose_build')" "0"
eq "the marker keeps the pre-pull commit" "$(marker)" "oldhead|"

STUB_WRITABLE_RC=1 update --pulled
has "an unwritable checkout found after the pull says it" "$NOTICE" "$OUT"
eq "with the marker already written" "$(marker)" "oldhead|"
STUB_WRITABLE_RC=1 update
[[ "$RC" -ne 0 ]] && ok "before the pull an unwritable checkout stops the update" || bad "an unwritable checkout" "exit 0" "non-zero"
eq "with nothing pulled" "$(count '^PULL$')" "0"
hasnt "and nothing to finish" "did NOT finish" "$OUT"

STUB_CHANGED=$WEB STUB_BUILD_FAILS=webapp update --pulled
has "a failed image build says it" "$NOTICE: the code is v9.9.9" "$OUT"
STUB_CHANGED=$WEB STUB_CONVERGE_RC=1 update --pulled
has "a stop after the core services restarted says what runs" \
    "$NOTICE: the core services run it, but a tool image or the plugin services may not." "$OUT"

STUB_CHANGED=$WEB STUB_DISK_RC=1 update --pulled
hasnt "a disk refusal keeps to its own hint" "did NOT finish" "$OUT"
eq "which says once how to finish" "$(grep -c 'run ./redamon.sh update' <<<"$OUT")" "1"
STUB_CHANGED=$WEB STUB_PREVIEW_RC=1 update --pulled
[[ "$RC" -ne 0 ]] && ok "an operator's no ends the update" || bad "a refused preview" "exit 0" "non-zero"
has "with its own warning" "Run ./redamon.sh update to finish it" "$OUT"
hasnt "and no second one" "did NOT finish" "$OUT"
STUB_CHANGED=$WEB STUB_PREVIEW_RC=2 update --pulled --preview
[[ "$RC" -ne 0 ]] && ok "a preview with no report ends non-zero" || bad "a preview with no report" "exit 0" "non-zero"
hasnt "a preview stops on purpose" "did NOT finish" "$OUT"
STUB_CHANGED=mcp/kali-sandbox/Dockerfile STUB_BUILD_FAILS=kali-sandbox update --pulled
[[ "$RC" -ne 0 ]] && ok "a Kali image that does not build fails the update" || bad "a failed Kali build" "exit 0" "non-zero"
has "with its own message" "The Kali sandbox image did not build" "$OUT"
hasnt "and no second one" "did NOT finish" "$OUT"
rm -f "$W/.update-pending"

# A `sudo` update that stopped leaves the marker root-owned: the re-exec'd copy cannot
# rewrite it, and that stop must say so too.
printf 'stale\n' > "$W/.update-pending"; chmod a-w "$W/.update-pending"
if [[ -w "$W/.update-pending" ]]; then
    echo "  SKIP unwritable-marker case (running as root)"
else
    KEEP_MARKER=1 STUB_CHANGED=$WEB update --pulled
    [[ "$RC" -ne 0 ]] && ok "an unwritable marker stops the update" || bad "an unwritable marker" "exit 0" "non-zero"
    has "and the stop says the update did not finish" "$NOTICE" "$OUT"
fi
chmod u+w "$W/.update-pending"; rm -f "$W/.update-pending"

# =============================================================================
section "status says when the services run older images than the code"
STUB_LABEL=9.9.9 run _status_update_report 9.9.9
eq "images of this release: nothing to say" "$OUT" ""
for label in 0.0.0 ""; do
    STUB_LABEL="$label" run _status_update_report 9.9.9
    eq "an unknown release ('$label'): nothing to say" "$OUT" ""
done
STUB_WEBAPP_IMAGE=0 run _status_update_report 9.9.9
eq "no webapp image: nothing to say (the service list shows it)" "$OUT" ""
STUB_LABEL=9.9.8 run _status_update_report 9.9.9
has "a webapp image of another release is named" \
    "WARN The webapp image was built for v9.9.8, but this checkout is v9.9.9" "$OUT"
has "with the fix" "Run ./redamon.sh update to rebuild it." "$OUT"

printf 'oldhead\n' > "$W/.update-pending"
STUB_LABEL=9.9.8 run _status_update_report 9.9.9
has "a stopped update is named" "WARN An update stopped before it finished" "$OUT"
has "with the way to finish it" "Run ./redamon.sh update to finish it." "$OUT"
hasnt "once: not the image's release as well" "webapp image was built" "$OUT"
printf 'oldhead\ncore-current\n' > "$W/.update-pending"
run _status_update_report 9.9.9
has "an update whose core services run it says what is left" \
    "WARN An update did not finish: the core services run it" "$OUT"

status() {
    : > "$W/calls.log"
    OUT="$( (
        # shellcheck disable=SC1091
        source "$W/stubs.sh"; set -euo pipefail
        for fn in _status_plugins_report _status_core_service_report _status_memory_report \
                  _status_kali_sandboxes; do
            eval "$fn() { :; }"
        done
        _kb_get_faiss_count() { echo 0; }
        _kb_get_neo4j_count() { echo 0; }
        cmd_status
    ) 2>&1 </dev/null)"; RC=$?
}
printf 'oldhead\n' > "$W/.update-pending"
status
eq "status exits 0" "$RC" "0"
has "under the Version line" "WARN An update stopped before it finished" \
    "$(grep -A1 'Version:' <<<"$OUT" | tail -n1)"
eq "and writes nothing: the marker is as it was" "$(marker)" "oldhead|"
rm -f "$W/.update-pending"
status
eq "status of a finished update exits 0" "$RC" "0"
hasnt "and warns of nothing" "WARN" "$OUT"

# =============================================================================
section "nothing to pull, and the webapp image is an earlier release (a manual pull)"
STUB_LABEL=9.9.9 update
eq "a current image: up to date" "$RC" "0"
has "as before" "Already up to date" "$OUT"
eq "no rebuild" "$(count '^EXEC')" "0"
STUB_LABEL=0.0.0 update
has "an unknown release: up to date as before" "Already up to date" "$OUT"

STUB_LABEL=9.9.8 STUB_RELEASE_LOG=$'relcommit\nlatercommit' update
eq "an earlier release: the update goes on" "$RC" "0"
has "rebuilding from the commit that release started at" "EXEC REDAMON_UPDATE_FROM=relcommit" "$(calls)"
has "saying why" "the webapp image was built for v9.9.8" "$OUT"
hasnt "not up to date" "Already up to date" "$OUT"
eq "the services are not recreated from the old images first" "$(count '^APPLY_ENV$')" "0"

STUB_LABEL=9.9.8 STUB_RELEASE_LOG="" update
[[ "$RC" -ne 0 ]] && ok "a release this history never had is refused" || bad "an unknown release" "exit 0" "non-zero"
has "naming the rebuild, with the version baked in" "REDAMON_VERSION=9.9.9 docker compose build docker-broker recon-orchestrator agent webapp" "$OUT"
has "and the start" "./redamon.sh up" "$OUT"
eq "nothing goes on" "$(count '^EXEC|^APPLY_ENV$')" "0"
STUB_LABEL=9.9.8 STUB_RELEASE_LOG=relcommit STUB_ANCESTOR_RC=1 update
[[ "$RC" -ne 0 ]] && ok "so is one that is not behind this checkout" || bad "a release off this history" "exit 0" "non-zero"

# =============================================================================
section "the release lookup in real git history"
R="$W/repo"; mkdir -p "$R"
g() { command git -C "$R" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
g init -q
commit_version() { printf '%s' "$1" > "$R/VERSION"; g add VERSION; g commit -qm "release $1"; g rev-parse HEAD; }
c100="$(commit_version 1.0.0)"
echo work > "$R/file"; g add file; g commit -qm "work on 1.0.0"; c100b="$(g rev-parse HEAD)"
c110="$(commit_version 1.1.0)"
c1100="$(commit_version 1.10.0)"
g checkout -q -b side "$c110"; c150="$(commit_version 1.5.0)"; g checkout -q -
[[ "$(cat "$R/VERSION")" == 1.10.0 ]] || { echo "CANNOT RUN: the fixture repository did not build"; exit 77; }

lookup() {   # lookup <image label>: STALE (the base) and RC set
    OUT="$( (
        # shellcheck disable=SC1091
        source "$W/stubs.sh"; set -euo pipefail
        unset -f git; SCRIPT_DIR="$R"
        get_version() { tr -d '[:space:]' < "$R/VERSION"; }
        STUB_LABEL="$1"
        _stale_webapp_base samehead samehead
        echo "BASE=${STALE_WEBAPP_BASE}"
    ) 2>&1 </dev/null)"; RC=$?
    STALE="$(sed -n 's/^BASE=//p' <<<"$OUT")"
}
lookup 1.0.0
eq "1.0.0: the commit that first wrote it, not the later work on it" "$STALE" "$c100"
[[ "$c100" != "$c100b" ]] && ok "(the two differ)" || bad "fixture" "same" "distinct"
lookup 1.1.0
eq "1.1.0: its own release commit, not 1.10.0's" "$STALE" "$c110"
lookup 1.10.0
eq "the current release: nothing to rebuild" "$STALE" ""
eq "and no refusal" "$RC" "0"
lookup 1.5.0
[[ "$RC" -ne 0 ]] && ok "a release on a branch this checkout is not built on is refused" || bad "1.5.0 off this history" "exit 0" "non-zero"
eq "with no base" "$STALE" ""
lookup 2.0.0
[[ "$RC" -ne 0 ]] && ok "a release this history never had is refused" || bad "2.0.0" "exit 0" "non-zero"
lookup 0.0.0
eq "an unknown release: nothing to rebuild" "$STALE" ""
eq "and no refusal" "$RC" "0"
[[ -n "$c1100" && -n "$c150" ]] || bad "fixture commits" "missing" "present"

# Something was pulled, from 1.1.0 to 1.10.0. The field report: a manual `git pull`
# first, then `update`, whose diff from the pulled head left the images the manual
# pull changed on the release before it.
pulled() {   # pulled <image label>: STALE and RC set, from c110 to c1100
    OUT="$( (
        # shellcheck disable=SC1091
        source "$W/stubs.sh"; set -euo pipefail
        unset -f git; SCRIPT_DIR="$R"
        get_version() { tr -d '[:space:]' < "$R/VERSION"; }
        STUB_LABEL="$1"
        _stale_webapp_base "$c110" "$c1100"
        echo "BASE=${STALE_WEBAPP_BASE}"
    ) 2>&1 </dev/null)"; RC=$?
    STALE="$(sed -n 's/^BASE=//p' <<<"$OUT")"
}
pulled 1.0.0
eq "pulled, image older than the start: rebuild from its release" "$STALE" "$c100"
has "saying why" "INFO The webapp image was built for v1.0.0, before v1.1.0 this update starts from" "$OUT"
pulled 1.1.0
eq "pulled, image of the release it starts from: the pull's diff covers it" "$STALE" ""
eq "with nothing said" "$(grep -c '^INFO\|^WARN\|^ERROR' <<<"$OUT")" "0"
pulled 1.10.0
eq "pulled, image already of the new release: nothing more" "$STALE" ""
for label in 1.5.0 2.0.0; do
    pulled "$label"
    eq "pulled, $label not behind the start: the update goes on" "$RC" "0"
    eq "from the pull's diff alone" "$STALE" ""
    has "warning that it rebuilds only that" "this update rebuilds only what changed since v1.1.0" "$OUT"
done
pulled 0.0.0
eq "pulled, unknown release: nothing" "$STALE" ""
# A release merged from a branch that wrote VERSION itself must not hide the other side's.
# Last in this section: it moves the repository's HEAD.
main_branch="$(g symbolic-ref --short HEAD)"
g checkout -q -b feature "$c110"; commit_version 2.0.0 >/dev/null
g checkout -q "$main_branch"; g merge -q --no-ff -X theirs -m "merge 2.0.0" feature >/dev/null
lookup 1.10.0
eq "a release before a merge that took the other side's VERSION is found" "$STALE" "$c1100"

# =============================================================================
section "images built from other code than the checkout (files read out of them)"
# Each image or container is a directory under $W/img; `docker cp` copies from it.
baked() {   # baked: OUT set to what _stale_baked_services names
    : > "$W/calls.log"
    OUT="$( (
        # shellcheck disable=SC1091
        source "$W/stubs.sh"; set -euo pipefail
        SCRIPT_DIR="$W/co"
        docker() {
            record "docker $*"
            case "$1" in
                create)
                    local ref="${*: -1}" id
                    id="cid-${ref%%:*}"
                    [[ -d "$W/img/$id" ]] || return 1
                    echo "$id" ;;
                cp)   # docker cp <ref>:<path> - streams a tar of the one file
                    local from="$W/img/${2%%:*}${2#*:}"
                    [[ -f "$from" && "$3" == - ]] || return 1
                    tar -cf - -C "$(dirname "$from")" "$(basename "$from")" ;;
            esac
            return 0
        }
        _stale_baked_services
    ) 2>&1 </dev/null)"
}
put() { mkdir -p "$(dirname "$1")"; printf '%s\n' "$2" > "$1"; }
reset_baked() {
    rm -rf "$W/img" "$W/co"
    put "$W/co/recon/entrypoint.sh" entry-v2
    put "$W/co/recon/requirements.lock" lock-v2
    put "$W/co/services/docker_broker/broker.py" broker-v2
    put "$W/img/cid-redamon-recon/app/entrypoint.sh" entry-v2
    put "$W/img/cid-redamon-recon/app/.image-inputs/requirements.lock" lock-v2
    put "$W/img/cid-redamon-docker-broker/app/broker.py" broker-v2
    put "$W/img/redamon-docker-broker/app/broker.py" broker-v2
    mkdir -p "$W/img/cid-redamon-agent"
}
reset_baked; baked
eq "every file matches: nothing named" "$OUT" ""
has "an image is read without pulling it" "docker create --pull never redamon-recon:latest" "$(calls)"
eq "and every container it created is removed" "$(count '^docker create')" "$(count '^docker rm -v cid-')"

reset_baked; put "$W/img/cid-redamon-recon/app/entrypoint.sh" entry-v1; baked
eq "the recon image's entrypoint differs: recon" "$OUT" "recon"
reset_baked; put "$W/img/cid-redamon-recon/app/.image-inputs/requirements.lock" lock-v1; baked
eq "its package lock differs: recon" "$OUT" "recon"
reset_baked; rm "$W/img/cid-redamon-recon/app/.image-inputs/requirements.lock"; baked
eq "an image built before the lock was baked, same entrypoint: nothing" "$OUT" ""
reset_baked; rm -rf "$W/img/cid-redamon-recon"; baked
eq "no recon image: nothing (it is built when missing)" "$OUT" ""
eq "and nothing to remove" "$(count '^docker rm -v cid-redamon-recon')" "0"

reset_baked; put "$W/img/redamon-docker-broker/app/broker.py" broker-v1; baked
eq "a broker container from older code, over a current image: docker-broker" "$OUT" "docker-broker"
reset_baked; rm -rf "$W/img/redamon-docker-broker"; put "$W/img/cid-redamon-docker-broker/app/broker.py" broker-v1; baked
eq "no broker container, an older image: docker-broker" "$OUT" "docker-broker"
reset_baked; rm -rf "$W/img/redamon-docker-broker" "$W/img/cid-redamon-docker-broker"; baked
eq "no broker at all: nothing" "$OUT" ""

reset_baked; put "$W/img/cid-redamon-recon/app/entrypoint.sh" entry-v1
put "$W/img/redamon-docker-broker/app/broker.py" broker-v1; baked
eq "both: both, recon first" "$OUT" "recon docker-broker"

# The Core plugins an image was built with: an update that stopped after it put a newer
# one in place leaves images with the older one, and nothing in its diff says so.
RECORD=opt/redamon/core-plugins/installed.json
record_of() { printf '{\n  "plugins": [\n    {\n      "id": "example-core-plugin",\n      "version": "%s"\n    }\n  ]\n}' "$1"; }
with_plugin() {   # <in the checkout> <in recon> <in the agent>
    reset_baked
    put "$W/co/core-plugins/installed.json" "$(record_of "$1")"
    put "$W/img/cid-redamon-recon/$RECORD" "$(record_of "$2")"
    put "$W/img/cid-redamon-agent/$RECORD" "$(record_of "$3")"
}
with_plugin 1.1.0 1.1.0 1.1.0; baked
eq "the images have the plugin of the checkout: nothing" "$OUT" ""
with_plugin 1.1.0 1.0.0 1.0.0; baked
eq "both have an older one: both" "$OUT" "recon agent"
with_plugin 1.1.0 1.1.0 1.0.0; baked
eq "only the agent has: the agent" "$OUT" "agent"
with_plugin 1.1.0 1.0.0 1.1.0; put "$W/img/cid-redamon-recon/app/entrypoint.sh" entry-v1; baked
eq "recon for two reasons: named once" "$OUT" "recon"
with_plugin 1.1.0 1.1.0 1.1.0; rm "$W/co/core-plugins/installed.json"; baked
eq "the last plugin is gone from the checkout: both" "$OUT" "recon agent"
with_plugin 1.1.0 1.1.0 1.1.0; rm -r "$W/img/cid-redamon-agent/opt"; baked
eq "an image without the plugin that the checkout has" "$OUT" "agent"
eq "and every container it created is removed" "$(count '^docker create')" "$(count '^docker rm -v cid-')"
rm -rf "$W/img" "$W/co"

# =============================================================================
section "update and status over images built from other code"
STUB_STALE_BAKED="" update
has "nothing stale, nothing to pull: up to date" "Already up to date" "$OUT"
STUB_STALE_BAKED=recon update
eq "nothing to pull but a stale recon image: the update goes on" "$RC" "0"
has "into the rebuild" "EXEC REDAMON_UPDATE_FROM=newhead" "$(calls)"
has "saying why" "these images were built from other code than this checkout: recon" "$OUT"
hasnt "not up to date" "Already up to date" "$OUT"
eq "nothing is recreated from the old images first" "$(count '^APPLY_ENV$')" "0"

STUB_STALE_BAKED="recon docker-broker" update --pulled
eq "the rebuild exits 0" "$RC" "0"
has "it builds the recon image" "compose_build --profile tools build recon" "$(calls)"
has "and the broker" "compose_build build docker-broker" "$(calls)"
has "and recreates the broker" "docker compose up -d --no-deps docker-broker" "$(calls)"
STUB_STALE_BAKED=recon STUB_CHANGED="recon/main.py" update --pulled
eq "named once when the diff names it too" "$(grep -c 'build recon' "$W/calls.log")" "1"

STUB_STALE_BAKED="recon agent" update --pulled
eq "an agent image with another plugin: the rebuild exits 0" "$RC" "0"
has "it builds the agent" "agent" "$(grep '^compose_build' "$W/calls.log")"

STUB_STALE_BAKED=recon run _status_update_report 9.9.9
has "status names it" "WARN These images were built from other code than this checkout: recon." "$OUT"
has "with the fix" "Run ./redamon.sh update to rebuild them." "$OUT"
STUB_STALE_BAKED="" run _status_update_report 9.9.9
eq "and says nothing when none is" "$OUT" ""

# The repository's own history: every release VERSION ever held finds a commit
# whose VERSION is that release (skips when this checkout has no history).
if [[ "$(command git -C "$REPO_ROOT" rev-list --count HEAD 2>/dev/null || echo 0)" -gt 1 ]]; then
    for v in 7.7.2 8.0.0 8.2.0; do
        c="$(command git -C "$REPO_ROOT" log --full-history --reverse --format=%H -G"^${v//./\\.}\$" -- VERSION 2>/dev/null)"; c="${c%%$'\n'*}"
        if [[ -z "$c" ]]; then
            ok "this checkout has no $v in its history (shallow clone): nothing to check"
            continue
        fi
        eq "this repository: $v resolves to a commit whose VERSION is $v" \
           "$(command git -C "$REPO_ROOT" show "$c:VERSION" | tr -d '[:space:]')" "$v"
    done
fi

echo
printf 'redamon stale images suite: passed %d, failed %d\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
