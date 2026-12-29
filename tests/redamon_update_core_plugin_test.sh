#!/usr/bin/env bash
# =============================================================================
# ./redamon.sh update with a Core plugin installed: whether each plugin can follow is
# asked after the fetch and before the merge.
# Run:  bash tests/redamon_update_core_plugin_test.sh
#
# WHY THIS MATTERS: `update` merges and then re-executes the new script. A plugin that does
# not work with the new version, found only then, would leave a checkout of one version, images
# of another and no way back. So on a refusal nothing may have changed, and a server with no
# Core plugin must update exactly as it always did.
#
# Real git repositories in a temp folder; a stand-in for `docker` that records each call. The
# updater's and the webapp's answers are given by the test.
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v git >/dev/null 2>&1 || { echo "CANNOT RUN  git not installed"; exit 77; }
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s (got: %s want: %s)\n' "$1" "$2" "$3"; }
eq()  { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }
has()   { if grep -qF -- "$2" <<<"$3"; then ok "$1"; else bad "$1" "$(tail -4 <<<"$3" | tr '\n' '|')" "$2"; fi; }
hasnt() { if grep -qF -- "$2" <<<"$3"; then bad "$1" "present" "absent: $2"; else ok "$1"; fi; }
section() { printf '\n== %s ==\n' "$1"; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/redamon core.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
UP="$WORK/upstream"; ROOT="$WORK/clone"
export CALLS="$WORK/calls.log" GIT_CONFIG_GLOBAL=/dev/null
mkdir -p "$WORK/bin"
printf '#!/bin/sh\necho "docker $*" >> "$CALLS"\nexit 0\n' > "$WORK/bin/docker"
printf '#!/bin/sh\necho "git $*" >> "$CALLS"\nexec %s "$@"\n' "$(command -v git)" > "$WORK/bin/git"
chmod +x "$WORK/bin/docker" "$WORK/bin/git"
g() { git -C "$1" -c user.email=t@example.invalid -c user.name=t -c commit.gpgsign=false "${@:2}"; }

fresh() {   # an upstream one release ahead of its clone, which has two Core plugins
    rm -rf "$UP" "$ROOT"
    git init -q --initial-branch=master "$UP"
    mkdir -p "$UP/core_hooks" "$UP/core-plugins"
    cp "$REPO_ROOT/redamon.sh" "$UP/"
    echo 1.0.0 > "$UP/VERSION"
    echo 'CORE_HOOKS_VERSION = "1.0.0"' > "$UP/core_hooks/version.py"
    printf 'core-plugins/*\n!core-plugins/README.md\n.update-pending\nlogs/\n' > "$UP/.gitignore"
    touch "$UP/core-plugins/README.md" "$UP/docker-compose.yml" "$UP/docker-compose.core-updater.yml"
    g "$UP" add -A; g "$UP" commit -qm base
    git clone -q "$UP" "$ROOT"
    echo 2.0.0 > "$UP/VERSION"
    printf '"""The contract."""\nCORE_HOOKS_VERSION = "1.4.0"\n' > "$UP/core_hooks/version.py"
    g "$UP" commit -qam release-2.0.0
    BEFORE="$(git -C "$ROOT" rev-parse HEAD)"; NEW="$(git -C "$UP" rev-parse HEAD)"
}
plugins() {
    local id sep=""
    [[ $# -gt 0 ]] || { rm -f "$ROOT/core-plugins/installed.json"; return; }
    { printf '{\n  "plugins": [\n'; for id in "$@"; do printf '%s    {\n      "id": "%s",\n      "version": "1.0.0"\n    }' "$sep" "$id"; sep=$',\n'; done; printf '\n  ]\n}\n'; } \
        > "$ROOT/core-plugins/installed.json"
}

# `update` up to the moment it would start the new script. OUTSIDE: the plugins the updater says do not
# work with the new version. COVERING: the webapp's answers.
update() {
    : > "$CALLS"
    OUT="$( (
        PATH="$WORK/bin:$PATH"
        # shellcheck disable=SC1091
        source "$ROOT/redamon.sh"
        for fn in ensure_logs_dir require_plugin_engine _migrate_reorg_layout _migrate_legacy_kbase_flag check_prerequisites \
                  print_banner ensure_wiki_checkout _kb_export_env _gpu_export_env _gpu_compose_overlay; do eval "$fn() { :; }"; done
        _shared_kali_present() { return 1; }; _stale_baked_services() { :; }
        _core_updater_ready() { [[ -z "${UPDATER_BROKEN:-}" ]]; }
        _core_updater_run() {
            echo "updater ${*:2}" >> "$CALLS"
            case "$2" in
                check-range)
                    eval "${AFTER_CHECK:-}"
                    [[ -z "${MEANWHILE:-}" ]] || { echo 3.0.0 > "$UP/VERSION"; g "$UP" commit -qam release-3.0.0; }
                    [[ -n "${OUTSIDE:-}" ]] || return "${RANGE_RC:-0}"; printf '%s\n' "$OUTSIDE"; return 4 ;;
                remove) [[ -z "${REMOVE_FAILS:-}" ]] || return 1
                    grep -v "\"$3\"" "$SCRIPT_DIR/core-plugins/installed.json" > "$SCRIPT_DIR/x"; mv "$SCRIPT_DIR/x" "$SCRIPT_DIR/core-plugins/installed.json" ;;
            esac
        }
        _core_update_covering() { echo "webapp $*" >> "$CALLS"; [[ -n "${COVERING:-}" ]] || return 1; printf '%s\n' "$COVERING"; }
        exec() { echo "NEW SCRIPT $* | CF=${COMPOSE_FILE:-} | RECORD=${REDAMON_CORE_RECORD-unset}"; exit 0; }
        _core_compose_overlay
        cmd_update "$@"
    ) 2>&1 </dev/null)"; RC=$?
}
head_is() { eq "$1" "$(git -C "$ROOT" rev-parse HEAD):$(git -C "$ROOT" status --porcelain)" "$2:"; }
line_of() { grep -nF -- "$1" "$CALLS" | head -1 | cut -d: -f1; }
refused() { [[ "$RC" -ne 0 ]] && ok "$1: refused" || bad "$1: refused" "exit 0" "non-zero"; head_is "$1: nothing was merged" "$BEFORE"; }

section "without a Core plugin"
fresh; plugins
update
head_is "it is merged" "$NEW"
has "and the new script goes on" "NEW SCRIPT bash $ROOT/redamon.sh update" "$OUT"
eq "with one pull and no question" "$(grep -c '^git .* pull --ff-only' "$CALLS"):$(grep -cE '^git .* (fetch|merge|show)|^updater|^webapp' "$CALLS")" "1:0"

section "with plugins that work with the new version"
fresh; plugins example second
update
head_is "it is merged" "$NEW"
has "the updater was asked about what is coming, not about what is here" "updater check-range 2.0.0 1.4.0" "$(cat "$CALLS")"
fetched="$(line_of ' fetch')"; asked="$(line_of 'updater check-range')"; merged="$(line_of ' merge --ff-only')"
[[ -n "$fetched" && -n "$asked" && -n "$merged" && "$fetched" -lt "$asked" && "$asked" -lt "$merged" ]] \
    && ok "fetched, asked, merged" || bad "the order" "fetched=$fetched asked=$asked merged=$merged" "increasing"
eq "the webapp has nothing to look for" "$(grep -c '^webapp ' "$CALLS")" "0"

section "what came out between the question and the merge is left for the next update"
fresh; plugins example
MEANWHILE=1 update
eq "a newer one is out by now" "$(cat "$UP/VERSION")" "3.0.0"
eq "the version that was asked about is the one that came" "$(cat "$ROOT/VERSION")" "2.0.0"

fresh; plugins example
echo local > "$ROOT/notes.txt"
cp "$UP/VERSION" "$WORK/v"; echo theirs > "$UP/notes.txt"; g "$UP" add notes.txt; g "$UP" commit -qm adds-notes
AFTER_CHECK='g "$UP" rm -q notes.txt' MEANWHILE=1 update
eq "a local file in the way of it, but not of the newer one: nothing comes" \
   "$([[ $RC -ne 0 ]] && echo refused):$(git -C "$ROOT" rev-parse HEAD)" "refused:$BEFORE"

section "nothing new"
fresh; git -C "$ROOT" pull -q --ff-only; plugins example
update
eq "one question all the same: an update that stopped may have left a plugin to replace" "$RC:$(grep -c '^updater' "$CALLS"):$(grep -c '^webapp' "$CALLS")" "0:1:0"
OUTSIDE="example 1.0.0" COVERING="example none" update
eq "a plugin that does not work with what is here stops it" "$([[ $RC -ne 0 ]] && echo refused)" "refused"

section "with a plugin that does not"
fresh; plugins example second
OUTSIDE="example 1.0.0" COVERING="example covered 1.3.0" update
head_is "one that has a version that does: merged" "$NEW"
has "and it says which" "example 1.3.0, which works with v2.0.0, is installed with this update" "$OUT"
has "the webapp was asked about the new version, and for that plugin alone" "webapp 2.0.0 1.4.0 example." "$(sed 's/$/./' "$CALLS")"
for answer in "example access_ended|Paste a new one on the Plugins page" "example unreachable|GitHub did not answer" "example none|no version of it" \
              "example refused|docker compose logs webapp" "example busy|another operation on a Core plugin" \
              "|RedAmon could not look" "second covered 1.0.0|RedAmon could not look" "example what|RedAmon could not look" "example covered|RedAmon could not look"; do
    fresh; plugins example second
    OUTSIDE="example 1.0.0" COVERING="${answer%%|*}" update
    refused "'${answer%%|*}'"
    has "'${answer%%|*}': why" "${answer#*|}" "$OUT"
    has "'${answer%%|*}': the plugin and the way on" "./redamon.sh update --without-core-plugin example" "$OUT"
done
fresh; plugins example second
OUTSIDE=$'example 1.0.0\nsecond 1.0.0' COVERING=$'example covered 1.3.0\nsecond none' update
refused "one of two that has none"
has "only that one is in the way" "update --without-core-plugin second" "$OUT"

section "an update that would stop at the merge"
fresh; plugins example
echo 9.9.9 > "$ROOT/VERSION"
OUTSIDE="example 1.0.0" COVERING="example covered 1.3.0" update
eq "a local change in the way: no version is staged for an update that does not come" \
   "$([[ $RC -ne 0 ]] && echo refused):$(grep -c '^webapp' "$CALLS"):$(git -C "$ROOT" rev-parse HEAD)" "refused:0:$BEFORE"
has "and it says which" "VERSION" "$OUT"
fresh; plugins example
echo mine > "$ROOT/mine.txt"; g "$ROOT" add mine.txt; g "$ROOT" commit -qm mine; MINE="$(git -C "$ROOT" rev-parse HEAD)"
OUTSIDE="example 1.0.0" COVERING="example covered 1.3.0" update
eq "nor beside a commit of one's own" \
   "$([[ $RC -ne 0 ]] && echo refused):$(grep -c '^webapp' "$CALLS"):$(git -C "$ROOT" rev-parse HEAD)" "refused:0:$MINE"

section "when it cannot be known"
fresh; plugins example
RANGE_RC=1 update; refused "the updater failed"
UPDATER_BROKEN=1 update; refused "the updater cannot run"
git -C "$ROOT" remote set-url origin "$WORK/nowhere"
update; refused "nothing could be fetched"
has "it names the command that says why" "fetch" "$OUT"
fresh; plugins example
g "$UP" rm -q core_hooks/version.py; g "$UP" commit -qm gone
update; refused "a version that names no plugin interface"

section "--without-core-plugin"
fresh; plugins example second
mkdir -p "$ROOT/core-plugins/.compose"; echo '{}' > "$ROOT/core-plugins/.compose/example.json"; echo '{}' > "$ROOT/core-plugins/.compose/second.json"
OUTSIDE="example 1.0.0" REDAMON_CORE_RECORD=old update --without-core-plugin example
head_is "merged" "$NEW"
removed="$(line_of 'updater remove example')"; merged="$(line_of ' merge --ff-only')"
[[ -n "$removed" && -n "$merged" && "$removed" -lt "$merged" ]] && ok "after it was removed" || bad "the order" "removed=$removed merged=$merged" "increasing"
eq "the other one stays" "$(grep -c 'updater remove' "$CALLS")" "1"
new_script="$(grep 'NEW SCRIPT' <<<"$OUT")"
hasnt "the new script does not remove it again" "--without-core-plugin" "$new_script"
hasnt "and passes no compose file that is gone" ".compose/example.json" "$new_script"
has "but the other plugin's" ".compose/second.json" "$new_script"
has "and builds with the record of now" "RECORD=unset" "$new_script"
fresh; plugins example second
OUTSIDE="example 1.0.0" REMOVE_FAILS=1 update --without-core-plugin example
refused "a removal that is refused"
fresh; plugins example second
OUTSIDE=$'example 1.0.0\nsecond 1.0.0' COVERING="second none" update --without-core-plugin example
refused "another plugin in the way"
has "the way on names both" "update --without-core-plugin example --without-core-plugin second" "$OUT"
has "the webapp is not asked for the one that goes, which would hold back the other" "webapp 2.0.0 1.4.0 second." "$(sed 's/$/./' "$CALLS")"
hasnt "nothing was removed for nothing" "updater remove" "$(cat "$CALLS")"
OUTSIDE=$'example 1.0.0\nsecond 1.0.0' update --without-core-plugin example --without-core-plugin second
eq "both, in one removal" "$(grep -c 'updater remove' "$CALLS"):$(grep -c 'updater remove example second' "$CALLS"):$(git -C "$ROOT" rev-parse HEAD)" "1:1:$NEW"
fresh; plugins example
echo 9.9.9 > "$ROOT/VERSION"
OUTSIDE="example 1.0.0" update --without-core-plugin example
eq "a local change in the way of the merge: nothing is removed for nothing" \
   "$([[ $RC -ne 0 ]] && echo refused):$(grep -c 'updater remove' "$CALLS"):$(git -C "$ROOT" rev-parse HEAD)" "refused:0:$BEFORE"
has "and it says which" "VERSION" "$OUT"
# A commit of files RedAmon writes itself is discarded by the update, but not beside a local change,
# and not when the person forbade it.
scribbled() {
    fresh; plugins example
    mkdir -p "$ROOT/recon/main_recon_modules/data/mitre_db"; echo '{}' > "$ROOT/recon/main_recon_modules/data/mitre_db/x.json"
    g "$ROOT" add recon; g "$ROOT" commit -qm runtime; MINE="$(git -C "$ROOT" rev-parse HEAD)"
}
scribbled
OUTSIDE="example 1.0.0" update --without-core-plugin example
eq "only a commit of runtime files in the way: removed, and updated" "$(grep -c 'updater remove' "$CALLS"):$(git -C "$ROOT" rev-parse HEAD)" "1:$NEW"
scribbled; echo 9.9.9 > "$ROOT/VERSION"
OUTSIDE="example 1.0.0" update --without-core-plugin example
eq "with a local change beside it: nothing is removed for nothing" \
   "$([[ $RC -ne 0 ]] && echo refused):$(grep -c 'updater remove' "$CALLS"):$(git -C "$ROOT" rev-parse HEAD)" "refused:0:$MINE"
scribbled
OUTSIDE="example 1.0.0" REDAMON_NO_AUTO_RESET=1 update --without-core-plugin example
eq "with the reset forbidden: the same" \
   "$([[ $RC -ne 0 ]] && echo refused):$(grep -c 'updater remove' "$CALLS"):$(git -C "$ROOT" rev-parse HEAD)" "refused:0:$MINE"
fresh; plugins
update --without-core-plugin example
head_is "one that is not installed does not stop the update" "$NEW"
for args in "--without-core-plugin" "--without-core-plugin ../x" "--without-core-plugin example --preview" "--without"; do
    fresh; plugins example
    # shellcheck disable=SC2086
    update $args
    refused "$args"
done

# =============================================================================
section "after the merge: what was staged is put in place before the images are built"
rebuild() {   # <what core-updater place prints> [<its exit code>]
    : > "$CALLS"
    OUT="$( (
        PATH="$WORK/bin:$PATH"
        # shellcheck disable=SC1091
        source "$ROOT/redamon.sh"
        for fn in ensure_logs_dir require_plugin_engine _migrate_reorg_layout _migrate_legacy_kbase_flag check_prerequisites print_banner \
                  ensure_wiki_checkout _kb_export_env _gpu_export_env _gpu_compose_overlay preflight_disk_gate preflight_ram_gate export_version \
                  ensure_auth_secrets mcp_server_preflight ensure_volume_ownership ensure_db_secrets ensure_gvm_secret ensure_osv_db ensure_sca_intel \
                  _map_core_changes _map_tool_changes _stale_baked_services _core_updater_release; do eval "$fn() { :; }"; done
        compose_build() { echo "build $* | CF=$COMPOSE_FILE" >> "$CALLS"; }
        _core_updater_build() { echo "build updater" >> "$CALLS"; }
        _core_updater_ready() { :; }
        _core_updater_run() {
            local file files
            IFS=: read -ra files <<<"$COMPOSE_FILE"
            for file in "${files[@]}"; do [[ -f "$file" ]] || { echo "compose has no $file" >> "$CALLS"; return 14; }; done
            echo "updater ${*:2}" >> "$CALLS"
            if [[ "$2" == check-range ]]; then printf '%s' "${STILL_OUTSIDE:-}"; return "$([[ -n "${STILL_OUTSIDE:-}" ]] && echo 4 || echo 0)"; fi
            eval "${WHILE_PLACING:-}"
            printf '%s' "$PLACED"; return "$PLACE_RC"
        }
        _map_tool_changes() { rebuild_core_updater=true; }
        _update_preview() { exit 0; }
        _core_compose_overlay
        PLACED="$1" PLACE_RC="${2:-0}" REDAMON_UPDATE_FROM="$BEFORE"
        eval "${ALSO:-}"
        cmd_update ${REBUILD_ARGS:-}
    ) 2>&1 </dev/null)"; RC=$?
}
fresh; git -C "$ROOT" pull -q --ff-only; plugins example
did() { grep '^build\|^updater' "$CALLS" | sed 's/ | CF=.*//' | tr '\n' ','; }
rebuild $'[core-updater] unpacking\nplaced 00\n'
eq "the new updater first, then the plugin, then every image it is part of" "$(did)" \
   "build updater,updater place,updater check-range 2.0.0 1.4.0,build --profile tools build recon,build build agent webapp,"
rebuild $'placed the edition\n'
has "new generated files alone are reason enough to build them" "build agent webapp" "$(did)"
recreated() { grep -c 'docker compose up .*--force-recreate recon-orchestrator' "$CALLS"; }
AGAIN='_update_preview() { return 0; }; _service_running() { return 0; }; for fn in verify_core_running ensure_admin plugins_converge _core_updater_converge _plugins_prepare ensure_core_images reconcile_gvm_admin_password _urlscan_backfill_once _old_page_cache_volume_remove_once _reconcile_capture_if_running ensure_capture_proxy_running _confirm_root _retire_shared_kali; do eval "$fn() { :; }"; done; _shared_kali_present() { return 1; }'
ALSO="$AGAIN" rebuild $'placed 00\n'
eq "the orchestrator, which reads the plugins when it starts, starts again" "$(recreated)" "1"
ALSO="$AGAIN" rebuild ""
eq "and is left alone when nothing was placed" "$(recreated)" "0"
REBUILD_ARGS=--preview rebuild ""
has "a preview says that it is one: a removal waits then" "updater place --preview" "$(cat "$CALLS")"
rebuild ""
eq "nothing staged: nothing more is built" "$(did)" "build updater,updater place,updater check-range 2.0.0 1.4.0,"
STILL_OUTSIDE=$'example 1.0.0\n' rebuild ""
eq "a plugin that still does not work with it stops it before the images" "$([[ $RC -ne 0 ]] && echo stopped):$(grep -c 'build build' "$CALLS")" "stopped:0"
has "by name" "example 1.0.0 does not work with RedAmon v2.0.0" "$OUT"
mkdir -p "$ROOT/core-plugins/.compose"; echo '{}' > "$ROOT/core-plugins/.compose/example.json"; plugins example second
WHILE_PLACING='cd "$SCRIPT_DIR/core-plugins/.compose"; mv example.json second.json; cd - >/dev/null' rebuild $'placed 00\n'
files="$(grep 'build build agent' "$CALLS" | sed 's/.*CF=//')"
hasnt "the compose file it took away is on the list no more" ".compose/example.json" "$files"
has "and the one it brought is" ".compose/second.json" "$files"
hasnt "nor was it when the updater was asked again" "compose has no" "$(cat "$CALLS")"
rm -r "$ROOT/core-plugins/.compose"; plugins example
rebuild "" 1
eq "one that could not be placed stops it before the images" "$([[ $RC -ne 0 ]] && echo stopped):$(grep -c 'build build' "$CALLS")" "stopped:0"
has "with the way on" "./redamon.sh core-plugin remove" "$OUT"
plugins
rebuild $'placed the edition\n'
eq "without a plugin the updater is not asked" "$(grep -c 'updater place' "$CALLS")" "0"

echo
printf 'passed %d, failed %d\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
