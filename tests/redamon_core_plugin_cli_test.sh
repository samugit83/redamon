#!/usr/bin/env bash
# =============================================================================
# Core plugins in redamon.sh: the compose files every command passes, when the updater is
# built, started and left alone, and ./redamon.sh core-plugin.
# Run:  bash tests/redamon_core_plugin_cli_test.sh
#
# WHY THIS MATTERS: an installed Core plugin's services exist only in a compose file of its
# own. One `docker compose` call without it takes them for orphans, and recreates the webapp
# without the volumes it talks to the updater through. And unlike the plugin platform, the
# updater is not needed to run RedAmon: no failure of it may stop `up`.
#
# The real script runs in a scratch checkout, with stand-ins for `docker` and `git` on PATH
# that record each call with the COMPOSE_FILE it saw. No Docker, no network.
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s (got: %s want: %s)\n' "$1" "$2" "$3"; }
eq()  { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }
has()   { if grep -qF -- "$2" <<<"$3"; then ok "$1"; else bad "$1" "$(tail -3 <<<"$3" | tr '\n' '|')" "$2"; fi; }
hasnt() { if grep -qF -- "$2" <<<"$3"; then bad "$1" "present" "absent: $2"; else ok "$1"; fi; }
section() { printf '\n== %s ==\n' "$1"; }
# ./redamon.sh test exports its own of these to every suite.
unset COMPOSE_FILE REDAMON_CORE_RECORD

# A space in the path on purpose, as in redamon_plugins_lifecycle_test.sh.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/redamon core.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
ROOT="$WORK/redamon"
mkdir -p "$ROOT/core-plugins/.compose" "$WORK/bin"
cp "$REPO_ROOT/redamon.sh" "$REPO_ROOT/VERSION" "$ROOT/"
touch "$ROOT/docker-compose.yml" "$ROOT/docker-compose.core-updater.yml" "$ROOT/core-plugins/README.md"
export CALLS="$WORK/calls.log"
# redamon.sh looks for a deployment's overlay in the home folder.
export HOME="$WORK/home"; mkdir -p "$HOME"
cat > "$WORK/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $* | CF=${COMPOSE_FILE:-} | KEYS=${REDAMON_CORE_DEV_KEYS-unset} | USER=${CORE_UPDATER_USER:-} GID=${CORE_UPDATER_DOCKER_GID:-} | OUTSIDE=${CORE_UPDATER_OUTSIDE_FILE:-}" >> "$CALLS"
case "$*" in
    "image inspect redamon-core-updater:latest") exit "${STUB_IMAGE_RC:-0}" ;;
    "compose build core-updater") exit "${STUB_BUILD_RC:-0}" ;;
    "run --rm --network none -v /var/run/docker.sock"*) echo "${STUB_GID-998}" ;;
    *"run --rm --no-deps -T core-updater images"*) exit "${STUB_IMAGES_RC:-0}" ;;
    "ps -q --filter "*"service=core-updater") echo "${STUB_UPDATER:-}" ;;
    *"python -m core_updater busy") exit "${STUB_BUSY_RC:-0}" ;;
    *"core-plugin-delete-data.mjs example example") exit "${STUB_DELETE_RC:-0}" ;;
    *"core-updater apply") exit "${STUB_APPLY_RC:-0}" ;;
    *"core-plugin-settle.mjs") exit "${STUB_SETTLE_RC:-0}" ;;
    "compose -f "*" config --services") printf 'example-scan\nexample-cache\n' ;;
    "inspect -f {{.State.Status}} redamon-core-updater") echo running ;;
esac
exit 0
STUB
printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/git"
chmod +x "$WORK/bin/docker" "$WORK/bin/git"

record() {   # what the updater writes: one key a line
    printf '{\n  "recordVersion": 1,\n  "edition": null,\n  "plugins": [\n    {\n      "id": "example",\n      "version": "1.2.0"\n    },\n    {\n      "id": "plain-one",\n      "version": "1.0.0"\n    }\n  ]\n}\n' \
        > "$ROOT/core-plugins/installed.json"
    echo '{}' > "$ROOT/core-plugins/.compose/example.json"
}
cli() { : > "$CALLS"; OUT="$(PATH="$WORK/bin:$PATH" bash "$ROOT/redamon.sh" "$@" </dev/null 2>&1)"; RC=$?; }
calls() { cat "$CALLS"; }
CORE_CF="$ROOT/docker-compose.yml:$ROOT/docker-compose.core-updater.yml"

# The start of a stack, with everything that is not about Core plugins left out.
stack() {   # <function>: runs it in the scratch checkout, as the script's dispatch does
    : > "$CALLS"
    OUT="$( (
        PATH="$WORK/bin:$PATH"
        # shellcheck disable=SC1091
        source "$ROOT/redamon.sh"
        for fn in ensure_logs_dir require_plugin_engine _refuse_stale_images _migrate_reorg_layout _migrate_legacy_kbase_flag \
                  preflight_ram_gate preflight_disk_gate ensure_core_images ensure_tool_images ensure_auth_secrets mcp_server_preflight \
                  export_resource_caps setup_zram ensure_volume_ownership ensure_osv_db ensure_sca_intel ensure_db_secrets _retire_shared_kali \
                  _ensure_pentest_net verify_core_running ensure_admin ensure_capture_proxy_running _plugins_prepare plugins_converge \
                  detect_build_resources maybe_warn_low_memory prune_stale_build_cache; do eval "$fn() { :; }"; done
        pick_parallelism() { echo 1; }
        BUILD_MEM_MB=8192 BUILD_NCPU=4 BUILD_RES_SOURCE=test
        is_gvm_enabled() { return 1; }; is_kb_enabled() { return 1; }
        _core_compose_overlay
        "$1"
    ) 2>&1 </dev/null)"; RC=$?
}
line_of() { grep -nE -- "$1" "$CALLS" | head -1 | cut -d: -f1; }

# =============================================================================
section "every compose call passes the updater's overlay, and each installed plugin's"
rm -f "$ROOT/core-plugins/installed.json"
cli down
has "with no plugin: the updater's overlay after the base" "docker compose --profile plugins --profile core-updater down | CF=$CORE_CF |" "$(calls)"
record
for command in down status "core-plugin status" "core-plugin apply" "core-plugin reset-clock"; do
    # shellcheck disable=SC2086
    cli $command
    eq "$command: no compose call without them" \
       "$(grep '^docker compose' "$CALLS" | grep -v '^docker compose version' | grep -vcF "CF=$CORE_CF:$ROOT/core-plugins/.compose/example.json")" "0"
    has "$command: there was one" "docker compose" "$(calls)"
done
hasnt "a plugin with no service of its own adds no file" "plain-one.json" "$(calls)"
echo '{}' > "$ROOT/core-plugins/.compose/stray.json"
cli down
hasnt "a file no recorded plugin owns is not loaded" "stray.json" "$(calls)"
rm "$ROOT/core-plugins/.compose/stray.json"
: > "$CALLS"; COMPOSE_FILE="/srv/redamon/docker-compose.yml:/srv/redamon/prod.yml" PATH="$WORK/bin:$PATH" bash "$ROOT/redamon.sh" down >/dev/null 2>&1
has "a deploy's own files stay first" "CF=/srv/redamon/docker-compose.yml:/srv/redamon/prod.yml:$ROOT/docker-compose.core-updater.yml" "$(calls)"
# A call with files of its own ignores COMPOSE_FILE, so it must list them.
eq "in redamon.sh, a compose call that names its files names these" \
   "$(grep -nE '^[^#]*docker compose .*(-f |DEV_COMPOSE)' "$REPO_ROOT/redamon.sh" | grep -vE 'error|warn|CORE_COMPOSE_ARGS|\.compose/\$id\.json')" ""

# =============================================================================
section "up: prepared before the stack starts, started after it"
stack cmd_up
eq "up exits 0" "$RC" "0"
first="$(line_of 'compose --progress quiet run --rm --no-deps -T core-updater images')"
core="$(line_of 'compose up -d .*webapp')"
start="$(line_of 'compose --profile core-updater up -d --no-deps core-updater')"
own="$(line_of 'compose up -d --no-deps example-scan example-cache')"
[[ -n "$first" && -n "$core" && -n "$start" && -n "$own" && "$first" -lt "$core" && "$core" -lt "$start" && "$start" -lt "$own" ]] \
    && ok "its volumes and the plugins' images, the core services, the updater, the plugins' services" \
    || bad "the order" "images=$first core=$core updater=$start plugins=$own" "increasing"
has "as the owner of the checkout, in the socket's group" "USER=$(id -u):$(id -g) GID=998" "$(grep 'core-updater up' "$CALLS")"
hasnt "an image that was there is not built" "compose build core-updater" "$(calls)"
STUB_IMAGE_RC=1 stack cmd_up
has "a missing one is" "docker compose build core-updater" "$(calls)"
has "and replaces the running container" "up -d --no-deps --force-recreate core-updater" "$(calls)"

section "up does not depend on the updater"
STUB_IMAGE_RC=1 STUB_BUILD_RC=1 stack cmd_up
eq "an image that does not build: up exits 0" "$RC" "0"
has "the stack starts" "compose up -d postgres" "$(calls)"
hasnt "the updater does not" "--profile core-updater up" "$(calls)"
has "and it says what is missing" "no Core plugin can be installed" "$OUT"
STUB_GID="" stack cmd_up
eq "a socket whose group cannot be read: up exits 0" "$RC" "0"
hasnt "and the updater, which could not use it, is not started" "--profile core-updater up" "$(calls)"
STUB_IMAGES_RC=1 stack cmd_up
eq "a plugin's image that does not build: up exits 0" "$RC" "0"
has "and says so" "not all here" "$OUT"
mv "$ROOT/core-plugins" "$WORK/elsewhere"; ln -s "$WORK/elsewhere" "$ROOT/core-plugins"
stack cmd_up
hasnt "a linked core-plugins/ is never mounted into the updater" "core-updater images" "$(calls)"
rm "$ROOT/core-plugins"; mv "$WORK/elsewhere" "$ROOT/core-plugins"

section "REDAMON_CORE_UPDATER=off"
echo 'REDAMON_CORE_UPDATER=off' > "$ROOT/.env"
stack cmd_up
hasnt "it is not started" "--profile core-updater up" "$(calls)"
has "one that runs is removed" "docker rm -f redamon-core-updater" "$(calls)"
has "the installed plugins still start" "compose up -d --no-deps example-scan example-cache" "$(calls)"
cli status
has "status says it is off" "updater: off" "$OUT"
cli core-plugin apply
has "and apply does its work" "run --rm --no-deps -T core-updater apply |" "$(calls)"
rm "$ROOT/.env"

section "nothing rebuilds or restarts RedAmon while a plugin is installed"
for command in up install update; do
    STUB_UPDATER=abc STUB_BUSY_RC=3 cli $command
    [[ "$RC" -ne 0 ]] && ok "$command is refused" || bad "$command is refused" "exit 0" "non-zero"
    eq "$command: no compose call was made" "$(grep -c '^docker compose \(up\|build\|--p\)' "$CALLS")" "0"
    has "$command: it says what to wait for" "being installed or updated" "$OUT"
done
STUB_UPDATER=abc STUB_BUSY_RC=3 cli down
eq "down is not: a switch that had begun is finished at the next start" "$RC" "0"
for rc in 0 1 125; do
    STUB_UPDATER=abc STUB_BUSY_RC=$rc cli up
    hasnt "an answer that is not 'busy' ($rc) stops nothing" "being installed or updated" "$OUT"
done
for command in up install update; do
    STUB_UPDATER=abc cli $command
    asked="$(line_of 'core_updater busy')"; stopped="$(line_of '^docker stop abc')"; back="$(line_of '^docker start abc')"
    [[ -n "$asked" && -n "$stopped" && -n "$back" && "$asked" -lt "$stopped" && "$stopped" -lt "$back" ]] \
        && ok "$command: the updater is stopped for the whole command, and started again however it ends (rc $RC)" \
        || bad "$command holds the updater" "asked=$asked stopped=$stopped back=$back" "increasing"
done
CORE_UPDATER_HELD=abc cli up
has "the copy of update that pulled this one had stopped it: this one starts it again" "docker start abc" "$(calls)"
cli up
hasnt "one that did not run is not started this way" "docker start" "$(calls)"
eq "an unfinished update still says so, and starts it too" \
   "$(grep -c "trap '_update_unfinished_notice || true; _core_updater_release' EXIT" "$REPO_ROOT/redamon.sh")" "1"
eq "a second Ctrl-C or a closed terminal does not end that start" "$(
    bash -c 'eval "$(sed -n "/^_core_updater_release() {/,/^}/p" "$1")"
        docker() { for s in HUP INT TERM; do kill -$s $BASHPID; done; echo "docker $*"; }
        CORE_UPDATER_HELD=abc; trap _core_updater_release EXIT; exit 1' _ "$REPO_ROOT/redamon.sh" 2>&1; echo "rc $?")" "rc 1"
eq "no other EXIT trap takes the place of these" "$(grep -cE '^[^#]*trap .* EXIT' "$REPO_ROOT/redamon.sh")" "3"

section "a deployment's compose file outside the checkout"
export COMPOSE_FILE="$ROOT/docker-compose.yml:/srv/deploy/prod.yml"
cli core-plugin status
has "the updater can read it" "OUTSIDE=/srv/deploy/prod.yml" "$(calls)"
COMPOSE_FILE="$COMPOSE_FILE:/srv/deploy/second.yml"
cli core-plugin status
has "with a second one it says that no plugin can be installed" "Only one compose file outside" "$OUT"
unset COMPOSE_FILE
cli core-plugin status
hasnt "without one nothing is mounted" "OUTSIDE=/" "$(calls)"

section "a command run by hand on a server uses the deployment's overlay"
PROD="$HOME/.redamon-deploy/docker-compose.prod.yml"
mkdir -p "${PROD%/*}"; touch "$PROD" "$ROOT/docker-compose.override.yml"
AS_DEPLOYED="$ROOT/docker-compose.yml:$PROD:$ROOT/docker-compose.core-updater.yml"
for command in down "core-plugin apply" "core-plugin remove example"; do
    # shellcheck disable=SC2086
    cli $command
    eq "$command: every compose call has the files deploy.sh passes, and no override file" \
       "$(grep '^docker compose' "$CALLS" | grep -v '^docker compose version' | grep -vcF "CF=$AS_DEPLOYED")" "0"
    has "$command: there was one" "docker compose" "$(calls)"
done
stack cmd_up
has "up: so do the services it starts" "CF=$AS_DEPLOYED" "$(grep 'compose up -d .*webapp' "$CALLS")"
cli core-plugin apply
has "the updater can read the overlay" "OUTSIDE=$PROD" "$(calls)"
has "without the agent's address in .env it says that the chat would break" "the chat cannot connect" "$OUT"
cli status
hasnt "a command that builds nothing does not" "the chat cannot connect" "$OUT"
echo 'NEXT_PUBLIC_AGENT_WS_URL=wss://redamon.example/ws/agent' > "$ROOT/.env"
cli core-plugin apply
hasnt "with the address in .env there is nothing to say" "the chat cannot connect" "$OUT"
rm "$ROOT/.env"
COMPOSE_FILE="/srv/own.yml" cli down
has "a COMPOSE_FILE of the operator's own wins" "CF=/srv/own.yml:$ROOT/docker-compose.core-updater.yml" "$(calls)"
rm "$PROD" "$ROOT/docker-compose.override.yml"
cli core-plugin apply
hasnt "on any other machine nothing changes" "prod.yml" "$(calls)"
hasnt "and nothing is said" "the chat cannot connect" "$OUT"

section "what shows or repairs a broken installation runs on it"
for command in status verify apply; do
    STUB_IMAGES_RC=1 cli core-plugin $command
    has "$command" "run --rm --no-deps -T core-updater $command |" "$(calls)"
done
has "apply says that running chats stop" "CodeFix run that is under way stops" "$OUT"

# =============================================================================
section "the development keys come from .env alone"
export REDAMON_CORE_DEV_KEYS=from-the-shell
cli core-plugin status
hasnt "one exported in a shell reaches no container" "KEYS=from-the-shell" "$(calls)"
cli status
hasnt "and is not reported" "REDAMON_CORE_DEV_KEYS" "$OUT"
unset REDAMON_CORE_DEV_KEYS
echo 'REDAMON_CORE_DEV_KEYS=from-the-file' > "$ROOT/.env"
cli status
has "status warns of one in .env" "WARN" "$(grep REDAMON_CORE_DEV_KEYS <<<"$OUT")"
hasnt "without printing it" "from-the-file" "$OUT"
rm "$ROOT/.env"

section "core-plugin"
cli core-plugin apply --allow-downgrade
has "apply hands its flag on" "core-updater apply --allow-downgrade |" "$(calls)"
for args in "apply --force" "status extra" "verify extra" "install example" "dev-install" "dev-install $WORK/bin" "reset-clock a b"; do
    # shellcheck disable=SC2086
    cli core-plugin $args
    eq "refused, nothing run: ${args/$WORK/}" "$([[ $RC -ne 0 ]] && echo refused):$(grep -c 'core-updater\|exec' "$CALLS")" "refused:0"
done
mkdir -p "$ROOT/out/pkg"; touch "$ROOT/out/pkg/catalog.json"
: > "$CALLS"; ( cd "$ROOT/out" && PATH="$WORK/bin:$PATH" bash "$ROOT/redamon.sh" core-plugin dev-install "$ROOT/out/pkg" </dev/null >/dev/null 2>&1 )
has "dev-install shows the package read-only, at one fixed place" "-v $ROOT/out/pkg:/package:ro core-updater dev-install /package |" "$(calls)"
cli core-plugin reset-clock example
has "reset-clock asks the webapp" "compose exec -T webapp node scripts/core-plugin-reset-clock.mjs example |" "$(calls)"

section "remove"
cli core-plugin remove example
eq "a plain one asks the updater, and nobody" "$RC:$(grep -c 'core-updater remove example |' "$CALLS"):$(grep -c 'exec -T webapp' "$CALLS")" "0:1:1"
has "and says that running chats stop" "CodeFix run that is under way stops" "$OUT"
SETTLE="exec -T webapp node scripts/core-plugin-settle.mjs"
[[ "$(line_of 'core-updater remove example \|')" -lt "$(line_of "$SETTLE")" ]] \
    && ok "then the webapp records it" || bad "then the webapp records it" "$(calls)" "the updater first"
STUB_APPLY_RC=4 STUB_SETTLE_RC=1 cli core-plugin apply
eq "one that failed is recorded too, and its own exit code stays" "$RC:$(grep -c "$SETTLE" "$CALLS")" "4:1"
cli core-plugin remove example second
eq "several are removed in one" "$RC:$(grep -c 'core-updater remove example second |' "$CALLS")" "0:1"
STUB_SETTLE_RC=1 cli core-plugin remove example
eq "a webapp that does not answer makes no failure" "$RC" "0"
cli core-plugin verify
eq "a look records nothing" "$(grep -c "$SETTLE" "$CALLS")" "0"
for args in "" "../x" "Example" "example --force" "example --delete-data now" "--delete-data" "example second --delete-data" "--delete-data example"; do
    # shellcheck disable=SC2086
    cli core-plugin remove $args
    eq "refused, nothing run: remove $args" "$([[ $RC -ne 0 ]] && echo refused):$(grep -c 'core-updater\|exec' "$CALLS")" "refused:0"
done
with_data() { : > "$CALLS"; OUT="$(PATH="$WORK/bin:$PATH" bash "$ROOT/redamon.sh" core-plugin remove example --delete-data <<<"$1" 2>&1)"; RC=$?; }
SCRIPT="exec -T webapp node scripts/core-plugin-delete-data.mjs example"
for typed in "" "y" "exampl" "example2"; do
    with_data "$typed"
    eq "'$typed' is not the id: only the question was asked" "$RC:$(grep -c "$SCRIPT" "$CALLS"):$(grep -c "$SCRIPT example" "$CALLS"):$(grep -c 'core-updater apply' "$CALLS")" "1:1:0:0"
    has "'$typed': it says so" "Nothing was deleted" "$OUT"
done
STUB_UPDATER=abc with_data example
eq "with the id typed: exit 0" "$RC" "0"
asked="$(line_of "$SCRIPT \|")"; stopped="$(line_of 'docker stop abc')"; deleted="$(line_of "$SCRIPT example \|")"
applied="$(line_of 'core-updater apply \|')"; back="$(line_of 'docker start abc')"
[[ -n "$asked" && -n "$stopped" && -n "$deleted" && -n "$applied" && -n "$back" \
    && "$asked" -lt "$stopped" && "$stopped" -lt "$deleted" && "$deleted" -lt "$applied" && "$applied" -lt "$back" ]] \
    && ok "what goes is shown, the updater waits, the data is deleted, the plugin is removed, the updater is back" \
    || bad "the order" "asked=$asked stopped=$stopped deleted=$deleted applied=$applied back=$back" "increasing"
has "it says to export first" "press Export" "$OUT"
STUB_DELETE_RC=1 with_data example
eq "a deletion that failed removes no plugin" "$([[ $RC -ne 0 ]] && echo failed):$(grep -c 'core-updater apply' "$CALLS")" "failed:0"
STUB_APPLY_RC=1 with_data example
eq "a removal that failed after it is a failure" "$([[ $RC -ne 0 ]] && echo failed)" "failed"
has "and says how to finish what waits" "./redamon.sh core-plugin apply" "$OUT"
has "and how to begin again, volumes and key included" "./redamon.sh core-plugin remove example --delete-data" "$OUT"
STUB_UPDATER=abc STUB_BUSY_RC=3 with_data example
eq "while the updater works nothing is deleted" "$([[ $RC -ne 0 ]] && echo refused):$(grep -c "$SCRIPT example" "$CALLS")" "refused:0"

section "the plugins' services after an install, update or up"
converge() {   # <the services of its compose file, or fail>; docker ps lists example-old, example-new and a job
    : > "$CALLS"
    ( source "$ROOT/redamon.sh"
      _core_updater_off() { return 0; }
      docker() {
          echo "docker $*" >> "$CALLS"
          case "$*" in
              *"config --services") [[ "$SERVICES" != fail ]] && printf '%s\n' $SERVICES ;;
              "ps -a --filter label=org.redamon.core-plugin "*) printf 'c1 example-old\nc2 example-new\nc3 \n' ;;
          esac
      }
      _core_plugin_ids() { echo example; }
      SERVICES="$1"; _core_updater_converge ) >/dev/null 2>&1
}
mkdir -p "$ROOT/core-plugins/.compose"; echo '{}' > "$ROOT/core-plugins/.compose/example.json"
converge "example-new"
has "they are started" "docker compose up -d --no-deps example-new" "$(cat "$CALLS")"
eq "one it no longer has goes, and no job of its own does" "$(grep 'docker rm -f -v' "$CALLS")" "docker rm -f -v c1"
converge fail
eq "nothing is started or removed when the list cannot be read" "$(grep -c 'up -d\|rm -f -v' "$CALLS")" "0"
rm "$ROOT/core-plugins/.compose/example.json"
converge ""
eq "a plugin with no services any more keeps none" "$(grep -c 'docker rm -f -v' "$CALLS")" "2"
rmdir "$ROOT/core-plugins/.compose"

section "install: the generated files the plugins add to, before the images"
edition() {   # <what the updater's command returns>
    mkdir -p "$ROOT/core-plugins/.compose"; : > "$CALLS"; record
    OUT="$( ( source "$ROOT/redamon.sh"
      _core_updater_build() { echo "build updater" >> "$CALLS"; }
      _core_updater_ready() { :; }
      _core_updater_run() { echo "updater ${*:2}" >> "$CALLS"; echo '{"changed": 1}' > "$SCRIPT_DIR/core-plugins/installed.json"; return "$WANTED"; }
      WANTED="$1"; _export_core_record; before="$REDAMON_CORE_RECORD"; _core_updater_edition
      echo "rc $?"; [[ "$REDAMON_CORE_RECORD" == "$before" ]] || echo "a new hash" ) 2>&1 )"
}
edition 0
eq "the new updater builds them" "$(tr '\n' ',' < "$CALLS")" "build updater,updater edition,"
has "and the images get the hash of the record it wrote" "a new hash" "$OUT"
edition 1
has "a failure does not stop RedAmon's own install" "rc 0" "$OUT"
has "and says the way on" "./redamon.sh core-plugin remove" "$OUT"
rm "$ROOT/core-plugins/installed.json"; : > "$CALLS"
( source "$ROOT/redamon.sh"; _core_updater_edition ) >/dev/null 2>&1
eq "without a plugin nothing is asked" "$(cat "$CALLS")" ""
body="$(sed -n '/^cmd_install()/,/^}/p' "$REPO_ROOT/redamon.sh")"
eq "it comes before the images are built" "$(grep -n '_core_updater_edition$\|compose_build --profile tools' <<<"$body" | sed 's/.*: *//' | cut -c1-21 | tr '\n' ',')" "_core_updater_edition,compose_build --profi,"
record; rm -r "$ROOT/core-plugins/.compose"

section "dev-link"
if command -v rsync >/dev/null 2>&1; then
    P="$WORK/my plugin"; mkdir -p "$P/webapp" "$ROOT/webapp/src"
    echo 'export {}' > "$P/webapp/index.ts"
    echo '{"id": "example", "webapp": "webapp"}' > "$P/core-plugin.json"
    cli core-plugin dev-link "$P" --once
    TO="$ROOT/webapp/src/core-plugins/example"
    eq "copies the webapp part" "$RC:$(cat "$TO/index.ts" 2>/dev/null)" "0:export {}"
    eq "as files, not as a link" "$([[ -L "$TO" || -L "$TO/index.ts" ]] && echo link)" ""
    mv "$P/webapp/index.ts" "$P/webapp/other.ts"
    cli core-plugin dev-link "$P" --once
    eq "a file that is gone goes from the copy too" "$(ls "$TO")" "other.ts"
    for id in ../../../x "" "A" "a b"; do
        echo "{\"id\": \"$id\", \"webapp\": \"webapp\"}" > "$P/core-plugin.json"
        cli core-plugin dev-link "$P" --once
        [[ "$RC" -ne 0 ]] && ok "the id '$id' is refused" || bad "the id '$id'" "copied" "refused"
    done
    eq "and wrote nowhere" "$(ls "$ROOT/webapp/src/core-plugins")" "example"
else
    echo "  --   rsync is not here: dev-link not run"
fi

# =============================================================================
section "the build record's hash goes into the recon image"
label() { ( source "$ROOT/redamon.sh"; _export_core_record; printf '%s' "$REDAMON_CORE_RECORD" ); }
eq "the hash of installed.json" "$(label)" "$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$ROOT/core-plugins/installed.json")"
eq "the updater's own answer is kept" "$(REDAMON_CORE_RECORD=given label)" "given"
rm "$ROOT/core-plugins/installed.json"
eq "nothing without a record" "$(label)" ""
has "every build asks for it first" "_export_core_record" "$(sed -n '/^compose_build()/,/^}/p' "$REPO_ROOT/redamon.sh" | sed -n 2p)"

echo
printf 'passed %d, failed %d\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
