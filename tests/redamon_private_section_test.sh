#!/usr/bin/env bash
# =============================================================================
# The private section of the gate: `./redamon.sh test` with, without and around a
# checkout of redamon-private-plugins/. It must never pass without saying what it
# did, and RedAmon's own sections must see no plugin.
#
# docker, npx and node are stubs that write down how they were called, so this
# says what would run where. No image is needed.
#
# Run:  bash tests/redamon_private_section_test.sh
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v python3 >/dev/null 2>&1 && command -v rsync >/dev/null 2>&1 || { echo "  CANNOT RUN  needs python3 and rsync"; exit 77; }

# Started in the background, a shell ignores Ctrl-C and cannot take that back itself, and one test sends it.
[[ -z "$(trap -p INT)" ]] || exec python3 -c 'import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execvp("bash", ["bash", *sys.argv[1:]])' "${BASH_SOURCE[0]}" "$@"

# shellcheck disable=SC1090
source "$REPO_ROOT/redamon.sh"
set +e
# A gate that tests another build sets it, and this expects the names without it.
unset REDAMON_TEST_IMAGE_TAG

PASS=0; FAIL=0
pass() { PASS=$((PASS+1)); printf '  \033[0;32mPASS\033[0m %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); printf '  \033[0;31mFAIL\033[0m %s\n' "$1"; }
assert_eq() { if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1 (got='$2' expected='$3')"; fi; }
assert_contains() { if [[ "$2" == *"$3"* ]]; then pass "$1"; else fail "$1 (missing '$3' in: $2)"; fi; }
assert_lacks() { if [[ "$2" != *"$3"* ]]; then pass "$1"; else fail "$1 (found '$3' in: $2)"; fi; }
section() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
CALLS="$TMP/calls"
FAILS_ON=""   # a run whose arguments hold this text fails
_stub() { printf '%s\n' "$*" >> "$CALLS"; [[ -z "$FAILS_ON" || "$*" != *"$FAILS_ON"* ]]; }
docker() {
    [[ "$1" == image ]] && return "${NO_IMAGE:-0}"
    # The edition's builder, as far as this section sees it.
    [[ "$*" != *build_edition.py* ]] || printf '{}\n' > "$(sed -E 's/.* -v ([^ ]*):\/out .*/\1/' <<< "$*")/EDITION.json"
    _stub docker "$@"
}
npx() { _stub npx "$@"; }
node() { _stub node "$@"; }

SCRIPT_DIR="$TMP/checkout"
mkdir -p "$SCRIPT_DIR/webapp/node_modules/.bin" "$SCRIPT_DIR/tooling"
cp -R "$REPO_ROOT/core_hooks" "$SCRIPT_DIR/core_hooks"
cp -R "$REPO_ROOT/tooling/core_plugins" "$SCRIPT_DIR/tooling/core_plugins"
printf '#!/bin/sh\n' > "$SCRIPT_DIR/webapp/node_modules/.bin/vitest"; chmod +x "$SCRIPT_DIR/webapp/node_modules/.bin/vitest"
PRIVATE="$SCRIPT_DIR/redamon-private-plugins"

run() { : > "$CALLS"; out="$("$@" 2>&1)"; rc=$?; last="$(sed -E $'s/\x1b\\[[0-9;]*m//g' <<< "$out" | tail -n 1)"; calls="$(cat "$CALLS")"; }

plugin() {   # <id> <tests, as JSON>
    local at="$PRIVATE/$1"
    mkdir -p "$at/tests/agent" "$at/tests/recon" "$at/tests/orchestrator" "$at/tests/graph" "$at/webapp"
    printf '{"id": "%s", "version": "1.0.0", "webapp": "webapp", "tests": %s}\n' "$1" "$2" > "$at/core-plugin.json"
    touch "$at/tests/agent/test_a.py" "$at/tests/recon/test_r.py" "$at/tests/orchestrator/test_o.py" "$at/tests/graph/test_g.py" "$at/webapp/tab.test.ts"
}
ALL='{"agent": "tests/agent", "recon": "tests/recon", "orchestrator": "tests/orchestrator", "graph_db": "tests/graph", "webapp": "webapp"}'

# =============================================================================
section "no checkout: green only when nobody asked for it, and it says so"
# =============================================================================
run _test_run_private unit 0
assert_eq "it passes" "$rc" 0
assert_contains "and says that nothing was tested" "$last" "private plugins: SKIPPED (not present, public edition)"
run _test_run_private unit 1
assert_eq "asked for, it fails" "$rc" 1
assert_contains "and says so" "$last" "private plugins: FAILED (not present"
run cmd_test private
assert_eq "test private asks for it" "$rc" 1
assert_eq "no folder was made for it" "$([[ -e "$PRIVATE" ]] && echo made)" ""

# =============================================================================
section "a checkout without a plugin"
# =============================================================================
mkdir -p "$PRIVATE/tests/tools" "$PRIVATE/tools"
run _test_run_private unit 0
assert_eq "it passes" "$rc" 0
assert_contains "and says that there is none" "$last" "private plugins: none found in redamon-private-plugins/"
assert_contains "its tools are tested, in the updater's image" "$calls" "redamon-core-updater:latest"
assert_contains "the leak check ran" "$calls" "tooling/core_plugins/leak_check.py"
run _test_run_private unit 1
assert_eq "asked for, it fails" "$rc" 1
run cmd_test private
assert_eq "test private tests the tools alone" "$rc" 0

# =============================================================================
section "a plugin: each part's tests in the image that runs the part"
# =============================================================================
plugin alpha "$ALL"
run _test_run_private unit 1
assert_eq "it passes" "$rc" 0
assert_eq "and names what ran" "$last" "[OK] private plugins: PASSED (alpha (agent, recon, orchestrator, graph_db, webapp); tools; leak check)"
for pair in "agent redamon-agent /repo/agentic tests/agent" "recon redamon-recon /repo/recon tests/recon" \
            "orchestrator redamon-recon-orchestrator /repo/recon_orchestrator tests/orchestrator" "graph_db redamon-agent /repo tests/graph"; do
    read -r key image workdir folder <<< "$pair"
    line="$(grep -- "core-plugins/alpha/$folder " "$CALLS")"
    assert_eq "$key: one run" "$(grep -c . <<< "$line")" 1
    assert_contains "$key: in its image" "$line" " $image:latest "
    assert_contains "$key: from its folder" "$line" " -w $workdir "
    assert_contains "$key: with the configuration of its own tests" "$line" "PYTEST_ADDOPTS=-c $workdir/pytest.ini"
    assert_contains "$key: the plugin where the installer puts it" "$line" " -v $PRIVATE/alpha:/opt/redamon/core-plugins/alpha:ro "
    assert_contains "$key: with a record that names it" "$line" "/alpha.json:/opt/redamon/core-plugins/installed.json:ro"
    assert_contains "$key: which the service reads" "${line#*REDAMON_CORE_PLUGINS_DIR=/nonexistent}" "-e REDAMON_CORE_PLUGINS_DIR=/opt/redamon/core-plugins "
    assert_contains "$key: a run without a test fails" "$line" "--fail-on-empty"
done
assert_contains "webapp: its copy, with the private configuration" "$calls" "npx vitest run --no-file-parallelism --config vitest.private.config.ts src/core-plugins/alpha/"
assert_eq "webapp: the copy is gone afterwards" "$(ls "$SCRIPT_DIR/webapp/src/core-plugins" 2>/dev/null)" ""
for check in contract_check docs_lint; do
    line="$(grep -- "$check.py redamon-private-plugins/alpha" "$CALLS")"
    assert_contains "$check reads it, with the checkout's own modules" "$line" "-e PYTHONPATH=/repo:/repo/agentic "
done
assert_contains "the webapp's contract check reads it" "$calls" "node scripts/core-plugin-contract-check.mjs $PRIVATE/alpha"

mkdir -p "$SCRIPT_DIR/webapp/src/core-plugins/alpha"; touch "$SCRIPT_DIR/webapp/src/core-plugins/alpha/mine"
run _test_run_private unit 1
assert_eq "a copy that its developer keeps stays" "$([[ -d "$SCRIPT_DIR/webapp/src/core-plugins/alpha" ]] && echo kept)" "kept"
rm -rf "$SCRIPT_DIR/webapp/src/core-plugins/alpha"

npx() { sh -c 'kill -INT $PPID'; }   # what a Ctrl-C does to the shell that waits for it
run _test_run_private unit 1
assert_eq "a Ctrl-C there ends it" "$rc $(grep -c 'contract_check' "$CALLS")" "130 0"
assert_eq "and leaves no copy" "$(ls "$SCRIPT_DIR/webapp/src/core-plugins")" ""
npx() { _stub npx "$@"; }

rmdir "$PRIVATE/tests/tools"
run _test_run_private unit 1
assert_eq "tools without a test are not named" "$last" "[OK] private plugins: PASSED (alpha (agent, recon, orchestrator, graph_db, webapp); leak check)"
mkdir "$PRIVATE/tests/tools"
assert_lacks "a plugin without generator inputs has no edition" "$calls" "build_edition.py"

# =============================================================================
section "a Sandboxed plugin: its tests in the plugin runner's image, and no rule of a Core one"
# =============================================================================
boxed() { mkdir -p "$PRIVATE/$1/tests"; printf '{"id": "%s"}\n' "$1" > "$PRIVATE/$1/plugin.json"; touch "$PRIVATE/$1/tests/test_x.py"; }
boxed omega
run _test_run_private unit 1
assert_eq "it passes beside a Core one" "$rc $last" "0 [OK] private plugins: PASSED (alpha (agent, recon, orchestrator, graph_db, webapp); omega (plugin_runner); tools; leak check)"
line="$(grep -- 'omega' "$CALLS")"
assert_eq "one run" "$(grep -c . <<< "$line")" 1
assert_contains "in the runner's image" "$line" " redamon-plugin-runner:latest "
assert_contains "from its folder" "$line" " /repo/redamon-private-plugins/omega/tests "
assert_contains "with this checkout's platform" "$line" "-e REDAMON_PLATFORM_SDK=/repo/services/plugin_runner/sdk "
assert_contains "a run without a test fails" "$line" "--fail-on-empty"
run cmd_test private omega/tests/test_x.py
assert_eq "one file of it" "$rc $(grep -c '/omega/tests/test_x.py ' "$CALLS") $(grep -c . "$CALLS")" "0 1 1"
rm "$PRIVATE/omega/tests/test_x.py"
run _test_run_private unit 0
assert_eq "without a test it fails" "$rc $last" "1 [ERROR] private plugins: FAILED (omega)"
assert_contains "  and says why" "$out" "tests holds no test"
touch "$PRIVATE/omega/tests/test_x.py" "$PRIVATE/omega/core-plugin.json"
run _test_run_private unit 0
assert_eq "of both types it fails" "$rc $last" "1 [ERROR] private plugins: FAILED (omega)"
assert_contains "  and says why" "$out" "a plugin is of one type"
rm -rf "$PRIVATE/omega"

# =============================================================================
section "a plugin that adds to a generated file is tested with its edition"
# =============================================================================
plugin alpha "$ALL"
sed -i.bak 's/"webapp": "webapp", /&"generatorInputs": {"node_filters": "a.yaml"}, /' "$PRIVATE/alpha/core-plugin.json"
run _test_run_private unit 1
assert_eq "it passes" "$rc" 0
assert_contains "it is built from that plugin" "$calls" "tooling/scripts/build_edition.py --edition /out --plugin redamon-private-plugins/alpha"
assert_contains "and is where the installer puts it" "$(grep 'alpha/tests/agent ' "$CALLS")" "/alpha.edition:/opt/redamon/core-plugins/.edition:ro "
npx() { printf 'vitest reads %s\n' "$(ls "$REDAMON_EDITION_DIR")" >> "$CALLS"; }
run _test_run_private unit 1
assert_contains "and the webapp's tests read it" "$calls" "vitest reads EDITION.json"
npx() { _stub npx "$@"; }
FAILS_ON=build_edition.py
run _test_run_private unit 1
assert_eq "one that cannot be built is a failure" "$last" "[ERROR] private plugins: FAILED (alpha generated files)"
FAILS_ON=""
plugin alpha "$ALL"

# =============================================================================
section "anything that fails is named in the last line"
# =============================================================================
for pair in "tests/recon |alpha recon" "contract_check.py|alpha contract_check" "docs_lint.py|alpha docs_lint" "leak_check.py|leak check" \
            "tests/tools |tools" "vitest run|alpha webapp" "core-plugin-contract-check.mjs|alpha webapp contract"; do
    FAILS_ON="${pair%%|*}"
    run _test_run_private unit 0
    assert_eq "${pair#*|} fails the section" "$rc" 1
    assert_eq "  and is what is named" "$last" "[ERROR] private plugins: FAILED (${pair#*|})"
done
FAILS_ON=""
REDAMON_TEST_ALLOW_MISSING=all NO_IMAGE=1 run _test_run_private unit 0
assert_eq "a missing image fails it, whatever may be missing elsewhere" "$rc" 1
assert_lacks "and nothing says PASSED" "$out" "PASSED"

refused() {   # <what> <tests, as JSON> <the reason>
    plugin beta "$2"
    run _test_run_private unit 0
    assert_eq "$1 fails" "$rc" 1
    assert_contains "  and says why" "$out" "$3"
    assert_eq "  naming the plugin, and the other was tested" "$last $(grep -c 'core-plugins/alpha/tests/agent ' "$CALLS")" "[ERROR] private plugins: FAILED (beta) 1"
    rm -rf "$PRIVATE/beta"
}
refused "a plugin that names no tests" '{}' "names no tests"
refused "a part that is not there" '{"triage": "tests/agent"}' "tests.triage: no part of RedAmon has that name"
refused "a folder without a test" '{"agent": "webapp"}' "tests.agent: webapp holds no test"
refused "a folder outside the plugin" '{"agent": "../alpha/tests/agent"}' "is not a folder of the plugin"
refused "webapp tests outside the webapp part" '{"webapp": "tests/agent"}' "is not a folder of the webapp part"
refused "a Python test that no entry holds" "${ALL/\"recon\": \"tests\/recon\", /}" "tests/recon/test_r.py is in no folder"
refused "a webapp test that no entry holds" "${ALL/, \"webapp\": \"webapp\"/}" "webapp/tab.test.ts is in no folder"

# =============================================================================
section "one file or folder of a plugin"
# =============================================================================
run cmd_test private redamon-private-plugins/alpha/tests/recon/test_r.py
assert_eq "it passes" "$rc" 0
assert_contains "and names what ran" "$last" "private plugins: PASSED (alpha/tests/recon/test_r.py)"
assert_eq "that alone ran" "$(grep -c . "$CALLS") $(grep -c 'redamon-recon:latest .*alpha/tests/recon/test_r.py ' "$CALLS")" "1 1"
run cmd_test private alpha
assert_eq "a whole plugin: its five parts" "$rc $(grep -c 'pytest_isolated\|vitest' "$CALLS")" "0 5"
run cmd_test private alpha/webapp/tab.test.ts
assert_eq "a test of the webapp part" "$rc $(grep -c 'vitest.*src/core-plugins/alpha/tab.test.ts$' "$CALLS") $(grep -c . "$CALLS")" "0 1 1"
run cmd_test private alpha/tests
assert_eq "a folder of several parts' tests" "$rc $(grep -c 'pytest_isolated' "$CALLS") $(grep -c 'vitest' "$CALLS")" "0 4 0"
touch "$PRIVATE/tests/tools/test_t.py"
run cmd_test private tests/tools/test_t.py
assert_eq "a test of that repository's tools" "$rc $(grep -c 'redamon-core-updater:latest .*tests/tools/test_t.py ' "$CALLS") $(grep -c . "$CALLS")" "0 1 1"
run cmd_test private alpha/docs
assert_eq "what no test is in fails" "$rc" 1
assert_contains "  and says so" "$last" "is among no plugin's tests"

# =============================================================================
section "RedAmon's own sections see no plugin"
# =============================================================================
run _test_run_section demo redamon-agent /repo /repo tests . "" unit
assert_contains "none is loaded" "$calls" "-e REDAMON_CORE_PLUGINS_DIR=/nonexistent "
assert_contains "the private checkout is covered" "$calls" "--tmpfs /repo/redamon-private-plugins/:ro "
mkdir -p "$SCRIPT_DIR/core-plugins/gamma" "$SCRIPT_DIR/webapp/src/core-plugins/gamma"
run _test_run_section demo redamon-agent /repo /repo tests . "" unit
assert_contains "and an installed plugin" "$calls" "--tmpfs /repo/core-plugins/gamma/:ro "
assert_contains "and a linked one" "$calls" "--tmpfs /repo/webapp/src/core-plugins/gamma/:ro "
rm -rf "$SCRIPT_DIR/core-plugins" "$SCRIPT_DIR/webapp/src/core-plugins"
mv "$PRIVATE" "$TMP/away"
run _test_run_section demo redamon-agent /repo /repo tests . "" unit
assert_lacks "one that is not there is not, or Docker would make its folder" "$calls" "--tmpfs"
mv "$TMP/away" "$PRIVATE"
assert_contains "the webapp's suite leaves a copy out" "$(cat "$REPO_ROOT/webapp/vitest.config.ts")" "'src/core-plugins/**'"

# =============================================================================
section "the options reach it"
# =============================================================================
_test_run_section() { :; }; _test_run_shell() { :; }; _test_run_webapp() { :; }; _test_run_private() { echo "private: $*"; }
mkdir -p "$SCRIPT_DIR/redamon.wiki"; touch "$SCRIPT_DIR/redamon.wiki/Home.md"
for pair in "unit 0|" "unit 0|unit" "unit 1|unit --require-private" "unit 1|--require-private" "all 1|--require-private all" "coverage 0|coverage"; do
    # shellcheck disable=SC2086
    run cmd_test ${pair#*|}
    assert_eq "test ${pair#*|}" "$rc $last" "0 private: ${pair%%|*}"
done
REDAMON_TEST_REQUIRE_PRIVATE=1 run cmd_test unit
assert_eq "REDAMON_TEST_REQUIRE_PRIVATE=1" "$last" "private: unit 1"
for tier in live integration; do
    run cmd_test "$tier"
    assert_eq "the $tier tier has no private section" "$rc $(grep -c 'private:' <<< "$out")" "0 0"
    run cmd_test "$tier" --require-private
    assert_eq "  and does not pass over a request for one" "$rc" 2
    assert_contains "  but says so" "$last" "has no private plugins' section"
done
for bad in "--nope" "unit --nope" "unit extra" "private a b" "nope"; do
    # shellcheck disable=SC2086
    run cmd_test $bad
    assert_eq "test $bad is refused" "$rc" 2
done
_test_run_private() { return 1; }
run cmd_test unit
assert_eq "its failure fails the gate" "$rc" 1

echo
echo "passed $PASS, failed $FAIL"
[[ $FAIL -eq 0 ]]
