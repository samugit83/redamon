#!/usr/bin/env bash
# =============================================================================
# The coverage floors live in one table, tooling/coverage-floors.sh, read by both
# runners (redamon.sh and agentic/run_tests.sh).
#
# redamon.sh loads that table only in the coverage tier. Loaded at the top of the
# file, it made every redamon.sh command depend on tooling/ sitting beside it,
# and the bash 3.2 suite, which copies redamon.sh alone into a container, failed
# with "tooling/coverage-floors.sh: No such file or directory".
#
# Run:  bash tests/redamon_coverage_floors_test.sh
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PASS=0; FAIL=0
pass() { PASS=$((PASS+1)); printf '  \033[0;32mPASS\033[0m %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); printf '  \033[0;31mFAIL\033[0m %s\n' "$1"; }
assert_eq() { if [[ "$2" == "$3" ]]; then pass "$1 ($2)"; else fail "$1 (got='$2' expected='$3')"; fi; }
assert_contains() { if [[ "$2" == *"$3"* ]]; then pass "$1"; else fail "$1 (missing '$3' in: $2)"; fi; }
section() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

section "redamon.sh sources without tooling/ beside it"
cp "$REPO_ROOT/redamon.sh" "$TMP/redamon.sh"
out="$(cd "$TMP" && bash -c 'source ./redamon.sh' 2>&1)"
assert_eq "a lone copy of redamon.sh sources cleanly" "$?" "0"
if [[ "$out" == *"coverage-floors.sh"* ]]; then fail "no error about coverage-floors.sh ($out)"; else pass "no error about coverage-floors.sh"; fi

# shellcheck disable=SC1090
source "$REPO_ROOT/redamon.sh"
set +e

section "the table itself"
assert_eq "agent floor" "$( source "$REPO_ROOT/tooling/coverage-floors.sh"; redamon_coverage_floor agent )" "79"
for name in "${_TEST_SECTIONS[@]}"; do
    name="${name%%|*}"
    out="$( source "$REPO_ROOT/tooling/coverage-floors.sh"; redamon_coverage_floor "$name" 2>&1 )"
    rc=$?
    if [[ $rc -eq 0 && "$out" =~ ^[0-9]+$ ]]; then pass "section '$name' has a floor ($out)"; else fail "section '$name' has no floor (rc=$rc, out=$out)"; fi
done

section "the coverage tier passes the table's floor to the runner"
CAPTURE="$TMP/docker.args"
docker() {
    if [[ "$1" == image && "$2" == inspect ]]; then return 0; fi
    printf '%s\n' "$@" > "$CAPTURE"
    return 0
}
run_section() {   # name -> the pytest command line the coverage tier builds
    : > "$CAPTURE"
    _test_run_section "$1" redamon-demo /repo/x /repo tests . "" coverage >/dev/null 2>&1
    tail -n 1 "$CAPTURE"
}
assert_contains "agent gets 79" "$(run_section agent)" "--cov-floor 79"
assert_contains "recon gets 0" "$(run_section recon)" "--cov-floor 0"
assert_contains "the tier runs as all" "$(run_section agent)" "pytest_isolated.py all"
out="$(REDAMON_COV_FLOOR=55 run_section agent)"
assert_contains "REDAMON_COV_FLOOR overrides the table" "$out" "--cov-floor 55"
: > "$CAPTURE"
_test_run_section agent redamon-demo /repo/x /repo tests . "" unit >/dev/null 2>&1
out="$(tail -n 1 "$CAPTURE")"
if [[ "$out" == *"--cov-floor"* ]]; then fail "the unit tier passes no floor ($out)"; else pass "the unit tier passes no floor"; fi

echo
echo "-----------------------------------------"
printf "coverage floors suite: %d passed, %d failed\n" "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
