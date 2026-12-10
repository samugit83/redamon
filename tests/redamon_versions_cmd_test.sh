#!/usr/bin/env bash
# =============================================================================
# ./redamon.sh versions and ./redamon.sh verify (versions/, docs/readmes/README.VERSIONS.md),
# and REDAMON_TEST_IMAGE_TAG, which runs the gate against another build.
#
#   - versions prints the pins by group, one group, or JSON; verify --static passes
#     on this checkout; both appear in the help;
#   - neither touches Docker, .env or compose: they skip the CPU and memory setup
#     every other command runs (a stubbed docker on PATH records any call);
#   - verify's exit status is the checker's, so a failed check fails the command;
#   - _test_run_section inspects and runs redamon-<x>:${REDAMON_TEST_IMAGE_TAG:-latest}.
#
# Exits 77 (the gate's "cannot run") without python3.
# Run:  bash tests/redamon_versions_cmd_test.sh
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v python3 >/dev/null 2>&1 || { echo "CANNOT RUN: python3 is not installed"; exit 77; }

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s (got: %s want: %s)\n' "$1" "$2" "$3"; }
eq()  { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }
has() { if grep -qF -- "$2" <<<"$3"; then ok "$1"; else bad "$1" "absent" "$2"; fi; }

W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin"
# Any docker, nproc or free call is recorded; the commands under test make none.
for tool in docker nproc free; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit 0\n' "$tool" "$W" > "$W/bin/$tool"
    chmod +x "$W/bin/$tool"
done
: > "$W/calls"
run() { PATH="$W/bin:$PATH" bash "$REPO_ROOT/redamon.sh" "$@" 2>&1; }

echo "== versions =="
out="$(run versions)"; rc=$?
eq "versions exits 0" "$rc" "0"
has "it names the source of truth" "versions/pins.json" "$out"
for title in "Base and service images" "GVM / OpenVAS" "Recon tool images" "Kali sandbox" "Python locks"; do
    has "it prints: $title" "$title" "$out"
done
has "the Debian snapshot is shown" "Debian snapshot 20" "$out"
out="$(run versions --group kali)"
has "--group kali prints the Kali group" "Kali sandbox" "$out"
eq "and only it" "$(grep -c 'Recon tool images' <<<"$out")" "0"
json="$(run versions --json)"
eq "--json is JSON with the pins" \
    "$(python3 -c 'import json,sys; d=json.load(sys.stdin); print("image:postgres" in d and "digest" in d["image:postgres"]["values"])' <<<"$json")" "True"

echo "== verify --static =="
out="$(run verify --static)"; rc=$?
eq "verify --static exits 0 on this checkout" "$rc" "0"
has "it says so" "All version checks passed." "$out"
for check in pins floating locks; do
    has "it runs the $check check" "OK    $check" "$out"
done

eq "neither command called docker, nproc or free" "$(cat "$W/calls")" ""

echo "== help =="
out="$(run help)"
has "help lists versions" "versions" "$out"
has "help lists verify" "--static: no Docker" "$out"

echo "== verify's exit status is the checker's =="
mkdir -p "$W/copy/versions"
cp "$REPO_ROOT/redamon.sh" "$W/copy/redamon.sh"
printf 'import sys\nprint("checker ran with", sys.argv[1:])\nsys.exit(3)\n' > "$W/copy/versions/verify.py"
out="$(PATH="$W/bin:$PATH" bash "$W/copy/redamon.sh" verify --tag pinned 2>&1)"; rc=$?
eq "a failed check fails the command" "$rc" "3"
has "and the arguments reach the checker" "checker ran with ['--tag', 'pinned']" "$out"

echo "== REDAMON_TEST_IMAGE_TAG =="
section_image() {  # section_image [tag]: the images _test_run_section inspected and ran
    : > "$W/dcalls"
    (
        # shellcheck disable=SC1091
        source "$REPO_ROOT/redamon.sh"
        set +e
        docker() { echo "$*" >> "$W/dcalls"; return 0; }
        info() { :; }
        if [[ -n "${1:-}" ]]; then export REDAMON_TEST_IMAGE_TAG="$1"; else unset REDAMON_TEST_IMAGE_TAG; fi
        _test_run_section agent "${2:-redamon-agent}" /repo/agentic /repo tests . "" unit
    ) >/dev/null 2>&1
    grep -oE 'redamon-agent(:[a-z0-9._-]+)?' "$W/dcalls" | sort -u | tr '\n' ' '
}
eq "no tag set: :latest" "$(section_image)" "redamon-agent:latest "
eq "REDAMON_TEST_IMAGE_TAG=pinned: :pinned, for the inspect and the run" "$(section_image pinned)" "redamon-agent:pinned "
eq "an image that already names a tag keeps it" "$(section_image pinned redamon-agent:keep)" "redamon-agent:keep "

echo
echo "redamon versions cmd suite: passed $PASS, failed $FAIL"
[[ "$FAIL" -eq 0 ]]
