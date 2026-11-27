#!/usr/bin/env bash
# =============================================================================
# LIVE check: the CodeFix sandbox image lists exactly the tools it has
# (CypherFix bug 6).
#
# The image writes /etc/codefix/runtimes at build by running
# scanners/codefix_sandbox/list_runtimes.sh, and the CodeFix agent puts those
# lines, and nothing else, in its prompt. This asserts on the built image, run
# with the sandbox's own hardening (uid 1001, read-only rootfs, no network,
# no capabilities):
#   - the file exists, every line is "<tool><TAB><version>", no tool twice;
#   - node, python3 and git are listed;
#   - every tool the probe script knows is listed exactly when the image can
#     run it (`command -v`), so the list names what the image has and nothing
#     it lacks;
#   - re-running the probe in the image now prints the same file.
#
# Not part of `./redamon.sh test` (the gate matches tests/*_test.sh only), and
# the agent-image unit tests cannot run a container. Like the other live suites
# it needs the running Docker and a built image, and SKIPs (exit 0) without
# them, or on an image built before bug 6 (no list_runtimes.sh in it: rebuild).
# A `docker run` that fails on an image that is there is a FAIL, as is a bug-6
# image whose build left no list. Run after rebuilding the sandbox image
# (docker compose --profile tools build codefix-sandbox):
#     bash tests/codefix_sandbox_runtimes_live.sh
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${CODEFIX_SANDBOX_IMAGE:-redamon-codefix-sandbox:latest}"
PROBE="$REPO_ROOT/scanners/codefix_sandbox/list_runtimes.sh"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$1"; }
skip() { echo "  SKIP  $1"; exit 0; }
summary() { echo; echo "  passed: $PASS  failed: $FAIL"; [[ "$FAIL" -eq 0 ]]; }

command -v docker >/dev/null 2>&1 || skip "docker unavailable (codefix sandbox runtimes)"
docker info >/dev/null 2>&1        || skip "docker daemon unreachable (codefix sandbox runtimes)"
docker image inspect "$IMAGE" >/dev/null 2>&1 || skip "$IMAGE not built locally"

ERR="$(mktemp)"
trap 'rm -f "$ERR"' EXIT

in_sandbox() {
    docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --user 1001 \
        --entrypoint sh "$IMAGE" -c "$1" 2>"$ERR"
}

# The container answers 3 for a bug-6 image whose list is missing, 4 for an
# image with neither the probe nor the list; docker's own failures are 125-127.
listed="$(in_sandbox 'if [ -f /etc/codefix/runtimes ]; then cat /etc/codefix/runtimes
    elif [ -e /usr/local/lib/codefix/list_runtimes.sh ]; then exit 3; else exit 4; fi')"
rc=$?
case "$rc" in
    0) ;;
    4) skip "$IMAGE was built before CypherFix bug 6 (no list_runtimes.sh, no /etc/codefix/runtimes): rebuild it" ;;
    3) bad "$IMAGE has list_runtimes.sh but no /etc/codefix/runtimes: its build skipped the write"; summary; exit 1 ;;
    *) bad "docker run failed on $IMAGE (exit $rc): $(tr '\n' ' ' < "$ERR")"; summary; exit 1 ;;
esac

echo "$IMAGE lists the tools it has"

if [[ -n "$listed" ]]; then ok "the list is not empty"; else bad "the list is empty"; fi

malformed="$(printf '%s\n' "$listed" | grep -cvE $'^[A-Za-z0-9][A-Za-z0-9_.+-]{0,31}\t[^[:space:]]')"
if [[ "$malformed" == "0" ]]; then ok "every line is <tool><TAB><version>"; else bad "$malformed malformed line(s)"; fi

names="$(printf '%s\n' "$listed" | cut -f1)"
dupes="$(printf '%s\n' "$names" | sort | uniq -d | tr '\n' ' ')"
if [[ -z "$dupes" ]]; then ok "no tool is listed twice"; else bad "listed twice: $dupes"; fi

for tool in node python3 git; do
    if printf '%s\n' "$names" | grep -qx "$tool"; then ok "$tool is listed"; else bad "$tool is not listed"; fi
done

# Every tool the probe knows: listed if and only if the image can run it.
candidates="$(awk '$1 == "probe" { print $2 }' "$PROBE" | tr '\n' ' ')"
present="$(in_sandbox "for t in $candidates; do command -v \"\$t\" >/dev/null 2>&1 && echo \"\$t\"; done; true")" \
    || { bad "docker run failed listing the image's commands: $(tr '\n' ' ' < "$ERR")"; summary; exit 1; }
for tool in $candidates; do
    has=no; shown=no
    printf '%s\n' "$present" | grep -qxF -- "$tool" && has=yes
    printf '%s\n' "$names" | grep -qxF -- "$tool" && shown=yes
    if [[ "$has" == "$shown" ]]; then
        [[ "$has" == yes ]] && ok "$tool: in the image and listed"
    else
        bad "$tool: in the image=$has, listed=$shown"
    fi
done

again="$(in_sandbox 'sh /usr/local/lib/codefix/list_runtimes.sh')" \
    || { bad "docker run failed re-running the probe: $(tr '\n' ' ' < "$ERR")"; summary; exit 1; }
if [[ "$again" == "$listed" ]]; then
    ok "the probe run in the image now prints the same list"
else
    bad "the probe prints a different list now: $(diff <(printf '%s\n' "$listed") <(printf '%s\n' "$again") | tr '\n' ' ')"
fi

summary
