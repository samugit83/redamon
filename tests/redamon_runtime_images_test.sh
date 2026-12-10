#!/usr/bin/env bash
# =============================================================================
# `clean` / `purge` remove every recon tool image a scan can pull (drift-map #21).
#
# remove_redamon_images used to carry its own list, which removed two images
# nothing pulls (dnsx, trufflehog) and left tlsx, graphql-cop and zaproxy behind.
# It now reads recon/entrypoint.sh's IMAGES; this checks that list against the
# *_DOCKER_IMAGE defaults in recon/project_settings.py, the images a scan runs.
#
# Pure unit test: `docker` is stubbed as a bash function, so it runs anywhere
# with no Docker daemon.  Run:  bash tests/redamon_runtime_images_test.sh
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# shellcheck disable=SC1090
source "$REPO_ROOT/redamon.sh"   # BASH_SOURCE guard blocks command dispatch
set +e

PASS=0; FAIL=0
pass() { PASS=$((PASS+1)); printf '  \033[0;32mPASS\033[0m %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); printf '  \033[0;31mFAIL\033[0m %s\n' "$1"; }

listed="$(_recon_tool_images)"

# Every third-party image a scan runs, by its default.
defaults="$(sed -n "s/^[[:space:]]*'[A-Z0-9_]*_DOCKER_IMAGE':[[:space:]]*'\([^']*\)'.*/\1/p" \
    "$REPO_ROOT/recon/project_settings.py" | grep -v '^redamon-' | sort -u)"

if [[ "$(printf '%s\n' "$defaults" | grep -c .)" -ge 10 ]]; then
  pass "parsed the *_DOCKER_IMAGE defaults"
else
  fail "parsed only: $defaults"
fi

while IFS= read -r img; do
  [[ -z "$img" ]] && continue
  if printf '%s\n' "$listed" | grep -qxF "$img"; then
    pass "removed: $img"
  else
    fail "a scan pulls $img but remove_redamon_images leaves it"
  fi
done <<< "$defaults"

if printf '%s\n' "$listed" | grep -q '^redamon-'; then
  fail "locally built redamon-* images belong to the first rmi pass"
else
  pass "no redamon-* image in the pulled list"
fi

# Docker lists an image pulled by digest only with the tag <none>: it must be
# removed by repo@digest, the way compose pulled it, not by an unusable repo:<none>.
removed=""
images_out='redamon-agent latest <none>
redamon-agent <none> <none>
registry.community.greenbone.net/community/gvmd <none> sha256:aaaa
registry.community.greenbone.net/community/pg-gvm stable sha256:bbbb
neo4j <none> sha256:cccc'
docker() {
  case "$1" in
    images) printf '%s\n' "$images_out" ;;
    rmi) shift; removed="$removed $*" ;;
  esac
  return 0
}
LOCAL_LLM_IMAGE="ollama/ollama@sha256:test"
remove_redamon_images >/dev/null 2>&1
want=(redamon-agent:latest
      registry.community.greenbone.net/community/gvmd@sha256:aaaa
      registry.community.greenbone.net/community/pg-gvm:stable
      ollama/ollama@sha256:test)
want+=($(printf '%s\n' "$listed" | grep -E 'tlsx|graphql-cop|zaproxy'))
[[ ${#want[@]} -eq 7 ]] && pass "tlsx, graphql-cop and zaproxy are in the pulled list" \
  || fail "expected tlsx, graphql-cop and zaproxy in: $listed"
for img in "${want[@]}"; do
  if [[ " $removed " == *" $img "* ]]; then pass "rmi $img"; else fail "rmi $img not called (called:$removed)"; fi
done
for img in "redamon-agent:<none>" "neo4j@sha256:cccc"; do
  if [[ " $removed " == *" $img "* ]]; then fail "rmi $img: not RedAmon's, or not a reference"; else pass "no rmi $img"; fi
done
for img in $(printf '%s\n' "$listed"); do
  [[ "$img" == *@sha256:* ]] && continue
  fail "a pulled tool image is not pinned by digest: $img"
done

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
