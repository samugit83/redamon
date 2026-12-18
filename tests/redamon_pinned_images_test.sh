#!/usr/bin/env bash
# =============================================================================
# The images RedAmon pulls by digest survive the cleanup after a build, and the
# copies nothing runs any more are removed.
#
# The recon tools, Postgres, Neo4j, Ollama and the alpine helper are pinned by
# digest and carry no tag. The GVM images are not: Greenbone's registry deletes an
# old digest within days (#271), so they run by tag and must survive as such. On Docker's classic image store the dangling-image prune
# that install and update run after a build deleted each one no container used,
# which between scans is every recon tool. Checked here:
#   _pinned_runtime_images            every kind "image" pin, as the runtime names it
#   prune_dangling_images             tags each pinned image before the prune; prunes
#                                     nothing when it cannot read the pins
#   _remove_superseded_pinned_images  old digest-only versions of RedAmon's own repos,
#                                     and the copies a dropped pin left (#271)
#   _remove_unpinned_images_once      the pre-pin floating tags, once
#   remove_redamon_images             clean/purge also drop the redamon-pinned tags
#   cmd_prune                         the plain builder prune, never -a
#
# Pure unit test: `docker` is a bash function that records each call. Needs python3
# to read versions/pins.json, like the code under test (exit 77 without it).
# Run:  bash tests/redamon_pinned_images_test.sh
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if ! command -v python3 >/dev/null 2>&1; then
  echo "CANNOT RUN python3 is needed to read versions/pins.json"
  exit 77
fi

# shellcheck disable=SC1090
source "$REPO_ROOT/redamon.sh"   # BASH_SOURCE guard blocks command dispatch
set +e

PASS=0; FAIL=0
pass() { PASS=$((PASS+1)); printf '  \033[0;32mPASS\033[0m %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); printf '  \033[0;31mFAIL\033[0m %s\n' "$1"; }
section() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }
info() { :; }; warn() { :; }; error() { :; }; success() { :; }

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
CALLS="$TMP/calls"

# --- docker stub -------------------------------------------------------------
# PRESENT: refs `image inspect` finds. INUSE: refs `rmi` refuses (a container uses
# them). LISTING: what `docker images` prints, "<repo> <tag> <digest>" per line.
PRESENT=""; INUSE=""; LISTING=""
docker() {
  printf '%s\n' "$*" >> "$CALLS"
  case "$1 ${2:-}" in
    "image inspect") [[ " $PRESENT " == *" ${3:-} "* ]]; return ;;
    "image prune")   printf 'Total reclaimed space: 300MB\n'; return 0 ;;
    "builder prune") printf 'Total:\t1.5GB\n'; return 0 ;;
  esac
  case "$1" in
    rmi)    [[ " $INUSE " == *" ${2:-} "* ]] && return 1; return 0 ;;
    images) printf '%s\n' "$LISTING"; return 0 ;;
  esac
  return 0
}
reset_calls() { : > "$CALLS"; }
called()      { grep -qxF -- "$1" "$CALLS"; }
line_of()     { grep -nxF -- "$1" "$CALLS" | head -1 | cut -d: -f1; }

ROWS="$(_pinned_runtime_images)"
pin_of() { awk -F'\t' -v r="$1" '$1 == r {print $2}' <<< "$ROWS"; }

section "_pinned_runtime_images reads every runtime image pin"
want_n="$(python3 -c '
import json, sys
pins = json.load(open(sys.argv[1]))["pins"]
print(sum(1 for p in pins.values() if p.get("kind") == "image"))' "$REPO_ROOT/versions/pins.json")"
got_n="$(grep -c . <<< "$ROWS")"
[[ "$got_n" -ge 15 && "$got_n" == "$want_n" ]] && pass "one row per kind \"image\" pin ($got_n)" \
  || fail "rows: $got_n, image pins: $want_n"

# The refs Docker is actually given (compose, recon, the helper, Ollama), reduced to
# repo@digest the way the daemon resolves name:tag@digest.
used="$(grep -hoE '[A-Za-z0-9][A-Za-z0-9./_-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}' \
          "$REPO_ROOT/docker-compose.yml" "$REPO_ROOT/recon/entrypoint.sh" \
          "$REPO_ROOT/recon/helpers/docker_helpers.py" "$REPO_ROOT/redamon.sh" \
        | sed -E 's/:[A-Za-z0-9._-]+@/@/' | sort -u)"
while IFS=$'\t' read -r repo digest floating group; do
  if grep -qxF "$repo@$digest" <<< "$used"; then pass "runtime ref $repo@${digest:7:12}"
  else fail "no runtime ref is $repo@$digest"; fi
  [[ "$floating" == "$repo:"* ]] || fail "floating ref $floating is not on $repo"
done <<< "$ROWS"
while IFS= read -r ref; do
  [[ "$ref" == *@sha256:* ]] || continue
  if grep -qF "$ref" <<< "$(awk -F'\t' '{print $1 "@" $2}' <<< "$ROWS")"; then :
  else fail "recon pulls $ref but no image pin names it"; fi
done <<< "$(_recon_tool_images)"
for repo in projectdiscovery/nuclei postgres alpine ollama/ollama; do
  [[ -n "$(pin_of "$repo")" ]] && pass "pinned: $repo" || fail "no row for $repo"
done
grep -q 'greenbone' <<< "$ROWS" && fail "a GVM image is a digest row: $(grep greenbone <<< "$ROWS")" \
  || pass "no GVM image is a digest row (they run by tag)"

section "prune_dangling_images tags the pinned images before it prunes"
NAABU="$(pin_of projectdiscovery/naabu)"; PG="$(pin_of postgres)"
PRESENT="projectdiscovery/naabu@$NAABU postgres@$PG"; LISTING=""
reset_calls
prune_dangling_images
called "tag projectdiscovery/naabu@$NAABU projectdiscovery/naabu:redamon-pinned" \
  && pass "tags a recon tool image" || fail "naabu not tagged: $(cat "$CALLS")"
called "tag postgres@$PG postgres:redamon-pinned" && pass "tags a core image" || fail "postgres not tagged"
grep -q '^tag projectdiscovery/nuclei@' "$CALLS" && fail "tagged an image the host does not have" \
  || pass "skips an image the host does not have"
t="$(line_of "tag postgres@$PG postgres:redamon-pinned")"; p="$(line_of "image prune -f")"
[[ -n "$t" && -n "$p" && "$t" -lt "$p" ]] && pass "prunes after tagging" || fail "tag line $t, prune line $p"

reset_calls
( _pinned_runtime_images() { return 1; }; prune_dangling_images )
called "image prune -f" && fail "pruned without the pin list" || pass "no pin list: prunes nothing"

section "_remove_superseded_pinned_images"
LISTING="projectdiscovery/naabu <none> sha256:0ld1
projectdiscovery/naabu <none> $NAABU
projectdiscovery/naabu latest sha256:0ld2
postgres <none> sha256:0ld3
someone/else <none> sha256:0ld4
<none> <none> <none>"
reset_calls
_remove_superseded_pinned_images
called "rmi projectdiscovery/naabu@sha256:0ld1" && pass "removes a superseded digest-only version" \
  || fail "old naabu kept: $(cat "$CALLS")"
for ref in "projectdiscovery/naabu@$NAABU" "projectdiscovery/naabu@sha256:0ld2" \
           "postgres@sha256:0ld3" "someone/else@sha256:0ld4"; do
  called "rmi $ref" && fail "removed $ref" || pass "keeps $ref"
done
[[ "$(grep -c '^rmi ' "$CALLS")" == 1 ]] && pass "one removal" || fail "removals: $(grep '^rmi ' "$CALLS")"

section "_remove_superseded_pinned_images: the copies a dropped pin left (#271)"
# A host that updated through 8.0.5/8.0.6 pulled the GVM images by digest and tagged
# them redamon-pinned. GVM runs by tag now: that tag and those copies are garbage, but
# a digest the live :stable tag also names is the running image.
G=registry.community.greenbone.net/community
LISTING="$G/gvmd redamon-pinned sha256:0ldgvmd
$G/gvmd <none> sha256:0lder
$G/gvmd stable sha256:n3wgvmd
$G/ospd-openvas redamon-pinned sha256:samedigest
$G/ospd-openvas stable sha256:samedigest
projectdiscovery/naabu redamon-pinned $NAABU
gone-library redamon-pinned sha256:l1b
gone-library <none> sha256:l1b0ld
someone/else <none> sha256:0ld4"
reset_calls
_remove_superseded_pinned_images
for ref in "$G/gvmd:redamon-pinned" "$G/gvmd@sha256:0ldgvmd" "$G/gvmd@sha256:0lder" \
           "$G/ospd-openvas:redamon-pinned" "gone-library:redamon-pinned"; do
  called "rmi $ref" && pass "removes $ref" || fail "kept $ref: $(cat "$CALLS")"
done
for ref in "$G/gvmd@sha256:n3wgvmd" "$G/gvmd:stable" "$G/ospd-openvas@sha256:samedigest" \
           "$G/ospd-openvas:stable" "projectdiscovery/naabu:redamon-pinned" \
           "gone-library@sha256:l1b0ld" "someone/else@sha256:0ld4"; do
  called "rmi $ref" && fail "removed $ref" || pass "keeps $ref"
done
t="$(line_of "rmi $G/gvmd:redamon-pinned")"; r="$(line_of "rmi $G/gvmd@sha256:0ldgvmd")"
[[ -n "$t" && -n "$r" && "$t" -lt "$r" ]] && pass "untags before removing the digest copies" \
  || fail "untag line $t, digest line $r"

section "_remove_unpinned_images_once"
UNPINNED_IMAGES_MARKER="$TMP/marker"
NUCLEI="$(pin_of projectdiscovery/nuclei)"
PRESENT="projectdiscovery/nuclei:latest ghcr.io/zaproxy/zaproxy:stable
registry.community.greenbone.net/community/gvmd:stable dolevf/graphql-cop:1.14
alpine:latest postgres:16-alpine neo4j:5.26-community ollama/ollama:latest
projectdiscovery/nuclei@$NUCLEI"
PRESENT="$(tr '\n' ' ' <<< "$PRESENT")"; LISTING=""
reset_calls
_remove_unpinned_images_once
for ref in projectdiscovery/nuclei:latest ghcr.io/zaproxy/zaproxy:stable dolevf/graphql-cop:1.14; do
  called "rmi $ref" && pass "removes $ref" || fail "kept $ref"
done
for ref in alpine:latest postgres:16-alpine neo4j:5.26-community ollama/ollama:latest; do
  called "rmi $ref" && fail "removed $ref, which other projects use" || pass "keeps $ref"
done
called "rmi registry.community.greenbone.net/community/gvmd:stable" \
  && fail "removed gvmd:stable, the image GVM runs" || pass "keeps gvmd:stable, the image GVM runs"
t="$(line_of "tag projectdiscovery/nuclei@$NUCLEI projectdiscovery/nuclei:redamon-pinned")"
r="$(line_of "rmi projectdiscovery/nuclei:latest")"
[[ -n "$t" && -n "$r" && "$t" -lt "$r" ]] && pass "tags the pinned copy before removing the floating tag" \
  || fail "tag line $t, rmi line $r"
[[ -f "$UNPINNED_IMAGES_MARKER" ]] && pass "marker written" || fail "no marker"
reset_calls
_remove_unpinned_images_once
grep -q '^rmi ' "$CALLS" && fail "ran again after the marker" || pass "runs once"

rm -f -- "$UNPINNED_IMAGES_MARKER"
INUSE="projectdiscovery/nuclei:latest"
_remove_unpinned_images_once
[[ -f "$UNPINNED_IMAGES_MARKER" ]] && fail "marker written while a container uses an old copy" \
  || pass "no marker while a container uses an old copy"
INUSE=""
_remove_unpinned_images_once
[[ -f "$UNPINNED_IMAGES_MARKER" ]] && pass "marker once nothing uses one" || fail "still no marker"

rm -f -- "$UNPINNED_IMAGES_MARKER"; reset_calls
REDAMON_NO_AUTO_PRUNE=1 _remove_unpinned_images_once
[[ -s "$CALLS" ]] && fail "REDAMON_NO_AUTO_PRUNE=1 still called docker" || pass "REDAMON_NO_AUTO_PRUNE=1 skips it"

section "remove_redamon_images (clean, purge) drops the redamon-pinned tags"
LISTING="postgres redamon-pinned sha256:aaaa
projectdiscovery/naabu redamon-pinned sha256:bbbb
someone/else latest sha256:cccc"
PRESENT=""; reset_calls
remove_redamon_images
called "rmi postgres:redamon-pinned" && pass "rmi postgres:redamon-pinned" || fail "postgres tag kept"
called "rmi projectdiscovery/naabu:redamon-pinned" && pass "rmi naabu:redamon-pinned" || fail "naabu tag kept"
called "rmi someone/else:latest" && fail "removed someone else's image" || pass "keeps someone else's image"

section "cmd_prune"
PRESENT="postgres@$PG"; LISTING=""
UNPINNED_IMAGES_MARKER="$TMP/marker2"
reset_calls
out="$( success() { echo "OK:$*"; }; cmd_prune --yes 2>&1 )"
called "builder prune -f" && pass "prunes the build cache" || fail "no builder prune: $(cat "$CALLS")"
grep -qE '^builder prune .*-a|^builder prune -af' "$CALLS" && fail "builder prune with -a" \
  || pass "never -a: the extra cache is the images' own layers"
t="$(line_of "tag postgres@$PG postgres:redamon-pinned")"; p="$(line_of "image prune -f")"
[[ -n "$t" && -n "$p" && "$t" -lt "$p" ]] && pass "tags pinned images before the image prune" \
  || fail "tag line $t, prune line $p"
[[ "$out" == *"1.5GB"* && "$out" == *"300MB"* ]] && pass "reports what it freed" || fail "report: $out"

reset_calls
( cmd_prune </dev/null >/dev/null 2>&1 )
grep -q 'prune' "$CALLS" && fail "pruned without a yes" || pass "no answer: prunes nothing"
( cmd_prune --bogus >/dev/null 2>&1 ); rc=$?
[[ $rc -ne 0 ]] && pass "unknown option exits non-zero" || fail "unknown option exited 0"

section "install and update use the protected prune"
for fn in cmd_install cmd_update; do
  body="$(awk -v f="$fn" '$0 ~ "^" f "\\(\\)" {p=1} p {print} p && /^}/ {exit}' "$REPO_ROOT/redamon.sh")"
  [[ -n "$body" ]] || { fail "$fn not found"; continue; }
  grep -q 'docker image prune' <<< "$body" && fail "$fn runs a bare docker image prune" \
    || pass "$fn: no bare docker image prune"
  grep -q 'prune_dangling_images' <<< "$body" && pass "$fn: prune_dangling_images" || fail "$fn: no prune_dangling_images"
  grep -q '_remove_unpinned_images_once' <<< "$body" && pass "$fn: removes the pre-pin copies" \
    || fail "$fn: no _remove_unpinned_images_once"
done
grep -qE '^[[:space:]]+prune\)[[:space:]]+shift; cmd_prune "\$@"' "$REPO_ROOT/redamon.sh" \
  && pass "dispatch: prune" || fail "prune is not dispatched"
[[ "$(cmd_help 2>/dev/null)" == *"prune"* ]] && pass "help lists prune" || fail "help omits prune"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
