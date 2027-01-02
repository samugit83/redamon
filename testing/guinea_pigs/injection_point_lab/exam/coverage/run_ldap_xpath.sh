#!/usr/bin/env bash
# Rows EN7 and EN8. Needs the lab running (../../up.sh): the directory is the lab's own.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../../../../.." && pwd)"
OUT="$HERE/../work/ldap_xpath"; mkdir -p "$OUT"
IMG="$(docker inspect -f '{{.Config.Image}}' redamon-injection-main)"
NET="$(docker inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}} {{end}}' redamon-injection-ldap | awk '{print $1}')"
PASS="$(docker exec redamon-injection-ldap printenv LDAP_ADMIN_PASSWORD)"
py() { docker run --rm --user "$(id -u):$(id -g)" --network "$NET" -v "$REPO:/repo:ro" -v "$HERE:/c:ro" -v "$OUT:/out" \
  -e PYTHONDONTWRITEBYTECODE=1 --entrypoint python "$IMG" /c/ldap_xpath.py "$@"; }
py values /out
docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$HERE:/c:ro" -v "$OUT:/out" \
  --entrypoint java maven:3.10.3-eclipse-temurin-21-noble /c/XPathCheck.java /out
py check /out "$PASS"
