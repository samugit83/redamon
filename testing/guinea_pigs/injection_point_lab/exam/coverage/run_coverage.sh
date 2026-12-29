#!/usr/bin/env bash
# The module's values and message list against real databases, drivers and template engines
# (rows EN1 to EN4). Everything runs in throw-away containers on a network of its own.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../../../../.." && pwd)"
NET=redamon-injection-coverage; OUT="$HERE/../work/coverage"; mkdir -p "$OUT"
cleanup() {
  docker ps -aq --filter "network=$NET" | xargs -r docker rm -fv >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker build -q -t redamon-injection-coverage-py:local -f "$HERE/Dockerfile.python" "$HERE" >/dev/null & A=$!
docker build -q -t redamon-injection-coverage-node:local -f "$HERE/Dockerfile.node" "$HERE" >/dev/null & B=$!
wait $A; wait $B
docker network create --internal "$NET" >/dev/null
docker run -d --rm --network "$NET" --network-alias pg -e POSTGRES_PASSWORD=x postgres:16-alpine >/dev/null
docker run -d --rm --network "$NET" --network-alias my -e MYSQL_ROOT_PASSWORD=x -e MYSQL_DATABASE=d mysql:8.4 >/dev/null
docker run -d --rm --network "$NET" --network-alias ms -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD=Str0ng-Pass -m 2g \
  mcr.microsoft.com/mssql/server:2022-latest >/dev/null
box() { docker run --rm --user "$(id -u):$(id -g)" --network "$NET" -v "$REPO:/repo:ro" -v "$HERE:/c:ro" -v "$OUT:/out" \
  -e PYTHONDONTWRITEBYTECODE=1 -e HOME=/tmp "$@"; }
PY=redamon-injection-coverage-py:local; NODE=redamon-injection-coverage-node:local
box $PY python /c/values.py /out/values.json
box $PY python /c/databases.py /out/databases-python.json & P1=$!
box $NODE node /c/databases.cjs /out/values.json /out/databases-node.json & P2=$!
box $PY python /c/engines.py /out/values.json /out/engines-python.json & P3=$!
box $NODE node /c/engines.cjs /out/values.json /out/engines-node.json & P4=$!
wait $P1; wait $P2; wait $P3; wait $P4
box $PY python /c/check.py /out
