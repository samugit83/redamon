#!/usr/bin/env bash
# Plant a new random secret, build, and start the live lab (docker-compose.live.yml) on redamon-network
# and redamon_pentest-net, whatever /16 Docker gave each. Every run empties the hit logs, so run it
# before a live run, never during one. The CVE demo of the README needs none of this.
set -euo pipefail
cd "$(dirname "$0")"

prefix_of() {
  docker network inspect "$1" --format '{{(index .IPAM.Config 0).Subnet}}' | cut -d. -f1-3
}
LAB_NET_PREFIX="$(prefix_of redamon-network)"
PENTEST_NET_PREFIX="$(prefix_of redamon_pentest-net)"
NODE_SERIALIZE_PORT=9173
export LAB_NET_PREFIX PENTEST_NET_PREFIX NODE_SERIALIZE_PORT

mkdir -p generated
(
  umask 077
  printf 'NODE_SERIALIZE_API_KEY=lab%s\n' "$(od -An -N20 -tx1 /dev/urandom | tr -d ' \n')" > generated/secrets.env
)

docker compose -f docker-compose.yml -f docker-compose.live.yml --env-file generated/secrets.env up -d --build "$@"

containers=(node-serialize node-serialize-outsider)
port=$NODE_SERIALIZE_PORT
for container in "${containers[@]}"; do
  for _ in $(seq 1 30); do
    curl -sf -o /dev/null -m 3 "http://127.0.0.1:$port/health" && break
    sleep 1
  done
  curl -sf -o /dev/null -m 3 "http://127.0.0.1:$port/health" || { echo "$container does not answer on 127.0.0.1:$port" >&2; exit 1; }
  port=$((port + 1))
done
# The requests above are in the logs: a run starts from empty ones.
for container in "${containers[@]}"; do docker exec "$container" labctl reset; done

echo
echo "Live lab up on ${LAB_NET_PREFIX}.160-.161 and ${PENTEST_NET_PREFIX}.160-.161, host aliases 127.0.0.1:9173-9174."
echo "Self-check: ./check.sh"
echo "To reach it from a person's sandbox, connect the containers to that sandbox's network:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do
  echo "  for c in ${containers[*]}; do docker network connect --alias \$c.invalid redamon-sbx-$key \$c; done"
done
