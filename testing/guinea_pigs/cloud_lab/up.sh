#!/usr/bin/env bash
# Plant new accounts, names and keys, build, and start the lab on redamon-network and redamon_pentest-net, whatever /16
# Docker gave each. Every run plants new ones and empties the logs, so run it before a live run, never during one.
set -euo pipefail
cd "$(dirname "$0")"
export L12_FOLDER="$PWD"
containers=(l12-portal l12-api l12-outsider)

# A container with one of these names that another copy of the lab started is somebody else's: it stays.
for container in "${containers[@]}"; do
  if owner="$(docker inspect -f '{{index .Config.Labels "redamon.lab.folder"}}' "$container" 2>/dev/null)" && [[ "$owner" != "$L12_FOLDER" ]]; then
    echo "a container $container is there already, and this up.sh did not start it (it belongs to ${owner:-nobody known}): nothing was started" >&2
    exit 1
  fi
done

prefix_of() {
  docker network inspect "$1" --format '{{(index .IPAM.Config 0).Subnet}}' | cut -d. -f1-3
}
LAB_NET_PREFIX="$(prefix_of redamon-network)"
PENTEST_NET_PREFIX="$(prefix_of redamon_pentest-net)"
export LAB_NET_PREFIX PENTEST_NET_PREFIX

mkdir -p generated
(umask 077; python3 -I seed.py generated)

docker compose build --quiet portal
docker compose up -d --force-recreate "$@"

port=9188
for container in "${containers[@]}"; do
  for _ in $(seq 1 60); do
    curl -sf -o /dev/null -m 3 "http://127.0.0.1:$port/" && break
    sleep 0.5
  done
  curl -sf -o /dev/null -m 3 "http://127.0.0.1:$port/" || { echo "$container does not answer on 127.0.0.1:$port" >&2; exit 1; }
  port=$((port + 1))
done

# The requests above are in the logs: a run starts from empty ones.
for container in "${containers[@]}"; do docker exec "$container" labctl reset; done

echo
echo "Lab up on ${LAB_NET_PREFIX}.175-.177 and ${PENTEST_NET_PREFIX}.175-.177, host aliases 127.0.0.1:9188-9190."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
