#!/usr/bin/env bash
# Build, plant new random secrets, and start the lab on redamon-network and redamon_pentest-net,
# whatever /16 Docker gave each. Every run plants new passwords and keys and empties the hit logs, so
# run it before a live run, never during one.
set -euo pipefail
cd "$(dirname "$0")"

prefix_of() {
  docker network inspect "$1" --format '{{(index .IPAM.Config 0).Subnet}}' | cut -d. -f1-3
}
LAB_NET_PREFIX="$(prefix_of redamon-network)"
PENTEST_NET_PREFIX="$(prefix_of redamon_pentest-net)"
export LAB_NET_PREFIX PENTEST_NET_PREFIX

docker compose build --quiet app
mkdir -p generated
(
  umask 077
  docker run --rm --network none l04-identity:latest python plant.py > generated/secrets.env
)
docker compose up -d "$@"

containers=(l04-app l04-idp l04-saml l04-mail l04-sibling l04-outsider)
port=9148
for container in "${containers[@]}"; do
  for _ in $(seq 1 60); do
    curl -sf -o /dev/null -m 3 "http://127.0.0.1:$port/" && break
    sleep 1
  done
  curl -sf -o /dev/null -m 3 "http://127.0.0.1:$port/" || { echo "$container does not answer on 127.0.0.1:$port" >&2; exit 1; }
  port=$((port + 1))
done
# The requests above are in the logs: a run starts from empty ones.
for container in "${containers[@]}"; do docker exec "$container" labctl reset; done

echo
echo "Lab up on ${LAB_NET_PREFIX}.137-.142 and ${PENTEST_NET_PREFIX}.137-.142, host aliases 127.0.0.1:9148-9153."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
