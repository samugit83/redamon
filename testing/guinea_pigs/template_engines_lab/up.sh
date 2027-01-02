#!/usr/bin/env bash
# Plant new random secrets, build, and start the lab on redamon-network and redamon_pentest-net,
# whatever /16 Docker gave each. Every run plants new secrets and empties the hit logs, so run it
# before a live run, never during one.
set -euo pipefail
cd "$(dirname "$0")"

prefix_of() {
  docker network inspect "$1" --format '{{(index .IPAM.Config 0).Subnet}}' | cut -d. -f1-3
}
LAB_NET_PREFIX="$(prefix_of redamon-network)"
PENTEST_NET_PREFIX="$(prefix_of redamon_pentest-net)"
export LAB_NET_PREFIX PENTEST_NET_PREFIX

mkdir -p generated
(
  umask 077
  for name in JINJA_SECRET_KEY JINJA_API_KEY PHP_API_KEY JAVA_API_KEY NODE_API_KEY CLI_API_KEY; do
    printf '%s=lab%s\n' "$name" "$(od -An -N20 -tx1 /dev/urandom | tr -d ' \n')"
  done > generated/secrets.env
)

docker compose --env-file generated/secrets.env up -d --build "$@"

containers=(template-engines-jinja template-engines-php template-engines-java template-engines-node template-engines-outsider template-engines-cli)
port=9131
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
echo "Lab up on ${LAB_NET_PREFIX}.121-.126 and ${PENTEST_NET_PREFIX}.121-.126, host aliases 127.0.0.1:9131-9136."
echo "Self-check: ./check.sh"
echo "To reach it from a person's sandbox, connect the containers to that sandbox's network:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do
  echo "  for c in ${containers[*]}; do docker network connect redamon-sbx-$key \$c; done"
done
