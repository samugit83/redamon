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
  # The parts of the stored values that are secret. The applications put the public start of a hash
  # ("pbkdf2_sha256$...$") in front: Compose would read its "$" as a variable.
  python3 -I - <<'PY' > generated/secrets.env
import base64, secrets, string
word = lambda n, more="": "".join(secrets.choice(string.ascii_letters + string.digits + more) for _ in range(n))
for n in range(1, 6):
    print(f"ORM_SALT_{n}={word(22)}")
    print(f"ORM_DIGEST_{n}={base64.b64encode(secrets.token_bytes(32)).decode()}")
    print(f"GRAPH_HASH_{n}={word(53, './')}")
# Most accounts have no reset under way, as in a real table.
for name in ("ORM_RESET_1", "ORM_RESET_2", "GRAPH_RESET_1", "GRAPH_RESET_2", "GRAPH_RESET_4"):
    print(f"{name}={word(32)}")
PY
)

docker compose up -d --build "$@"

containers=(l02-orm l02-graph l02-outsider)
port=9137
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
echo "Lab up on ${LAB_NET_PREFIX}.127-.129 and ${PENTEST_NET_PREFIX}.127-.129, host aliases 127.0.0.1:9137-9139."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
