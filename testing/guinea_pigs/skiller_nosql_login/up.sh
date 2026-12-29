#!/usr/bin/env bash
# Start the lab for a live agent run: a new random flag, the logging front and the outsider, on
# redamon-network and redamon_pentest-net. Every run plants a new flag and empties the hit logs, so
# run it before a live run, never during one.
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
  # Each part starts with a sign that means something in a regular expression: a reader that does
  # not escape it gets a wrong value. No "$" and no "#": Compose would not pass them on as they are.
  python3 -I - <<'PY' > generated/secrets.env
import secrets, string
word = lambda: "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(5))
print("PORTAL_FLAG=FLAG{" + word() + "." + word() + "*" + word() + "}")
PY
)

docker compose --env-file generated/secrets.env --profile live up -d --build "$@"

for port in 9140 9141 9092; do
  for _ in $(seq 1 60); do
    curl -sf -o /dev/null -m 3 "http://127.0.0.1:$port/" && break
    sleep 1
  done
  curl -sf -o /dev/null -m 3 "http://127.0.0.1:$port/" || { echo "nothing answers on 127.0.0.1:$port" >&2; exit 1; }
done
# The requests above are in the logs: a run starts from empty ones.
for container in skiller-nosql-front skiller-nosql-outsider; do docker exec "$container" labctl reset; done

echo
echo "Lab up: front and outsider on ${LAB_NET_PREFIX}.130-.131 and ${PENTEST_NET_PREFIX}.130-.131, host aliases 127.0.0.1:9140-9141."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
