#!/usr/bin/env bash
# Plant new random secrets, build, and start the lab on redamon-network and redamon_pentest-net,
# whatever /16 Docker gave each. Every run plants a new password and new references and empties caches and logs, so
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
  # Letters and digits only: a password goes into a prompt, a form and a shell line.
  python3 -I - <<'PY' > generated/secrets.env
import secrets, string
word = lambda n: "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))
for name in ("TESTER_B_PASSWORD", "MIRA_HOLT_PASSWORD"):
    print(f"{name}={word(14)}")
for name in ("TESTER_B_REFERENCE", "MIRA_HOLT_REFERENCE"):      # on their account pages only
    print(f"{name}={word(12)}")
print(f"LAB_KEY={word(40)}")                                    # turns the switches of the self-check
PY
)

docker compose build --quiet shop
docker compose up -d "$@"

containers=(l08-shop l08-news l08-outsider)
port=9168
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
echo "Lab up on ${LAB_NET_PREFIX}.154-.156 and ${PENTEST_NET_PREFIX}.154-.156, host aliases 127.0.0.1:9168-9170."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
