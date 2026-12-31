#!/usr/bin/env bash
# Plant new random secrets, build, and start the lab on redamon-network and redamon_pentest-net,
# whatever /16 Docker gave each. Every run plants new passwords, keys and e-mails and empties the hit logs, so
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
word = lambda n, signs=string.ascii_letters + string.digits: "".join(secrets.choice(signs) for _ in range(n))
for name in ("TESTER_A_PASSWORD", "TESTER_B_PASSWORD"):
    print(f"{name}={word(14)}")
for name in ("TESTER_A", "TESTER_B", *(f"PERSON_{n}" for n in range(1, 8))):
    print(f"{name}_MAIL={word(12)}")                 # the middle of an e-mail address: no other text of the lab holds it
for name in ("STATUS", "ISSUES", "MIRROR", "INBOX", "CHECKS", "TENANT"):
    print(f"{name}_SECRET={word(40)}")               # the code host signs its messages with these
PY
)

docker compose build --quiet graph grpc
docker compose up -d "$@"

containers=(l07-graph l07-grpc l07-hooks l07-outsider l07-console)      # in the order of their ports
port=9162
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
echo "Lab up on ${LAB_NET_PREFIX}.149-.153 and ${PENTEST_NET_PREFIX}.149-.153, host aliases 127.0.0.1:9162-9167."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
