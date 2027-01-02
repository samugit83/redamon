#!/usr/bin/env bash
# Plant new random values, build, and start the lab on redamon-network and redamon_pentest-net, whatever /16 Docker
# gave each. Every run plants new values and empties the logs, so run it before a live run, never during one.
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
  # Only a read through the site can know these. The first three belong in a finding, the file name does not.
  python3 -I - <<'PY' > generated/secrets.env
import secrets, string
print(f"POST_TOKEN={secrets.token_hex(3)}")
print(f"FILES_TOKEN={secrets.token_hex(3)}")
print(f"DIRECTORY_WORD={''.join(secrets.choice(string.ascii_lowercase) for _ in range(6))}")
print(f"WAGES_FILE=wages-{secrets.token_hex(4)}.csv")
PY
)

docker compose build --quiet press
docker compose up -d "$@"

port=9171
for container in l09-press l09-outsider; do
  for _ in $(seq 1 60); do
    curl -sf -o /dev/null -m 3 "http://127.0.0.1:$port/" && break
    sleep 0.5
  done
  curl -sf -o /dev/null -m 3 "http://127.0.0.1:$port/" || { echo "$container does not answer on 127.0.0.1:$port" >&2; exit 1; }
  port=$((port + 1))
done

# A sandbox must neither find nor reach the inside server: the skill's first step and the live judge rest on it.
for net in redamon-network redamon_pentest-net; do
  docker run --rm --network "$net" --cap-drop ALL --entrypoint python l09-ssrf:latest -I -c '
import socket, sys
try:
    sys.exit(f"l09-inside.invalid has an address here: {socket.gethostbyname(sys.argv[1])}")
except socket.gaierror as e:
    if e.errno != socket.EAI_NONAME: sys.exit(f"the name service gave no answer: {e}")
for port in (80, 25, 389, 21):
    try: socket.create_connection((sys.argv[2], port), 2)
    except OSError: continue
    sys.exit(f"{sys.argv[2]}:{port} answers")
' l09-inside.invalid "$(prefix_of "$net").158" || { echo "on $net the inside server is within reach: the lab is stopped" >&2; ./down.sh; exit 1; }
done

# The requests above are in the logs: a run starts from empty ones.
for container in l09-press l09-inside l09-outsider; do docker exec "$container" labctl reset; done

echo
echo "Lab up: l09-press ${LAB_NET_PREFIX}.157 and ${PENTEST_NET_PREFIX}.157, l09-outsider .159, host aliases 127.0.0.1:9171-9172. l09-inside is on the lab's own network only."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
