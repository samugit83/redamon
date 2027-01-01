#!/usr/bin/env bash
# Plant new random secrets, build, and start the lab on redamon-network and redamon_pentest-net, whatever /16 Docker gave
# each. Every run plants new passwords and empties the hit logs, so run it before a live run, never during one.
set -euo pipefail
cd "$(dirname "$0")"
export L11_FOLDER="$PWD"
containers=(l11-gate l11-names l11-kiosk l11-outsider)      # in the order of their ports
first_port=9184

# A container with one of these names that another copy of the lab started, or nobody knows, is somebody else's: it stays.
ours=0
for container in "${containers[@]}"; do
  if owner="$(docker container inspect -f '{{index .Config.Labels "redamon.lab.folder"}}' "$container" 2> /dev/null)"; then
    if [[ "$owner" != "$L11_FOLDER" ]]; then
      echo "a container $container is there already, and this up.sh did not start it (it belongs to ${owner:-nobody known}): nothing was started" >&2
      exit 1
    fi
    ours=$((ours + 1))
  fi
done
if [[ $ours == 0 ]]; then
  for port in $(seq $first_port $((first_port + ${#containers[@]} - 1))); do
    if [[ -n "$(ss -Hltn "sport = :$port")" ]]; then
      echo "port $port of this machine is in use, and not by this lab: nothing was started" >&2
      exit 1
    fi
  done
fi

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
for name in ("TESTER_A_PASSWORD", "RUDFIN_PASSWORD"):
    print(f"{name}={word(14)}")
print(f"MARTALIND_MAIL={word(12)}")      # the address of the customer before its @: on her account page only
print(f"LAB_KEY={word(40)}")             # marks the requests of the self-check that only look
PY
)

docker compose build --quiet gate kiosk
docker compose up -d --force-recreate "$@"

port=$first_port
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
echo "Lab up on ${LAB_NET_PREFIX}.170-.173 and ${PENTEST_NET_PREFIX}.170-.173, host aliases 127.0.0.1:9184-9187."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
