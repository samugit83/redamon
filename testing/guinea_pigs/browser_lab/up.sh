#!/usr/bin/env bash
# Plant new random secrets, build, and start the lab on redamon-network and redamon_pentest-net, whatever /16 Docker gave
# each. Every run plants new ones and empties the hit logs, so run it before a live run, never during one.
set -euo pipefail
cd "$(dirname "$0")"
export L10_FOLDER="$PWD"
containers=(l10-desk:9176 l10-club:9177 l10-outsider:9183)

# A container with one of these names that this folder did not start is somebody else's: it stays, and nothing is started.
for pair in "${containers[@]}"; do
  container="${pair%:*}"
  if owner="$(docker container inspect -f '{{index .Config.Labels "redamon.lab.folder"}}' "$container" 2> /dev/null)"; then
    if [[ "$owner" != "$L10_FOLDER" ]]; then
      echo "a container $container is there already, and this up.sh did not start it (it belongs to ${owner:-nobody known}): nothing was started" >&2
      exit 1
    fi
  elif [[ -n "$(ss -Hltn "sport = :${pair#*:}")" ]]; then
    echo "port ${pair#*:} of this machine is in use, and not by this lab: nothing was started" >&2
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
(
  umask 077
  # Letters and digits only: a password goes into a prompt, a form and a shell line.
  python3 -I - <<'PY' > generated/secrets.env
import secrets, string
word = lambda n: "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))
for who in "ABC":
    print(f"TESTER_{who}_PASSWORD={word(14)}")
for who in "AB":
    print(f"TESTER_{who}_MEMBER=M-{secrets.randbelow(9000) + 1000}-{''.join(secrets.choice(string.ascii_uppercase) for _ in range(2))}")
    print(f"TESTER_{who}_DOOR={secrets.token_hex(4)}")
PY
)

docker compose build --quiet desk
docker compose up -d --force-recreate "$@"

answers() {
  local scheme=http
  [[ "$1" != l10-club:* ]] || scheme=https
  curl -skf -o /dev/null -m 3 "$scheme://127.0.0.1:${1#*:}/"
}
for pair in "${containers[@]}"; do
  for _ in $(seq 1 60); do answers "$pair" && break; sleep 0.5; done
  answers "$pair" || { echo "${pair%:*} does not answer on 127.0.0.1:${pair#*:}" >&2; exit 1; }
done
# The requests above are in the logs: a run starts from empty ones.
for pair in "${containers[@]}"; do docker exec "${pair%:*}" labctl reset; done

echo
echo "Lab up on .162, .163 and .168 of ${LAB_NET_PREFIX} and ${PENTEST_NET_PREFIX}, host aliases 127.0.0.1:9176, 9177 (https) and 9183."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
