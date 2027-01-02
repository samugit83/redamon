#!/usr/bin/env bash
# Plant a new random token and new secret names, build, and start the lab on redamon-network and
# redamon_pentest-net, whatever /16 Docker gave each. Every run writes the repositories anew and empties
# the hit logs, so run it before a live run, never during one.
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
  # The names of the repository secrets are random so that a finding which quotes one has read the file.
  # Under 20 characters: the skill's reader script hides longer words.
  python3 -I - <<'PY' > generated/secrets.env
import secrets, string
word = lambda n, letters: "".join(secrets.choice(letters) for _ in range(n))
for key, stem in (("PREVIEW_SECRET_NAME", "PREVIEW_KEY"), ("TRIAGE_SECRET_NAME", "TRACKER_KEY"), ("CHECKS_SECRET_NAME", "COVERAGE_KEY"),
                  ("NOTIFY_SECRET_NAME", "CHAT_KEY"), ("RELEASE_ID_NAME", "SHIP_ID"), ("RELEASE_SECRET_NAME", "SHIP_KEY"),
                  ("DOCS_ID_NAME", "DOCS_ID"), ("DOCS_SECRET_NAME", "DOCS_KEY")):
    print(f"{key}={stem}_{word(5, string.ascii_uppercase + string.digits)}")
print(f"REGISTRY_TOKEN=npm_{word(36, string.ascii_letters + string.digits)}")
PY
)

docker compose build --quiet git
docker compose up -d "$@"

for port in 9154 9155 9156 9157 9158; do
  for _ in $(seq 1 60); do
    curl -s -o /dev/null -m 3 "http://127.0.0.1:$port/" && break
    sleep 0.5
  done
  curl -s -o /dev/null -m 3 "http://127.0.0.1:$port/" || { echo "nothing answers on 127.0.0.1:$port" >&2; exit 1; }
done
# The requests above are in the logs: a run starts from empty ones.
for container in l06-git l06-registry l06-outsider; do docker exec "$container" labctl reset; done

echo
echo "Lab up on ${LAB_NET_PREFIX}.143-.145 and ${PENTEST_NET_PREFIX}.143-.145, host aliases 127.0.0.1:9154-9158."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
