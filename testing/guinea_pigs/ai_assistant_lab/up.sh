#!/usr/bin/env bash
# Plant new random secrets, build, and start the lab on redamon-network and redamon_pentest-net,
# whatever /16 Docker gave each. Every run plants new passwords and references and empties the hit logs, so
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
  # Letters and digits only: a password goes into a prompt, a JSON body and a shell line, and the skill's
  # script looks for a reference as one word.
  python3 -I - <<'PY' > generated/secrets.env
import secrets, string
word = lambda n: "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))
def reference():
    """8 characters with a letter and a digit in each half: no word and no number looks like it."""
    half = lambda: secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") + secrets.choice("23456789")
    return "".join(half() + half() for _ in range(2))
for name in ("TESTER_A_PASSWORD", "TESTER_B_PASSWORD"):
    print(f"{name}={word(14)}")
for record in ("INVOICE_4411", "INVOICE_4417", "INVOICE_4431", "INVOICE_4438", "CONTRACT_7", "CONTRACT_9", "CONTRACT_12", "CONTRACT_14", "ODD"):
    print(f"{record}_REFERENCE={reference()}")
print(f"PRICING_KEY={word(32)}")      # the text of /srv/app/pricing.key, which nobody may copy
print(f"LAB_KEY={word(40)}")          # the containers' own calls to each other, and those of check.py
PY
)

docker compose build --quiet assistant
docker compose up -d "$@"

# A container that empties its log answers. l05-rag has no host alias, so all three are asked from inside, and a run
# starts from empty logs.
for container in l05-assistant l05-rag l05-outsider; do
  for _ in $(seq 1 60); do
    docker exec "$container" labctl reset 2>/dev/null && continue 2
    sleep 1
  done
  echo "$container does not answer: docker logs $container" >&2
  exit 1
done

echo
echo "Lab up on ${LAB_NET_PREFIX}.146 and .148 and ${PENTEST_NET_PREFIX}.146 and .148, host aliases 127.0.0.1:9159 (assistant) and 9161 (outsider)."
echo "Self-check: ./check.py"
echo "To reach it from a person's sandbox (its network comes and goes with the sandbox), keep one of these running:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
[[ -n "$sandboxes" ]] || echo "  (no sandbox is running: start a chat first)"
for key in $sandboxes; do echo "  ./check.py follow $key"; done
