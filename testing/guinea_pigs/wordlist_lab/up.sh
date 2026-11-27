#!/usr/bin/env bash
# Generate the planted values (once; ./up.sh --regen to redo), start the lab, and print how to
# connect it to a running Kali sandbox. The lab binds no host port.
set -euo pipefail
cd "$(dirname "$0")"
recreate=()
if [[ "${1:-}" == "--regen" || ! -f generated/plan.json ]]; then
  python3 -I gen_lab.py
  # gen_lab.py rewrites generated/, which the containers bind-mount: running ones would keep
  # serving the deleted files.
  recreate=(--force-recreate)
fi
docker compose up -d --build --wait "${recreate[@]}"
echo
echo "Lab up on wllab_net (198.51.100.0/24): wllab-web, wllab-params, wllab-tomcat (:8080), wllab-ssh, wllab-postgres, wllab-dns."
echo "Self-test: python3 verify_lab.py"
echo
echo "To reach it from a Kali sandbox, connect every lab container to that sandbox's network:"
sandboxes=$(docker ps --filter label=redamon.sandbox=1 --format '{{.Label "redamon.sandbox.key"}}' | sort -u)
if [[ -z "$sandboxes" ]]; then
  echo "  (no sandbox is running: open the Kali terminal or start a chat, then run ./up.sh again)"
fi
for key in $sandboxes; do
  echo "  for c in wllab-web wllab-params wllab-tomcat wllab-ssh wllab-postgres wllab-dns; do docker network connect redamon-sbx-$key \$c; done"
done
echo "Connect only these lab containers, never a RedAmon service."
