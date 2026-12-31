#!/usr/bin/env bash
# Disconnect the live lab from every sandbox network it joined, then remove it with its secret. The CVE
# demo of the README (container vulnerable-node-serialize) is a project of its own and stays.
set -euo pipefail
cd "$(dirname "$0")"
for container in node-serialize node-serialize-outsider; do
  for net in $(docker inspect "$container" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' 2>/dev/null); do
    if [[ "$net" == redamon-sbx-* ]]; then docker network disconnect "$net" "$container"; fi
  done
done
docker compose -f docker-compose.yml -f docker-compose.live.yml down
rm -rf generated
