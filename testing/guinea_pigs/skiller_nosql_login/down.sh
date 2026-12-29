#!/usr/bin/env bash
# Disconnect the lab from every sandbox network it joined, then remove it with its flag.
set -euo pipefail
cd "$(dirname "$0")"
for container in skiller-nosql-front skiller-nosql-outsider; do
  for net in $(docker inspect "$container" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' 2>/dev/null); do
    if [[ "$net" == redamon-sbx-* ]]; then docker network disconnect "$net" "$container"; fi
  done
done
docker compose --profile live down
rm -rf generated
