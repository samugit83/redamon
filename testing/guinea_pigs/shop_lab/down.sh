#!/usr/bin/env bash
# Disconnect the lab from every sandbox network it joined, then remove it with its secrets.
set -euo pipefail
cd "$(dirname "$0")"
for container in l03-shop l03-pay l03-fulfil l03-mail l03-outsider; do
  for net in $(docker inspect "$container" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' 2>/dev/null); do
    if [[ "$net" == redamon-sbx-* ]]; then docker network disconnect "$net" "$container"; fi
  done
done
docker compose down --volumes
rm -rf generated
