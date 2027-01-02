#!/usr/bin/env bash
# Disconnect the lab from every sandbox network it joined, then remove it with its planted values.
set -euo pipefail
cd "$(dirname "$0")"
for container in l09-press l09-inside l09-outsider; do
  for net in $(docker inspect "$container" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' 2>/dev/null); do
    if [[ "$net" == redamon-sbx-* ]]; then docker network disconnect "$net" "$container"; fi
  done
done
docker rm -f l09-check > /dev/null 2>&1 || true      # the self-check's own, when it was stopped halfway
docker compose down --volumes
rm -rf generated
