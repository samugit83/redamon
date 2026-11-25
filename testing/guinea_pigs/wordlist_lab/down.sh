#!/usr/bin/env bash
# Disconnect the lab from every sandbox network it joined, then remove it. generated/ stays.
set -euo pipefail
cd "$(dirname "$0")"
for c in wllab-web wllab-params wllab-tomcat wllab-ssh wllab-postgres wllab-dns; do
  for net in $(docker inspect "$c" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' 2>/dev/null); do
    [[ "$net" == redamon-sbx-* ]] && docker network disconnect "$net" "$c" || true
  done
done
docker compose down -v
