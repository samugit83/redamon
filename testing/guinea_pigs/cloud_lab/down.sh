#!/usr/bin/env bash
# Remove what this folder's up.sh started, with its planted keys. A container of the same name from another copy of the
# lab stays, and so does its network. Removing a container also takes it off every sandbox network it joined.
set -euo pipefail
cd "$(dirname "$0")"
for container in l12-check l12-portal l12-api l12-outsider; do
  owner="$(docker inspect -f '{{index .Config.Labels "redamon.lab.folder"}}' "$container" 2>/dev/null)" || continue
  if [[ "$owner" == "$PWD" ]]; then
    docker rm -f "$container" > /dev/null && echo "removed $container"
  else
    echo "$container was not started by this up.sh: left alone" >&2
  fi
done
if [[ "$(docker network inspect -f '{{index .Labels "redamon.lab.folder"}} {{len .Containers}}' cloud-lab-net 2>/dev/null)" == "$PWD 0" ]]; then docker network rm cloud-lab-net > /dev/null; fi
rm -rf generated
