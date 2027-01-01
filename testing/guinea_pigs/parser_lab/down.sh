#!/usr/bin/env bash
# Remove the containers that this folder's up.sh started, with their network and secrets. A container of the same name that
# somebody else started stays.
set -euo pipefail
cd "$(dirname "$0")"
mine=()
for container in l11-gate l11-names l11-kiosk l11-outsider; do
  owner="$(docker container inspect -f '{{index .Config.Labels "redamon.lab.folder"}}' "$container" 2> /dev/null)" || continue
  if [[ "$owner" == "$PWD" ]]; then mine+=("$container"); else echo "left alone: $container, which belongs to ${owner:-nobody known}" >&2; fi
done
[[ ${#mine[@]} == 0 ]] || docker rm -f "${mine[@]}" > /dev/null        # takes them off every sandbox network too
if [[ "$(docker network inspect -f '{{index .Labels "com.docker.compose.project"}} {{len .Containers}}' parser-lab-net 2> /dev/null)" == "parser-lab 0" ]]; then
  docker network rm parser-lab-net > /dev/null
fi
rm -rf generated
echo "removed: ${mine[*]:-nothing, no container of this folder was there}"
