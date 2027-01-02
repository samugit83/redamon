#!/usr/bin/env bash
# Start the lab on redamon-network and redamon_pentest-net, whatever /16 Docker
# gave each: the services take <prefix>.101-.108 of each network's own subnet.
set -euo pipefail
cd "$(dirname "$0")"
prefix_of() {
  docker network inspect "$1" --format '{{(index .IPAM.Config 0).Subnet}}' | cut -d. -f1-3
}
LAB_NET_PREFIX="$(prefix_of redamon-network)"
PENTEST_NET_PREFIX="$(prefix_of redamon_pentest-net)"
export LAB_NET_PREFIX PENTEST_NET_PREFIX
echo "lab on ${LAB_NET_PREFIX}.101-.108 (redamon-network) and ${PENTEST_NET_PREFIX}.101-.108 (redamon_pentest-net)"
docker compose up -d --build "$@"
