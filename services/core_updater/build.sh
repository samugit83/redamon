#!/usr/bin/env bash
# build.sh <service>...: builds these services with ./redamon.sh's own memory- and disk-safe
# build. The caller names the compose files in COMPOSE_FILE and the build record in
# REDAMON_CORE_RECORD.
set -euo pipefail
# shellcheck source=/dev/null
source "$REDAMON_REPO/redamon.sh"
# This container cannot see Docker's folder; its own volume is on the same filesystem.
_docker_disk_path() { echo /state; }
# A build here must not remove cache or images the host's own commands still count on.
prune_stale_build_cache() { :; }
export_version
compose_build --profile tools build "$@"
