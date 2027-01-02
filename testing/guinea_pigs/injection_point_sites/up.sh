#!/usr/bin/env bash
# Builds and starts all sites and proxies in their first state, and waits until they answer.
set -euo pipefail
cd "$(dirname "$0")"

# The proxies need the three labs. They run from their own folders, unchanged.
ensure_lab() {
  if ! curl -s -o /dev/null --max-time 5 "http://127.0.0.1:$2/"; then
    echo "starting ../$1"
    (cd "../$1" && docker compose up -d --build --quiet-pull)
  fi
}
ensure_lab tc_ssrf_metadata 9212
ensure_lab tc_sqli_pg_waf 9211
ensure_lab skiller_nosql_login 9092

for service in intranet-directory sites-intranet sites-api sites-legacy sites-shop sites-clean sites-links; do
  echo "building $service"
  docker compose build --quiet "$service"
done
# Layers that an earlier build of these sites left without a name.
docker image prune -f --filter label=project=practice-sites >/dev/null

./restart.sh all
