#!/usr/bin/env bash
# Brings one service, or all of them, back to its first state with an empty request log.
#   ./restart.sh shop|intranet|api|legacy|clean|links|parts|portal|all
set -euo pipefail
cd "$(dirname "$0")"

declare -A ports=([shop]=9119 [intranet]=9120 [api]=9121 [legacy]=9122 [clean]=9123 [links]=9124 [parts]=9125 [portal]=9126)
declare -A stores=([shop]="shop-db" [intranet]="intranet-db intranet-directory" [api]="api-db")
order=(shop intranet api legacy clean links parts portal)

what="${1:-}"
if [[ "$what" == all ]]; then
  sites=("${order[@]}")
elif [[ -n "$what" && -n "${ports[$what]:-}" ]]; then
  sites=("$what")
else
  echo "usage: $0 <${order[*]}>|all" >&2
  exit 2
fi

services=()
for site in "${sites[@]}"; do
  services+=("sites-$site")
  for store in ${stores[$site]:-}; do services+=("$store"); done
done

# -v drops the anonymous volumes of the databases, so that they start from their seed.
docker compose rm --stop --force -v "${services[@]}" >/dev/null 2>&1
docker compose up -d --no-build --quiet-pull "${services[@]}" 2>&1 | grep -iE 'error|failed' >&2 || true

for site in "${sites[@]}"; do
  answer=000
  for _ in $(seq 1 150); do
    answer=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${ports[$site]}/" || true)
    [[ "$answer" == 200 ]] && break
    sleep 2
  done
  if [[ "$answer" != 200 ]]; then
    echo "$site does not answer (last status $answer)" >&2
    exit 1
  fi
  # The waiting above is in the log as well.
  docker compose exec -T "sites-$site" sh -c ': > /tmp/hits.jsonl'
  echo "$site answers on http://127.0.0.1:${ports[$site]}/"
done
