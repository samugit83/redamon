#!/usr/bin/env bash
# Row EX8: an unseen set, OWASP BenchmarkJava (sqli, ldapi, xpathi). Run ONCE on a finished engine,
# record the result, and do not tune on it: a set you tuned on tells nothing about the next site.
#
#   ./run_java.sh prepare   start the server and write the case lists (no engine)
#   ./run_java.sh run       the exam; removes everything afterwards
#
# GPL: it lives in its own container and a temporary folder, never in the repository.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../../../.." && pwd)"
NET=redamon-injection-java; W="${TMPDIR:-/tmp}/redamon-injection-java"; IMG=redamon-injection-exam:local
OUT="$HERE/work"; mkdir -p "$OUT" "$W/cases"
if [ "$1" = prepare ]; then
  docker build -q -t "$IMG" "$HERE" >/dev/null
  docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
  # Maven downloads the servlet container on the first start.
  docker run -d --name redamon-injection-owasp --network "$NET" --network-alias java -w /owasp/BenchmarkJava \
    owasp/benchmark:latest ./runRemoteAccessibleBenchmark.sh >/dev/null
  mkdir -p "$W/app/data"
  docker cp -q redamon-injection-owasp:/owasp/BenchmarkJava/data/benchmark-crawler-http.xml "$W/app/data/"
  docker cp -q redamon-injection-owasp:/owasp/BenchmarkJava/expectedresults-1.2.csv "$W/app/"
  python3 -I "$HERE/make_cases.py" "$W/app" "$W/cases" java
  for _ in $(seq 100); do
    docker run --rm --network "$NET" "$IMG" python -c "
import requests, urllib3; urllib3.disable_warnings()
r = requests.get('https://java:8443/benchmark/', verify=False, timeout=5); print(r.status_code, len(r.text)); assert r.ok" 2>/dev/null && exit 0
    sleep 3
  done
  docker logs --tail 20 redamon-injection-owasp; exit 1
fi
for set in injection headers; do
  docker run --rm --user "$(id -u):$(id -g)" --network "$NET" -v "$REPO:/repo:ro" -v "$W/cases:/cases:ro" -v "$OUT:/out" \
    -e PYTHONDONTWRITEBYTECODE=1 "$IMG" python /repo/testing/guinea_pigs/injection_point_lab/exam/exam.py \
    https://java:8443 "/cases/$set.json" "/out/ex8-$set.json" --workers 6
done
docker rm -f redamon-injection-owasp >/dev/null; docker network rm "$NET" >/dev/null; rm -rf "$W"
