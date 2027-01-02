#!/usr/bin/env bash
# The module's core on OWASP BenchmarkPython (rows EX1 to EX7 and EX9 of the test matrix).
#
#   ./run_exam.sh            every row, with its threshold; exit 1 when one is not met
#   ./run_exam.sh EX1 EX2    only these rows
#
# BenchmarkPython is GPL-3.0: it is fetched into a temporary folder and never copied into the
# repository, not even its case lists. Results go to exam/work/ (ignored by git).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../../../.." && pwd)"
PIN=f1291485808b66e20ddb6b01b10dc71b3df8c8ba
IMG=redamon-injection-exam:local; NET=redamon-injection-exam; W="$(mktemp -d)"
OUT="$HERE/work"; mkdir -p "$OUT"
ROWS=("$@"); [ ${#ROWS[@]} -gt 0 ] || ROWS=(EX1 EX2 EX3 EX4 EX5 EX6 EX7 EX9)
cleanup() {
  docker ps -aq --filter "network=$NET" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT
git clone -q https://github.com/OWASP-Benchmark/BenchmarkPython.git "$W/app"
git -C "$W/app" checkout -q "$PIN"
docker build -q -t "$IMG" "$HERE" >/dev/null
docker network create --internal "$NET" >/dev/null
mkdir "$W/cases"
python3 -I "$HERE/make_cases.py" "$W/app" "$W/cases" python

exam() {  # server-mode cases result [exam.py options]: a fresh server for every run
  local mode="$1" cases="$2" result="$3"; shift 3
  docker run -d --rm --name "injection-exam-$result" --network "$NET" --network-alias "$result" \
    -v "$W/app:/src:ro" -v "$HERE:/exam:ro" "$IMG" sh -c "cp -r /src /app && exec python /exam/serve.py $mode" >/dev/null
  docker run --rm --network "$NET" "$IMG" python -c "
import requests, time
for _ in range(120):
    try: requests.get('http://$result:8000/', timeout=2); break
    except requests.RequestException: time.sleep(.5)
else: raise SystemExit('the server did not start')"
  docker run --rm --user "$(id -u):$(id -g)" --network "$NET" -v "$REPO:/repo:ro" -v "$W/cases:/cases:ro" \
    -v "$OUT:/out" -e PYTHONDONTWRITEBYTECODE=1 "$IMG" \
    python /repo/testing/guinea_pigs/injection_point_lab/exam/exam.py "http://$result:8000" "/cases/$cases.json" "/out/$result.json" "$@"
  docker rm -f "injection-exam-$result" >/dev/null
}
RUNS=()
for row in "${ROWS[@]}"; do
  case $row in
    EX1) RUNS+=("plain injection ex1");;
    EX2) RUNS+=("noise injection ex2");;
    EX3) RUNS+=("plain other ex3");;
    EX4) RUNS+=("plain headers ex4");;
    EX5) RUNS+=("noise headers ex5");;
    EX6) RUNS+=("waf injection ex6");;
    EX7) RUNS+=("plain injection ex7a" "plain injection ex7b" "plain other ex7c" "plain other ex7d");;
    EX9) RUNS+=("plain injection ex9 --names-off");;
    *) echo "unknown row $row"; exit 2;;
  esac
done
# Every run has a server of its own, so they do not disturb each other: PARALLEL at a time.
PIDS=()
for run in "${RUNS[@]}"; do
  while [ "$(jobs -rp | wc -l)" -ge "${PARALLEL:-4}" ]; do wait -n || { echo "a run failed"; exit 1; }; done
  # shellcheck disable=SC2086
  { set -- $run; exam "$@" > "$OUT/$3.log" 2>&1; } & PIDS+=($!)
done
for pid in "${PIDS[@]}"; do wait "$pid" || { tail -n 5 "$OUT"/*.log; exit 1; }; done
for run in "${RUNS[@]}"; do set -- $run; echo "== $3"; cat "$OUT/$3.log"; done
python3 -I "$HERE/check.py" "$OUT" "${ROWS[@]}"
