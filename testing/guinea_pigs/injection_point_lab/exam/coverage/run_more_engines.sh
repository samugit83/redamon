#!/usr/bin/env bash
# Rows EN5 and EN6. Needs the lab running (../../up.sh): its PHP and Node images and its MongoDB.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../../../../.." && pwd)"
OUT="$HERE/../work/more_engines"; mkdir -p "$OUT"
docker build -q -t redamon-injection-coverage-ruby:local -f "$HERE/Dockerfile.ruby" "$HERE" >/dev/null
docker build -q --target build -t redamon-injection-coverage-java:local "$HERE/../../java" >/dev/null
box() { docker run --rm --user "$(id -u):$(id -g)" -v "$REPO:/repo:ro" -v "$HERE:/c:ro" -v "$OUT:/out" \
  -e PYTHONDONTWRITEBYTECODE=1 -e HOME=/tmp "$@"; }
PY=(box --network none --entrypoint python redamon-injection-lab-main:latest)
"${PY[@]}" /c/values.py /out/values.json
"${PY[@]}" -c "
import base64, json
v = json.load(open('/out/values.json'))
lines = [v['product'], v['error'], v['plain'], str(len(v['changed'])), *v['changed'], *v['arithmetic']]
open('/out/values.txt', 'w').write('\n'.join(base64.b64encode(x.encode()).decode() for x in lines))"
box --network none --entrypoint php redamon-injection-lab-php:latest /c/engines.php /out/values.json /out/engines-php.json
box --network none --entrypoint java redamon-injection-coverage-java:local -cp '/b/lib/*' /c/Engines.java /out/values.txt /out/engines-java.json
box --network none --entrypoint ruby redamon-injection-coverage-ruby:local /c/engines.rb /out/values.json /out/engines-ruby.json
NET="$(docker inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}} {{end}}' redamon-injection-mongo | awk '{print $1}')"
box --network "$NET" -e MONGO_HOST=injection-lab-mongo --entrypoint node redamon-injection-lab-node:latest /c/mongo.cjs /out/values.json /out/mongo.json
"${PY[@]}" /c/check_more.py /out
