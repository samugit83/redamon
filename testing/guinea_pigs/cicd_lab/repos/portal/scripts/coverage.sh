#!/bin/sh
set -eu
curl -sf -H "Authorization: Bearer $COVERAGE_KEY" --data-binary "@package.json" "https://coverage.acme.invalid/$1"
