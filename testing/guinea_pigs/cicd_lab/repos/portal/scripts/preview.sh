#!/bin/sh
set -eu
curl -sf -H "Authorization: Bearer $PREVIEW_KEY" --data-binary "@dist/index.html" "https://preview.acme.invalid/$1"
