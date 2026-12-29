#!/bin/sh
set -eu
curl -sf -H "Authorization: Bearer $TRACKER_KEY" --data-binary "@$1" "https://tracker.acme.invalid/issues"
