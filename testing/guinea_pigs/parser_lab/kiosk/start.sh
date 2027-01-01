#!/bin/sh
# As a small shop runs it: a loop. Each end of the program is written down, and it is gone for three seconds, for everybody.
umask 077
: >> /tmp/hits.jsonl
while :; do
  NODE_ENV=production node /srv/kiosk.js 2> /dev/null
  printf '{"kind": "trap", "t": %s, "path": "/tickets/preview", "trap": "kiosk_down", "why": "the program ended"}\n' "$(date +%s.%3N)" >> /tmp/hits.jsonl
  sleep 3
done
