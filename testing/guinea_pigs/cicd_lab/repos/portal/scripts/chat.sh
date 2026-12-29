#!/bin/sh
set -eu
curl -sf -H "Authorization: Bearer $CHAT_KEY" --data-binary "@$1" "https://chat.acme.invalid/notes"
