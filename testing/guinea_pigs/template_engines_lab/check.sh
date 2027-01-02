#!/usr/bin/env bash
# The lab's self-check: every page and scanner, no agent, no model call. Start the lab first
# (./up.sh). `./check.sh --no-scanners` skips the part that needs the Kali image.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -I check.py "$@"
