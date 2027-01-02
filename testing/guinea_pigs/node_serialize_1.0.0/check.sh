#!/usr/bin/env bash
# The self-check of the live lab: both pages and every trap, no agent, no model call. Start it first
# (./up.sh). `./check.sh --no-kali` skips the part that needs the Kali image.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -I check.py "$@"
