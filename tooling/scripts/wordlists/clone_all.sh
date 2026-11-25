#!/usr/bin/env bash
# Shallow partial clones: only blobs <= 5 MB, no checkout, no hooks run.
# Usage: clone_all.sh <repos.txt> <dest-dir> <log>
set -u
repos="$1"; dest="$2"; log="$3"
export GIT_TERMINAL_PROMPT=0
clone_one() {
  r="$1"; d="$2/${r/\//__}"
  if [ -d "$d" ]; then echo "SKIP $r (exists)"; return; fi
  start=$(date +%s)
  if timeout 1500 git -c core.hooksPath=/dev/null clone --quiet --depth 1 --filter=blob:limit=5m --no-checkout --single-branch "https://github.com/$r.git" "$d" 2>"$d.err"; then
    sha=$(git -C "$d" rev-parse HEAD); br=$(git -C "$d" rev-parse --abbrev-ref HEAD)
    sz=$(du -sm "$d" | cut -f1)
    echo "OK $r $br $sha ${sz}MB $(( $(date +%s)-start ))s"; rm -f "$d.err"
  else
    echo "FAIL $r $(tr '\n' ' ' < "$d.err" | head -c 200)"; rm -rf "$d"
  fi
}
export -f clone_one
xargs -P 4 -I{} bash -c 'clone_one "$@"' _ {} "$dest" < "$repos" > "$log" 2>&1
echo DONE >> "$log"
