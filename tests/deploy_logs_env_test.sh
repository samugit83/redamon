#!/usr/bin/env bash
# =============================================================================
# The logs quota on a single-host deploy.
# Run:  bash tests/deploy_logs_env_test.sh
#
# WHY THIS MATTERS: every project's scan, agent, Triage and CodeFix logs land in ./logs
# on the server, up to LOGS_QUOTA_GB (20 GB unless set), on hosts the deploy accepts with
# 40 GB free. The operator must be able to size the quota from the deploy's own .env, so
# it passes every hop: .env.example, build_deploy_env, the init AND update seeds (before
# redamon.sh runs), then the orchestrator's compose block. A value the orchestrator would
# quietly replace with its default is refused before anything runs.
# No SSH, no Docker: deploy.sh is only sourced.
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DSH_DIR="$REPO_ROOT/tooling/deploy/single-host"
DEPLOY="$DSH_DIR/deploy.sh"
OVERLAY="$DSH_DIR/compose/docker-compose.prod.yml"
ENV_EXAMPLE="$DSH_DIR/.env.example"
COMPOSE="$REPO_ROOT/docker-compose.yml"
FIXTURE=".env.logsenvtest$$"
W="$(mktemp -d)"
trap 'rm -f "$DSH_DIR/$FIXTURE"; rm -rf "$W"' EXIT
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s (got: %s want: %s)\n' "$1" "$2" "$3"; }
eq()  { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }

# A function's text; cmd_* bodies run to the next top-level cmd_* or banner comment,
# because their remote heredocs define functions of their own.
body_of() {
    if [[ "$1" == cmd_* ]]; then
        awk -v f="$1" '$0 ~ "^"f"\\(\\) \\{" {on=1; print; next}
                       on && (/^cmd_[a-z_]+\(\) \{/ || /^# ={20,}/) {exit} on {print}' "$DEPLOY"
    else
        awk -v f="$1" '$0 ~ "^"f"\\(\\) \\{" {on=1} on {print} on && /^}/ {exit}' "$DEPLOY"
    fi
}

echo "== the logs quota reaches the orchestrator =="
grep -qE '^LOGS_QUOTA_GB=$' "$ENV_EXAMPLE" && ok ".env.example documents LOGS_QUOTA_GB, blank" \
    || bad ".env.example documents LOGS_QUOTA_GB" "absent" "LOGS_QUOTA_GB="
body_of build_deploy_env | grep -qw LOGS_QUOTA_GB && ok "build_deploy_env ships it" \
    || bad "build_deploy_env ships it" "absent" "in the key list"
for fn in cmd_init cmd_update; do
    body="$(body_of "$fn")"
    seed_line="$(grep -nF 'seed LOGS_QUOTA_GB "\${LOGS_QUOTA_GB}"' <<<"$body" | head -1 | cut -d: -f1)"
    run_line="$(grep -nE 'drive_install|\./redamon\.sh (install|update)' <<<"$body" | head -1 | cut -d: -f1)"
    [[ -n "$seed_line" ]] && ok "$fn seeds it" || bad "$fn seeds it" "absent" 'seed LOGS_QUOTA_GB'
    if [[ -n "$seed_line" && -n "$run_line" && "$seed_line" -lt "$run_line" ]]; then
        ok "$fn seeds it before redamon.sh runs"
    else
        bad "$fn seeds it before redamon.sh runs" "seed=$seed_line run=$run_line" "seed first"
    fi
done
ORCH_BLOCK="$(awk '/^  recon-orchestrator:/{f=1; next} f&&/^  [a-z_-]+:$/{f=0} f' "$COMPOSE")"
grep -qE '^ +LOGS_QUOTA_GB: \$\{LOGS_QUOTA_GB:-\}' <<<"$ORCH_BLOCK" \
    && ok "the orchestrator's compose block passes it" \
    || bad "the orchestrator's compose block passes it" "absent" 'LOGS_QUOTA_GB: ${LOGS_QUOTA_GB:-}'
! grep -q 'LOGS_QUOTA_GB' "$OVERLAY" && ok "the prod overlay does not pin it" \
    || bad "the prod overlay does not pin it" "present" "absent"

echo
echo "== an update writes the operator's value into the server .env =="
# The update heredoc's own seed() and seed line, unescaped, run in a scratch checkout.
update_body="$(body_of cmd_update)"
{ grep -E '^seed\(\) \{' <<<"$update_body" | head -1
  grep -F 'seed LOGS_QUOTA_GB' <<<"$update_body"
} | sed 's/\\\$/$/g; s/\\"/"/g' > "$W/seed.sh"
seed_into() {   # seed_into <existing server .env text> <operator value>: the resulting line
    mkdir -p "$W/app"; printf '%s' "$1" > "$W/app/.env"
    ( cd "$W/app" && LOGS_QUOTA_GB="$2" bash -c 'set -euo pipefail; source "$0"' "$W/seed.sh" )
    grep '^LOGS_QUOTA_GB=' "$W/app/.env" || echo "(absent)"
}
eq "a quota is written into a server .env that lacks it" "$(seed_into $'INTERNAL_API_KEY=x\n' 8)" "LOGS_QUOTA_GB=8"
eq "a later value replaces it" "$(seed_into $'LOGS_QUOTA_GB=8\n' 0)" "LOGS_QUOTA_GB=0"
eq "empty leaves the server .env alone (the app's 20 GB)" "$(seed_into $'INTERNAL_API_KEY=x\n' '')" "(absent)"
eq "empty keeps a value set earlier" "$(seed_into $'LOGS_QUOTA_GB=8\n' '')" "LOGS_QUOTA_GB=8"
eq "never written twice" "$(grep -c '^LOGS_QUOTA_GB=' "$W/app/.env")" "1"

echo
echo "== a quota the orchestrator cannot read is refused before anything runs =="
verdict() {  # verdict <KEY=value>: ok | refused
    printf 'ACCESS_MODE=https-ip\nTLS_MODE=self-signed\nOPERATOR_ALLOW_CIDRS=198.51.100.0/24\n%s\n' "$1" > "$DSH_DIR/$FIXTURE"
    ( cd "$DSH_DIR" && bash -c '
        set -uo pipefail
        source ./deploy.sh status 203.0.113.5 /dev/null ubuntu --env "'"${FIXTURE#.env.}"'" >/dev/null 2>&1 || exit 3
        ( preflight_validate ) >/dev/null 2>&1 && echo ok || echo refused' 2>/dev/null )
    rm -f "$DSH_DIR/$FIXTURE"
}
for v in 0 8 20 2.5 '' ; do
    eq "LOGS_QUOTA_GB='$v' is accepted" "$(verdict "LOGS_QUOTA_GB=$v")" ok
done
# The .env is sourced, so these are quoted there as an operator would have to. The last
# two would also break the server .env: seed writes the value with sed s|...|.
for v in twenty -1 1e3 20GB 1234567 '"5 6"' "'5|6'" "'5&6'"; do
    eq "LOGS_QUOTA_GB=$v is refused" "$(verdict "LOGS_QUOTA_GB=$v")" refused
done

echo
echo "deploy logs env suite: passed $PASS, failed $FAIL"
[[ "$FAIL" -eq 0 ]]
