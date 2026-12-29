#!/usr/bin/env bash
# =============================================================================
# docker-compose.core-updater.yml: what the Core plugin updater can see and do.
# Run:  bash tests/redamon_core_updater_overlay_test.sh
#
# WHY THIS MATTERS: the updater holds the Docker socket, so it is as powerful as root on this
# host. What keeps that safe is that nobody can talk to it: no network, one folder it reads
# requests from, and a state no other service mounts. A service that is handed one of its
# volumes, or a mount that shows it the maintainer's secrets, would undo that silently.
#
# Hermetic: `docker compose config` resolves the files without a daemon, as in
# redamon_plugins_profile_test.sh. Exits 77 without docker compose or python3. The image check
# runs only when redamon-core-updater:latest exists.
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s (got: %s want: %s)\n' "$1" "$2" "$3"; }
eq()  { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }

if ! command -v python3 >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    echo "  CANNOT RUN  docker compose or python3 unavailable (the updater's overlay)"
    exit 77
fi
export POSTGRES_PASSWORD=test-only NEO4J_PASSWORD=test-only

config_json() {   # <profile options...>: base, plugins overlay and updater overlay
    ( cd "$REPO_ROOT" && docker compose --env-file /dev/null --project-directory "$REPO_ROOT" -f docker-compose.yml \
        -f docker-compose.plugins.yml -f docker-compose.core-updater.yml "$@" config --format json 2>/dev/null )
}
q() { python3 -c 'import json,sys; c=json.load(sys.stdin); s=c["services"]; print(eval(sys.argv[1]))' "$2" <<<"$1"; }

echo "== only redamon.sh starts it =="
PLAIN="$(config_json)"
C="$(REDAMON_REPO=/srv/redamon CORE_UPDATER_USER=1000:1000 CORE_UPDATER_DOCKER_GID=998 \
     CORE_UPDATER_MASK_SECRETS=/srv/redamon/secrets CORE_UPDATER_MASK_PRIVATE=/srv/redamon/redamon-private-plugins \
     CORE_UPDATER_MASK_ENV_LOCAL=/srv/redamon/.env.local CORE_UPDATER_OUTSIDE_FILE=/srv/deploy/prod.yml \
     REDAMON_CORE_DEV_KEYS=dev-key \
     config_json --profile '*')"
[[ -n "$PLAIN" && -n "$C" ]] && ok "compose resolves the files" || { bad "compose resolves the files" empty json; exit 1; }
eq "a plain up does not list it" "$(q "$PLAIN" "'core-updater' in s")" "False"
eq "the base file alone does not know it" "$(grep -cE 'core-(updater|staging|status)' "$REPO_ROOT/docker-compose.yml")" "0"

echo
echo "== the updater =="
U="s['core-updater']"
eq "no network" "$(q "$C" "$U.get('network_mode'), $U.get('networks')")" "('none', None)"
eq "no port" "$(q "$C" "$U.get('ports')")" "None"
eq "not root: the checkout's owner, and the socket's group" "$(q "$C" "$U['user'], $U['group_add']")" "('1000:1000', ['998'])"
eq "no capability" "$(q "$C" "$U['cap_drop'], $U.get('cap_add'), $U.get('privileged')")" "(['ALL'], None, None)"
eq "a read-only root" "$(q "$C" "$U['read_only']")" "True"
eq "an init, to reap what a stopped build leaves" "$(q "$C" "$U['init']")" "True"
eq "its mounts, and nothing else" "$(q "$C" "sorted((v['target'], v['type'], bool(v.get('read_only'))) for v in $U['volumes'])")" \
   "[('/srv/deploy/prod.yml', 'bind', True), ('/srv/redamon', 'bind', True), ('/srv/redamon/.env.local', 'bind', True), ('/srv/redamon/core-plugins', 'bind', False), ('/staging', 'volume', True), ('/state', 'volume', False), ('/status', 'volume', False), ('/var/run/docker.sock', 'bind', False)]"
eq "the checkout and core-plugins/ are the host's own" \
   "$(q "$C" "[v['source'].replace('$REPO_ROOT', 'REPO') for v in $U['volumes'] if v['target'] in ('/srv/redamon', '/srv/redamon/core-plugins')]")" "['REPO', 'REPO/core-plugins']"
eq "the maintainer's .env.local reads as empty" "$(q "$C" "[v['source'] for v in $U['volumes'] if v['target'].endswith('.env.local')]")" "['/dev/null']"
eq "with no compose file outside the checkout, nothing of the host is mounted for one" \
   "$(q "$(REDAMON_REPO=/srv/redamon config_json --profile '*')" "[v['source'] for v in $U['volumes'] if v['target'] == '/run/no-outside-file']")" "['/dev/null']"
eq "secrets/ and the private plugins are covered by empty folders" \
   "$(q "$C" "[t.split(':')[0] for t in $U['tmpfs']]")" "['/tmp', '/srv/redamon/secrets', '/srv/redamon/redamon-private-plugins']"
eq "a mask for what is not there is no mount in the checkout" \
   "$(q "$(REDAMON_REPO=/srv/redamon config_json --profile '*')" "sorted(t.split(':')[0] for t in $U['tmpfs'])")" "['/run/no-private', '/run/no-secrets', '/tmp']"
eq "the development keys come from the compose environment" "$(q "$C" "$U['environment']['REDAMON_CORE_DEV_KEYS'], s['webapp']['environment']['REDAMON_CORE_DEV_KEYS']")" "('dev-key', 'dev-key')"
eq "no key, password or token of RedAmon's is handed to it" \
   "$(q "$C" "[k for k in $U['environment'] if any(w in k for w in ('PASSWORD', 'SECRET', 'TOKEN', '_KEY')) and k != 'REDAMON_CORE_DEV_KEYS']")" "[]"

echo
echo "== who else mounts its volumes =="
who() { q "$C" "sorted((n, v['target'], bool(v.get('read_only'))) for n, x in s.items() for v in x.get('volumes', []) if v.get('source') == '$1')"; }
eq "core-staging: the webapp writes, the updater reads" "$(who core-staging)" "[('core-updater', '/staging', True), ('webapp', '/data/core-staging', False)]"
eq "core-status: the updater writes, the webapp reads" "$(who core-status)" "[('core-updater', '/status', False), ('webapp', '/data/core-status', True)]"
eq "core-updater-state: the updater alone" "$(who core-updater-state)" "[('core-updater', '/state', False)]"
eq "the socket: only the services that had it, and the updater" \
   "$(q "$C" "sorted(n for n, x in s.items() for v in x.get('volumes', []) if v.get('source') == '/var/run/docker.sock')")" \
   "['core-updater', 'docker-broker', 'recon-orchestrator']"

echo
echo "== what redamon.sh works out for this host reaches a service the updater recreates =="
# A variable redamon.sh exports and a compose file reads, that is not written to .env: the
# updater runs compose without it, so its overlay has to hand it on.
missing="$( (
    # shellcheck disable=SC1091
    source "$REPO_ROOT/redamon.sh"; set +e
    managed=" $(_mem_managed_vars | tr '\n' ' ') "
    # The build's own (build.sh sets them), the runner's, which the updater never recreates,
    # and the overlay's.
    known=" REDAMON_VERSION REDAMON_CORE_RECORD COMPOSE_FILE PLUGIN_RUNNER_CPUS "
    for var in $(grep -oE '(export|_export_cpu_cap) [A-Z_]+' "$REPO_ROOT/redamon.sh" | awk '{print $2}' | sort -u); do
        grep -qE "\\\$\{$var[:}-]" "$REPO_ROOT/docker-compose.yml" || continue
        [[ "$managed$known" == *" $var "* ]] && continue
        grep -qE "^ +$var: " "$REPO_ROOT/docker-compose.core-updater.yml" || echo "$var"
    done ) 2>/dev/null)"
eq "every such variable is in the updater's environment" "$missing" ""

if docker image inspect redamon-core-updater:latest >/dev/null 2>&1; then
    echo
    echo "== its image =="
    eq "no setuid or setgid file" "$(docker run --rm --network none --entrypoint find redamon-core-updater:latest / -xdev -type f -perm /6000 2>/dev/null)" ""
    eq "a new volume gets an owner that can write to it" \
       "$(docker run --rm --network none --entrypoint stat redamon-core-updater:latest -c '%n %u %a' /staging /status /state 2>/dev/null | tr '\n' ',')" \
       "/staging 1001 755,/status 0 777,/state 0 777,"
fi

echo
printf 'passed %d, failed %d\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
