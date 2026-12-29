# Recon Orchestrator

FastAPI service for managing recon container lifecycle with real-time log streaming via Server-Sent Events (SSE).

## Overview

The Recon Orchestrator acts as a bridge between the webapp and the recon Docker containers. It provides:

- **Container Lifecycle Management** - Start, stop, and monitor recon containers
- **Real-time Log Streaming** - SSE-based log streaming to the frontend
- **Phase Detection** - The pipeline's own group headers set each scan's phase (see Phase Detection)
- **Status Tracking** - Track running/completed/error states per project
- **Kali Sandboxes** - Start, lease, stop and adopt one Kali sandbox container per person (see [Kali Sandbox Endpoints](#kali-sandbox-endpoints))
- **Log Archive** - Saves every scan container's output under its project in `./logs`, and is the only service that lists, serves and deletes those files (see [Log Archive](#log-archive))

## Architecture

```mermaid
flowchart LR
    subgraph Frontend["Webapp"]
        UI[Graph Page]
        SSE[useReconSSE Hook]
        Status[useReconStatus Hook]
    end

    subgraph Orchestrator["Recon Orchestrator :8010"]
        API[FastAPI]
        CM[Container Manager]
        LogStream[Log Streamer]
    end

    subgraph Docker["Docker"]
        ReconC[Recon Container]
    end

    subgraph Storage["Storage"]
        Neo4j[(Neo4j)]
        Output[(JSON Output)]
    end

    UI -->|POST /start| API
    Status -->|GET /status| API
    SSE -->|GET /logs SSE| LogStream
    API --> CM
    CM -->|Docker SDK| ReconC
    LogStream -->|docker logs| ReconC
    ReconC --> Neo4j
    ReconC --> Output
```

## Quick Start

```bash
# 1. Ensure Docker network exists
docker network create redamon-network

# 2. Build and start
cd recon_orchestrator
docker-compose build
docker-compose up -d

# 3. Verify health
curl http://localhost:8010/health
```

## API Endpoints

### Health Check

```
GET /health
```

Returns service health, the running scans per kind, and which optional scanner
images are installed.

```json
{
  "status": "healthy",
  "version": "1.0.0",
  "running_recons": 0,
  "running_gvm_scans": 0,
  "running_github_hunts": 0,
  "running_trufflehog_scans": 0,
  "running_ai_attack_scans": 0,
  "gvm_available": false,
  "trufflehog_available": true
}
```

`trufflehog_available` says whether `redamon-trufflehog:latest` exists. The webapp's
`/api/js-recon/trufflehog/available` reads it to warn, in the JS Recon form, that the
TruffleHog engine cannot run. The orchestrator also removes the stage directories
(`/tmp/redamon/js_recon_th_*`) a killed JS Recon run left behind: when it reaps the run's
containers or sees the run complete, and at startup for every run with no live recon
container.

### Start Recon

```
POST /recon/{projectId}/start
Content-Type: application/json

{
  "user_id": "user-123",
  "webapp_api_url": "http://localhost:3000"
}
```

Every start body (recon, partial recon, GVM, GitHub hunt, TruffleHog, supply chain, AI attack surface) may also carry `actor_user_id`, the person who started the scan (RBAC step 5.5), and `actor_max_concurrent`, that person's scan quota: the scan is admitted and capped on the actor (`[scan] start <kind> project=<id> tenant=<owner> actor=<person>`), the actor is kept on the run state and listed by `/system/active-scans`, and the container's own config stays the tenant's. A body without it is admitted on the tenant, as before; a run adopted after an orchestrator restart has no actor.

Starts a new recon container for the specified project. The container will:
1. Fetch project settings from `{webapp_api_url}/api/projects/{projectId}`
2. Run the recon pipeline
3. Update Neo4j with results

**Response:**
```json
{
  "project_id": "project-123",
  "status": "starting",
  "container_id": "abc123...",
  "started_at": "2024-01-15T10:30:00Z",
  "current_phase": null,
  "phase_number": null,
  "total_phases": 7
}
```

### Get Status

```
GET /recon/{projectId}/status
```

Returns current recon status for a project.

**Status Values:**
- `idle` - No recon running
- `starting` - Container starting
- `running` - Recon in progress
- `completed` - Recon finished successfully
- `error` - Recon failed
- `stopping` - A stop is draining the run (see Stop Recon); still a live run

### Stream Logs (SSE)

```
GET /recon/{projectId}/logs
Accept: text/event-stream
```

Server-Sent Events stream of log lines. Events have the following format:

```
event: log
data: {"log": "Starting port scan...", "timestamp": "2024-01-15T10:30:00Z", "phase": "Port Scanning", "phaseNumber": 2, "isPhaseStart": false, "level": "info"}

event: complete
data: {"status": "completed", "completedAt": "2024-01-15T10:45:00Z", "error": null}
```

**Event Types:**
- `log` - Log line with phase detection
- `error` - Error message
- `complete` - Recon completion with final status

**Log Levels:**
- `info` - Normal log line
- `warning` - Warning message
- `error` - Error message
- `success` - Success message (phase completion, etc.)

### Stop Recon

```
POST /recon/{projectId}/stop[?graceful=false]
POST /recon/{projectId}/partial/{runId}/stop[?graceful=false]
```

The stop is **asynchronous**: it answers `stopping` at once and a background
task (`_end_run_container` in `container_manager.py`) ends the run:

1. SIGTERM to the recon (or partial-recon) container. Its handler
   (`recon/helpers/shutdown.py`) sends SIGTERM to its own processes, refuses to
   start new ones, drops new graph writes, lands the writes already queued,
   runs the node-filter sweep (the mute rules) and exits 143. The prune never
   runs on a stopped run.
2. The run's tool containers are removed at once, and again every 2 s while
   the recon container drains: they are siblings created through the broker,
   selected by the `redamon.broker-owned=1` + `redamon.run_id=<run>` labels,
   never by image name, so another project's scan is never touched.
3. When the container exits, or after `RECON_STOP_GRACE_S` (default 45 s, set
   in the orchestrator's `environment:` block), SIGKILL. The exit code is
   logged (`[stop] ... exited with code 143`), then the container is removed
   through `_discard`, which saves the end of its log first (the run was marked
   as stopping before the SIGTERM, so its saved log reads `stopped`).

While a run is `stopping` it is live everywhere: its exit code is not read as
`error`, it keeps its memory reservation, and a new full or partial start is
refused. It then reads `idle`, which the webapp records as a canceled ScanJob.
`?graceful=false` (the project delete) kills at once and answers only when the
container is gone, so a draining run never writes into a deleted project; it
also cuts short a graceful stop already draining. The orchestrator's own
shutdown stops each run with a 5 s grace.

In-process Python traffic already in flight (security checks, OSINT calls, JS
downloads) is not killed: the run starts no new phase, and the grace bounds it.
Tool containers of runs started before run labels existed carry none, so a stop
leaves them to finish.

### Pause and Resume Recon

```
POST /recon/{projectId}/pause
POST /recon/{projectId}/resume
```

Pause freezes the recon container first (it is the one that starts tools), then
every running tool container labelled with its run: `docker pause` reaches one
cgroup only, and the tools are siblings. Resume re-checks the project's RoE time
window first, through the same `_fetch_project_for_preflight` +
`_check_roe_time_window` a start uses: outside it the answer is 403 with the
start's message, a webapp outage is 503 (fail closed), and either way nothing is
unpaused. Inside it, the run's paused tools are unpaused, then the recon
container; a tool that exited meanwhile is not in the listing. Every Docker call
goes through `_run_blocking`. A long pause can time out tool connections, so
circuit breakers may mark hosts degraded after the resume.

### List Running

```
GET /recon/running
```

Lists all currently running recon processes.

## TruffleHog Endpoints

The orchestrator manages TruffleHog secret scanner containers with the same lifecycle pattern as recon.

### Start TruffleHog Scan

```
POST /trufflehog/{projectId}/start
Content-Type: application/json

{
  "user_id": "user-123",
  "webapp_api_url": "http://localhost:3000"
}
```

Starts a TruffleHog secret scanner container for the specified project. Scans GitHub repositories for leaked credentials using detector-based verification and deep git history analysis.

### Get TruffleHog Status

```
GET /trufflehog/{projectId}/status
```

Returns current TruffleHog scan status for a project. Status values follow the same pattern as recon (`idle`, `starting`, `running`, `completed`, `error`, `stopping`, `paused`).

### Stop TruffleHog Scan

```
POST /trufflehog/{projectId}/stop
```

Gracefully stops a running TruffleHog scanner container.

### Pause TruffleHog Scan

```
POST /trufflehog/{projectId}/pause
```

Pauses a running TruffleHog scanner container.

### Resume TruffleHog Scan

```
POST /trufflehog/{projectId}/resume
```

Resumes a paused TruffleHog scanner container.

### Stream TruffleHog Logs (SSE)

```
GET /trufflehog/{projectId}/logs
Accept: text/event-stream
```

Server-Sent Events stream of TruffleHog log lines. Event format follows the same pattern as recon log streaming.

---

## Kali Sandbox Endpoints

The orchestrator starts one Kali sandbox container per person (and per view: `own`,
or `act_as` for an admin acting as that person) on first need, and stops it when
unused. `recon_orchestrator/sandbox_manager.py` holds the lifecycle (one lock per
person, leases, the idle loop every 60 s, adoption of running sandboxes at start),
`recon_orchestrator/sandbox_templates.py` the read-only nuclei templates volume and
its daily refresher, and `recon_orchestrator/sandbox_contract.py` every name, label,
mount, limit and timing. The webapp's gateway (`webapp/src/lib/sandbox/gateway.ts`)
is the only caller: it decides who may have a sandbox and with which project folders,
and the orchestrator enforces the list it is given. The full design is in
[README.KALI_SANDBOX.md](README.KALI_SANDBOX.md).

Every route needs `X-Orchestrator-Key`, like the others. Bodies and errors are JSON;
an error is FastAPI's `{"detail": {"code": ..., "detail": ...}}` with a contract code.

| Route | Does |
|---|---|
| `POST /sandboxes/ensure` | Return the person's running sandbox for a view, or start it (200 with its address and tokens; 202 `starting` when the caller does not wait). Admitted by the memory governor: a refusal is 409 `sandbox_ram` or `sandbox_hard` with the governor's figures |
| `POST /sandboxes/{user_id}/leases`, `DELETE /sandboxes/{user_id}/leases/{lease_id}` | Take or renew a 90 s lease on an instance, or release it |
| `POST /sandboxes/{user_id}/reconcile` | Stop every instance whose projects are no longer allowed (after an access loss) |
| `POST /sandboxes/{user_id}/stop`, `POST /sandboxes/stop-project`, `POST /sandboxes/stop-all` | Stop a person's sandboxes, every sandbox mounting a project (before its deletion), or all of them (emergency stop) |
| `GET /sandboxes/{user_id}` | That person's instances: state, stop time and reason, reverse-shell port and its state (`assigned`, `no_pool`, `pool_full`), never a token |
| `GET /sandboxes` | Every live sandbox with its address, token and reverse-shell port, for the agent's session listings and prompts; the admin Operations view gets it from the webapp with tokens and addresses removed |

The routes answer 503 until the manager has adopted the sandboxes already running
(an orchestrator restart keeps them), and a `/sandboxes/...` path that names no
route is a 404 with a contract code. `GET /system/stats` reports the sandboxes'
memory in its `mem` block (`active_sandboxes`, `sandbox_committed`,
`sandbox_envelope`, in bytes for the last two); `active_scans` counts scans only.

The sandbox settings (`KALI_SANDBOX_IDLE_MINUTES`, `KALI_SANDBOX_MAX_CONCURRENT`,
`KALI_SANDBOX_PORT_POOL`, `KALI_SANDBOX_PORT_HOLD_HOURS`) reach the orchestrator
only through its compose `environment:` block, and so does `TERMINAL_MAX_SESSIONS`, which it copies into
every sandbox. The four mounts the manager needs (`./agentic/agent-workspace` at
`/app/agent-workspace`, `./mcp/output` at `/app/mcp-output`, `./mcp/servers` at
`/app/mcp-servers` and `./graph_db` at `/app/graph_db`, both read-only;
`COMPOSE_MOUNTS` in `recon_orchestrator/sandbox_manager.py`) are in
`docker-compose.yml`; without any one of them every
start fails (503 `sandbox_start_failed`) and the orchestrator's log names the
missing mount (`./redamon.sh up` recreates the service with them). Besides each
person's `users/<key>` folder, the output mount holds what the manager keeps for
itself: the pool port holds (`.sandbox-port-holds.json` and its last good copy,
which outlive a restart) and each view's copy of its person's custom nuclei
templates (`templates/<key>`), both gitignored; a sandbox mounts only its own
view's copy, read-only, and never the holds.

## Core Plugin Endpoints

A Core plugin ([README.CORE_PLUGINS.md](README.CORE_PLUGINS.md)) can describe a job, and
`recon_orchestrator/core_plugin_jobs.py` runs it: one container per project and kind, with the
admission, limits, run labels, saved log and removal of the orchestrator's own scans. Without a
Core plugin these routes answer 404 or an empty list.

| Route | Does |
|---|---|
| `POST /core-plugins/{plugin}/jobs/{kind}/{project}/start` | Start the job, after the hard guardrail, the RoE time window, the job credential and memory admission. 403 with the reason when the plugin's access has ended |
| `GET …/status`, `POST …/stop` | Its state; stop it. Both work whatever the plugin's access state |
| `POST /core-plugin-jobs/{project}/stop-all` | Stop every plugin job of a project (project delete) |
| `/core-plugins/{plugin}/<path>` | A route that the plugin added, for its own webapp part |
| `GET /core-hooks/status` | Which plugins this service loaded, why a part was refused, and the build record of the recon image |
| `DELETE /logs/projects/{pid}/plugin-groups/{group}` | A plugin's log group of a project, also after the plugin was removed. A group of RedAmon's own is refused |

A job's run kind is `core-plugin:<plugin>:<kind>`, and an image of its own is named
`redamon-core-<plugin>-<image>`. A plugin's code is loaded from the read-only mount
`./core-plugins` when the service starts.

## Log Archive

The orchestrator saves the output of every scan container (full recon, partial
recon, GVM, GitHub hunt, TruffleHog, supply chain, AI attack surface) to
`logs/projects/<pid>/<group>/<stem>.log` with a `.meta.json`, whether or not a
drawer is open. [README.LOGS.md](README.LOGS.md) is the full design; in short:

- **`log_archive/`** holds the layout and descriptor walk (`layout.py`), the
  writer (`writer.py`), the archiver (`archiver.py`: `plan`, `track`, the 2 s
  poll on its own thread, `finalize_sync`, `adopt`), the project policies
  (`policy.py`), the file service (`service.py`), the hourly sweeper
  (`retention.py`), the webapp lookups (`webapp.py`) and the redaction copy
  (`redaction.py`).
- **Every spawn** names its entry with `_log_plan` before `containers.run`
  (which binds the entry's detail folder at Verbose or Debug), passes the run
  labels and a `json-file` log driver, then calls `_archive`.
- **Every removal** of a scan container goes through `_discard`, which finalizes
  the entry (last read, exit code, OOM flag, status) and removes the container
  with its anonymous volumes. A stop marks the container first (`_mark_stopping`),
  so its end reads `stopped`.
  `recon_orchestrator/tests/test_scan_containers_leave_no_volumes.py` fails on
  any other removal.
- **After a crash** `adopt()` takes the labelled scan containers back and resumes
  each entry from its file's last stamps. A graceful shutdown stops the scans
  (`cleanup`), so their entries read `stopped`.

The file service's routes, behind the same `X-Orchestrator-Key`:

| Method & path | Does |
|---|---|
| `GET /logs/projects/{pid}` | Every entry of the project (meta, size, `in_use`, detail state) and its usage |
| `GET /logs/projects/{pid}/{group}/{stem}/content` | The text: `tail=N` (≤ 5,000 lines) or `offset`/`limit` (≤ 2 MB), with `X-Log-Next-Offset` |
| `GET /logs/projects/{pid}/{group}/{stem}/download?bundle=0\|1` | The stored file, or a zip of the entry with its redacted detail and artifacts |
| `POST /logs/projects/{pid}/zip` | One streamed zip of up to 500 entries |
| `DELETE /logs/projects/{pid}/entries` | Per-id delete: `{deleted, refused}` (`log_in_use`, `not_found`, `invalid_id`, `io_error`) |
| `DELETE /logs/projects/{pid}/agent/{session}` | One chat's folder, named by `route_key` of the raw session id (conversation delete) |
| `DELETE /logs/projects/{pid}` | The project's whole tree (project teardown) |
| `GET /logs/usage` | Total and per-project bytes, and the quota |

Errors are `{"detail": "invalid_id" | "invalid_request" | "not_found" | "logs_unavailable"}`
(400, 400, 404, 503). `DELETE /project/{id}/files` also takes
`{"ai_attack_run_ids": [...]}` and removes those runs' AI attack output.

## Phase Detection

A full scan's progress label comes from the pipeline's own group headers,
which `recon/main.py` prints from its main thread, in run order, in both
targeting modes (`PIPELINE_HEADER_PHASES` in `container_manager.py`; pinned by
`recon/tests/test_pipeline_headers.py`):

| Phase | Header (`[*][Pipeline] ...`) | Label |
|-------|------------------------------|-------|
| 1 | `GROUP 1:` | Domain Discovery (IP mode: IP WHOIS, plus reverse DNS when Hostnames on target IPs records names) |
| 2 | `GROUP 3:`, `GROUP 3.5:`, `GROUP 3.6:`, `GROUP 3b:` | Port Scanning |
| 3 | `GROUP 4:` | HTTP Probing |
| 4 | `GROUP 5:` | Resource Enumeration |
| 4.5 | `GROUP 4.5:`, `GROUP 5b:`, `GROUP 5.5:` | AI Surface Recon, JS Recon, Supply-Chain Recon |
| 5 | `GROUP 6:` (IP mode's inline Nuclei), `GROUP 6 Phase A:` | Vulnerability Scanning |
| 6 | `GROUP 6 Phase B:` | CVE & MITRE |

Once a log has shown a header (`PhaseTracker`), only headers move the phase:
the background graph writer's `[graph-db]` lines, Nmap's banner, lines a
parallel fan-out interleaves, the end-of-run summaries and IP mode's
`IP STEP n:` prelude cannot. A `[Batch] Group` marker resets it, since each
group runs the phases again. The tool-name `PHASE_PATTERNS` serve only a log
with no header yet (partial recon), and never move the phase backwards.

Each running scan has one `_PhaseCursor`: the log stream feeds it, and when no
stream is attached a status poll (`_get_status_sync`, at most every
`PHASE_POLL_INTERVAL_S` = 10 s, the 30 s reaper included) reads the new lines
with `container.logs(since=..., timestamps=True)`. Every line is parsed once,
by timestamp, so `get_recon_status` reports the phase with nobody watching and
a stream attached later replays the log without rewinding it.

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `RECON_PATH` | `/app/recon` | Path to recon module |
| `RECON_IMAGE` | `redamon-recon:latest` | Docker image for recon |
| `ORCHESTRATOR_API_KEY` | (generated) | Required `X-Orchestrator-Key` on every route except `/health`; shared only with the webapp (auto-generated in `.env`) |
| `LOGS_QUOTA_GB`, `LOGS_MAX_FILE_MB`, `LOGS_DETAIL_MAX_FILE_MB`, `LOGS_DETAIL_MAX_RUN_MB` | 20, 256, 32, 512 | The log archive's limits ([README.LOGS.md](README.LOGS.md#9-configuration)) |
| `LOGS_PATH` | (auto-detected) | Host path of `./logs`, when it cannot be read from the orchestrator's own `/redamon-logs` mount; without it Verbose and Debug scans run at Normal. Not forwarded by compose: add it to this service's `environment:` block |

### Docker Compose

```yaml
services:
  recon-orchestrator:
    build: .
    container_name: redamon-recon-orchestrator
    ports:
      # Loopback-only bind: reachable from the host for debugging, but NOT from
      # bridge containers via the gateway IP — the worker cannot reach the
      # orchestration API.
      - "127.0.0.1:8010:8010"
    volumes:
      # Docker socket for container management
      - /var/run/docker.sock:/var/run/docker.sock
      # Recon module path
      - ../recon:/app/recon:ro
      # Output directory
      - ../recon/output:/app/recon/output:rw
    environment:
      - RECON_PATH=/app/recon
      - RECON_IMAGE=redamon-recon:latest
      # Orchestrator's OWN trusted webapp URL for credentialed pre-flight calls
      # (RoE / hard-guardrail) — never the client-supplied localhost:3000.
      - WEBAPP_API_URL=http://webapp:3000
      # Spawn the on-demand Ollama judge on the orchestrator's isolated network.
      - LOCAL_LLM_NETWORK=redamon-orchestrator-net
    networks:
      - orchestrator-net

networks:
  # Network isolation: the privileged orchestrator (Docker-socket holder) lives
  # on its OWN network, NOT on `redamon`. Only the webapp (multi-homed) and the
  # on-demand Ollama judge share it, so a compromised worker cannot reach the
  # orchestration API.
  orchestrator-net:
    name: redamon-orchestrator-net
    external: true
```

> **Security note.** The orchestrator holds the Docker socket and is the privileged
> component of the system. It is network-isolated from the Kali sandboxes it starts
> (each on its own `redamon-sbx-<key>` network, which the orchestrator never joins):
> it sits on `redamon-orchestrator-net` (shared only with the webapp and the Ollama
> judge) rather than the shared `redamon` network, and its host port is bound to
> `127.0.0.1`, so a compromised worker cannot reach the orchestration API. On top of
> isolation, every route except `/health` requires an `X-Orchestrator-Key` header
> (held only by the webapp), so even a host-network peer that can reach
> `127.0.0.1:8010` cannot drive the API without the key. The recon and partial-recon
> containers it spawns do **not** receive the raw Docker socket — they mount a
> filtering broker socket that blocks by default: only the Docker API calls the
> tools' own `docker` invocations send are forwarded, and `exec`, `archive`,
> `update`, `commit`, `build`, image push/tag/delete and the rest get a 403 before
> the daemon is contacted. Creates are limited to the known tool images, so a
> compromised recon container cannot mount the host filesystem, run privileged,
> or escape to the host. The verbs it does allow on an existing container
> (`attach`/`start`/`wait`/`kill`/`stop`/`pause`, logs, inspect, remove) are gated
> by an owner label (`redamon.broker-owned`): a request is denied unless the
> target container carries the marker the broker stamps on every container it
> creates, and container listing is scoped to owned containers only, so a
> compromised worker cannot touch the orchestrator/broker (the raw-socket
> holders) or enumerate infra. The broker also enforces mounts (STRIDE T1/T2): a
> host path may be bound read-write only under `/tmp/redamon`
> (`DOCKER_BROKER_ALLOWED_RW_PREFIXES` adds more); of the repository only
> `recon/wordlists`, `mcp/nuclei-templates` and `scanners/supply_chain_common`
> may be bound, read-only, never the repository root that holds `.env`, so a
> container spawned through the broker cannot write the source tree. Each is
> mounted as a `Subpath` of a volume over the allowed folder, so the daemon refuses
> a link that leads out of it. A recon container's own mount of `recon/` is
> read-only except its data folders (`recon_source_mounts`). Named volumes mount read-only except
> `nuclei-templates` (`DOCKER_BROKER_ALLOWED_RW_VOLUMES` adds more).

## Container Management

### Recon Container Setup

When starting a recon, the orchestrator:

1. Refuses with `409 Recon already active` while a container with the project's
   recon name is running, paused or restarting, whatever the in-memory status
   says, and removes nothing when Docker cannot be asked. A finished leftover is
   removed by id.
2. Creates a new container with:
   - `network_mode: host` for scanning capabilities
   - `NET_RAW` capability only (for `masscan`/`nmap` SYN scans), plus the D1
     `pids_limit`/`nano_cpus` caps; the container is **not** privileged, so it has
     no host-device or mount access. (STRIDE E6 note: a `cap_drop: [ALL]` /
     `no-new-privileges` reduction was attempted and reverted - both hard-break
     the recon container, since it writes into the host-owned bind-mounted source
     tree (needs `CAP_DAC_OVERRIDE`) and the image ships setuid tooling. Cap
     reduction is a documented residual; the scoped `SCANNER_API_KEY` is the
     effective E6 control.)
   - Filtering broker socket for nested (sibling) container execution, restricted
     to the known tool images. It is served on the `redamon_broker_socket` named
     volume (mounted at `/var/run/broker`) and selected via the `DOCKER_HOST`
     env var; a named volume is used so the unix socket is shareable across
     containers on both macOS (Docker Desktop) and native Linux
   - Environment variables: `PROJECT_ID`, `USER_ID`, `WEBAPP_API_URL`, a
     scoped **`SCANNER_API_KEY`** (STRIDE S3/E6), never the master
     `INTERNAL_API_KEY`, and `REDAMON_JOB_CREDENTIAL`, the job credential the
     webapp minted for this start (RBAC step 1.16). Every start endpoint verifies
     that credential (`job_credential.py`), admits the scan under its tenant
     rather than the body's `user_id` (403 `job_credential_*` otherwise; 503
     `job_credential_unverifiable` first when `INTERNAL_API_KEY` is weak or
     unset), and refuses with 503 `scanner_key_missing` when no scanner key is
     configured. The webapp (settings, project, traffic ingest) and the agent
     (`/llm/*`, `/jev/*`) accept the key only together with the credential, for
     its tenant and project. The AI attack surface and TruffleHog containers call
     nothing back and get neither the key nor a credential. Every scan that writes
     the graph (all but TruffleHog) also gets `NEO4J_URI`/`NEO4J_USER`/
     `NEO4J_PASSWORD`, the database's one account: a residual
     (SECURITY_POSTURE §20).

### Partial Recon Typed Input

Before it starts a partial-recon container, `POST /recon/{project_id}/partial`
filters the typed `user_inputs` / `user_targets` with `filter_partial_user_input`
(`recon_orchestrator/batch_scope.py`): a host must pass the run's scope groups,
an IP or CIDR may be no wider than /24 (IPv4) or /120 (IPv6), and an entry the
project's Rules of Engagement exclude is dropped (a typed CIDR holding an
excluded address becomes its other hosts). Under RoE IP or CIDR entries a typed
name (host, URL host, `ip_attach_to`) is also resolved and dropped when any
address it resolves to is excluded, since the tools are handed the name. Each
dropped entry is logged; a run that typed targets, kept none and reads no graph
targets is refused with 400. The recon container runs its own copy of the filter
again on its own settings.

In IP mode (`ip_mode` projects) a typed address, URL host or CIDR host must be
one of the project's target IPs, compared as addresses (CIDR-aware, any IPv6
spelling); a typed CIDR keeps only its target hosts. A typed hostname follows
the project's Hostnames on target IPs policy (`ip_typed_name_refusal`): refused
in `ip_only` and `record_only`, matched against the include and exclude entries
in `record_filter`, any name in `scan_all`, and every typed name through the hard
guardrail and the RoE. The live half (every address the name resolves to is a
target) runs in the container. The full and partial starts also hard-guardrail
an IP project's include entries (`guardrail_targets` returns their base names;
the addresses themselves are never hard-blocked). The job queue and the
scheduler reach this filter without the modal, so it is a control, not a
convenience.

The two copies differ in one place, on purpose. This service resolves from the
compose network and the scan from the host's resolver (a lab or split-horizon
zone may answer only there), so a name the orchestrator gets no answer for is
left to the container, which refuses it when its resolver has no address either
(noted as a coverage gap under `roe_excluded`). The orchestrator's lookups run
inside the start request and share a 5 s budget (`dns_budget_s`).

The orchestrator image carries no `recon/`, so `batch_scope.py` keeps a copy
(`is_roe_excluded`) of the `roe_scope` matcher `_is_roe_excluded`. Both copies run
`recon/tests/fixtures/roe_exclusion_vectors.json`, and both filters run
`recon/tests/fixtures/partial_typed_input_roe_vectors.json`: change the matcher
in both places or neither.

### Log Streaming Implementation

Every SSE log stream (full and partial recon, AI attack surface, GVM, GitHub
hunt, TruffleHog, supply chain) uses one reader, `_follow_container_logs`:

1. A worker of the shared 64-thread log pool follows `container.logs(follow=True)`
   synchronously, so the Docker SDK never blocks the event loop
2. Lines go into a bounded backlog: the reader stays at most
   `LOG_STREAM_BUFFER_LINES` (1000) lines ahead of the consumer
3. The async generator yields log events from that backlog as SSE events
4. When the client disconnects (the generator is closed or its task cancelled),
   the reader is told to stop and the Docker log stream is closed, which also
   wakes a reader blocked on a quiet container. Callers wrap the generator in
   `contextlib.aclosing`

A dropped stream therefore gives its worker back at once instead of holding it
until the container exits, so reconnects during long scans cannot exhaust the
pool.

### Status Tracking

The status poll inspects the project's recon container. A running container
always reads `running`, and a Docker `NotFound` is the real "gone". A Docker API
error (a daemon 5xx) keeps the last status until Docker answers again, so a live
run is never recorded as failed, refused a Stop, or removed by the next start.

## Integration with Webapp

### Frontend Hooks

The webapp provides two hooks for recon integration:

**useReconStatus** - Polls status endpoint
```typescript
const { state, startRecon, stopRecon } = useReconStatus({
  projectId,
  enabled: true,
  onComplete: () => refetchGraph()
})
```

**useReconSSE** - Connects to SSE log stream
```typescript
const { logs, currentPhase, currentPhaseNumber } = useReconSSE({
  projectId,
  enabled: state?.status === 'running'
})
```

### API Routes

The webapp proxies requests to the orchestrator:

- `POST /api/recon/[projectId]/start` → `POST :8010/recon/{projectId}/start`
- `GET /api/recon/[projectId]/status` → `GET :8010/recon/{projectId}/status`
- `GET /api/recon/[projectId]/logs` → `GET :8010/recon/{projectId}/logs` (SSE)

Every orchestrator route except `/health` requires an `X-Orchestrator-Key` header
matching `ORCHESTRATOR_API_KEY`; requests without it get `401`. The webapp injects
the header server-side (via its `orchestratorFetch` helper) using a key shared only
between the webapp and the orchestrator, so the proxied calls carry it automatically.
The key is held only by those two services — the worker and spawned scan containers
never receive it.

## Troubleshooting

### Container Won't Start

1. Check Docker socket is accessible:
   ```bash
   docker exec redamon-recon-orchestrator docker ps
   ```

2. Verify recon image exists:
   ```bash
   docker images | grep redamon-recon
   ```

3. Check orchestrator logs:
   ```bash
   docker logs redamon-recon-orchestrator
   ```

### Logs Not Streaming

1. Verify SSE connection (all routes except `/health` need the key header):
   ```bash
   curl -N -H "X-Orchestrator-Key: $(grep '^ORCHESTRATOR_API_KEY=' .env | cut -d= -f2)" \
     http://localhost:8010/recon/{projectId}/logs
   ```

2. Check container is running:
   ```bash
   docker ps | grep redamon-recon
   ```

### Connection Refused from Webapp

The orchestrator is **not** on the shared `redamon` network — it lives on
`redamon-orchestrator-net`, and the webapp is multi-homed onto that network to
reach it. If the webapp cannot reach `recon-orchestrator:8010`, confirm the webapp
is attached to `redamon-orchestrator-net` (it must be on both `redamon` and
`redamon-orchestrator-net`). The host-published port is bound to `127.0.0.1`, so
other containers cannot reach the orchestrator via the host gateway — this is by
design (worker isolation); only the webapp's docker-DNS path is intended to work.

## Development

### Running Locally

```bash
# Install dependencies
pip install -r requirements.txt

# Run with hot reload
uvicorn api:app --host 0.0.0.0 --port 8010 --reload
```

### Testing Endpoints

Every route except `/health` requires the `X-Orchestrator-Key` header. Export the
key once from `.env`:

```bash
export KEY=$(grep '^ORCHESTRATOR_API_KEY=' .env | cut -d= -f2)

# Starting a scan is not done here: every start needs the job credential the webapp
# mints for it (RBAC step 1.16) and is refused without it (403 job_credential_missing).
# Start scans from the webapp: the UI, or POST /api/recon/<projectId>/start signed in.

# Check status
curl -H "X-Orchestrator-Key: $KEY" http://localhost:8010/recon/test-project/status

# Stream logs (Ctrl+C to stop)
curl -N -H "X-Orchestrator-Key: $KEY" http://localhost:8010/recon/test-project/logs

# Stop recon
curl -X POST -H "X-Orchestrator-Key: $KEY" http://localhost:8010/recon/test-project/stop

# Health is the one exempt route (no key needed)
curl http://localhost:8010/health
```
