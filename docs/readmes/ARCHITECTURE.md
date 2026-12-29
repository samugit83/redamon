# System Architecture

## High-Level Architecture

```mermaid
flowchart TB
    subgraph User["👤 User Layer"]
        Browser[Web Browser]
        CLI[Terminal/CLI]
    end

    subgraph Frontend["🖥️ Frontend Layer"]
        Webapp[Next.js Webapp<br/>:3000]
    end

    subgraph Backend["⚙️ Backend Layer"]
        Agent[AI Agent Orchestrator<br/>FastAPI + LangGraph<br/>:8090]
        ReconOrch[Recon Orchestrator<br/>FastAPI + Docker SDK<br/>:8010]
    end

    subgraph Tools["🔧 MCP Tools Layer (in each person's Kali sandbox)"]
        NetworkRecon[Network Recon Server<br/>Curl + Naabu + Masscan<br/>:8000]
        Nuclei[Nuclei Server<br/>:8002]
        Metasploit[Metasploit Server<br/>:8003]
        Nmap[Nmap Server<br/>:8004]
    end

    subgraph Scanning["🔍 Scanning Layer"]
        Recon[Recon Pipeline<br/>Docker Container]
        GVM[GVM/OpenVAS Scanner<br/>Network Vuln Assessment]
        GHHunt[GitHub Secret Hunter<br/>Credential Scanning]
        TruffleHog[TruffleHog<br/>TruffleHog Secret Scanner - Deep Credential Detection]
    end

    subgraph Data["💾 Data Layer"]
        Neo4j[(Neo4j Graph DB<br/>:7474/:7687)]
        Postgres[(PostgreSQL<br/>Project Settings<br/>:5432)]
    end

    subgraph LLMProviders["🧠 LLM Providers"]
        OpenAI[OpenAI]
        Anthropic[Anthropic]
        LocalLLM[Local Models<br/>Ollama · vLLM · LM Studio]
        OpenRouter[OpenRouter<br/>300+ Models]
        Bedrock[AWS Bedrock]
    end

    subgraph External["🌐 External APIs"]
        GitHubAPI[GitHub API<br/>Repos & Code Search]
    end

    subgraph Targets["🎯 Target Layer"]
        Target[Target Systems]
        GuineaPigs[Guinea Pigs<br/>Test VMs]
    end

    Browser --> Webapp
    CLI --> Recon
    Webapp <-->|WebSocket| Agent
    Webapp -->|REST + SSE| ReconOrch
    Webapp --> Neo4j
    Webapp --> Postgres
    ReconOrch -->|Docker SDK| Recon
    ReconOrch -->|Docker SDK| GVM
    ReconOrch -->|Docker SDK| GHHunt
    ReconOrch -->|Docker SDK| TruffleHog
    Recon -->|Fetch Settings| Webapp
    GHHunt -->|GitHub API| GitHubAPI
    TruffleHog -->|GitHub API| GitHubAPI
    Agent -->|API| OpenAI
    Agent -->|API| Anthropic
    Agent -->|API| LocalLLM
    Agent -->|API| OpenRouter
    Agent -->|API| Bedrock
    Agent --> Neo4j
    Agent -->|Tradecraft page store| Postgres
    Agent -->|MCP Protocol| NetworkRecon
    Agent -->|MCP Protocol| Nuclei
    Agent -->|MCP Protocol| Metasploit
    Agent -->|MCP Protocol| Nmap
    Recon --> Neo4j
    GVM -->|Reads Recon Output| Recon
    GVM --> Neo4j
    GVM --> Target
    GVM --> GuineaPigs
    NetworkRecon --> Target
    Nuclei --> Target
    Metasploit --> Target
    Nmap --> Target
    NetworkRecon --> GuineaPigs
    Nuclei --> GuineaPigs
    Metasploit --> GuineaPigs
    Nmap --> GuineaPigs
```

## Data Flow Pipeline

```mermaid
flowchart TB
    subgraph Phase1["Phase 1: Reconnaissance"]
        Domain[🌐 Domain] --> Subdomains[📋 Subdomains<br/>crt.sh, HackerTarget, Subfinder, Knockpy]
        Subdomains --> DNS[🔍 DNS Resolution]
        DNS --> Ports[🔌 Port Scan<br/>Naabu]
        Ports --> HTTP[🌍 HTTP Probe<br/>Httpx]
        HTTP --> Tech[🔧 Tech Detection<br/>Wappalyzer]
        Tech --> Resources[🕸️ Resource Enum<br/>Katana, Hakrawler, GAU, ParamSpider,<br/>Kiterunner, jsluice, FFuf, Arjun, OpenAPI]
        Resources --> Vulns[⚠️ Vuln Scan<br/>Nuclei]
    end

    subgraph Phase2["Phase 2: Data Storage"]
        Vulns --> JSON[(JSON Output)]
        JSON --> Graph[(Neo4j Graph)]
    end

    subgraph Phase2b["Phase 2b: Network Vuln Scan (Optional)"]
        JSON -->|IPs + Hostnames| GVM[🛡️ GVM/OpenVAS<br/>170k+ NVTs]
        GVM --> GVMResults[(GVM JSON Output)]
        GVMResults --> Graph
    end

    subgraph Phase2c["Phase 2c: GitHub Secret Hunt (Optional)"]
        JSON -->|Target Domain| GHHunt[🔑 GitHub Secret Hunter<br/>40+ Patterns + Entropy]
        GHHunt --> GHResults[(GitHub Hunt JSON Output)]
        GHResults --> Graph
    end

    subgraph Phase2d["Phase 2d: TruffleHog Secret Scan (Optional)"]
        JSON -->|Target Domain| TruffleHog[🔐 TruffleHog Secret Scanner<br/>Deep Credential Detection]
        TruffleHog --> THResults[(TruffleHog JSON Output)]
        THResults --> Graph
    end

    subgraph Phase3["Phase 3: AI Analysis"]
        Graph --> Agent[🤖 AI Agent]
        Agent --> Query[Natural Language<br/>→ Cypher Query]
        Query --> Graph
    end

    subgraph Phase4["Phase 4: Exploitation"]
        Agent --> MCP[MCP Tools]
        MCP --> NetworkRecon2[Curl + Naabu<br/>HTTP & Port Scan]
        MCP --> Nuclei2[Nuclei<br/>Vuln Verify]
        MCP --> Nmap2[Nmap<br/>Service Detection]
        MCP --> MSF[Metasploit<br/>Exploit]
        MSF --> Shell[🐚 Shell/Meterpreter]
    end

    subgraph Phase5["Phase 5: Post-Exploitation"]
        Shell --> Enum[Enumeration]
        Enum --> Pivot[Lateral Movement]
        Pivot --> Exfil[Data Exfiltration]
    end
```

## Docker Container Architecture

```mermaid
flowchart TB
    subgraph Host["🖥️ Host Machine"]
        subgraph Containers["Docker Containers"]
            subgraph ReconOrchContainer["recon-orchestrator"]
                OrchAPI[FastAPI :8010]
                DockerSDK[Docker SDK]
                SSEStream[SSE Log Streaming]
            end

            subgraph ReconContainer["recon-container"]
                ReconPy[Python Scripts]
                Naabu1[Naabu]
                Httpx[Httpx]
                Subfinder[Subfinder]
                Knockpy[Knockpy]
            end

            subgraph MCPContainer["Kali sandbox, one per person, started on demand"]
                MCPServers[MCP Servers]
                NetworkReconTool[Network Recon :8000<br/>Curl + Naabu]
                NucleiTool[Nuclei :8002]
                MSFTool[Metasploit :8003]
                NmapTool[Nmap :8004]
                PlaywrightTool[Playwright :8005]
            end

            subgraph AgenticContainer["agentic-container"]
                FastAPI[FastAPI :8090]
                LangGraph[LangGraph Engine]
                LLMProvider[LLM Provider<br/>OpenAI · Anthropic · Local · OpenRouter · Bedrock]
            end

            subgraph Neo4jContainer["neo4j-container"]
                Neo4jDB[(Neo4j :7687)]
                Browser[Browser :7474]
            end

            subgraph PostgresContainer["postgres-container"]
                PostgresDB[(PostgreSQL :5432)]
                Prisma[Prisma ORM]
            end

            subgraph WebappContainer["webapp-container"]
                NextJS[Next.js :3000]
                PrismaClient[Prisma Client]
            end

            subgraph GVMStack["GVM Stack (Network Vuln Scanner)"]
                GVMd[gvmd<br/>GVM Daemon]
                OSPD[ospd-openvas<br/>Scanner Engine]
                RedisGVM[redis-gvm<br/>Cache/Queue]
                PgGVM[pg-gvm<br/>GVM Database]
                GVMData[Data Containers<br/>VT + SCAP + CERT + Notus]
            end

            subgraph GVMScanContainer["gvm-scanner-container"]
                GVMScanPy[Python Scripts]
                GVMClient[python-gvm Client]
            end

            subgraph GHHuntContainer["github-secret-hunter-container"]
                GHHuntPy[Python Scripts]
                PyGithub[PyGithub Client]
            end

            subgraph TrufflehogContainer["trufflehog-scanner-container"]
                TrufflehogPy[Python Scripts]
                TrufflehogBin[TruffleHog Binary]
            end

            subgraph GuineaContainer["guinea-pigs"]
                Apache1[Apache 2.4.25<br/>CVE-2017-3167]
                Apache2[Apache 2.4.49<br/>CVE-2021-41773]
            end
        end

        Volumes["📁 Shared Volumes"]
        ReconOrchContainer -->|Manages| ReconContainer
        ReconOrchContainer -->|Manages| GVMScanContainer
        ReconOrchContainer -->|Manages| GHHuntContainer
        ReconOrchContainer -->|Manages| TrufflehogContainer
        ReconOrchContainer -->|"Starts and stops, per person"| MCPContainer
        AgenticContainer -->|"MCP over the person's sandbox network"| MCPContainer
        GVMScanContainer -->|Unix Socket| GVMd
        GVMd --> OSPD
        GVMd --> PgGVM
        OSPD --> RedisGVM
        GVMData -->|Feed Sync| GVMd
        ReconContainer --> Volumes
        GVMScanContainer -->|Reads Recon Output| Volumes
        Volumes --> Neo4jContainer
        GVMScanContainer --> Neo4jContainer
        WebappContainer --> PostgresContainer
        ReconContainer -->|Fetch Settings| WebappContainer
    end
```

## Exposed Services & Ports

> **Host-exposure policy.** Only the webapp (`3000`) and the agent API (`8090`)
> are published on all interfaces. Everything else in this table is bound to
> **`127.0.0.1` only** — reachable from the host for debugging, not from the LAN.
> The Kali sandboxes publish nothing: each person's sandbox sits on a network of
> its own with the agent and the capture proxy, and its MCP servers
> (`8000-8005`), progress streams (`8013`/`8014`), tunnel manager (`8015`) and
> terminal (`8016`) are reached by the agent alone, with that sandbox's own token.
> A reverse shell reaches a sandbox through that person's tunnel or, when the
> operator sets `KALI_SANDBOX_PORT_POOL`, through the sandbox's pool port. See
> [README.KALI_SANDBOX.md](README.KALI_SANDBOX.md),
> [README.MCP.md](README.MCP.md#security-notice) and STRIDE S10/E1/I9/S13.

| Service | URL | Exposure | Description |
|---------|-----|----------|-------------|
| **Webapp** | http://localhost:3000 | LAN | Main UI — create projects, configure targets, launch scans |
| PostgreSQL | 127.0.0.1:5432 | Loopback | Primary database (Prisma) |
| Neo4j Browser | http://127.0.0.1:7474 | Loopback | Graph database UI for attack surface visualization |
| Neo4j Bolt | 127.0.0.1:7687 | Loopback | Neo4j driver protocol (used by agent) |
| Recon Orchestrator | http://127.0.0.1:8010 | Loopback | Manages recon pipeline containers. **Network-isolated:** on its own `redamon-orchestrator-net` (not `redamon`) — reachable from the host and the webapp, but not from a Kali sandbox. |
| Agent API | http://localhost:8090 | LAN | AI agent WebSocket + REST API |
| Kali sandbox MCP servers, progress, tunnel manager | `http://redamon-kali-<key>-<instance>:8000-8015` | the person's sandbox network + that sandbox's token (not published) | network recon, nuclei, Metasploit, nmap, Playwright, progress streams, tunnel configuration; the agent is the only caller |
| RedAmon Terminal | `ws://redamon-kali-<key>-<instance>:8016` | the person's sandbox network + token (not published) | PTY shell in the person's own sandbox (xterm.js; the browser reaches it through the agent's `/ws/kali-terminal` proxy) |
| Reverse-shell pool (optional) | `KALI_SANDBOX_PORT_POOL` (`[bind-ip:]first-last`) | `127.0.0.1` unless the variable names an address | one host port per sandbox, published at the same number inside (`MSF_REVERSE_PORT`) and used as that person's LPORT for direct reverse shells; held for that person for `KALI_SANDBOX_PORT_HOLD_HOURS` (24 by default) after the sandbox stops; unset, nothing is published and reverse shells go through the person's tunnel, which delivers to 4444 inside the sandbox |

The plugin services (`plugin-runner`, `plugin-gateway`, `core-updater`) publish no host port; see
[Plugin Platform](#plugin-platform).

## Recon Pipeline Detail

```mermaid
flowchart TB
    subgraph Input["📥 Input Configuration"]
        Params[project_settings.py<br/>Webapp API → PostgreSQL<br/>TARGET_DOMAIN, SCAN_MODULES]
        Env[.env<br/>Infrastructure Config<br/>Neo4j Credentials]
    end

    subgraph Container["🐳 recon-container (Kali Linux)"]
        Main[main.py<br/>Pipeline Orchestrator]

        subgraph Module1["1️⃣ domain_discovery"]
            WHOIS[whois_recon.py<br/>WHOIS Lookup]
            CRT[crt.sh API<br/>Certificate Transparency]
            HT[HackerTarget API<br/>Subdomain Search]
            SF[Subfinder<br/>50+ Passive Sources]
            Knock[Knockpy<br/>Active Bruteforce]
            DNS[DNS Resolution<br/>A, AAAA, MX, NS, TXT]
        end

        subgraph Module2["2️⃣ port_scan"]
            Naabu[Naabu<br/>SYN/CONNECT Scan<br/>Top 100-1000 Ports]
            Shodan[Shodan InternetDB<br/>Passive Mode]
        end

        subgraph Module3["3️⃣ http_probe"]
            Httpx[Httpx<br/>HTTP/HTTPS Probe]
            Tech[Wappalyzer Rules<br/>Technology Detection]
            Headers[Header Analysis<br/>Security Headers]
            Certs[TLS Certificate<br/>Extraction]
        end

        subgraph Module4["4️⃣ resource_enum"]
            Katana[Katana<br/>Web Crawler]
            Hakrawler[Hakrawler<br/>DOM-aware Crawler]
            ParamSpider[ParamSpider<br/>Passive Param Mining]
            Forms[Form Parser<br/>Input Discovery]
            Endpoints[Endpoint<br/>Classification]
            Jsluice[jsluice<br/>JS URL + Secret Extraction]
        end

        subgraph Module4b["4b️⃣ js_recon"]
            JsPatterns[Secret Detection<br/>100 Regex Patterns]
            JsValidate[Key Validation<br/>21 Service Validators]
            JsTruffleHog[TruffleHog Sidecar<br/>optional, keys merged]
            JsSrcMap[Source Map<br/>Discovery]
            JsDepConf[Dependency<br/>Confusion Check]
            JsDomSink[DOM Sink +<br/>Framework Detection]
        end

        subgraph Module5["5️⃣ vuln_scan"]
            Nuclei[Nuclei<br/>9000+ Templates]
            MITRE[add_mitre.py<br/>CWE/CAPEC Enrichment]
        end
    end

    subgraph Output["📤 Output"]
        JSON[(recon/output/<br/>recon_domain.json)]
        Graph[(Neo4j Graph<br/>via neo4j_client.py)]
    end

    Params --> Main
    Env --> Main

    Main --> WHOIS
    WHOIS --> CRT
    CRT --> HT
    HT --> Knock
    Knock --> DNS

    DNS --> Naabu
    Naabu -.-> Shodan

    Naabu --> Httpx
    Httpx --> Tech
    Tech --> Headers
    Headers --> Certs

    Certs --> Katana
    Certs --> Hakrawler
    Katana --> Forms
    Hakrawler --> Forms
    Forms --> Endpoints
    Endpoints --> Jsluice

    Jsluice --> Nuclei
    Nuclei --> MITRE

    MITRE --> JSON
    JSON --> Graph
```

## Agent Workflow (ReAct Pattern)

```mermaid
stateDiagram-v2
    [*] --> Idle: Start
    Idle --> Reasoning: User Message

    Reasoning --> ToolSelection: Analyze Task
    ToolSelection --> AwaitApproval: Dangerous Tool?
    ToolSelection --> ToolExecution: Single Tool
    ToolSelection --> WaveRunner: 2+ Independent Tools

    AwaitApproval --> ToolExecution: User Approves
    AwaitApproval --> Reasoning: User Rejects

    ToolExecution --> Observation: Execute MCP Tool
    Observation --> Reasoning: Analyze Results

    WaveRunner --> WaveRunnerAnalysis: asyncio.gather() All Tools
    WaveRunnerAnalysis --> Reasoning: Combined Analysis

    Reasoning --> Response: Task Complete
    Response --> Idle: Send to User

    Reasoning --> AskQuestion: Need Clarification?
    AskQuestion --> Reasoning: User Response

    state "User Guidance" as Guidance
    Reasoning --> Guidance: User sends guidance
    Guidance --> Reasoning: Injected in next think step

    state "Stopped" as Stopped
    Reasoning --> Stopped: User clicks Stop
    ToolExecution --> Stopped: User clicks Stop
    WaveRunner --> Stopped: User clicks Stop
    Stopped --> Reasoning: User clicks Resume
```

## MCP Tool Integration

```mermaid
sequenceDiagram
    participant User
    participant Agent as AI Agent
    participant MCP as MCP Manager
    participant Tool as Tool Server
    participant Target

    User->>Agent: "Scan ports on 10.0.0.5"
    Agent->>Agent: Reasoning (ReAct)
    Agent->>MCP: Request execute_naabu tool
    MCP->>Tool: JSON-RPC over SSE (:8000)
    Tool->>Target: SYN Packets
    Target-->>Tool: Open Ports
    Tool-->>MCP: JSON Results
    MCP-->>Agent: Parsed Output
    Agent->>Agent: Analyze Results
    Agent-->>User: "Found ports 22, 80, 443..."
```

The tool servers run in the Kali sandbox of the person doing the work: the recon
orchestrator starts one container per person on first need, mounting only the project
folders that person may run the agent on, on a network of its own shared only with the
agent and the capture proxy, and stops it when unused. The agent keeps one MCP client per
sandbox, with that sandbox's own token. See [README.KALI_SANDBOX.md](README.KALI_SANDBOX.md).

## Tradecraft Library

Each account keeps a library of knowledge sites (Global Settings → Tradecraft). The webapp writes the resources and
starts an ingestion job on the agent; the agent's job runner (`agentic/tradecraft/jobs.py`, 2 jobs per copy) maps the
site, cards and tags its pages and, for a Stored resource, keeps their text, writing straight to Postgres (its own pool
of at most 5 connections). During a chat the agent reads the library through three tools that call no model except the
librarian: `tradecraft_search`, `tradecraft_lookup` (one section of one page) and `tradecraft_ask` (the librarian, on
the owner's *Tradecraft librarian* model). Every read is keyed by the run's owner and its catalog, which the webapp
answers at the run's start.

```mermaid
sequenceDiagram
    participant Webapp
    participant Agent as Agent (job runner)
    participant Site as Resource site
    participant PG as PostgreSQL
    participant Run as Agent (chat run)

    Webapp->>PG: resource row, job row, claim
    Webapp->>Agent: POST /tradecraft/v2/jobs
    Agent->>Site: fetch pages (plain requests guarded per hop, the browser by its guard script)
    Agent->>PG: new generation (entries, sections, tree), then swap
    Run->>Webapp: GET /api/internal/agent/tradecraft/catalog
    Run->>PG: tradecraft_search / tradecraft_lookup (keyed by owner)
    Run->>Site: a Live page, read on demand
```

See [README.TRADECRAFT.md](README.TRADECRAFT.md).

## Agent in the Loop (an External Brain)

With `AGENT_IN_THE_LOOP_ENABLED=true` a person may pick `loop/mcp` as a chat's model. The
loop above is unchanged; only its "Reasoning" calls go somewhere else: each becomes a step
the person's own MCP client (Claude Code, Codex) claims and answers over the inbound MCP
server, while tools, approvals and the graph stay in RedAmon.

```mermaid
sequenceDiagram
    participant User as Person (drawer)
    participant Agent as RedAmon agent
    participant Broker as Step broker
    participant MCP as Inbound MCP server
    participant Client as Claude Code / Codex

    User->>Agent: Objective
    Agent->>Broker: think step (prompt, answer format)
    Client->>MCP: loop_wait_step (agent:loop token)
    MCP->>Broker: claim (owner's projects only)
    Broker-->>Client: step, paged
    Client->>MCP: loop_submit_step (one JSON decision)
    MCP->>Broker: answer
    Broker-->>Agent: decision, validated like any model's
    Agent->>User: dangerous tool or phase change? ask the person
    Agent->>Agent: run the tool, next think step
```

Rules and setup: [README.MCP.SERVER.md §9](README.MCP.SERVER.md#9-agent-in-the-loop) and the
`agent-in-the-loop` skill.

## Plugin Platform

Plugins are optional features installed on demand. There are four types. The key that signed a
plugin decides whether it is **Sandboxed** or **Core**; its release repository decides whether it is
**Public** or **Private** (an access key opens it). This section is about the Sandboxed ones first,
from the signed [`redamon-plugins`](https://github.com/samugit83/redamon-plugins) catalog or a
release repository of their own; [Core plugins](#core-plugins) are below.

The platform that hosts Sandboxed plugins is part of every RedAmon stack, and runs plugin code, which
is third-party code, isolated. The two plugin services are in the `plugins` compose profile, and the webapp's plugin
wiring lives in the overlay `docker-compose.plugins.yml`; `redamon.sh` loads the overlay and
starts the profile on every `install`, `update` and `up`, which a plain `docker compose up -d`
does not. The plugin networks need Docker Engine 28.0.0 or newer, so RedAmon does too, and a
host that fails the plugin preflight is refused with the reason before any core service is
created. The design is in
[README.PLUGINS.md](README.PLUGINS.md); the plugin author's contract is in
[README.PLUGIN_SDK.md](README.PLUGIN_SDK.md).

```mermaid
flowchart TB
    subgraph Core["Core services (redamon / orchestrator-net)"]
        Webapp[Next.js Webapp :3000<br/>Plugin Manager · UI host<br/>Gateway routes]
        Agent["AI Agent :8090<br/>skill-part seam<br/>/plugins/* master-key API"]
        Postgres[(PostgreSQL<br/>plugin_installs · plugin_data<br/>plugin_overrides · plugin_platform_state<br/>plugin_access_rules)]
        ReconOrch[Recon Orchestrator<br/>reconcile tick]
    end

    Proxy[plugin-gateway proxy<br/>plugins-edge + plugins-net<br/>:7071 workers to webapp<br/>:7072 webapp to runner]

    subgraph PluginsNet["plugins-net (internal, no internet)"]
        Runner[plugin-runner<br/>supervisor :7080]
        Workers[Plugin workers<br/>one process per plugin version<br/>own UID, clean environment]
    end

    Volume[(plugins volume)]
    Catalog[redamon-plugins<br/>signed catalog + release archives]

    Catalog -->|download, Ed25519 + SHA-256 checks| Webapp
    Webapp -->|writes| Volume
    Volume -->|read-only| Runner
    Webapp -->|runner key| Proxy
    Proxy -->|"/runner/v1/*"| Runner
    Runner -->|spawns| Workers
    Workers -->|call token| Proxy
    Proxy -->|"/api/plugin-gateway/v1/*<br/>/api/plugin-runner/v1/*"| Webapp
    Webapp --> Postgres
    Webapp -->|plugin model calls| Agent
    ReconOrch -->|"POST /api/internal/plugins/reconcile"| Webapp
    Agent -.->|settings fetch returns<br/>approved overrides as data| Webapp
```

**Containers, networks and the volume.**

| Piece | What it is |
|---|---|
| `plugin-runner` | A supervisor (FastAPI on `:7080`) that starts one worker process per (plugin, version), each under its own UID with memory and process limits and a clean environment. Only on `plugins-net`; it reads the `plugins` volume read-only and holds no database credentials, LLM keys or token secret. |
| `plugin-gateway` | A small standard-library proxy built from the same image. It is the only door between `plugins-net` and the rest of the stack: `:7071` passes only the webapp's `/api/plugin-gateway/v1/*` (plugin code) and `/api/plugin-runner/v1/*` (the supervisor's run list), and `:7072` passes only the webapp's calls to the supervisor's `/runner/v1/*`. It joins `plugins-edge` and `plugins-net`, never `redamon`. |
| `plugins-net`, `plugins-edge` | Two `internal` bridge networks (no route out) with `gateway_mode_ipv4: isolated`, which removes the bridge's own address on the host. The overlay adds the webapp to `plugins-edge`. |
| `plugins` volume | The installed plugin versions. Only the webapp's Plugin Manager writes it (mounted at `/data/plugins` through the overlay); only `./redamon.sh purge` removes it. |
| Postgres tables | `plugin_installs`, `plugin_data`, `plugin_overrides`, `plugin_platform_state`, `plugin_access_rules` (the per-plugin allowlist). |

Nothing in the platform publishes a host port.

**Two paths, designed differently on purpose.**

- **Action path** (user-triggered, may be slow): a click in the UI reaches the webapp, which
  checks the user's access, mints a short-lived call token and asks the runner (through the
  proxy) to run the action. The worker calls back through the proxy to the Gateway routes in the
  webapp, which check the token and the permissions an admin granted before reading a session,
  storing plugin data, proposing a skill-text change, or asking the agent to make a model call
  with the user's chosen model. The provider key never leaves the agent.
- **Behaviour path** (core-triggered, never blocks): the agent never calls plugin code. A
  skill-text change a person has approved is a row in Postgres. The webapp adds the approved
  versions to the project settings it returns to the agent's master-key settings fetch, and the
  agent's seam renders a part's approved text only while the factory text it was approved against
  is unchanged (the SHA-256 recorded at approval) and the text passes validation; otherwise it
  renders the factory text. If the runner is down, approved changes keep
  applying and actions answer `503`.

### Core plugins

A Core plugin is not isolated. It is built into RedAmon's own images and adds to them through a
closed set of hooks (`core_hooks/`, `webapp/src/lib/coreHooks/`), so only a catalog signed with
RedAmon's Core key can install one, and only Root can choose it. An installation without a Core
plugin builds the same images and answers the same routes as one that never had any.

```mermaid
flowchart LR
    Dist[Release repository<br/>signed catalog + archives]
    Webapp[Next.js Webapp<br/>checks and stages]
    Staging[(core-staging)]
    Status[(core-status)]
    Updater[core-updater<br/>no network · Docker socket<br/>checks again with its own keys]
    Record["core-plugins/<br/>files + build record"]
    Images["agent · recon · webapp images<br/>recon orchestrator mount"]

    Dist -->|access key, or public| Webapp
    Webapp -->|package, then one request| Staging
    Staging -->|read-only| Updater
    Updater -->|builds, then swaps| Record
    Record --> Images
    Updater -->|progress, reports| Status
    Status -->|read-only| Webapp
```

| Piece | What it is |
|---|---|
| `core-updater` | Builds a Core plugin into the images and swaps them. It holds the Docker socket, so it has no network, no capability, a read-only view of the checkout except `core-plugins/`, and takes one fixed request. `redamon.sh` starts it from `docker-compose.core-updater.yml`; `REDAMON_CORE_UPDATER=off` leaves it out and `./redamon.sh core-plugin apply` does its work. |
| `core-staging`, `core-status`, `core-updater-state` | Three volumes: the package the webapp hands over, the updater's answers, the updater's own journal. Neither side can write the other's. |
| `core-plugins/` | The installed files, the build record (`installed.json`) and the editions of RedAmon's generated files. Git ignores its content. |
| `secrets/vault/` | The key that encrypts stored access keys. Only the webapp mounts it. |
| Postgres tables | `core_plugin_installs`, `core_plugin_user_notices`, `plugin_access_keys`. |

The design is in [README.CORE_PLUGINS.md](README.CORE_PLUGINS.md), the threat model in
[STRIDE.CORE_PLUGINS.md](STRIDE.CORE_PLUGINS.md).
