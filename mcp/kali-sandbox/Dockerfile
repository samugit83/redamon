# Supply-chain L3 (plan Phase 1): build the osv-scanner binary in a Go stage.
# Kali's bundled Go (1.25.x) is older than osv-scanner v2.4.0 requires (>=1.26.4),
# so we build it here on golang:1-bookworm (glibc, ABI-compatible with Kali) and
# COPY the static binary into the sandbox below.
FROM golang:1-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS osv-builder
RUN GOBIN=/out go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.4.0

# Kali rolling has no dated snapshot of its apt archive to pin to, so the base is
# fixed by digest and every non-apt install below by version and checksum. What
# apt installs is recorded against kali-packages.lock near the end of this file
# (`./redamon.sh verify` reports any drift).
FROM kalilinux/kali-rolling@sha256:007d88a0c53beea522372fcb259cf07e2134e1fbeb10ac5dcfdaf2b56a3ee8cd

LABEL maintainer="RedAmon Project"
LABEL description="Kali Linux sandbox with MCP servers for agentic penetration testing"

# Avoid prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive

# Bootstrap CA certificates using the direct CDN mirror over HTTP first,
# then upgrade to HTTPS once ca-certificates is installed.
# This avoids the unreliable http.kali.org redirector that causes 403/timeout errors.
RUN echo "deb http://kali.download/kali kali-rolling main contrib non-free non-free-firmware" > /etc/apt/sources.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && update-ca-certificates \
    && echo "deb https://kali.download/kali kali-rolling main contrib non-free non-free-firmware" > /etc/apt/sources.list \
    && apt-get update

# Allow HTTPS→HTTP redirects (Kali CDN sometimes redirects to http mirrors)
RUN echo 'Acquire::https::Redirect::Allowed "true";' > /etc/apt/apt.conf.d/99allow-redirect

# Update and install penetration testing tools.
# `apt-get update` is repeated here (same layer as install) because Kali rolling
# rotates package versions frequently; a stale list cached from an earlier layer
# leads to 404s on .deb fetches even minutes later.
RUN apt-get update && apt-get install -y --fix-missing \
    # Core tools
    curl \
    wget \
    git \
    # Python
    python3 \
    python3-pip \
    python3-venv \
    # Nmap (used by naabu via -nmap-cli for service detection)
    nmap \
    # Metasploit framework
    metasploit-framework \
    # Network utilities. iproute2 supplies `ip` (net-tools only ships the
    # deprecated ifconfig/route); the agent reaches for `ip addr` to read its
    # own interfaces during exploitation, so its absence surfaced as a hard
    # "ip: command not found" (issue #180).
    net-tools \
    iproute2 \
    iputils-ping \
    dnsutils \
    netcat-traditional \
    socat \
    rlwrap \
    # Exploitation & post-exploitation
    exploitdb \
    john \
    john-data \
    hashcat \
    hydra \
    sshpass \
    smbclient \
    sqlmap \
    jq \
    # DoS / stress-testing
    hping3 \
    slowhttptest \
    # Web server & technology scanning
    nikto \
    whatweb \
    # SMB/Windows/AD enumeration
    enum4linux-ng \
    samba-common-bin \
    # Multi-protocol network exploitation (CrackMapExec successor)
    netexec \
    # SSL/TLS configuration auditing
    testssl.sh \
    # Command injection exploitation
    commix \
    # Java runtime for the ysoserial JAR (installed below from upstream releases;
    # the Kali `ysoserial` apt package is no longer reliably published)
    default-jre-headless \
    # DNS enumeration (zone transfers, SRV, DNSSEC walk)
    dnsrecon \
    # Custom wordlist generation from target websites
    cewl \
    # Compilers (for execute_code C/C++ support)
    gcc \
    g++ \
    make \
    # Toolchain for source-built Python wheels. Kali's apt ships an ever-newer
    # python3 (its archive has no snapshot to pin), so a locked dependency can
    # lose its pre-built wheel on a Python bump and fall back to compiling from
    # its hashed sdist. Keeping the full build toolchain here makes that fallback
    # succeed regardless of Python version, instead of failing on a missing tool:
    #   - cmake / ninja-build: unicorn (via pwntools)
    #   - libgit2-dev / pkg-config: pygit2 (via guarddog)
    #   - python3-dev: C-extension headers (Python.h)
    cmake \
    ninja-build \
    build-essential \
    libgit2-dev \
    pkg-config \
    python3-dev \
    # Scripting (for execute_code perl support)
    perl \
    # Build dependencies for naabu (requires libpcap)
    libpcap-dev \
    # Masscan port scanner (for AI agent network reconnaissance)
    masscan \
    # WPScan WordPress vulnerability scanner
    # NOTE: WPScan is licensed under the WPScan Public Source License (NOT MIT).
    # Free for pentesting assessments and personal use. Commercial use may require
    # a separate license from https://wpscan.com. See: github.com/wpscanteam/wpscan/blob/master/LICENSE
    wpscan \
    # Clean up
    && rm -rf /var/lib/apt/lists/*

# Retry helper for transient network failures (git clone, curl, go install, etc.)
RUN printf '#!/bin/sh\nmax=5; n=0; until "$@"; do n=$((n+1)); [ $n -ge $max ] && exit 1; echo "Retry $n/$max ..."; sleep $((n*5)); done\n' \
    > /usr/local/bin/retry && chmod +x /usr/local/bin/retry

# ysoserial: Java deserialization gadget chains (used by the RCE built-in skill)
# Source: https://github.com/frohoff/ysoserial (MIT). Downloaded directly from
# the upstream release because the Kali apt package is no longer reliably published.
RUN mkdir -p /usr/share/ysoserial \
    && retry curl -fsSL -o /usr/share/ysoserial/ysoserial.jar \
       https://github.com/frohoff/ysoserial/releases/download/v0.0.6/ysoserial-all.jar \
    && echo "2c9bddd6a1a4ec66c1078ea97dacb61eb66d1c41aec7b6d21e3c72214ce170f1  /usr/share/ysoserial/ysoserial.jar" | sha256sum -c - \
    && printf '#!/bin/sh\nexec java -jar /usr/share/ysoserial/ysoserial.jar "$@"\n' \
       > /usr/local/bin/ysoserial \
    && chmod +x /usr/local/bin/ysoserial

# Install Go (required for naabu and nuclei), checked against go.dev's sha256s.
# Handle ARM64 (Apple Silicon) vs AMD64 automatically. A module whose go.mod asks
# for a newer toolchain makes `go install` fetch that exact release (GOTOOLCHAIN
# auto, verified by the Go checksum database), so each tool builds with the Go
# its version names.
RUN ARCH=$(dpkg --print-architecture) && \
    case "$ARCH" in \
      amd64) GO_SHA=12e6d6a191091ae27dc31f6efc630e3a3b8ba409baf3573d955b196fdf086005 ;; \
      arm64) GO_SHA=ba611a53534135a81067240eff9508cd7e256c560edd5d8c2fef54f083c07129 ;; \
      *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac && \
    retry wget -q https://go.dev/dl/go1.25.7.linux-${ARCH}.tar.gz && \
    echo "${GO_SHA}  go1.25.7.linux-${ARCH}.tar.gz" | sha256sum -c - && \
    tar -C /usr/local -xzf go1.25.7.linux-${ARCH}.tar.gz && \
    rm go1.25.7.linux-${ARCH}.tar.gz

ENV PATH="${PATH}:/usr/local/go/bin:/root/go/bin"
ENV GOPATH="/root/go"

# Every `go install` below names an exact module version (a tag, or the
# pseudo-version of a commit for the tools that publish none).
# Install ProjectDiscovery tools (naabu, nuclei, interactsh, subfinder, katana)
# Source: https://github.com/projectdiscovery/naabu (AGPL-3.0)
# Source: https://github.com/projectdiscovery/nuclei (AGPL-3.0)
# Source: https://github.com/projectdiscovery/interactsh (MIT)
# Source: https://github.com/projectdiscovery/subfinder (MIT)
# Source: https://github.com/projectdiscovery/katana (MIT)
RUN retry go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.8.0 \
    && retry go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 \
    && retry go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@v1.4.1 \
    && retry go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 \
    && retry go install -v github.com/projectdiscovery/katana/cmd/katana@v1.9.0

# Install API security testing tools (Go-based)
# Source: https://github.com/ffuf/ffuf (MIT) - Fast web fuzzer
# Source: https://github.com/projectdiscovery/httpx (MIT) - HTTP toolkit
# Source: https://github.com/hahwul/dalfox (MIT) - XSS vulnerability scanner
# Source: https://github.com/projectdiscovery/dnsx (MIT) - Fast DNS toolkit
# Source: https://github.com/Emoe/kxss (Apache-2.0) - Per-character XSS reflection probe
RUN retry go install -v github.com/ffuf/ffuf/v2@v2.3.0 \
    && retry go install -v github.com/projectdiscovery/httpx/cmd/httpx@v1.13.0 \
    && retry go install -v github.com/hahwul/dalfox/v2@v2.13.1 \
    && retry go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1 \
    && retry go install -v github.com/Emoe/kxss@v0.0.0-20260531193025-acb2dc76e840

# Install jsluice -- JavaScript static analyzer for hidden endpoints and secrets
# Source: https://github.com/BishopFox/jsluice (MIT)
# Requires CGO for tree-sitter bindings; gcc already installed above
RUN CGO_ENABLED=1 retry go install -v github.com/BishopFox/jsluice/cmd/jsluice@v0.0.0-20240110145140-0ddfab153e06

# Install betterleaks -- git repository secret scanner (API keys, passwords, tokens).
# Gitleaks successor from the same author (Zach Rice); drop-in CLI, reads .gitleaks.toml,
# gitleaks-compatible JSON, and parallelises the git-log walk via --git-workers.
# Source: https://github.com/betterleaks/betterleaks (MIT)
RUN retry go install -v github.com/betterleaks/betterleaks@v1.10.1

# Install OWASP Amass (subdomain enumeration & network mapping)
# Source: https://github.com/owasp-amass/amass (Apache-2.0)
RUN retry go install -v github.com/owasp-amass/amass/v4/...@v4.2.0

# Install GAU (GetAllUrls) -- passive URL discovery from web archives
# Source: https://github.com/lc/gau (MIT)
RUN retry go install -v github.com/lc/gau/v2/cmd/gau@v2.2.4

# Install vulnx -- ProjectDiscovery CVE intelligence CLI (successor to cvemap).
# Aggregates NVD, CISA KEV, EPSS, HackerOne, GitHub PoCs, and Nuclei template
# availability into a single queryable dataset. Source:
# https://github.com/projectdiscovery/vulnx (MIT). Used by the cve_intel tool.
# Optional PDCP key (configured per-user from /settings, never via env vars or
# build args) is injected at call time via the cve_intel MCP wrapper.
RUN retry go install -v github.com/projectdiscovery/vulnx/v2/cmd/vulnx@v2.1.0

# Install subzy: subdomain takeover fingerprint scanner.
# Maintained fingerprint corpus (90+ providers) sharper than httpx -td banks for
# unclaimed-resource detection. Source: https://github.com/PentestPad/subzy (GPL-2.0;
# invoked as separate-process CLI, mere aggregation).
# Used by the Subdomain Takeover community skill.
RUN retry go install -v github.com/PentestPad/subzy@v1.2.1

# nuclei templates at a fixed release, fetched by the commit its tag names (a
# tag can move, a commit cannot; GitHub does not promise byte-identical
# archives, so there is no sha256, as with the KB feeds in curation/pins.py).
# This is the image's copy: a sandbox with NUCLEI_AUTO_UPDATE on refreshes them
# at run time. The wordlist catalog names files under helpers/wordlists.
ARG NUCLEI_TEMPLATES_VERSION=v10.5.4
ARG NUCLEI_TEMPLATES_COMMIT=e7a2f7f0267cc447568b0463bf398a85685e6793
RUN retry curl -fsSL -o /tmp/nuclei-templates.tgz \
       "https://github.com/projectdiscovery/nuclei-templates/archive/${NUCLEI_TEMPLATES_COMMIT}.tar.gz" \
    && mkdir -p /root/nuclei-templates /root/.config/nuclei \
    && tar -xzf /tmp/nuclei-templates.tgz -C /root/nuclei-templates --strip-components=1 \
    && rm /tmp/nuclei-templates.tgz \
    && printf '{"nuclei-templates-directory":"/root/nuclei-templates","custom-s3-templates-directory":"/root/nuclei-templates/s3","custom-github-templates-directory":"/root/nuclei-templates/github","custom-gitlab-templates-directory":"/root/nuclei-templates/gitlab","custom-azure-templates-directory":"/root/nuclei-templates/azure","nuclei-templates-version":"%s"}' \
       "$NUCLEI_TEMPLATES_VERSION" > /root/.config/nuclei/.templates-config.json \
    && test -s /root/nuclei-templates/helpers/wordlists/adminer-paths.txt

# Create virtual environment for Python dependencies
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Every package /opt/venv holds, in one layer: venv.lock is the tested set, each
# version pinned and hashed. It covers the MCP servers (../requirements.txt) and
# every Python tool and library below (venv-requirements.txt says which needs
# what): the redagraph CLI's neo4j, guarddog==3.0.1, the cloned tools'
# dependencies, playwright, semgrep, the SOAP/SAML/WebSocket and cloud SDK
# skill libraries, the AD tools (hashID, bloodhound, certipy-ad, ldapdomaindump,
# bloodyAD), and clairvoyance==2.5.5 (no-install-ok: our tools). --no-deps is
# deliberate: the cloned tools pin releases that conflict (graphql-cop and
# SSTImap hold requests and urllib3 back), so the tested set is not one a
# resolver would choose, and this install resolves nothing.
# ./versions/lock.py kali-venv re-resolves it from venv-requirements.txt and
# venv-overrides.txt.
COPY kali-sandbox/venv.lock /tmp/venv.lock
RUN pip install --no-cache-dir --no-deps --require-hashes -r /tmp/venv.lock \
    && rm /tmp/venv.lock

# Global pip constraints bind every later `pip install` in this venv, at build
# and at run time (issue #181): an install of some other package can otherwise
# silently move mcp or fastmcp under the MCP servers, and the build still exits
# 0. With PIP_CONSTRAINT set, such a skew becomes a hard failure instead of a
# runtime crash-loop.
COPY kali-sandbox/pip-constraints.txt /etc/pip-constraints.txt
ENV PIP_CONSTRAINT=/etc/pip-constraints.txt

# Supply-chain L3 tools (plan Phase 1):
#  - osv-scanner: offline verdict engine (binary from the builder stage above).
#    Reads the redamon-osv-db volume (mounted read-only in docker-compose); the
#    execute_osv_scanner MCP tool sets OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY.
#  - guarddog: behavioural analysis. execute_guarddog dispatches the actual
#    tarball unpack to the hardened analyzer image, but guarddog==3.0.1 is in
#    venv.lock too, for local metadata checks / fallback. no-install-ok: our tool.
COPY --from=osv-builder /out/osv-scanner /usr/local/bin/osv-scanner

# Install API security testing tools (Python-based)
# jwt_tool - JWT exploitation toolkit (alg:none, key confusion, cracking)
# Source: https://github.com/ticarpi/jwt_tool (GPL-3.0)
RUN retry git clone https://github.com/ticarpi/jwt_tool.git /opt/jwt_tool \
    && git -C /opt/jwt_tool -c advice.detachedHead=false checkout 3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b \
    && chmod +x /opt/jwt_tool/jwt_tool.py \
    && ln -s /opt/jwt_tool/jwt_tool.py /usr/local/bin/jwt_tool

# graphql-cop - GraphQL security auditor
# Source: https://github.com/dolevf/graphql-cop (BSD-3-Clause)
RUN retry git clone https://github.com/dolevf/graphql-cop.git /opt/graphql-cop \
    && git -C /opt/graphql-cop -c advice.detachedHead=false checkout 2b7e086efae672f28b419c7fcdfe6b48d846c9dc \
    && chmod +x /opt/graphql-cop/graphql-cop.py \
    && ln -s /opt/graphql-cop/graphql-cop.py /usr/local/bin/graphql-cop

# GraphQLmap - GraphQL exploitation engine
# Source: https://github.com/swisskyrepo/GraphQLmap (MIT)
# Note: Install via setup.py to get the 'graphqlmap' command, with --no-deps: its
# one dependency, requests, is in venv.lock, and its requirements.txt names a
# readline that fails on Python 3.13+ (Linux Python has readline built-in)
RUN retry git clone https://github.com/swisskyrepo/GraphQLmap.git /opt/graphqlmap \
    && git -C /opt/graphqlmap -c advice.detachedHead=false checkout 59305d7570c8fbbb04a324e869ec9a196c150936 \
    && cd /opt/graphqlmap \
    && pip install --no-cache-dir --no-deps -e .

# Playwright browser automation (for web application recon & interaction). The
# package is in venv.lock; its version fixes the Chromium build it downloads.
RUN playwright install chromium \
    && playwright install-deps chromium \
    && rm -rf /var/lib/apt/lists/*

# ParamSpider — passive URL parameter discovery from Wayback Machine, at the
# commit recon/requirements.txt pins too; its dependencies are in venv.lock.
# Source: https://github.com/devanshbatham/ParamSpider (MIT)
RUN retry pip install --no-cache-dir --no-deps \
    "paramspider @ git+https://github.com/devanshbatham/ParamSpider.git@c44bdaae54789b237028e309b603d1aa5ad52e5e"

# semgrep — source-aware static analysis (rule packs from semgrep registry), in
# venv.lock. Used by the source-aware-sast Chat Skill when the operator provides
# a repo (git clone target) for a black-box-bridged code review. No apt package
# because the upstream Kali build lags semgrep releases.
# Source: https://github.com/semgrep/semgrep (LGPL-2.1)

# Node.js + npm (for the prototype-pollution Chat Skill: gadget testing via execute_code Node workers).
# Apt list was wiped by the earlier core-tools layer, so update first.
RUN apt-get update \
    && apt-get install -y --no-install-recommends nodejs npm \
    && rm -rf /var/lib/apt/lists/*

# Python libs powering the SOAP, SAML, and WebSocket Chat Skills via execute_code
# (in venv.lock):
# - websockets: ws/wss client for CSWSH and per-message-auth probes.
# - zeep: SOAP client for WS-Security / XSW probing.
# - python3-saml: SAML XSW / Comment Injection / Golden SAML construction.
#
# Cloud SDKs powering the AWS / Azure / GCP Chat Skills via execute_code (in
# venv.lock). Heavy CLIs (awscli, az, gcloud) are skipped in favor of the Python
# SDKs which are both lighter and more script-friendly inside the agent's
# execute_code path.
# - boto3 + botocore: AWS API access, IAM enumeration, IMDS interaction.
# - msal + azure-identity + azure-mgmt-resource: Entra ID / Azure resource probes.
# - google-auth + google-api-python-client + google-cloud-storage: GCP service
#   accounts, IAM, Storage probes.

# Post-exploitation enumerators (Linux side, served via /opt/tools/linux/).
# Used by the Linux Privilege Escalation Chat Skill and the Docker Escape skill
# (deepce). Pre-staged in the image so the agent can serve them to a foothold
# host or run them inside the sandbox during local-priv-esc reconnaissance.
# - linpeas.sh: PEASS-ng Linux privesc auditor (carlospolop)
# - LinEnum.sh:  rebootuser/LinEnum Linux enumeration helper
# - pspy64:      DominicBreuker/pspy real-time process snooper (no root needed)
# - deepce.sh:   stealthcopter/deepce Docker container escape primitive scanner
# Release assets by tag, the scripts with no releases by commit; every file is
# checked against the sha256 recorded here.
RUN mkdir -p /opt/tools/linux \
    && retry curl -fsSL -o /opt/tools/linux/linpeas.sh \
       https://github.com/peass-ng/PEASS-ng/releases/download/20260708-abaa95f3/linpeas.sh \
    && retry curl -fsSL -o /opt/tools/linux/LinEnum.sh \
       https://raw.githubusercontent.com/rebootuser/LinEnum/65475312171107e9373dd8b06c9757610f0653d8/LinEnum.sh \
    && retry curl -fsSL -o /opt/tools/linux/pspy64 \
       https://github.com/DominicBreuker/pspy/releases/download/v1.2.1/pspy64 \
    && retry curl -fsSL -o /opt/tools/linux/deepce.sh \
       https://raw.githubusercontent.com/stealthcopter/deepce/663a0403b4b7a55bef402074c96a856478bb31d9/deepce.sh \
    && printf '%s  %s\n' \
         88be27761ec94c75f4d14208ab431a4bdc18e55f3521f2f33b092ec25e4afe65 /opt/tools/linux/linpeas.sh \
         bdefadb0a866f3e289711afccb46fa2fa1081ccfa3e89c22fdddbd57e48dda5b /opt/tools/linux/LinEnum.sh \
         c93f29a5cc1347bdb90e14a12424e6469c8cfea9a20b800bc249755f0043a3bb /opt/tools/linux/pspy64 \
         2c8301c3e8d12c01f6ad39e9513f5a7011ccaaee7eee1f40951a38b756d3bf98 /opt/tools/linux/deepce.sh \
       | sha256sum -c - \
    && chmod +x /opt/tools/linux/*

# Post-exploitation enumerators (Windows side, served via /opt/tools/windows/).
# Used by the Windows Privilege Escalation Chat Skill. The agent stages these
# from the sandbox to a compromised Windows host (HTTP, SMB, or upload primitive).
# - winPEASx64.exe: PEASS-ng Windows privesc auditor (carlospolop)
# - PowerUp.ps1:    PowerSploit / Empire PowerUp (now under PowerShellMafia mirror)
# - PrivescCheck.ps1: itm4n/PrivescCheck audit script
RUN mkdir -p /opt/tools/windows \
    && retry curl -fsSL -o /opt/tools/windows/winPEASx64.exe \
       https://github.com/peass-ng/PEASS-ng/releases/download/20260708-abaa95f3/winPEASx64.exe \
    && retry curl -fsSL -o /opt/tools/windows/PowerUp.ps1 \
       https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/428d9061a4275b0f996eeae19239472766602e60/Privesc/PowerUp.ps1 \
    && retry curl -fsSL -o /opt/tools/windows/PrivescCheck.ps1 \
       https://github.com/itm4n/PrivescCheck/releases/download/2026.07.02-1/PrivescCheck.ps1 \
    && printf '%s  %s\n' \
         f82742849349ffd45545fc358466300973f9e38b413882e77f14ecbc6f5fdcae /opt/tools/windows/winPEASx64.exe \
         9d59d4c128570eb80c0e8d13e2185030f93d965278b203c91dd196b2e1d3cd22 /opt/tools/windows/PowerUp.ps1 \
         fbc5523ef94e61455bac494b3662063e2769d3a7c0f663c33c85e0f01c94f6f2 /opt/tools/windows/PrivescCheck.ps1 \
       | sha256sum -c -

# AD/post-exploitation Python tools (in venv.lock)
# hashID: hash type identification (MD5, NTLM, bcrypt, etc) — unmaintained since 2015 but functional
# bloodhound: Active Directory relationship collector (attack path analysis)
# certipy-ad: AD Certificate Services exploitation (ESC1-ESC13) — pins impacket~=0.13.0
# ldapdomaindump: LDAP enumeration (users, groups, password policies)
# bloodyAD: live AD abuse primitives (password reset, group add, SPN set) driven by BloodHound edges
# networkx + orjson: power the /opt/adkc/bhgraph helper (BloodHound JSON → in-memory graph, no Neo4j)

# gMSADumper: read gMSA passwords when BloodHound flags ReadGMSAPassword edge.
# Not on PyPI — install from git. Source: https://github.com/micahvandeusen/gMSADumper
# (GPL-3.0; invoked as separate-process CLI, mere aggregation)
RUN retry git clone https://github.com/micahvandeusen/gMSADumper.git /opt/gMSADumper \
    && git -C /opt/gMSADumper -c advice.detachedHead=false checkout e03187ca5c2b38b8742a20b919ebe38633c0b084 \
    && chmod +x /opt/gMSADumper/gMSADumper.py \
    && ln -sf /opt/gMSADumper/gMSADumper.py /usr/local/bin/gMSADumper.py \
    && ln -sf /opt/gMSADumper/gMSADumper.py /usr/local/bin/gMSADumper

# kerbrute — fast Kerberos pre-auth based user enumeration + password spray
# Source: https://github.com/ropnop/kerbrute (Apache-2.0)
RUN retry go install -v github.com/ropnop/kerbrute@v1.0.3

# AD kill-chain helper: BloodHound JSON → NetworkX path-finder (Option A, no Neo4j)
COPY kali-sandbox/adkc/bhgraph.py /opt/adkc/bhgraph.py
RUN chmod +x /opt/adkc/bhgraph.py \
    && ln -s /opt/adkc/bhgraph.py /usr/local/bin/bhgraph

# gpp-decrypt: one-shot decrypt of GPP cpassword blobs (public AES key, MS14-025 legacy)
COPY kali-sandbox/adkc/gpp-decrypt.py /opt/adkc/gpp-decrypt.py
RUN chmod +x /opt/adkc/gpp-decrypt.py \
    && ln -s /opt/adkc/gpp-decrypt.py /usr/local/bin/gpp-decrypt

# Create impacket-* shell aliases. pip-installed impacket only ships
# `<Tool>.py` names in /opt/venv/bin; the `impacket-<Tool>` aliases are
# what the tool_registry and skills assume. Symlink every .py to both names.
RUN set -e; for f in /opt/venv/bin/*.py; do \
      base=$(basename "$f" .py); \
      case "$base" in \
        GetADUsers|GetNPUsers|GetUserSPNs|psexec|wmiexec|smbexec|secretsdump|\
        ticketer|getST|getTGT|dacledit|owneredit|rbcd|addcomputer|changepasswd|\
        ntlmrelayx|samrdump|services|reg|atexec|mqtt_check|mssqlclient|\
        rpcdump|rpcmap|lookupsid|goldenPac|kintercept|karmaSMB|keylistattack|\
        machine_role|mimikatz|nmapAnswerMachine|ntfs-read|ping|ping6|raiseChild|\
        sambaPipe|sniff|sniffer|split|ticketConverter|tstool) \
          ln -sf "$f" "/usr/local/bin/impacket-$base" ;; \
      esac; \
    done

# Wordlists needed by the AD kill-chain skill (and other crackers).
# - rockyou: /usr/share/wordlists/rockyou.txt (Kali's wordlists package)
# - xato-net usernames: raw SecLists download (82 MB), pinned. The one wordlist the build still
#   downloads, a documented exception to the offline wordlist build: prompts name its
#   path and the import tooling's partial clones never fetched a blob that big.
# The other /usr/share/seclists paths prompts name are links to the committed copies under
# /opt/wordlists, made by build_index.py below.
RUN apt-get update \
    && apt-get install -y --no-install-recommends wordlists \
    && rm -rf /var/lib/apt/lists/* \
    && if [ -f /usr/share/wordlists/rockyou.txt.gz ]; then \
         gunzip -k /usr/share/wordlists/rockyou.txt.gz; \
       fi \
    && mkdir -p /usr/share/seclists/Passwords/Leaked-Databases \
                /usr/share/seclists/Usernames \
    && if [ -f /usr/share/wordlists/rockyou.txt ]; then \
         ln -sf /usr/share/wordlists/rockyou.txt \
                /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt; \
       fi \
    && retry curl -fsSL https://raw.githubusercontent.com/danielmiessler/SecLists/47c02ddb16744a80c79fe19880096868c4c90cee/Usernames/xato-net-10-million-usernames.txt \
        -o /usr/share/seclists/Usernames/xato-net-10-million-usernames.txt \
    && echo "19b5af05756996c82c1e77f17406e85a6dccb08be55d5ea31d09c050dcbb1da5  /usr/share/seclists/Usernames/xato-net-10-million-usernames.txt" | sha256sum -c -

# SSTImap — Server-Side Template Injection detection & exploitation
# Source: https://github.com/vladko312/SSTImap (GPL-3.0; invoked as separate-process CLI, mere aggregation)
RUN retry git clone https://github.com/vladko312/SSTImap.git /opt/sstimap \
    && git -C /opt/sstimap -c advice.detachedHead=false checkout d4f09055b15967b0e2265f20eb348a7ec2f25a2c \
    && chmod +x /opt/sstimap/sstimap.py \
    && ln -s /opt/sstimap/sstimap.py /usr/local/bin/sstimap

# tplmap: SSTI scanner that complements SSTImap by covering Smarty and Velocity
# engines that the SSTImap plugin set does not currently fingerprint.
# Source: https://github.com/epinna/tplmap (GPL-3.0). Lightly maintained but the
# core engine runs on Python 3. Its own pinned requirements (PyYAML 5.1.2,
# requests 2.22) do not build on this Python, so it runs in an isolated venv on
# the base deps in tplmap.lock (tplmap-requirements.txt), clear of /opt/venv;
# the SSTI community skill documents an SSTImap-only fallback.
COPY kali-sandbox/tplmap.lock /tmp/tplmap.lock
RUN retry git clone https://github.com/epinna/tplmap.git /opt/tplmap \
    && git -C /opt/tplmap -c advice.detachedHead=false checkout 616b0e527f62dd0930e6346ede6bef79e9bcf717 \
    && python3 -m venv /opt/tplmap/venv \
    && PIP_CONSTRAINT= /opt/tplmap/venv/bin/pip install --no-cache-dir --no-deps --require-hashes -r /tmp/tplmap.lock \
    && rm /tmp/tplmap.lock \
    && chmod +x /opt/tplmap/tplmap.py \
    && printf '#!/bin/sh\nexec /opt/tplmap/venv/bin/python /opt/tplmap/tplmap.py "$@"\n' \
       > /usr/local/bin/tplmap \
    && chmod +x /usr/local/bin/tplmap

# phpggc: PHP gadget-chain generator for unserialize/PHAR exploitation
# Source: https://github.com/ambionics/phpggc (Apache-2.0). Used by the
# Insecure Deserialization community skill (PHP track). Requires php-cli.
# session.upload_progress is off as PHP2Shell defence in depth (CVE-2026-109619
# is reached through it, and only if something runs `php -S` here); phpggc
# never uses it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends php-cli \
    && rm -rf /var/lib/apt/lists/* \
    && echo 'session.upload_progress.enabled = 0' \
       > "$(php -r 'echo PHP_CONFIG_FILE_SCAN_DIR;')/99-php2shell.ini" \
    && retry git clone https://github.com/ambionics/phpggc.git /opt/phpggc \
    && git -C /opt/phpggc -c advice.detachedHead=false checkout f8aebde3a1abb88b02042fd12a71b4c61d6cfe2c \
    && chmod +x /opt/phpggc/phpggc \
    && ln -s /opt/phpggc/phpggc /usr/local/bin/phpggc

# ruby: interpreter for the Ruby Marshal / Rails (secret_key_base cookie)
# deserialization track of the Insecure Deserialization and RCE built-in skills.
# The universal Ruby deserialization gadget is pure-Ruby, so the interpreter
# alone forges Marshal payloads -- no extra gem needed.
# License: Ruby License / BSD-2-Clause (permissive). https://www.ruby-lang.org
RUN apt-get update \
    && apt-get install -y --no-install-recommends ruby \
    && rm -rf /var/lib/apt/lists/*

# viewgen: ASP.NET ViewState generator/decoder for the .NET track of the
# Insecure Deserialization skill. Forges a signed/encrypted __VIEWSTATE when the
# machineKey is leaked / default / known (ObjectStateFormatter deserialization).
# Not on PyPI; cloned from upstream. Source: https://github.com/0xacb/viewgen (MIT).
# Deps (colored, viewstate, pycryptodome) are in venv.lock; the `viewgen`
# script's python3 shebang resolves to that venv (first on PATH).
RUN retry git clone https://github.com/0xacb/viewgen.git /opt/viewgen \
    && git -C /opt/viewgen -c advice.detachedHead=false checkout 06e26dea866fda5e62e9abedff326977c099b6bc \
    && chmod +x /opt/viewgen/viewgen \
    && ln -s /opt/viewgen/viewgen /usr/local/bin/viewgen

# -------------------------------------------------------------------------
# Accelerators for the @Shafranpackeer community Agent Skills (api_testing,
# request_smuggling). Each skill documents a manual execute_code / execute_curl
# fallback, so these are accelerators, not hard dependencies. All three are
# pinned: tests/test_t17_build_pins.py and agentic/tests/test_community_skills.py
# fail the build-pin check if a pin is dropped.
# -------------------------------------------------------------------------

# clairvoyance==2.5.5 (in venv.lock): recovers a GraphQL schema when
# introspection is disabled, by walking field-suggestion error messages
# (api_testing GraphQL track).
# Source: https://github.com/nikitastupin/clairvoyance (MIT).

# smuggler: HTTP request smuggling detection (CL.TE/TE.CL/TE.TE) over raw
# sockets (request_smuggling). Stdlib plus its own bundled lib/.
# Source: https://github.com/defparam/smuggler (MIT).
RUN retry git clone https://github.com/defparam/smuggler.git /opt/smuggler \
    && git -C /opt/smuggler -c advice.detachedHead=false checkout 2be871e6151ce85167a277fab21c74c851d8b20b \
    && chmod +x /opt/smuggler/smuggler.py \
    && ln -s /opt/smuggler/smuggler.py /usr/local/bin/smuggler.py \
    && ln -s /opt/smuggler/smuggler.py /usr/local/bin/smuggler

# h2csmuggler: HTTP/2 cleartext (h2c) upgrade smuggling, used by the
# request_smuggling HTTP/2 downgrade track. Its only dependency, `h2`, already
# comes with httpx[http2] in /opt/venv (see the HTTP/2 smoke test below), and
# its `#!/usr/bin/env python3` shebang resolves to that venv.
# Source: https://github.com/BishopFox/h2csmuggler (MIT).
RUN retry git clone https://github.com/BishopFox/h2csmuggler.git /opt/h2csmuggler \
    && git -C /opt/h2csmuggler -c advice.detachedHead=false checkout 7ea573a9b13bfce6d0f5d4a96a82e637a9dafe2e \
    && chmod +x /opt/h2csmuggler/h2csmuggler.py \
    && ln -s /opt/h2csmuggler/h2csmuggler.py /usr/local/bin/h2csmuggler

# Ensure ProjectDiscovery Go httpx wins over Python httpx CLI wrapper in PATH
RUN ln -sf /root/go/bin/httpx /opt/venv/bin/httpx

# Repairs for tools that start but fail in use: jwt_tool on Python 3.14, ysoserial
# on Java 17+, commix without a terminal. Kept here, not beside each install: an
# edit up there re-runs the later apt layers, and Kali packages cannot be pinned.
# The jwt_tool link goes first, or the write would follow it into jwt_tool.py; its
# wrapper exits 0 because jwt_tool exits 1 on success, and kali_shell then drops stdout.
RUN set -e; \
    sed -i 's/configparser.ConfigParser(allow_no_value=True)/configparser.ConfigParser(allow_no_value=True, delimiters=("=",))/' /opt/jwt_tool/jwt_tool.py; \
    grep -q 'delimiters=("=",)' /opt/jwt_tool/jwt_tool.py; \
    rm -f /usr/local/bin/jwt_tool; \
    printf '#!/bin/sh\n[ -s "$HOME/.jwt_tool/jwtconf.ini" ] || python3 /opt/jwt_tool/jwt_tool.py >/dev/null 2>&1\npython3 /opt/jwt_tool/jwt_tool.py "$@"\nexit 0\n' > /usr/local/bin/jwt_tool; \
    o=''; for p in java.base/java.util java.base/java.net java.base/sun.reflect.annotation \
      java.xml/com.sun.org.apache.xalan.internal.xsltc.trax java.xml/com.sun.org.apache.xalan.internal.xsltc.runtime \
      java.sql.rowset/com.sun.rowset java.rmi/java.rmi.server java.rmi/sun.rmi.server java.rmi/sun.rmi.transport; \
      do o="$o --add-opens=$p=ALL-UNNAMED"; done; \
    printf '#!/bin/sh\nexec java%s -jar /usr/share/ysoserial/ysoserial.jar "$@"\n' "$o" > /usr/local/bin/ysoserial; \
    printf '#!/bin/sh\nexec /usr/bin/commix --ignore-stdin --answers=shell=n "$@"\n' > /usr/local/bin/commix; \
    chmod +x /usr/local/bin/jwt_tool /usr/local/bin/ysoserial /usr/local/bin/commix

# Create directories
RUN mkdir -p /opt/mcp_servers /opt/output

# The wordlist catalog (docs/readmes/README.WORDLISTS.md): the committed lists, catalog.yaml and
# their licences, copied straight to their final place. Before the servers, so this ~75 MB layer
# stays cached through a change to them; build_index.py (near the end) adds only links, derived
# files and the index, so no list is stored twice.
COPY kali-sandbox/wordlists/ /opt/wordlists/

# Copy MCP servers
COPY servers/ /opt/mcp_servers/

# Expose redagraph CLI on PATH (script lives in the volume-mounted servers dir,
# so iteration does not require a rebuild — only the symlink does). wl, the wordlist
# catalog CLI, the same way: the mounted wl.py is executable in git (mode 100755).
RUN chmod +x /opt/mcp_servers/redagraph.py /opt/mcp_servers/wl.py \
    && ln -sf /opt/mcp_servers/redagraph.py /usr/local/bin/redagraph \
    && ln -sf /opt/mcp_servers/wl.py /usr/local/bin/wl

# RedAmon MOTD hint shown after the Kali login banner.
COPY kali-sandbox/redamon-motd.sh /etc/profile.d/zz-redamon-motd.sh
RUN chmod 0644 /etc/profile.d/zz-redamon-motd.sh

# Copy and set entrypoint script
COPY kali-sandbox/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

WORKDIR /opt/mcp_servers

# Build-time smoke test (issue #181): fail the build if the MCP server libraries
# are skewed instead of shipping an image whose servers crash-loop at startup.
# Runs after every pip install, so it sees the mcp/fastmcp that actually survived
# (semgrep's later install included). `from fastmcp import FastMCP` is what
# triggered the original ImportError; importing each server module is stricter.
RUN python3 -c "from fastmcp import FastMCP" \
    && for s in network_recon_server nuclei_server metasploit_server nmap_server playwright_server; do \
         echo "[smoke] importing $s" ; \
         python3 -c "import importlib; importlib.import_module('$s')" || exit 1 ; \
       done \
    && echo "[smoke] all MCP server modules import cleanly"

# HTTP/2 capability smoke test: the http_request_smuggling skill's H2-downgrade step
# needs httpx[http2] (the h2 package). A pip constraint could silently drop the extra
# and still exit 0, so fail the build here if h2 is missing (issue #181 pattern).
RUN . /opt/venv/bin/activate 2>/dev/null || true ; \
    python3 -c "import h2, hpack, hyperframe; import httpx; httpx.Client(http2=True); print('[smoke] h2 / httpx[http2] OK')"

# Install ngrok (for optional single-port TCP tunneling of reverse shells). The
# versioned .deb from ngrok's apt pool, checked against the sha256 its Packages
# index lists (the CDN's "stable" tarball has no version); only the binary is
# taken from it. Optional: a failed download warns instead of failing the build.
RUN ARCH=$(dpkg --print-architecture) && \
    case "$ARCH" in \
      amd64) NGROK_SHA=7b8d56ff9eff875b4b5668e29c1d5c1a3be948991884bfa98d8c4f1c958dd9e0 ;; \
      arm64) NGROK_SHA=a57e535f63f0cf787b8c0d7e3870f6f63be96cca1d4cd3943e94d468da80246d ;; \
      *) NGROK_SHA=unsupported ;; \
    esac && \
    { retry curl -fsSL -o /tmp/ngrok.deb \
        "https://ngrok-agent.s3.amazonaws.com/pool/main/n/ngrok/ngrok_3.39.13-0_${ARCH}.deb" \
      && echo "${NGROK_SHA}  /tmp/ngrok.deb" | sha256sum -c - \
      && dpkg-deb -x /tmp/ngrok.deb /tmp/ngrok \
      && install -m 0755 /tmp/ngrok/usr/local/bin/ngrok /usr/local/bin/ngrok; } \
    || echo "WARNING: ngrok download failed or did not match its checksum, skipping"; \
    rm -rf /tmp/ngrok.deb /tmp/ngrok

# Install chisel (for optional multi-port TCP tunneling — reverse shells + web delivery)
RUN CHISEL_VERSION="1.11.4" && \
    ARCH=$(dpkg --print-architecture) && \
    case "$ARCH" in \
      amd64) CHISEL_SHA=fecd47fcbd78514a1f8041897acbea8be3cdbb91afb98e32c3fc8bdc5ba53e27 ;; \
      arm64) CHISEL_SHA=51f1ef688740ee354ad38257253e876ef9863b31f266e5b63dc3626a658810f6 ;; \
      *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac && \
    retry curl -fsSL -o /tmp/chisel.gz "https://github.com/jpillora/chisel/releases/download/v${CHISEL_VERSION}/chisel_${CHISEL_VERSION}_linux_${ARCH}.gz" && \
    echo "${CHISEL_SHA}  /tmp/chisel.gz" | sha256sum -c - && \
    gunzip -c /tmp/chisel.gz > /usr/local/bin/chisel && \
    rm /tmp/chisel.gz && \
    chmod +x /usr/local/bin/chisel

# Expose ports for MCP servers (SSE/HTTP transport) + tunnel manager + ngrok API + terminal WS
EXPOSE 8000 8002 8003 8004 8005 8014 8015 8016 4040

# What apt installed, against kali-packages.lock (package=version, one per line,
# generated from the build that was tested). Kali's archive cannot be pinned, so
# a later build may get other versions: the difference is written to
# /etc/redamon/kali-apt-drift.txt, which `./redamon.sh verify` reads. A build with
# --build-arg STRICT_PINS=true fails on any drift instead. After the last apt
# install in this file, so it sees every package the image ships.
COPY kali-sandbox/kali-packages.lock /etc/redamon/kali-packages.lock
ARG STRICT_PINS=false
RUN dpkg-query -W -f='${Package}=${Version}\n' | LC_ALL=C sort > /etc/redamon/kali-packages.installed \
    && { LC_ALL=C grep -v '^#' /etc/redamon/kali-packages.lock | LC_ALL=C sort \
         | LC_ALL=C comm -3 - /etc/redamon/kali-packages.installed \
         | sed -e 's/^\t/+ /' -e 't' -e 's/^/- /'; } > /etc/redamon/kali-apt-drift.txt \
    && n=$(grep -c . /etc/redamon/kali-apt-drift.txt || true) \
    && echo "[pins] Kali apt: ${n} line(s) differ from kali-packages.lock" \
    && if [ "$n" -gt 0 ] && [ "$STRICT_PINS" = "true" ]; then \
         head -40 /etc/redamon/kali-apt-drift.txt >&2; exit 1; \
       fi

# Initialize Metasploit database (speeds up first run). Sandboxes take their
# Metasploit modules from the image.
RUN msfdb init || true

# The wordlist index, built after every install so it describes the package
# lists this image really ships. No network. It checks every committed list's sha256
# and licence, fails on a missing required list, links /opt/wordlists/<category>/<id>, derives
# user:pass copies of space-separated pair files, makes the old /usr/share/seclists download
# paths links to the committed copies, and writes index.json. Then a smoke test of `wl`
# and a size budget: the core pack is about 74 MB.
RUN python3 /opt/wordlists/build_index.py \
    && wl tree >/dev/null \
    && wl search web/dirs --tech tomcat --limit 3 | grep -q '^1\. ' \
    && wl info img-metasploit-piata-ssh-userpass-colon | grep -q 'format: combos' \
    && test "$(wl path sl-common)" = /opt/wordlists/web/dirs/sl-common.txt \
    && test -L /usr/share/seclists/Discovery/Web-Content/common.txt \
    && test -s /usr/share/seclists/Passwords/Common-Credentials/10k-most-common.txt \
    && size_mb=$(du -sm /opt/wordlists | cut -f1) \
    && echo "[smoke] /opt/wordlists: ${size_mb} MB" \
    && test "$size_mb" -le 110

# Marks the per-user sandbox image (the old shared container's image had the same
# name); tooling/deploy/single-host/deploy.sh checks for it.
LABEL redamon.kali_sandbox="per-user"

# Entrypoint handles updates + launches MCP servers
ENTRYPOINT ["/opt/entrypoint.sh"]
