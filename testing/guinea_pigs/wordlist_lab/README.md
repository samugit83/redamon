# wordlist_lab: each capability needs the right wordlist

End-to-end lab for the Kali sandbox's wordlist catalog (`docs/readmes/README.WORDLISTS.md`) and
the agent's `wordlists` tool. Every secret planted here comes from the committed catalog (or a list
the Kali image ships) and sits in the list a scenario is meant to use, while the category's start
list and the other small generic lists **miss** it. A hit therefore proves which list did the work.

```
                    wllab_net 198.51.100.0/24 (no host port)
 Kali sandbox ──▶  wllab-web      .10  nginx: hidden dirs, backup files, a vhost, a project-only dir
 (connected to     wllab-params   .11  stdlib API: a hidden parameter, an HS256 JWT
  each container)  wllab-tomcat   .12  Tomcat 9 (:8080): Tomcat paths, the manager with a default login
                   wllab-ssh      .13  sshd: two planted logins
                   wllab-postgres .14  PostgreSQL 17: a default login
                   wllab-dns      .53  CoreDNS for wllab.test: two labels, a query log, no wildcard
```

## Run it

```bash
./up.sh                    # gen_lab.py (first time), docker compose up, connection instructions
python3 verify_lab.py      # static + live self-test, PASS/FAIL per check
./down.sh                  # disconnect from sandbox networks, remove the lab (generated/ stays)
./up.sh --regen            # pick the values again (after a catalog change)
```

`gen_lab.py` reads `mcp/kali-sandbox/wordlists/catalog.yaml` and its files, plus the image's own
lists (Metasploit, jwt_tool, arjun, best66, rockyou) from `redamon-kali-sandbox:latest` with
networking off, and writes the services' configuration to `generated/` (git-ignored; seeded, so
the same catalog and image give the same lab). `expected_results.yaml` (committed) records each
planted value's sha256, the list that finds it and the lists that must miss it.

**Reaching it from a sandbox.** A person's Kali sandbox sits only on its own network. Start the
sandbox (open the Kali terminal, or start a chat), then connect each lab container to it:

```bash
docker ps --filter label=redamon.sandbox=1 --format '{{.Names}}  {{.Label "redamon.sandbox.key"}}'
for c in wllab-web wllab-params wllab-tomcat wllab-ssh wllab-postgres wllab-dns; do
  docker network connect redamon-sbx-<key> $c
done
```

In the sandbox the lab answers by container name (`http://wllab-web/`, `wllab-tomcat:8080`,
`ssh://wllab-ssh`, `postgres://wllab-postgres`); the DNS server's address there is
`$(getent hosts wllab-dns | cut -d' ' -f1)`. Connect only these containers, never a RedAmon
service ([Reaching a lab from a Kali sandbox](../README.md#reaching-a-lab-from-a-kali-sandbox)).
A sandbox restart removes its network: connect again.

## What each service proves

| Service | Planted | Found by | Missed by (checked) | Scenarios |
|---|---|---|---|---|
| web | two hidden directories | `sl-raft-small-directories` | `sl-common`, `sl-quickhits`, `bo0om-fuzz`, `sl-common-directories` | E3, E17 |
| web | a control directory | `sl-common` (the web/dirs start) | | E19 (old path), E1 |
| web | two backup files | `sl-common-db-backups` | `sl-raft-small-files` (the web/files start), `sl-common` | E5 |
| web | a virtual host `<label>.wllab.test` | `vhs-virtual-host-scanning` (the vhosts start) | `sl-common` (a directory list) | E6 |
| web | a project-only directory | the project list `wllab-project-dirs.txt` (generated, uploaded in E20) | every built-in list | E20 |
| params | a hidden parameter on `/api/search` | `sl-burp-parameter-names` | arjun's `small.txt` | E7, E18 |
| params | the HS256 signing secret of `/api/token` (an `admin` role token opens `/api/me`'s admin area) | `sl-scraped-jwt-secrets` (tag `jwt`) | jwt_tool's `jwt-common.txt`, the start and 10k lists, rockyou | E16 |
| tomcat | two Tomcat paths | the tomcat-tagged lists (`wf-tomcat`, `sl-apache-tomcat`, `fdb-apachetomcat`) | `sl-common` | E4 |
| tomcat | a manager login | `sl-tomcat-betterdefaultpasslist` | `dc-defaultcreds-combos`, Metasploit's tomcat pairs | E10 |
| ssh | a login whose password holds a space | the derived `img-metasploit-piata-ssh-userpass-colon` (`hydra -C`) | `sl-ssh-betterdefaultpasslist`, `dc-defaultcreds-combos`; the space-separated original cannot feed `hydra -C` | E8, E12, E13 |
| ssh | a user and a password near the top of Metasploit's unix lists | `unix_users.txt` + `unix_passwords.txt` (`-L`/`-P`) | the username and password start lists | E9, E13 |
| postgres | a default login | Metasploit's postgres lists | (every pair of that list is also in DefaultCreds: this row checks the path, not the choice) | E11 |
| dns | a label in the top-5000 start, not in the top 100 | `sl-subdomains-top1million-5000` | `dnscan-subdomains-100` | E14 |
| dns | a label only the larger list has | `sl-subdomains-top1million-20000` | `sl-subdomains-top1million-5000` | E14 |
| hashes (files, `generated/uploads/`) | MD5 and NTLM of two words best66 makes from short-list passwords | `sl-top-passwords-shortlist` + `best66.rule` | the list without a rule, the 10k list, rockyou | E15 |

`generated/project/` and `generated/project-b/` hold the lists to upload in E20, E21 and E28
(a second project's list, and a list with instruction-like lines that must stay data).

## Lab-side proof

| Service | Where |
|---|---|
| web, params | `docker logs wllab-web`, `docker logs wllab-params` (access logs) |
| tomcat | `docker exec wllab-tomcat sh -c 'cat logs/localhost_access_log.*'` |
| ssh | `docker logs wllab-ssh` (accepted and failed passwords) |
| postgres | `docker logs wllab-postgres` (`log_connections`) |
| dns | `docker logs wllab-dns` (CoreDNS `log`: every query) |

The scenarios and their prompts are in [PROMPTS.md](PROMPTS.md).

## Agent runs

```bash
python3 -I run_scenarios.py                         # every scenario, in parallel lanes
python3 -I run_scenarios.py --only E4N,E9U --out generated/runs/<name>
python3 -I grade_runs.py generated/runs/<name>      # grade.md and grade.json in that folder
```

`run_scenarios.py` drives real chats through `agent_client.py`, which runs inside the
`redamon-agent` container with `UI_LOGIN_USERNAME` / `UI_LOGIN_PASSWORD` from the repository's
`.env`. Each lane has a lab project of its own (ids in `generated/e2e_projects.json`), reset before
every run. The cracking scenarios run alone after the lanes, because hashcat and john on rockyou
fill the sandbox's memory. An action scenario approves every tool. A question scenario rejects
them, since it needs no target traffic. `grade_runs.py` checks each run against `generated/plan.json`
and the lab's logs. A run whose sandbox tools went missing is graded INFRA, not FAIL.
`run_scenarios.py` refreshes the grader's copy of the image's index and file list at each start,
and `./up.sh --regen` keeps `generated/runs/`.
