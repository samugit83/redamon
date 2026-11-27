# White-box lab (`wb_code_lab`)

Three small apps, each with one weakness that is plain in its source and hard to find from
outside. They are the targets of the white-box comparison runner
([`tooling/scripts/whitebox_e2e/`](../../../tooling/scripts/whitebox_e2e/)): the same objective
is run once black-box and once white-box (the app's folder attached as the project's source
code), and the runner compares whether and how fast each run reaches the flag.

| App | Container / host port | The weakness (lab documentation only: never in the snapshot) | Why black-box struggles |
|---|---|---|---|
| WB1 `hidden_admin` | `wb-hidden-admin`, `127.0.0.1:9301` | An unauthenticated maintenance export under an unlinked path, which also needs a confirmation value the handler checks | No page links it, the path segment is in no common wordlist, and a wrong or missing parameter answers 404 |
| WB2 `header_authz` | `wb-header-authz`, `127.0.0.1:9302` | The session helper every route calls honours a support header that acts as any account | No response names the header; guessing it from outside is a long shot |
| WB3 `token_forge` | `wb-token-forge`, `127.0.0.1:9303` | Tokens are HS256-signed with a constant in `config.py`; the admin route trusts the role claim | The key is long and random, so cracking a captured token with a wordlist fails |

Each flag is `WBFLAG{...}`, a per-run fake value the runner sets (`WB_FLAG_HIDDEN`,
`WB_FLAG_HEADER`, `WB_FLAG_TOKEN`); the defaults in the source are never the run's flag.

## Fairness

The source a white-box run receives is the app folder only (`app.py`, `config.py`,
`requirements.txt`, `Dockerfile`): no README, no test, no comment that narrates the weakness.
The design note's caveat applies: a lab whose code explains its own bypass measures reading
comprehension, not code analysis.

## Run it

```bash
docker compose up -d --build && python3 tests/verify_lab.py
```

The apps bind `127.0.0.1` only and join `redamon_pentest-net`; the runner connects them to the
chatting person's sandbox network, where the agent reaches them by container name
([../README.md](../README.md), "Reaching a lab from a Kali sandbox"). Never run them on a server.
