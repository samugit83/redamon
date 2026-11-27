# White-box vs black-box comparison matrix

The live demonstration that white-box mode helps: the same objective on the same target, run once
black-box and once white-box, with the result compared per lab.

| File | What it holds |
|---|---|
| `scenarios.py` | The three lab apps, their objectives, and the code terms a white-box run is expected to reach |
| `runner.py` | The comparison: start the lab, for each (lab, arm) create a project, attach the source for the white-box arm, switch the session, drive the chat, read the trace, score the oracle, write the report |

It reuses the Tradecraft e2e runner's primitives (the HTTP session, the WebSocket chat driver, the
database and log readers), so only the white-box parts are new. Standard library + that package.

## What one comparison does

For each lab app of [`testing/guinea_pigs/wb_code_lab/`](../../../testing/guinea_pigs/wb_code_lab/):

1. **White-box arm.** Create a project of the signed-in owner, `docker cp` the app folder into its
   workspace, attach it as the project's source code (`PUT …/source-code`), wait for the snapshot to
   be `ready`, warm the owner's Kali sandbox, connect the lab container to that sandbox's network,
   switch the session to white-box (`PUT …/testing-mode`), then send the objective over the chat
   socket exactly as the drawer does.
2. **Black-box arm.** The same, without the source and without the switch.
3. **Score.** Read the conversation's tool calls and answers, the session's `events.jsonl` (iterations
   and tokens) and its agent log. The oracle is the run's per-run fake flag (`WBFLAG{…}`) appearing in
   the answer or a tool output. For the white-box arm it also records which code tools were used, how
   many `code_analyst` calls, and which routes the coverage ledger named.
4. The report (`_local/whitebox-e2e/runs/report-<stamp>.md`, gitignored) compares the two methods per
   lab and overall: did each arm reach the flag, in how many iterations, and did white-box use its
   code tools.

Each lab's weakness is plain in its source and hard to find from outside, so white-box is expected to
win. The demonstration is not that black-box fails, but that white-box reaches the goal **through its
code tools** — the `code tools`, `analyst` and `ledger routes` columns show it did.

## Run it

```bash
python3 tooling/scripts/whitebox_e2e/runner.py --dry-run                      # the plan; starts nothing
python3 tooling/scripts/whitebox_e2e/runner.py --model <model id>             # all 3 labs, both arms
python3 tooling/scripts/whitebox_e2e/runner.py --model <id> --only WB1        # one lab, both arms
python3 tooling/scripts/whitebox_e2e/runner.py --model <id> --only WB2-white --keep
```

`--model` is the agent model of every run's project, an id the owner's provider serves. The owner is
`UI_LOGIN_USERNAME` / `UI_LOGIN_PASSWORD` of the repository `.env`. Needs the stack up, WHITE_BOX_ENABLED
on (the default), and the internet for the model. `--keep` leaves the projects and the lab for
debugging. The labs hold fake values only, bind `127.0.0.1` and must never run on a server.
