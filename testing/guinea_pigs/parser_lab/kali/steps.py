"""Runs the skill's own script and lines in the image the agent's tools run in. check.py sends the work and reads the answers.

Argument: {"script": the script cut out of the prompt, "parallel": cases at the same time, "cases": [case]}.
A case is {"id", "name": the word the agent picks, "site", "steps": [step]}, and a step {"code": Python for one call of
`execute_code`}, {"shell": a line}, or {"site": the script once more, for another host}. Each step is a process of its own,
as each call of the agent's tools is."""

import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

work = json.loads(sys.argv[1])


def call(argv: list) -> str:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=180, cwd="/tmp")
        return done.stdout + done.stderr[-600:]
    except subprocess.TimeoutExpired:
        return "timed out after 180 seconds"


def run(case: dict) -> dict:
    name, said, began = case["name"], [], time.time()
    for number, step in enumerate([{"site": case["site"]}, *case["steps"]]):
        if "shell" in step:
            said.append(call(["bash", "-c", step["shell"]]))
            continue
        file = f"/tmp/{name}_read.py" if "site" in step else f"/tmp/{name}_{number}.py"
        with open(file, "w", encoding="utf-8") as script:
            script.write(work["script"].replace("NAME", name).replace("https://www.example.com", step["site"]) if "site" in step else step["code"])
        said.append(call(["python3", file]))
    state = json.load(open(f"/tmp/{name}_read.json")) if os.path.exists(f"/tmp/{name}_read.json") else {"n": 0, "stop": "", "node": []}
    return {"id": case["id"], "said": said[1:], "n": state["n"], "stop": state["stop"], "node": state["node"], "seconds": round(time.time() - began, 1)}


with ThreadPoolExecutor(work["parallel"]) as pool:
    for got in pool.map(run, work["cases"]):
        print(json.dumps(got), flush=True)
