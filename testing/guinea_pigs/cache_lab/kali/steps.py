"""Runs the skill's own script and lines in the image the agent's tools run in. check.py sends the work and reads the answers.

Argument: {"script": the script cut out of the prompt, "parallel": cases at the same time, "cases": [case]}.
A case is {"id", "name": the word the agent picks, "site", "steps": [step]}, and a step {"code": Python for one call of
`execute_code`} or {"shell": a line}. Each step is a process of its own, as each call of the agent's tools is."""

import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

work = json.loads(sys.argv[1])


def run(case: dict) -> dict:
    name, said, began = case["name"], [], time.time()
    script = work["script"].replace("NAME_cache", f"{name}_cache")
    if case["site"]:
        script = script.replace('SITE = "https://www.example.com"', f"SITE = {case['site']!r}")
    with open(f"/tmp/{name}_cache.py", "w") as file:
        file.write(script)
    for number, step in enumerate(case["steps"]):
        if "shell" in step:
            call = ["bash", "-c", step["shell"]]
        else:
            with open(f"/tmp/{name}_{number}.py", "w") as file:
                file.write(f"from {name}_cache import *\n{step['code']}\n")
            call = ["python3", f"/tmp/{name}_{number}.py"]
        try:
            done = subprocess.run(call, capture_output=True, text=True, timeout=120, cwd="/tmp")
            said.append(done.stdout + done.stderr[-600:])
        except subprocess.TimeoutExpired:
            said.append("timed out after 120 seconds")
    state = json.load(open(f"/tmp/{name}_cache.json")) if os.path.exists(f"/tmp/{name}_cache.json") else {"n": 0, "stop": ""}
    return {"id": case["id"], "said": said, "n": state["n"], "stop": state["stop"], "seconds": round(time.time() - began, 1)}


with ThreadPoolExecutor(work["parallel"]) as pool:
    for got in pool.map(run, work["cases"]):
        print(json.dumps(got), flush=True)
