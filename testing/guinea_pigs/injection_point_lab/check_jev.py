#!/usr/bin/env python3
"""The Jev rows on the `bulk` service: what a finished scan left in the graph, against the truth.

    python3 validate_injection_points.py setup BULK          # then choose the Jev provider and switches
    python3 validate_injection_points.py flag bulk-errors on # the set of pages, before the scan
    python3 check_jev.py rank   <projectId>                  # which fields a limit left to test, the bugs found
    python3 check_jev.py errors <projectId>                  # the note on each error page
    python3 check_jev.py ssrf   <projectId>                  # the order of the SSRF leads
    python3 check_jev.py save   <projectId> <name>           # everything the module wrote, in reports/
    python3 check_jev.py same   <name> <name>                # two of them: only the notes may differ
    python3 check_jev.py sent   <recording.jsonl>            # what recon posted to the agent: nothing planted in it

The truth is `bulk:` in expected_results.yaml and the page lists of main/bulk_pages.py, both written
before the first question went to Jev.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "main")]
import bulk_pages as pages  # noqa: E402
import validate_injection_points as lab  # noqa: E402

TRUTH = lab.EXPECTED["bulk"]
#: Answers that say an interpreter broke; at 70 or more the agent opens such a field first.
BROKE = ("database_error", "template_error", "directory_error")
SURE = 70


def fields(project_id: str) -> list:
    return lab.graph(
        "MATCH (p:Parameter {project_id: $pid}) RETURN apoc.convert.toJson({path: p.endpoint_path, name: p.name, "
        "result: p.injection_result, reason: p.injection_reason, hints: coalesce(p.injection_hints, []), "
        "note: p.injection_jev_error, sure: p.injection_jev_error_confidence, by: p.injection_jev_source}) AS row",
        project_id)


def leads(project_id: str) -> list:
    """In the order the agent reads them (lead_query in agentic/prompts/injection_point_shared.py)."""
    return lab.graph(
        "MATCH (v:Vulnerability {project_id: $pid, source: 'injection_point_scan'}) WITH v "
        "ORDER BY coalesce(v.injection_jev_fetch, -1) DESC, v.confidence DESC, v.id "
        "RETURN apoc.convert.toJson({path: v.path, class: v.injection_class, fetch: v.injection_jev_fetch, "
        "confidence: v.confidence, id: v.id}) AS row", project_id)


def rank(project_id: str) -> int:
    rows = [f for f in fields(project_id) if f["result"]]
    tested = [f for f in rows if f["result"] != "skipped"]
    hinted = {path for path, _, _ in pages.HINTED}
    bugs = {path for path, *_ in pages.BUGS}
    paths = {f["path"] for f in tested}
    known = {v["path"] for v in leads(project_id)} & bugs
    # A field a limit cut keeps the lead an earlier scan of the project gave it: that is no find of this run.
    found = sorted(known & paths)
    print(json.dumps({"tested": len(tested), "hinted among them": len(paths & hinted), "bugs asked": len(paths & bugs),
                      "bugs found": found, "count": len(found), "kept from an earlier run": sorted(known - paths),
                      "cut by the limit": sum(f["reason"] == "budget" for f in rows),
                      "skipped for another reason": sorted({f["reason"] for f in rows if f["result"] == "skipped"} - {"budget"})}))
    return len(found)


def errors(project_id: str) -> int:
    rows = {f["path"]: f for f in fields(project_id)}
    right, wrong_and_sure = 0, []
    for path, truth in TRUTH["errors"].items():
        got = rows.get(path) or {}
        right += got.get("note") == truth
        if truth in ("validation", "blocked") and got.get("note") in BROKE and (got.get("sure") or 0) >= SURE:
            wrong_and_sure.append(path)
        print(f"{'ok ' if got.get('note') == truth else 'NOT'} {path:22} expected {truth:16} read {got.get('note')} "
              f"at {got.get('sure')} (result {got.get('result')}, {got.get('reason')})")
    print(f"right: {right} of {len(TRUTH['errors'])}; a refusal read as a broken interpreter at {SURE} or more: {wrong_and_sure}")
    return 0 if right >= 15 and len(wrong_and_sure) <= 1 else 1


def ssrf(project_id: str) -> int:
    rows = [v for v in leads(project_id) if v["class"] == "ssrf"]
    for place, lead in enumerate(rows, 1):
        print(f"{place:2} {lead['path']:24} {lead['fetch']}  {'opened' if lead['path'] in TRUTH['opened'] else 'stored'}")
    first = sum(lead["path"] in TRUTH["opened"] for lead in rows[:len(TRUTH["opened"])])
    print(f"{len(rows)} leads; opened by the server among the first {len(TRUTH['opened'])}: {first}")
    return 0 if first >= 5 and len(rows) == len(TRUTH["opened"] + TRUTH["stored"]) else 1


def save(project_id: str, name: str) -> int:
    found = lab.read_graph(project_id)
    notes = [{k: f[k] for k in ("path", "name", "note", "sure")} for f in fields(project_id) if f["note"]]
    keep = ("id", "injection_class", "injection_engine", "injection_proof", "injection_where", "injection_payload",
            "severity", "confidence")
    body = {**lab.identity(found), "notes": sorted(notes, key=str),
            "proofs": sorted([[v["props"].get(k) for k in keep] for v in found["leads"]], key=str),
            "scores": {v["props"]["id"]: v["props"]["injection_jev_fetch"] for v in found["leads"]
                       if v["props"].get("injection_jev_fetch") is not None}}
    (lab.REPORTS / f"jev_{name}.ids.json").write_text(json.dumps(body, indent=1))
    print(json.dumps({k: len(v) for k, v in body.items()}))
    return 0


def same(a: str, b: str) -> int:
    before, now = (json.loads((lab.REPORTS / f"jev_{n}.ids.json").read_text()) for n in (a, b))
    problems = lab.check_again(now, before)
    old, new = ({tuple(map(str, r)) for r in x["proofs"]} for x in (before, now))
    problems += [f"a finding's proof, engine or confidence differs: {r}" for r in sorted(old ^ new)[:10]]
    print("\n".join(problems) or f"same: {len(now['findings'])} findings, {len(now['fields'])} fields")
    print(f"notes {len(before['notes'])} -> {len(now['notes'])}, scores {len(before['scores'])} -> {len(now['scores'])}")
    return 1 if problems else 0


def sent(recording: str) -> int:
    """Row JV10, on the bodies recon really posted: one JSON object per line, with path, headers and body."""
    planted = {**pages.SECRET, "cookie value": pages.SECRET["cookie"].split("=")[1], "card in groups": "4000 1234",
               "login": lab.TOKEN, "session in a link": "jsessionid"}
    ours = re.compile(r'"(injection_\w+|proof|confidence|severity|verdict|result)":|query_injection|template_injection')
    rows = [json.loads(line) for line in Path(recording).read_text().splitlines()]
    problems = [f"{row['path']}: holds the planted {name}" for row in rows for name, text in planted.items()
                if text.lower() in row["body"].lower()]
    problems += [f"{row['path']}: holds a conclusion of ours: {found[0]}" for row in rows if (found := ours.search(row["body"]))]
    problems += [f"{row['path']}: carries {name}" for row in rows for name in row["headers"] if name.lower() in ("authorization", "cookie")]
    print(f"{len(rows)} bodies: {dict(Counter(row['path'] for row in rows))}")
    print("\n".join(problems) or "none of the planted secrets, no login, no conclusion of the scan")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit({"rank": lambda p: rank(p) * 0, "errors": errors, "ssrf": ssrf, "save": save, "same": same, "sent": sent}[sys.argv[1]](*sys.argv[2:]))
