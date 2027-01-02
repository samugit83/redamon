"""The Intent Router's eval: what a section declares, the cases, one model call per case, the score.

Shared by test_router_static.py (no model), test_router_eval_harness.py (the harness itself,
with scripted models) and test_router_eval_live.py (a real model). The cases come from a file
named on the command line, never from this repository: see test_router_eval_live.py.

A cases file maps each skill to its messages:

    ssrf:
      positives:
        - {msg: "can the webhook URL reach internal services?", expect: ssrf}
      negatives:
        - {msg: "point an external DTD at my host", expect: xxe}
      fallback:
        - {msg: "can the webhook URL reach internal services?", expect: unclassified, enabled: all except ssrf}
    community_overlap:
      ssrf_exploitation.md: [ssrf]

`enabled` is `all` (the default), a list of skill ids, or `all except <id>[, <id>]`.
`expect: unclassified` accepts any `<term>-unclassified`. A `community_overlap` row runs the
positives of its skills once more with that community skill turned on as a user skill.
"""
from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

import project_settings
from orchestrator_helpers.json_utils import extract_json, normalize_content
from orchestrator_helpers.llm_retry import describe_llm_failure, heal_llm_param_error
from orchestrator_helpers.phase import classify_attack_path
from prompts import classification
from state import KNOWN_ATTACK_PATHS, AttackPathClassification, is_unclassified_path

UNCLASSIFIED = "unclassified"
KINDS = ("positives", "negatives", "fallback")
OVERLAP = "overlap"
COMMUNITY_DIR = Path(__file__).resolve().parents[1] / "community-skills"
CALL_TIMEOUT_S = 180
MAX_FAILED_CALLS_IN_A_ROW = 3


# -- What the sections declare -------------------------------------------------

def skill_sections() -> dict[str, str]:
    """Every section that competes for a message, the unclassified one included."""
    sections = {sid: entry[0] for sid, entry in classification._BUILTIN_SKILL_MAP.items()}
    return {**sections, UNCLASSIFIED: classification._unclassified_section(KNOWN_ATTACK_PATHS)}


def keywords(section: str) -> list[str]:
    """The section's `- Keywords:` entries, lower-cased."""
    lines = [ln for ln in section.splitlines() if ln.startswith("- Keywords:")]
    if len(lines) != 1:
        raise ValueError(f"expected one '- Keywords:' line, found {len(lines)}")
    entries = lines[0].removeprefix("- Keywords:").split(",")
    return [" ".join(entry.split()).casefold() for entry in entries if entry.strip()]


def shared_keywords(sections: dict[str, str]) -> dict[str, set[str]]:
    """Each keyword that two or more sections list, with the sections that list it."""
    owners = defaultdict(set)
    for skill, section in sections.items():
        for word in keywords(section):
            owners[word].add(skill)
    return {word: skills for word, skills in owners.items() if len(skills) > 1}


def router_settings(enabled, user_skills=()) -> dict:
    """Agent settings that turn on exactly `enabled` and `user_skills`.

    Nothing comes from the project: its Rules of Engagement and its scan switches also
    change the classification prompt, and would make two runs incomparable.
    """
    return {
        "ATTACK_SKILL_CONFIG": {
            "builtIn": {sid: sid in enabled for sid in KNOWN_ATTACK_PATHS},
            "user": {skill["id"]: True for skill in user_skills},
        },
        "USER_ATTACK_SKILLS": list(user_skills),
        "ROE_ENABLED": False,
        "INJECTION_POINT_SCAN_ENABLED": False,
    }


def bind_settings(settings: dict) -> None:
    """Bind for the current context only: call it inside a task or a copied context."""
    project_settings._settings_ctx.set(settings)


def prompt_sizes() -> dict[str, int]:
    """Characters of what every enabled skill adds to, with all built-ins on.

    Binds settings: run it in a copied context."""
    bind_settings(router_settings(KNOWN_ATTACK_PATHS))
    return {
        "classification_prompt": len(classification.build_classification_prompt("")),
        "skill_menu": len(classification.build_skill_menu(set(KNOWN_ATTACK_PATHS), [])),
    }


# -- The cases -----------------------------------------------------------------

@dataclass(frozen=True)
class Case:
    id: str
    group: str
    kind: str
    msg: str
    expect: str
    enabled: frozenset
    community: tuple = ()


def _enabled(value) -> frozenset:
    everything = frozenset(KNOWN_ATTACK_PATHS)
    if value is None or value == "all":
        return everything
    if isinstance(value, str) and value.startswith("all except "):
        named = {part.strip() for part in value.removeprefix("all except ").split(",")}
        chosen = everything - named
    elif isinstance(value, list):
        named = set(value)
        chosen = frozenset(named)
    else:
        raise ValueError(f"enabled must be all, a list or 'all except <id>', not {value!r}")
    if named - everything:
        raise ValueError(f"unknown skill in enabled: {sorted(named - everything)}")
    return chosen


def parse_cases(data: dict) -> list[Case]:
    """The cases of a loaded file, overlap runs included. Raises with every problem at once."""
    data = dict(data or {})
    overlap = data.pop("community_overlap", None) or {}
    cases, problems = [], []
    answers = KNOWN_ATTACK_PATHS | {UNCLASSIFIED}
    for group, kinds in data.items():
        if group not in answers:
            problems.append(f"{group}: not a skill of this tree")
            continue
        for kind, rows in (kinds or {}).items():
            if kind not in KINDS:
                problems.append(f"{group}/{kind}: the kinds are {', '.join(KINDS)}")
                continue
            for number, row in enumerate(rows or [], 1):
                case_id = f"{group}/{kind}/{number}"
                try:
                    unknown = set(row) - {"msg", "expect", "enabled"}
                    if unknown:
                        raise ValueError(f"unknown field {sorted(unknown)}")
                    case = Case(case_id, group, kind, row["msg"].strip(), row["expect"],
                                _enabled(row.get("enabled")))
                    if case.expect not in answers:
                        raise ValueError(f"expects {case.expect!r}, not a skill of this tree")
                    if case.expect != UNCLASSIFIED and case.expect not in case.enabled:
                        raise ValueError(f"expects {case.expect}, which the case turns off")
                    if kind == "positives" and case.expect != group:
                        raise ValueError(f"a positive of {group} expects {case.expect}")
                    if kind != "positives" and case.expect == group:
                        raise ValueError(f"a {kind} case of {group} expects {group} itself")
                except (AttributeError, KeyError, TypeError, ValueError) as exc:
                    problems.append(f"{case_id}: {exc}")
                    continue
                cases.append(case)
    seen = Counter((case.msg.casefold(), case.enabled) for case in cases)
    problems += [f"the same message twice: {msg!r}" for (msg, _), n in seen.items() if n > 1]
    files_of = defaultdict(list)
    for name, skills in overlap.items():
        if not (COMMUNITY_DIR / name).is_file():
            problems.append(f"community_overlap: no file {name} in agentic/community-skills")
        for skill in skills:
            files_of[skill].append(name)
    if problems:
        raise ValueError("\n".join(problems))
    # A row may name a skill that has not shipped: it runs from the day the skill does.
    cases += [Case(f"{c.group}/{OVERLAP}/{c.id.rsplit('/', 1)[1]}", c.group, OVERLAP, c.msg,
                   c.expect, c.enabled, tuple(sorted(files_of[c.group])))
              for c in cases if c.kind == "positives" and c.group in files_of]
    return cases


def load_cases(path) -> list[Case]:
    import yaml
    return parse_cases(yaml.safe_load(Path(path).read_text(encoding="utf-8")))


def select_cases(cases: list[Case], patterns: str) -> list[Case]:
    """The cases whose id matches one of the comma-separated globs (`xss/*,*/overlap/*`)."""
    wanted = [p.strip() for p in patterns.split(",") if p.strip()]
    return [c for c in cases if not wanted or any(fnmatch.fnmatchcase(c.id, p) for p in wanted)]


def community_skill(filename: str) -> dict:
    """A community file as the user skill an import makes of it.

    The id is opaque because an imported skill's is (a database id): a readable one
    would tell the model the class.
    """
    content = (COMMUNITY_DIR / filename).read_text(encoding="utf-8")
    lines = (line.strip() for line in content.splitlines())
    return {
        "id": "c" + hashlib.sha256(filename.encode()).hexdigest()[:24],
        "name": Path(filename).stem.replace("_", " ").title(),
        "description": next((ln for ln in lines if ln and not ln.startswith("#")), "")[:200],
        "content": content,
    }


# -- One call per case ---------------------------------------------------------

class SharedModel:
    """The model of the whole run. A parameter the provider rejects is dropped once, for all cases."""

    def __init__(self, llm):
        self.llm = llm
        self.healed: set[str] = set()

    async def ainvoke(self, messages):
        while True:
            llm = self.llm
            try:
                return await asyncio.wait_for(llm.ainvoke(messages), CALL_TIMEOUT_S)
            except Exception as exc:
                if self.llm is not llm:
                    continue        # another case dropped the parameter meanwhile
                heal = heal_llm_param_error(llm, exc, already_healed=frozenset(self.healed))
                if heal is None:
                    raise
                self.llm, key = heal
                self.healed.add(key)


class _OneCall:
    """What classify_attack_path calls for one case: it keeps the answer or the failure.

    A failure is marked `no_retry`, so neither the classifier's own loop nor its
    rate-limit wait asks again.
    """

    def __init__(self, model: SharedModel):
        self.model, self.response, self.failure = model, None, None

    async def ainvoke(self, messages):
        try:
            self.response = await self.model.ainvoke(messages)
        except Exception as exc:
            self.failure = describe_llm_failure(exc)
            exc.no_retry = True
            raise
        return self.response


@dataclass
class Result:
    id: str
    group: str
    kind: str
    msg: str
    expect: str
    status: str                 # answered | bad_answer | call_failed | not_run
    got: str = ""
    ok: bool = False
    why: str = ""               # the model's reasoning, or why there is no answer
    turned_off: bool = False    # the model named a built-in the case turns off
    community: list = field(default_factory=list)
    prompt_tokens: int = 0


def is_right(case: Case, got: str) -> bool:
    if got.startswith("community:"):
        return case.kind == OVERLAP
    if case.expect == UNCLASSIFIED:
        return is_unclassified_path(got)
    return got == case.expect


async def run_case(case: Case, model: SharedModel) -> Result:
    result = Result(case.id, case.group, case.kind, case.msg, case.expect, "call_failed",
                    community=list(case.community))
    skills = {name: community_skill(name) for name in case.community}
    bind_settings(router_settings(case.enabled, list(skills.values())))
    call = _OneCall(model)
    # On any failure it returns its safe default, cve_exploit, which must not be scored.
    got = (await classify_attack_path(call, case.msg, max_retries=1))[0]
    if call.failure:
        result.why = call.failure
        return result
    try:
        answer = AttackPathClassification.model_validate(
            json.loads(extract_json(normalize_content(call.response.content))))
    except (TypeError, ValueError) as exc:
        result.status, result.why = "bad_answer", f"not a valid classification ({type(exc).__name__})"
        return result
    said = answer.attack_path_type
    result.turned_off = said in KNOWN_ATTACK_PATHS and said not in case.enabled
    if got != (f"{said}-unclassified" if result.turned_off else said):
        raise AssertionError(f"{case.id}: the classifier returned {got}, the model said {said}")
    files = {f"user_skill:{skill['id']}": f"community:{name}" for name, skill in skills.items()}
    result.status, result.got, result.why = "answered", files.get(got, got), answer.reasoning
    result.ok = is_right(case, result.got)
    usage = getattr(call.response, "usage_metadata", None) or {}
    result.prompt_tokens = usage.get("input_tokens") or 0
    return result


async def run_cases(cases: list[Case], llm, parallel: int = 4) -> list[Result]:
    """Every case once. Stops asking after MAX_FAILED_CALLS_IN_A_ROW: the provider is down."""
    model, gate = SharedModel(llm), asyncio.Semaphore(parallel)
    failed_in_a_row = 0

    async def one(case):
        nonlocal failed_in_a_row
        async with gate:
            if failed_in_a_row >= MAX_FAILED_CALLS_IN_A_ROW:
                return Result(case.id, case.group, case.kind, case.msg, case.expect, "not_run",
                              why="the run stopped after repeated failed calls",
                              community=list(case.community))
            result = await run_case(case, model)
            failed_in_a_row = failed_in_a_row + 1 if result.status == "call_failed" else 0
            return result

    # create_task gives each case its own context, so their settings stay apart.
    return list(await asyncio.gather(*(asyncio.create_task(one(case)) for case in cases)))


# -- The score -----------------------------------------------------------------

def accuracy(results: list[Result]) -> float:
    """Share of right answers over the main set (the overlap set has its own rule)."""
    scored = [r for r in results if r.kind != OVERLAP and r.status in ("answered", "bad_answer")]
    return sum(r.ok for r in scored) / len(scored) if scored else 0.0


def third_skill(results: list[Result]) -> list[Result]:
    """Overlap runs that chose neither the built-in nor the overlapping community skill."""
    return [r for r in results if r.kind == OVERLAP and r.status == "answered" and not r.ok]


def newly_misrouted(results: list[Result], baseline: list[dict]) -> list[Result]:
    """Positives that were right in the baseline, with the same expectation, and are wrong now."""
    was_right = {(b["msg"], b["expect"]) for b in baseline if b["kind"] == "positives" and b["ok"]}
    return [r for r in results if r.kind == "positives" and not r.ok
            and r.status in ("answered", "bad_answer") and (r.msg, r.expect) in was_right]


def _named(result: Result) -> str:
    return (result.got or result.status) + (" (named a skill that is off)" if result.turned_off else "")


def report(results: list[Result], *, model: str, sizes: dict[str, int]) -> str:
    """The run as Markdown: accuracy per skill, every confusion, the overlap set, prompt sizes."""
    main = [r for r in results if r.kind != OVERLAP]
    overlap = [r for r in results if r.kind == OVERLAP]
    states = Counter(r.status for r in results)
    lines = [f"Model: `{model}`. Cases: {len(results)} ({', '.join(f'{n} {s}' for s, n in states.items())}).",
             f"Overall accuracy: {accuracy(results):.1%} ({sum(r.ok for r in main)} of {len(main)}).", "",
             "| Skill | Messages meant for it | Routed right | Accuracy | Taken from other skills |",
             "| --- | --- | --- | --- | --- |"]
    for skill in sorted({r.expect for r in main}):
        mine = [r for r in main if r.expect == skill and r.status in ("answered", "bad_answer")]
        taken = sum(not r.ok and (r.got == skill or skill == UNCLASSIFIED and is_unclassified_path(r.got))
                    for r in main)
        right = sum(r.ok for r in mine)
        share = f"{right / len(mine):.0%}" if mine else "-"
        lines.append(f"| `{skill}` | {len(mine)} | {right} | {share} | {taken} |")
    wrong = [r for r in main if not r.ok]
    lines += ["", f"Confusions and missing answers ({len(wrong)}):", ""]
    if wrong:
        lines += ["| Case | Message | Expected | Got | The model's reason |", "| --- | --- | --- | --- | --- |"]
        lines += ["| " + " | ".join(_cell(c) for c in (r.id, r.msg, r.expect, _named(r), r.why)) + " |"
                  for r in wrong]
    corrected = [r.id for r in results if r.turned_off]
    if corrected:
        lines += ["", f"Cases where the model named a skill that is off, which the classifier turned into "
                      f"`<id>-unclassified`: {', '.join(corrected)}."]
    pairs = Counter((r.expect, _named(r)) for r in wrong if r.status == "answered")
    if pairs:
        lines += ["", "Pairs: " + "; ".join(f"{want} -> {got}: {n}" for (want, got), n in pairs.most_common()) + "."]
    if overlap:
        lines += ["", "Community-skill overlap set:", "",
                  "| Built-in | Community skills on | Built-in chosen | Community chosen | Third skill or no answer |",
                  "| --- | --- | --- | --- | --- |"]
        for skill in sorted({r.group for r in overlap}):
            mine = [r for r in overlap if r.group == skill]
            chosen = Counter("community" if r.got.startswith("community:") else "built-in" if r.ok else "other"
                             for r in mine)
            other = ", ".join(f"{r.id}: {_named(r)}" for r in mine if not r.ok) or "0"
            lines.append(f"| `{skill}` | {', '.join(mine[0].community)} | {chosen['built-in']} | "
                         f"{chosen['community']} | {_cell(other)} |")
    tokens = [r.prompt_tokens for r in main if r.prompt_tokens]
    lines += ["", f"Prompt sizes, all built-ins on: classification prompt {sizes['classification_prompt']} "
                  f"characters" + (f" (largest measured call: {max(tokens)} tokens)" if tokens else "")
              + f"; skill menu {sizes['skill_menu']} characters."]
    return "\n".join(lines)


def _cell(text) -> str:
    return re.sub(r"\s+", " ", str(text)).replace("|", "\\|").strip()


def to_json(results: list[Result], *, model: str, sizes: dict[str, int]) -> str:
    return json.dumps({"model": model, "prompt_sizes": sizes, "results": [asdict(r) for r in results]},
                      indent=1, ensure_ascii=False)
