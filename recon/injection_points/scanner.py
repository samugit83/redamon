"""Injection Point Scan: which input fields may be injectable, and which the server may fetch.

GROUP 6 Phase A. With the main switch alone it labels the fields recon found and writes
SSRF leads for the agent, and sends nothing. With a test switch on, the core engine asks
each field a few harmless questions.

Logs are counts only: the orchestrator reads the drawer's phase out of stdout,
and a URL, a field name or an exception text could move it.
"""

from __future__ import annotations

import copy
import itertools
import random
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field as dataclass_field

from recon.helpers.ai_planner.injection_ssrf_rank import order_leads
from recon.helpers.isolated_result import TopLevelKeys
from recon.injection_points import classify, client, collect, normalizers, safety, soap
from recon.injection_points.client import now as _now
from recon.injection_points.collect import Field, Target
from recon.injection_points.core.messages import MessageList
from recon.injection_points.core.probes import LDAP, NOSQL, QUERY, REDIRECT, TEMPLATE
from recon.injection_points.core.tester import Allow, FieldTester, Limits, Slot, may_redirect, outcome
from recon.route_exposure import signatures
from recon.route_exposure.scanner import _clamp, _host, _roe_excluded, _window_open, build_guard

SOURCE = normalizers.SOURCE
JEV_HOOKS = ("injection_field_rank", "injection_error_read", "injection_ssrf_rank")


def _note_degraded(reason: str, hosts=()) -> None:
    """What this run did not check: the prune keeps its earlier findings."""
    try:
        from recon.helpers import circuit_breaker
        if hosts:
            circuit_breaker.note_degraded(SOURCE, hosts=hosts, host_source=SOURCE,
                                          source_only_hosts=True, reason=reason)
        else:
            circuit_breaker.note_degraded(SOURCE, sources=(SOURCE,), reason=reason)
    except Exception:  # noqa: BLE001
        pass


def _key(target: Target, field: Field) -> tuple:
    return (*target.key, field.name, field.position)


# --- settings ---------------------------------------------------------------

#: setting -> (low, high, default): the bounds of recon_settings/registry.yaml.
BOUNDS = {
    "INJECTION_POINT_SCAN_MAX_RPS": (1, 50, 5),
    "INJECTION_POINT_SCAN_WORKERS": (1, 16, 4),
    "INJECTION_POINT_SCAN_TIMEOUT": (2, 60, 10),
    "INJECTION_POINT_SCAN_MAX_FIELDS_PER_HOST": (10, 5000, 200),
    "INJECTION_POINT_SCAN_MAX_REQUESTS_PER_FIELD": (20, 400, 120),
    "INJECTION_POINT_SCAN_MAX_REQUESTS_TOTAL": (100, 100000, 10000),
}
_GROUPS = {"INJECTION_POINT_SCAN_QUERY": QUERY, "INJECTION_POINT_SCAN_LDAP": LDAP,
           "INJECTION_POINT_SCAN_TEMPLATE": TEMPLATE, "INJECTION_POINT_SCAN_NOSQL": NOSQL,
           "INJECTION_POINT_SCAN_REDIRECT": REDIRECT}

#: This many slots refused one after the other on a host, and it is left alone.
MAX_BLOCKED_IN_A_ROW = 20
PROGRESS_EVERY_S = 30
#: Reasons that say a field was not looked at, not that nothing is there: the
#: prune must keep what an earlier scan found on such a host.
_NOT_CHECKED = frozenset({"budget", "stopped", "unreachable", "unstable", "rejected"})


@dataclass(frozen=True)
class Config:
    url: bool
    body: bool
    names: bool
    login: bool
    soap: bool
    groups: frozenset
    rps: float
    workers: int
    timeout: float
    per_host: int
    per_field: int
    total: int

    @property
    def tests(self) -> bool:
        return (self.url or self.body) and bool(self.groups) or self.soap


def config(settings: dict) -> Config:
    """The run's switches and numbers, each number inside its bounds."""
    def on(key, default=False):
        return bool(settings.get(key, default))

    def number(key):
        return _clamp(settings.get(key), *BOUNDS[key])

    rps = number("INJECTION_POINT_SCAN_MAX_RPS")
    ceiling = settings.get("ROE_GLOBAL_MAX_RPS") if settings.get("ROE_ENABLED") else 0
    if isinstance(ceiling, (int, float)) and not isinstance(ceiling, bool) and ceiling > 0:
        # The floor of 1 must never lift a slower engagement ceiling.
        rps = min(rps, float(ceiling))
    return Config(
        url=on("INJECTION_POINT_SCAN_PROBE_URL_FIELDS"),
        body=on("INJECTION_POINT_SCAN_PROBE_BODY_FIELDS"),
        names=on("INJECTION_POINT_SCAN_PROBE_NAMES", True),
        login=on("INJECTION_POINT_SCAN_USE_LOGIN", True),
        # A description is asked for with GET, so the switch for URL tests covers it.
        soap=on("INJECTION_POINT_SCAN_PROBE_URL_FIELDS") and on("INJECTION_POINT_SCAN_SOAP"),
        groups=frozenset(g for key, g in _GROUPS.items() if on(key)),
        rps=rps,
        workers=int(number("INJECTION_POINT_SCAN_WORKERS")),
        timeout=number("INJECTION_POINT_SCAN_TIMEOUT"),
        per_host=int(number("INJECTION_POINT_SCAN_MAX_FIELDS_PER_HOST")),
        per_field=int(number("INJECTION_POINT_SCAN_MAX_REQUESTS_PER_FIELD")),
        total=int(number("INJECTION_POINT_SCAN_MAX_REQUESTS_TOTAL")),
    )


# --- what is tested, in which order -----------------------------------------

def rank(target: Target, field: Field) -> tuple:
    """The place of a field in the budget. Ties go by path and name, so two runs
    over the same site test the same fields."""
    if classify.is_tracking(field.name):
        tier = 6
    elif target.archive_only:
        tier = 5
    elif field.hints:
        tier = 0
    elif field.jev_rank is not None:
        tier = 1
    elif field.value_from == collect.OBSERVED:
        tier = 2
    elif field.category in ("search_params", "id_params"):
        tier = 3
    else:
        tier = 4
    return tier, -field.jev_rank if tier == 1 else 0, target.path, field.name, field.position


def _asked(target: Target, cfg: Config) -> bool:
    """Is the switch for this page's method on?"""
    return cfg.url if target.method == "GET" else cfg.body


@dataclass
class Work:
    """One page and the fields of it this run tests."""
    target: Target
    fields: list


def plan(targets: list, cfg: Config, guard, reorder=lambda by_host: None) -> tuple:
    """([Work], {(target key, field key): reason}): what is tested, best first with
    the hosts taking turns, and why the rest is not. A field whose switch is off is
    in neither, and neither is one nothing is asked of: an earlier result of it stays.
    ``reorder({host: [(target, field)]})`` sees what may be tested before the limits cut."""
    skipped: dict = {}
    by_host: dict = {}
    for target in targets:
        if not _asked(target, cfg):
            continue
        reason = safety.skip_reason(target, guard)
        for field in target.open_fields():
            if not _slots(field, cfg):
                continue
            if reason:
                skipped[_key(target, field)] = reason
            else:
                by_host.setdefault(_host(target.baseurl), []).append((target, field))
    reorder(by_host)
    queues = []
    for host in sorted(by_host):
        ranked = sorted(by_host[host], key=lambda pair: rank(*pair))
        for target, field in ranked[cfg.per_host:]:
            skipped[_key(target, field)] = "budget"
        pages: dict = {}
        for target, field in ranked[:cfg.per_host]:
            pages.setdefault(target.key, Work(target, [])).fields.append(field)
        queues.append(list(pages.values()))
    turns = [work for turn in itertools.zip_longest(*queues) for work in turn if work is not None]
    return turns, skipped


# --- Jev: an order and a note, never a verdict ------------------------------

def _jev_rank(by_host: dict, cfg: Config, settings: dict, combined_result: dict) -> None:
    """Which of the fields without a hint fill the places the limits leave."""
    try:
        from recon.helpers.ai_planner import injection_field_rank as helper
        if not helper.jev_field_rank_enabled(settings):
            return
        hosts = []
        for host in sorted(by_host):
            plain = [(t, f) for t, f in by_host[host]
                     if not (f.hints or t.archive_only or classify.is_tracking(f.name))]
            hinted = sum(1 for t, f in by_host[host] if rank(t, f)[0] == 0)
            hosts.append((hinted, sorted(plain, key=lambda pair: rank(*pair))))
        cost = helper.REQUESTS_PER_FIELD if cfg.names else helper.REQUESTS_PER_FIELD_NO_NAMES
        helper.run_for_fields(hosts, cfg.per_host, cfg.total // cost, settings, combined_result)
    except Exception as e:  # noqa: BLE001 - a hook never breaks the scan
        print(f"[!][InjectionPoints] Jev ranking skipped ({type(e).__name__})")


def _jev_ssrf(targets: list, settings: dict, combined_result: dict) -> dict:
    """{_key: 0-100}: how likely the server opens the address in each SSRF lead."""
    try:
        from recon.helpers.ai_planner import injection_ssrf_rank as helper
        if not helper.jev_ssrf_rank_enabled(settings):
            return {}
        leads = [(t, f) for t in targets for f in t.open_fields() if classify.is_ssrf_lead(f)]
        scores = helper.run_for_leads(leads, settings, combined_result)
        return {_key(*lead): score for lead, score in zip(leads, scores) if score is not None}
    except Exception as e:  # noqa: BLE001
        print(f"[!][InjectionPoints] Jev order of the SSRF leads skipped ({type(e).__name__})")
        return {}


def _jev_errors(tests, settings: dict, combined_result: dict) -> dict:
    """{_key: (kind, confidence)}: what the page of each unexplained break looks like."""
    try:
        from recon.helpers.ai_planner import injection_error_read as helper
        if tests is None or not helper.jev_error_read_enabled(settings):
            return {}
        broken = [(key, t) for key, t in tests.results.items() if t.reason == "unexplained_break"]
        notes = helper.run_for_breaks(
            [([b for v in t.verdicts for b in v.breaks], _sent_values(t.target, settings)) for _, t in broken],
            settings, combined_result)
        return {key: note for (key, _), note in zip(broken, notes) if note is not None}
    except Exception as e:  # noqa: BLE001
        print(f"[!][InjectionPoints] Jev reading of the errors skipped ({type(e).__name__})")
        return {}


def _sent_values(target: Target, settings: dict) -> set:
    """Every value a request to this page carried, the login too: an error page may repeat any of them."""
    return ({v for f in target.fields.values() for v in (f.value, client.start_value(f)) if v}
            | client.login_values(target.url, settings))


# --- the tests --------------------------------------------------------------

class _Hosts:
    """Refusals in a row per host, shared by the workers. One page counts once when
    it refuses its own normal request: ten protected pages are no firewall."""

    def __init__(self):
        self._row: Counter = Counter()
        self._closed: set = set()
        self._lock = threading.Lock()

    def note(self, host: str, blocked: bool) -> None:
        with self._lock:
            self._row[host] = self._row[host] + 1 if blocked else 0
            if self._row[host] >= MAX_BLOCKED_IN_A_ROW:
                self._closed.add(host)

    def closed(self, host: str) -> bool:
        with self._lock:
            return host in self._closed


@dataclass
class Tested:
    target: Target
    field: Field
    result: str
    reason: str
    verdicts: list
    at: str


def _slots(field: Field, cfg: Config) -> list:
    value = client.start_value(field)
    slots = [Slot(field.name, value, numeric=field.type in ("integer", "number") or value.isdigit(),
                  redirect=classify.REDIRECT in field.hints, position=field.position)]
    if cfg.groups <= {REDIRECT}:
        # A path of this site may be where the page sends the browser: its normal answer will tell.
        return [s for s in slots if cfg.groups and (may_redirect(s) or s.value.startswith("/"))]
    if cfg.names:
        slots.append(Slot(field.name, field.name, where="name", position=field.position))
    return slots


def _test_page(work: Work, cfg: Config, probe, budget, posts, hosts: _Hosts, messages, technologies,
               open_now) -> list:
    """Every chosen field of one page, in one thread: its replies stay comparable."""
    target, host = work.target, _host(work.target.baseurl)
    out = []
    if hosts.closed(host):
        return [Tested(target, f, "blocked", "", [], _now()) for f in work.fields]
    page = client.PageClient(target, probe, budget, posts, per_field=cfg.per_field, login=cfg.login,
                             open_now=open_now)
    tester = FieldTester(page.send, messages, rng=random.Random(), technologies=technologies,
                         allow=Allow(cfg.groups, safety.tiers(target.method, target.path)),
                         limits=Limits(cfg.per_field), error_page=lambda r: signatures.error_page(r.body),
                         hidden=[f.value for f in target.fields.values() if f.hidden])
    baseline = tester.learn(archived=target.archive_only)
    if baseline.replies and baseline.ended != "gone":
        # History said it, now the site does too.
        target.archive_only = False
    refused = baseline.ended == "blocked"
    if refused:
        hosts.note(host, True)
    for field in work.fields:
        if hosts.closed(host):
            out.append(Tested(target, field, "blocked", "", [], _now()))
            continue
        verdicts = []
        for slot in _slots(field, cfg):
            verdict = tester.test(slot)
            verdicts.append(verdict)
            if not refused and not verdict.ended:
                hosts.note(host, bool(verdict.blocked))
        result, reason = outcome(verdicts)
        out.append(Tested(target, field, result, reason, verdicts, _now()))
    return out


@dataclass
class Tests:
    """What the test phase did, for the payload."""
    results: dict                   # _key -> Tested
    skipped: dict                   # _key -> reason
    services: list = dataclass_field(default_factory=list)      # pages that described a SOAP service
    chosen: int = 0
    sent: int = 0
    messages_loaded: bool = True


class _Progress:
    """One line now and then: a long run must not look dead, nor fill the drawer."""

    def __init__(self, chosen: int, budget: client.Budget):
        self._chosen, self._budget = chosen, budget
        self._done = 0
        self._next = time.monotonic() + PROGRESS_EVERY_S
        self._lock = threading.Lock()

    def add(self, fields: int) -> None:
        with self._lock:
            self._done += fields
            if time.monotonic() < self._next or self._done >= self._chosen:
                return
            self._next = time.monotonic() + PROGRESS_EVERY_S
            print(f"[*][InjectionPoints] {self._done} of {self._chosen} field(s) done, "
                  f"{self._budget.sent} request(s)")


def _read_forms(targets: list, cfg: Config, guard, ask) -> None:
    """A partial run: the graph never holds the values of a form, and after a crawl with this
    module off no run has seen its buttons either. Its page shows both. Without its own values
    a form often finds nothing, and then no test can change the answer."""
    waiting = [t for t in targets if t.from_graph and _asked(t, cfg)
               and safety.skip_reason(t, guard) in ("", "form_unread")
               and any(_slots(f, cfg) for f in t.open_fields())]
    if not waiting:
        return
    new = [t for t in waiting if t.unread]
    pages: dict = {}
    read = 0
    for target in waiting:
        if safety.may_open(target.form_found_at, guard):
            pages.setdefault(target.form_found_at, []).append(target)
    if pages:
        with ThreadPoolExecutor(max_workers=min(cfg.workers, len(pages)), thread_name_prefix="injection") as pool:
            for (page, forms), answer in zip(pages.items(), pool.map(ask, pages)):
                for target in forms if answer else ():
                    if collect.read_form(target, answer.text, page):
                        classify.classify(target)
                        read += 1
    left = sum(1 for t in new if t.unread)
    print(f"[*][InjectionPoints] {len(waiting)} form(s) from the graph: {read} read again on {len(pages)} page(s), "
          f"{left} not found there and left alone, {len(waiting) - read - left} tested with values by type")


def _services(pages: list, cfg: Config, ask) -> list:
    """The pages that answer with the description of a SOAP service, and what it offers."""
    def one(page: Target):
        answer = ask(soap.description_url(page))
        found = soap.operations(answer.content) if answer else None
        return {"baseurl": page.baseurl, "path": page.path, "operations": found} if found else None

    if not pages:
        return []
    with ThreadPoolExecutor(max_workers=min(cfg.workers, len(pages)), thread_name_prefix="injection") as pool:
        return [service for service in pool.map(one, pages) if service]


def _test(combined_result: dict, settings: dict, cfg: Config, targets: list, pages: list, technologies: dict,
          posts: client.Posts) -> Tests:
    from recon.helpers import circuit_breaker as cb

    scope = cb.scope((), label="InjectionPoints", unit="host(s)", name_hosts=False)
    guard = build_guard(combined_result, settings)
    budget = client.Budget(cfg.total)
    probe = client.GatedProber(
        settings, guard=guard, timeout=cfg.timeout, rps=cfg.rps, breaker_scope=scope,
        roe_excluded=_roe_excluded(settings), pacer=client.pacer(cfg.rps), tool=SOURCE)

    def ask(url: str):
        return client.fetch(probe, budget, url, login=cfg.login, open_now=lambda: _window_open(settings))

    _read_forms(targets, cfg, guard, ask)
    works, skipped = plan(targets, cfg, guard,
                          lambda by_host: _jev_rank(by_host, cfg, settings, combined_result))
    chosen = sum(len(w.fields) for w in works)
    cut = sum(1 for reason in skipped.values() if reason == "budget")
    print(f"[*][InjectionPoints] {sum(len(t.open_fields()) for t in targets)} field(s) on "
          f"{len({_host(t.baseurl) for t in targets})} host(s): {chosen} to test, "
          f"{len(skipped) - cut} skipped, {cut} over the budget")
    messages = MessageList()
    if not messages.loaded:
        _note_degraded("the list of known messages could not be read")
        print("[!][InjectionPoints] the list of known messages could not be read: fewer proofs this run")
    # Before the fields: at most a few requests per host, which a spent budget would never leave.
    services = _services(soap.candidates(pages, guard) if cfg.soap else [], cfg, ask)
    if services:
        print(f"[+][InjectionPoints] {len(services)} SOAP service(s) list their operations")
    hosts, progress = _Hosts(), _Progress(chosen, budget)
    failed: list = []

    def one(work: Work) -> list:
        try:
            tested = _test_page(work, cfg, probe, budget, posts, hosts, messages,
                                sorted(technologies.get(work.target.baseurl) or ()),
                                lambda: _window_open(settings))
        except Exception as e:  # noqa: BLE001 - one page never costs the others
            failed.append(cb.host_key(work.target.baseurl))
            print(f"[!][InjectionPoints] one page failed ({type(e).__name__}): its fields are not tested")
            return []
        progress.add(len(work.fields))
        return tested

    results: dict = {}
    if works:
        with ThreadPoolExecutor(max_workers=min(cfg.workers, len(works)),
                                thread_name_prefix="injection") as pool:
            for tested in pool.map(one, works):
                results.update({_key(t.target, t.field): t for t in tested})
    scope.finish(SOURCE, host_source=SOURCE, log=False)
    by_key = {_key(t, f): t for t in targets for f in t.open_fields()}
    unchecked = set(failed)
    unchecked |= {cb.host_key(by_key[k].baseurl) for k, reason in skipped.items() if reason in _NOT_CHECKED}
    unchecked |= {cb.host_key(t.target.baseurl) for t in results.values()
                  if t.result == "blocked" or t.reason in _NOT_CHECKED}
    if unchecked:
        _note_degraded("some fields were not tested", hosts=sorted(unchecked))
    return Tests(results, skipped, services, chosen, budget.sent, messages.loaded)


def in_scope(combined_result: dict, settings: dict):
    """url -> bool: the run's hosts minus the RoE exclusions, without a DNS
    lookup, so that labelling stays silent."""
    from recon.main_recon_modules.js_recon import _endpoint_probe_scope, _in_probe_scope

    by_url = (combined_result.get("http_probe") or {}).get("by_url") or {}
    reached = [{"url": str(e.get("url") or u)} for u, e in by_url.items() if isinstance(e, dict)]
    scope = _endpoint_probe_scope(combined_result, reached, settings)
    return lambda url: _in_probe_scope(url, scope)


def _tests_or_none(combined_result: dict, settings: dict, targets: list, pages: list, technologies: dict,
                   posts: client.Posts):
    """The test phase, when a switch asks for it and the engagement allows it now. Its
    failure costs the results, never the labels."""
    cfg = config(settings)
    if not cfg.tests:
        return None
    if not _window_open(settings):
        _note_degraded("RoE time window")
        print("[!][InjectionPoints] outside the RoE time window: fields labelled, nothing tested")
        return None
    try:
        return _test(combined_result, settings, cfg, targets, pages, technologies, posts)
    except Exception as e:  # noqa: BLE001
        _note_degraded("the tests of the injection point scan failed")
        print(f"[!][InjectionPoints] Error ({type(e).__name__}) - fields labelled, no test result this run")
        return None


def _run(combined_result: dict, settings: dict, started: str, posts: client.Posts) -> dict:
    found = collect.collect(combined_result)
    allowed = in_scope(combined_result, settings)
    targets = [t for t in found.targets if allowed(t.url)]
    for target in targets:
        classify.classify(target)
    pages = [p for p in found.pages if allowed(p.url)]
    fetch = _jev_ssrf(targets, settings, combined_result)
    tests = _tests_or_none(combined_result, settings, targets, pages, found.technologies, posts)
    notes = _jev_errors(tests, settings, combined_result)

    if "resource_enum" in ((combined_result.get("metadata") or {}).get("phase_errors") or {}):
        # Fewer fields were found, not fewer exist.
        _note_degraded("the crawl failed")
    fields, findings, counts = [], [], Counter()
    skips: Counter = Counter()
    for target in targets:
        for field in target.open_fields():
            key = _key(target, field)
            result, reason, at = _result_of(tests, key)
            fields.append(normalizers.field_entry(target, field, result, reason, at, notes.get(key)))
            counts[result] += 1
            skips[reason] += result == "skipped"
            if classify.is_ssrf_lead(field):
                findings.append(normalizers.ssrf_lead(target, field, fetch.get(key)))
            done = tests.results.get(key) if tests else None
            for verdict in done.verdicts if done else ():
                findings += [normalizers.tested_finding(target, field, lead, verdict.slot.where)
                             for lead in verdict.leads]
    if fetch:
        order_leads(findings)
    result = normalizers.build_result(
        findings=findings, fields=fields, posts=posts.rows(), services=tests.services if tests else [],
        endpoints=_endpoints(targets),
        summary={"targets": len(targets), "names_dropped": found.dropped_names,
                 "tested": counts["quiet"] + counts["reacted"], "quiet": counts["quiet"],
                 "reacted": counts["reacted"], "blocked": counts["blocked"],
                 "skipped": {r: n for r, n in sorted(skips.items()) if n},
                 "requests_sent": tests.sent if tests else 0,
                 "messages_loaded": tests.messages_loaded if tests else True,
                 "format_unknown": sum(1 for t in targets if not t.body_format
                                       and any(f.position == collect.BODY for f in t.open_fields())),
                 "started_at": started, "finished_at": _now()})
    _print_summary(result["summary"], tests, len(fields), len({t.baseurl for t in targets}))
    return result


def _endpoints(targets: list) -> list:
    """What a partial run cannot read again: how a page expects its body, and whether a
    form's button or hidden value says that it deletes, cancels, sends."""
    rows = []
    for t in targets:
        row = {"body_format": t.body_format} if t.body_format in ("json", "form") else {}
        if t.is_form and not t.unread:
            row["changes_state"] = safety.acts(t)
        if row:
            rows.append({"baseurl": t.baseurl, "path": t.path, "method": t.method, **row})
    return rows


def _result_of(tests, key: tuple) -> tuple:
    """(result, reason, tested at). Empty when no test asked for this field: an earlier
    result stays."""
    if tests is None:
        return "", "", ""
    done = tests.results.get(key)
    if done is not None:
        return done.result, done.reason, done.at
    return ("skipped", tests.skipped[key], _now()) if key in tests.skipped else ("", "", "")


def _print_summary(s: dict, tests, fields: int, hosts: int) -> None:
    if tests is None:
        print(f"[*][InjectionPoints] {fields} field(s) on {hosts} host(s) labelled, nothing sent")
    else:
        print(f"[*][InjectionPoints] {s['tested']} of {tests.chosen} field(s) tested, "
              f"{s['requests_sent']} request(s)")
        if s["posts_sent"]:
            print(f"[*][InjectionPoints] {s['posts_sent']} of them were POST: the pages are listed in "
                  "Red Zone > Injection Points > Form tests")
        if s["blocked"]:
            print(f"[!][InjectionPoints] {s['blocked']} field(s) blocked by the site: not checked, not clean")
    if s["leads"] or s["findings"]:
        print(f"[+][InjectionPoints] {s['leads']} lead(s) for the agent, {s['findings']} proven finding(s)")
    else:
        print("[-][InjectionPoints] no injection point found")


def run_injection_point_scan(combined_result: dict, settings: dict) -> dict:
    """Mutate combined_result["injection_point_scan"] in place and return combined_result.

    Shared entry of the full pipeline AND partial recon. Never raises.
    """
    settings = settings or {}
    if not settings.get("INJECTION_POINT_SCAN_ENABLED", False):
        print("[-][InjectionPoints] disabled")
        return combined_result
    started, posts = _now(), client.Posts()
    try:
        combined_result[SOURCE] = _run(combined_result, settings, started, posts)
    except Exception as e:  # noqa: BLE001
        # Type only: a message can quote a URL. Degraded, or the prune would
        # delete last run's findings as gone.
        _note_degraded("the injection point scan failed")
        print(f"[!][InjectionPoints] Error ({type(e).__name__}) - no results this run")
        combined_result[SOURCE] = normalizers.build_result(
            summary={"started_at": started, "finished_at": _now()}, posts=posts.rows(), error=type(e).__name__)
    return combined_result


def run_injection_point_scan_isolated(combined_result: dict, settings: dict) -> TopLevelKeys:
    """Thread-safe: deep-copies first and returns only this tool's payload and its own Jev
    decision records (merged per hook by _merge_isolated_result)."""
    snapshot = copy.deepcopy(combined_result)
    run_injection_point_scan(snapshot, settings)
    out = TopLevelKeys(injection_point_scan=snapshot.get(SOURCE, {}))
    shadow = {hook: rec for hook, rec in (snapshot.get("jev_shadow") or {}).items() if hook in JEV_HOOKS}
    if shadow:
        out["jev_shadow"] = shadow
    return out
