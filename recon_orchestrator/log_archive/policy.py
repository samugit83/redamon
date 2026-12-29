"""Each project's log policy: per group, on or off, the level, and the retention.

The webapp owns the settings and serves them at GET /api/internal/logs/policies
(fetch_from_webapp, which archiver.start installs with `set_fetcher`). Answers are
cached per project for CACHE_TTL_S. With no fetcher installed (the archive off, unit
tests) every group of every project gets the defaults: on, `normal`, 30 days.

A failed fetch falls back to the defaults. Logging is not a security gate and
the default never writes Debug, so failing open stays safe; the sweeper, which
must never delete on missing information, asks `policy_for(..., strict=True)`.
After a failure, a caller that falls back does not ask again for
RETRY_AFTER_FAILURE_S: a spawn runs on the event loop, and a webapp that hangs
would otherwise stall it once per scan started.
"""
from __future__ import annotations

import logging
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Mapping, Optional

import webapp_client

from . import layout
from .layout import valid_pid

logger = logging.getLogger(__name__)

LEVELS = ("normal", "verbose", "debug")
CACHE_TTL_S = 60.0
_WARN_INTERVAL_S = 60.0
RETRY_AFTER_FAILURE_S = 60.0

POLICIES_PATH = "/api/internal/logs/policies"
# The route takes 500 ids, but 500 ids of up to 64 characters in one query string
# would pass Node's 16 KB limit on a request's headers.
FETCH_BATCH = 100
# Short: track asks from a spawn, on the event loop.
FETCH_TIMEOUT_S = 5.0
MAX_RETENTION_DAYS = 3650
# Each group's {G} in its three Project columns, log{G}Enabled / log{G}Level /
# log{G}RetentionDays (CONTRACTS §8).
COLUMN_STEMS = {
    "recon": "Recon", "partial_recon": "PartialRecon", "gvm": "Gvm", "github_hunt": "GithubHunt",
    "trufflehog": "Trufflehog", "supply_chain": "SupplyChain", "ai_attack": "AiAttack",
    "agent": "Agent", "triage": "Triage", "codefix": "Codefix",
}


@dataclass(frozen=True)
class GroupPolicy:
    enabled: bool = True
    level: str = "normal"
    # 0 keeps an entry forever (the quota still applies).
    retention_days: int = 30


DEFAULT_GROUP_POLICY = GroupPolicy()

# Answers {project_id: {group: GroupPolicy}} for the projects asked; a project
# missing from the answer gets the defaults. Raises on any failure.
Fetcher = Callable[[list], Mapping[str, Mapping[str, GroupPolicy]]]


class PolicyUnavailable(RuntimeError):
    """The webapp did not answer and the caller asked not to fall back."""


class PolicyFetchError(RuntimeError):
    """The webapp's answer was missing, refused or malformed."""


def defaults() -> Dict[str, GroupPolicy]:
    return {group: DEFAULT_GROUP_POLICY for group in layout.GROUPS}


def _complete(answer: Optional[Mapping[str, GroupPolicy]]) -> Dict[str, GroupPolicy]:
    """Every group present, an unknown or malformed one replaced by the default."""
    out = defaults()
    for group, gp in (answer or {}).items():
        if group in out and isinstance(gp, GroupPolicy) and gp.level in LEVELS:
            out[group] = gp
    return out


def _retention_days(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return DEFAULT_GROUP_POLICY.retention_days
    # Below 0 reads as 0, "keep forever": the direction that deletes nothing.
    return max(0, min(MAX_RETENTION_DAYS, value))


def parse_project(entry: Mapping) -> Dict[str, GroupPolicy]:
    """One project's {group: GroupPolicy} from the route's columns. The route already
    clamps them; each is checked again here, and a value outside its domain reads as
    its default. A project that no longer exists (`exists: false`) gets the defaults:
    the gone-projects sweep removes its folder."""
    # A Core plugin's group has no columns: it keeps the defaults.
    out = defaults()
    if entry.get("exists") is False:
        return out
    for group, stem in COLUMN_STEMS.items():
        enabled = entry.get(f"log{stem}Enabled")
        level = entry.get(f"log{stem}Level")
        out[group] = GroupPolicy(enabled=enabled if isinstance(enabled, bool) else True,
                                 level=level if level in LEVELS else "normal",
                                 retention_days=_retention_days(entry.get(f"log{stem}RetentionDays")))
    return out


def fetch_from_webapp(project_ids: list) -> Dict[str, Dict[str, GroupPolicy]]:
    """The Fetcher of the webapp's GET /api/internal/logs/policies, in batches of
    FETCH_BATCH ids. All or nothing, like the lookup: a missing URL or key, a refused
    or failed batch, a malformed answer, or a project asked and absent from it raises
    PolicyFetchError, so the sweeper never applies a retention it did not read."""
    base, key = webapp_client.webapp_base(), webapp_client.internal_key()
    if not base or not key:
        raise PolicyFetchError("WEBAPP_API_URL or INTERNAL_API_KEY is not set for the orchestrator")
    ids = [pid for pid in dict.fromkeys(project_ids) if valid_pid(pid)]
    out: Dict[str, Dict[str, GroupPolicy]] = {}
    for start in range(0, len(ids), FETCH_BATCH):
        chunk = ids[start:start + FETCH_BATCH]
        query = urllib.parse.urlencode({"projectIds": ",".join(chunk)})
        answer = webapp_client.request_json(f"{base}{POLICIES_PATH}?{query}", key, "GET",
                                            None, FETCH_TIMEOUT_S, "logs")
        projects = answer.get("projects") if isinstance(answer, dict) else None
        if not isinstance(projects, dict):
            raise PolicyFetchError("the webapp did not answer the log policies")
        for pid in chunk:
            entry = projects.get(pid)
            if not isinstance(entry, dict):
                raise PolicyFetchError("the log policies answer lacks a project it was asked for")
            out[pid] = parse_project(entry)
    return out


class PolicyCache:
    def __init__(self, fetcher: Optional[Fetcher] = None, ttl: float = CACHE_TTL_S,
                 clock: Callable[[], float] = time.monotonic):
        self._fetcher = fetcher
        self._ttl = ttl
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: Dict[str, tuple] = {}
        self._last_warning = float("-inf")
        self._failed_at = float("-inf")

    def set_fetcher(self, fetcher: Optional[Fetcher]) -> None:
        with self._lock:
            self._fetcher = fetcher
            self._cache.clear()
            self._failed_at = float("-inf")

    def invalidate(self, project_id: Optional[str] = None) -> None:
        with self._lock:
            if project_id is None:
                self._cache.clear()
            else:
                self._cache.pop(project_id, None)

    def policy_for(self, project_id: str, *, strict: bool = False) -> Dict[str, GroupPolicy]:
        return self.policies_for([project_id], strict=strict)[project_id]

    def policies_for(self, project_ids: Iterable[str], *,
                     strict: bool = False) -> Dict[str, Dict[str, GroupPolicy]]:
        """Each project's policy, from the cache while it is fresh. With no
        fetcher every project gets the defaults. A failed fetch gives the
        defaults too, or raises PolicyUnavailable when `strict`; a strict call
        always asks, never answering from a recent failure."""
        ids = list(dict.fromkeys(project_ids))
        now = self._clock()
        with self._lock:
            fetcher = self._fetcher
            failed_recently = now - self._failed_at < RETRY_AFTER_FAILURE_S
            out = {pid: hit[1] for pid in ids
                   if (hit := self._cache.get(pid)) is not None and now - hit[0] < self._ttl}
        missing = [pid for pid in ids if pid not in out]
        if not missing:
            return out
        if fetcher is None or (failed_recently and not strict):
            out.update({pid: defaults() for pid in missing})
            return out
        try:
            answer = fetcher(missing) or {}
        except Exception as e:  # noqa: BLE001 - any failure is "the webapp did not answer"
            with self._lock:
                self._failed_at = now
            if strict:
                raise PolicyUnavailable(str(e)) from e
            self._warn(e)
            out.update({pid: defaults() for pid in missing})
            return out
        fetched = {pid: _complete(answer.get(pid)) for pid in missing}
        with self._lock:
            self._failed_at = float("-inf")
            for pid, policy in fetched.items():
                self._cache[pid] = (now, policy)
        out.update(fetched)
        return out

    def _warn(self, err: Exception) -> None:
        now = self._clock()
        if now - self._last_warning >= _WARN_INTERVAL_S:
            self._last_warning = now
            # Only fetch_from_webapp's own fixed sentences are quoted.
            why = str(err) if isinstance(err, PolicyFetchError) else type(err).__name__
            logger.warning(f"[logs] log policy unavailable ({why}); using the defaults (on, normal)")


_cache = PolicyCache()


def policy_for(project_id: str, *, strict: bool = False) -> Dict[str, GroupPolicy]:
    """{group: GroupPolicy} for every group of one project."""
    return _cache.policy_for(project_id, strict=strict)


def policies_for(project_ids: Iterable[str], *, strict: bool = False) -> Dict[str, Dict[str, GroupPolicy]]:
    return _cache.policies_for(project_ids, strict=strict)


def group_policy(project_id: str, group: str) -> GroupPolicy:
    return policy_for(project_id).get(group, DEFAULT_GROUP_POLICY)


def set_fetcher(fetcher: Optional[Fetcher]) -> None:
    """Install the fetch (fetch_from_webapp, or a test's); None restores the defaults."""
    _cache.set_fetcher(fetcher)


def invalidate(project_id: Optional[str] = None) -> None:
    _cache.invalidate(project_id)
