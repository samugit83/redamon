"""Each project's log policy: per group, on or off, the level, and the retention.

The webapp owns the settings. Until it serves them (phase 3) every group of every
project gets the defaults: on, `normal`, 30 days. The shape is the one phase 3
fills: `set_fetcher` installs a callable that answers for a list of projects,
and its answers are cached per project for CACHE_TTL_S.

A failed fetch falls back to the defaults. Logging is not a security gate and
the default never writes Debug, so failing open stays safe; the sweeper, which
must never delete on missing information, asks `policy_for(..., strict=True)`.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Mapping, Optional

from .layout import GROUPS

logger = logging.getLogger(__name__)

LEVELS = ("normal", "verbose", "debug")
CACHE_TTL_S = 60.0
_WARN_INTERVAL_S = 60.0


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


def defaults() -> Dict[str, GroupPolicy]:
    return {group: DEFAULT_GROUP_POLICY for group in GROUPS}


def _complete(answer: Optional[Mapping[str, GroupPolicy]]) -> Dict[str, GroupPolicy]:
    """Every group present, an unknown or malformed one replaced by the default."""
    out = defaults()
    for group, gp in (answer or {}).items():
        if group in out and isinstance(gp, GroupPolicy) and gp.level in LEVELS:
            out[group] = gp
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

    def set_fetcher(self, fetcher: Optional[Fetcher]) -> None:
        with self._lock:
            self._fetcher = fetcher
            self._cache.clear()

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
        defaults too, or raises PolicyUnavailable when `strict`."""
        ids = list(dict.fromkeys(project_ids))
        now = self._clock()
        with self._lock:
            fetcher = self._fetcher
            out = {pid: hit[1] for pid in ids
                   if (hit := self._cache.get(pid)) is not None and now - hit[0] < self._ttl}
        missing = [pid for pid in ids if pid not in out]
        if not missing:
            return out
        if fetcher is None:
            out.update({pid: defaults() for pid in missing})
            return out
        try:
            answer = fetcher(missing) or {}
        except Exception as e:  # noqa: BLE001 - any failure is "the webapp did not answer"
            if strict:
                raise PolicyUnavailable(str(e)) from e
            self._warn(e)
            out.update({pid: defaults() for pid in missing})
            return out
        fetched = {pid: _complete(answer.get(pid)) for pid in missing}
        with self._lock:
            for pid, policy in fetched.items():
                self._cache[pid] = (now, policy)
        out.update(fetched)
        return out

    def _warn(self, err: Exception) -> None:
        now = self._clock()
        if now - self._last_warning >= _WARN_INTERVAL_S:
            self._last_warning = now
            logger.warning(f"[logs] log policy unavailable ({type(err).__name__}); "
                           f"using the defaults (on, normal)")


_cache = PolicyCache()


def policy_for(project_id: str, *, strict: bool = False) -> Dict[str, GroupPolicy]:
    """{group: GroupPolicy} for every group of one project."""
    return _cache.policy_for(project_id, strict=strict)


def policies_for(project_ids: Iterable[str], *, strict: bool = False) -> Dict[str, Dict[str, GroupPolicy]]:
    return _cache.policies_for(project_ids, strict=strict)


def group_policy(project_id: str, group: str) -> GroupPolicy:
    return policy_for(project_id).get(group, DEFAULT_GROUP_POLICY)


def set_fetcher(fetcher: Optional[Fetcher]) -> None:
    """The phase 3 hook: install the webapp fetch (None restores the defaults)."""
    _cache.set_fetcher(fetcher)


def invalidate(project_id: Optional[str] = None) -> None:
    _cache.invalidate(project_id)
