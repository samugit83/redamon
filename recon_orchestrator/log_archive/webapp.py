"""The webapp's answer to "who owns these logs": POST /api/internal/logs/lookup.

The migration, the orphan sweep and the gone-projects sweep move or delete files
on this answer, so it is all or nothing: a missing URL or key, a refused batch,
a transport error or a malformed answer makes the whole lookup None, and the
caller then moves and deletes nothing. A partial answer would read as "no
conversation" for the sessions of the batch that failed.
"""
from __future__ import annotations

import logging
from typing import Iterable, Optional

import webapp_client

logger = logging.getLogger(__name__)

LOOKUP_PATH = "/api/internal/logs/lookup"
# The route's own limits: at most 500 ids per array, each 1-200 characters.
BATCH = 500
MAX_ID_LENGTH = 200
TIMEOUT_S = 30.0


def askable(value) -> bool:
    """An id the route accepts. Anything else is never asked, so its owner stays unknown."""
    return isinstance(value, str) and 1 <= len(value) <= MAX_ID_LENGTH


def _batches(ids: list):
    for start in range(0, len(ids), BATCH):
        yield ids[start:start + BATCH]


def _well_formed(answer) -> bool:
    if not isinstance(answer, dict):
        return False
    sessions, projects = answer.get("sessions"), answer.get("projects")
    return (isinstance(sessions, dict) and isinstance(projects, dict)
            and all(isinstance(k, str) and isinstance(v, str) for k, v in sessions.items())
            and all(isinstance(k, str) and isinstance(v, bool) for k, v in projects.items()))


def lookup(session_ids: Iterable[str] = (), project_ids: Iterable[str] = ()) -> Optional[dict]:
    """{"sessions": {session id: project id}, "projects": {project id: exists}} for
    the ids asked (ids the route would refuse are left out), merged over batches
    of BATCH; None when any part of it could not be answered. Blocking."""
    sessions = sorted({s for s in session_ids if askable(s)})
    projects = sorted({p for p in project_ids if askable(p)})
    merged: dict = {"sessions": {}, "projects": {}}
    if not sessions and not projects:
        return merged
    base, key = webapp_client.webapp_base(), webapp_client.internal_key()
    if not base or not key:
        logger.warning("[logs] the webapp lookup is unavailable: WEBAPP_API_URL or INTERNAL_API_KEY "
                       "is not set for the orchestrator")
        return None
    url = f"{base}{LOOKUP_PATH}"
    requests = [{"sessionIds": chunk} for chunk in _batches(sessions)] \
        + [{"projectIds": chunk} for chunk in _batches(projects)]
    for payload in requests:
        answer = webapp_client.request_json(url, key, "POST", payload, TIMEOUT_S, "logs")
        if not _well_formed(answer):
            return None
        asked = set(payload.get("sessionIds", ())) | set(payload.get("projectIds", ()))
        merged["sessions"].update({s: p for s, p in answer["sessions"].items() if s in asked})
        merged["projects"].update({p: e for p, e in answer["projects"].items() if p in asked})
    return merged
