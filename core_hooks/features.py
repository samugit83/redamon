"""Whether a feature of a Core plugin may start new work.

The webapp decides it (webapp/src/lib/corePlugins/featureCheck.ts); this asks. Anything but a clear yes is
a no: an unreachable webapp, a missing key, an odd answer. So never ask it before a safety action (a
stop, a delete, an export), which must work whatever the plugin's state.
"""
from __future__ import annotations

import json
import logging
import os
import re
import urllib.request
from typing import Any, Mapping, Optional

logger = logging.getLogger(__name__)

_FEATURE_NAME = re.compile(r"[a-z][a-z0-9_]{1,39}")

#: The webapp gives the agent and the orchestrator 5 s each, at once, before it answers.
_TIMEOUT_S = 10.0
_MAX_ANSWER = 4096


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would take the internal key to another address."""

    def redirect_request(self, *args, **kwargs):
        return None


# No proxy either: the webapp is a neighbour on the same network, whatever HTTP_PROXY says.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def core_feature_available(feature: str, *, payload: Optional[Mapping[str, Any]] = None) -> bool:
    """True only when the webapp says that `feature` may start new work.

    `payload` is the project's settings as the webapp sent them, when the caller already has them: a
    scan container holds no key for the question, so there the answer is in the payload's
    `coreFeatures` or it is no. Without a payload this waits for the webapp, up to 10 seconds: call
    it through `asyncio.to_thread` from a coroutine.
    """
    if not isinstance(feature, str) or not _FEATURE_NAME.fullmatch(feature):
        return False
    if payload is not None:
        known = payload.get("coreFeatures") if isinstance(payload, Mapping) else None
        return isinstance(known, Mapping) and known.get(feature) is True
    key = os.environ.get("INTERNAL_API_KEY", "")
    if not key:
        return False
    base = os.environ.get("WEBAPP_API_URL") or "http://webapp:3000"
    try:
        request = urllib.request.Request(
            f"{base.rstrip('/')}/api/internal/core-hooks/features?feature={feature}",
            headers={"X-Internal-Key": key})
        with _opener.open(request, timeout=_TIMEOUT_S) as response:
            if response.status != 200:
                return False
            answer = json.loads(response.read(_MAX_ANSWER))
    except Exception as e:  # noqa: BLE001 - whatever went wrong, the answer is no
        logger.warning("[core-plugins] could not ask whether %s is available: %s", feature, type(e).__name__)
        return False
    return isinstance(answer, dict) and answer.get("feature") == feature and answer.get("available") is True
