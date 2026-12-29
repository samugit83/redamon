"""The questions about Core plugins that only the webapp answers."""
from __future__ import annotations

import json
import logging
import os
import urllib.request
from typing import Optional
from urllib.parse import urlencode

logger = logging.getLogger(__name__)

#: The webapp gives the agent and the orchestrator 5 s each, at once, before it answers.
TIMEOUT_S = 10.0
_MAX_ANSWER = 4096


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would take the internal key to another address."""

    def redirect_request(self, *args, **kwargs):
        return None


# No proxy either: the webapp is a neighbour on the same network, whatever HTTP_PROXY says.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def ask(question: str, **about: str) -> Optional[dict]:
    """The answer of `/api/internal/core-hooks/<question>`, when it is one about `about`; None for
    anything else, whatever went wrong. Waits up to 10 seconds."""
    key = os.environ.get("INTERNAL_API_KEY", "")
    if not key:
        return None
    base = (os.environ.get("WEBAPP_API_URL") or "http://webapp:3000").rstrip("/")
    try:
        request = urllib.request.Request(f"{base}/api/internal/core-hooks/{question}?{urlencode(about)}",
                                         headers={"X-Internal-Key": key})
        with _opener.open(request, timeout=TIMEOUT_S) as response:
            if response.status != 200:
                return None
            answer = json.loads(response.read(_MAX_ANSWER))
    except Exception as e:  # noqa: BLE001 - no answer, whatever the reason
        logger.warning("[core-plugins] the webapp did not answer about %s: %s",
                       ", ".join(about.values()), type(e).__name__)
        return None
    if not isinstance(answer, dict) or any(answer.get(name) != value for name, value in about.items()):
        return None
    return answer
