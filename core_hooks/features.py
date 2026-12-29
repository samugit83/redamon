"""Whether a feature of a Core plugin may start new work.

The webapp decides it (webapp/src/lib/corePlugins/featureCheck.ts); this asks. Anything but a clear yes is
a no: an unreachable webapp, a missing key, an odd answer. So never ask it before a safety action (a
stop, a delete, an export), which must work whatever the plugin's state.
"""
from __future__ import annotations

import re
from typing import Any, Mapping, Optional

from ._runtime.webapp import ask

_FEATURE_NAME = re.compile(r"[a-z][a-z0-9_]{1,39}")


def core_feature_available(feature: str, *, payload: Optional[Mapping[str, Any]] = None) -> bool:
    """True only when the webapp says that `feature` may start new work.

    `payload` is the project's settings, when the caller already has them, as a stage of a scan does: a
    scan container holds no key for the question, so there the answer is in their `coreFeatures` or it
    is no. Without a payload this waits for the webapp, up to 10 seconds: call it through
    `asyncio.to_thread` from a coroutine.
    """
    if not isinstance(feature, str) or not _FEATURE_NAME.fullmatch(feature):
        return False
    if payload is not None:
        known = payload.get("coreFeatures") if isinstance(payload, Mapping) else None
        return isinstance(known, Mapping) and known.get(feature) is True
    answer = ask("features", feature=feature)
    return answer is not None and answer.get("available") is True
