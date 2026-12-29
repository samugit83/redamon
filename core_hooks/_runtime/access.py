"""Whether a Core plugin may start new work now. Not when its access has ended, nor while a Core
plugin is being installed or removed.

The webapp decides it (webapp/src/lib/corePlugins/requireCoreAccess.ts), and the core asks right
before a plugin's code would run; a plugin never asks for itself. Only a clear yes lets it run. What
works whatever the plugin's state (safety_floor.py, and the manifest's `alwaysAvailable`) is not asked.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, Optional

from ..safety_floor import always_available
from .webapp import ask

#: What a plugin's code does when it says nothing else: new work.
CHANGE = "change"
_ACTION = re.compile(r"[a-z][a-z0-9_]{1,39}")

NO_ANSWER = "RedAmon could not check whether this plugin may start new work. Try again in a moment."


def check_action(owner: str, action: str) -> None:
    """Refuses, at registration, a name that no manifest's `alwaysAvailable` could hold."""
    if not isinstance(action, str) or not _ACTION.fullmatch(action):
        raise ValueError(f"{owner}: {action!r} is not the name of an action")


def new_work_refusal(plugin_id: str, action: str, declared: Iterable[str] = ()) -> Optional[str]:
    """Why `action` may not run, or None. `declared` is the manifest's `alwaysAvailable`. It waits for
    the webapp: call it through `asyncio.to_thread` from a coroutine."""
    if always_available(action, declared):
        return None
    answer = ask("access", plugin=plugin_id, action=action)
    if answer is not None and answer.get("allowed") is True:
        return None
    reason = (answer or {}).get("error")
    return reason if isinstance(reason, str) and reason else NO_ANSWER


def may_start(plugin_id: str, settings: Mapping[str, Any]) -> bool:
    """The same from a project's settings, where the webapp says it when it gives them to a run. A
    scan's container has no other way: it holds no key to ask with."""
    allowed = settings.get("coreAccess")
    return isinstance(allowed, (list, tuple)) and plugin_id in allowed
