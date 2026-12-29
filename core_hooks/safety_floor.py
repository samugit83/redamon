"""What works whatever the state of a Core plugin's access, and what holds back its removal.

Code, not data: the two lists of a manifest (`alwaysAvailable`, `removalRefusedWhile`) are only added to
these, so a plugin that declares nothing still can't lock a person out of their own results. The same
lists as webapp/src/lib/corePlugins/safetyFloor.ts (safetyFloor.parity.test.ts).
"""
from __future__ import annotations

from typing import Iterable

CORE_ALWAYS_AVAILABLE = ("delete", "export", "paste_key", "read", "remove", "remove_and_delete_data")

CORE_REMOVAL_REFUSED_WHILE = ("work_running",)


def always_available(action: str, declared: Iterable[str] = ()) -> bool:
    """Whether `action` runs even while the plugin is locked; `declared` is its manifest's list."""
    return action in CORE_ALWAYS_AVAILABLE or action in declared


def removal_refused_while(declared: Iterable[str] = ()) -> list[str]:
    """Every condition under which the plugin may not be removed, the core's first."""
    return list(dict.fromkeys((*CORE_REMOVAL_REFUSED_WHILE, *declared)))
