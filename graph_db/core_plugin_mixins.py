"""The graph mixins the installed Core plugins add to `Neo4jClient`.

A scanner image that carries no `core_hooks` has no Core plugin, and its client is the core's.
"""
from __future__ import annotations

import re

try:
    from core_hooks._runtime.loader import LoadResult, Refusal, load_service, owned_names
    from core_hooks.graph import GraphHooks
except ModuleNotFoundError as e:
    if (e.name or "").split(".")[0] != "core_hooks":
        raise
    load_service = None

# What Python puts in every class body.
_CLASS_ATTRIBUTES = frozenset({"__module__", "__doc__", "__dict__", "__weakref__", "__qualname__",
                               "__annotations__", "__static_attributes__", "__firstlineno__"})
# What BaseMixin.__init__ sets on the client: a property of that name would make it fail.
_CLIENT_ATTRIBUTES = frozenset({"uri", "user", "password", "driver"})


_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_]*")


def plugin_labels() -> tuple[str, ...]:
    """The node labels that are an installed plugin's own, safe to write into a query."""
    return tuple(label for label in owned_names("graphLabels") if _LABEL.fullmatch(label)) if load_service else ()


def _names(mixin: type) -> set[str]:
    return {name for cls in mixin.__mro__[:-1] for name in vars(cls)} - _CLASS_ATTRIBUTES


def plugin_mixins(*core: type) -> tuple[type, ...]:
    """The installed plugins' mixins, to list after `core` in the client's bases. A plugin with a
    mixin that would replace a method, or that cannot be combined, is left out whole."""
    if load_service is None:
        return ()
    accepted: list[type] = []

    def accept(hooks: GraphHooks) -> None:
        joined = list(accepted)
        for mixin in hooks.mixins:
            taken = sorted(n for n in _names(mixin)
                           if (n.startswith("__") and n.endswith("__")) or n in _CLIENT_ATTRIBUTES
                           or any(hasattr(c, n) for c in (*core, *joined)))
            if taken:
                raise Refusal(f"collision:{taken[0]}")
            joined.append(mixin)
            try:
                type("_Client", (*core, *joined), {})
            except TypeError:
                raise Refusal(f"mixin:{mixin.__name__}") from None
        accepted[:] = joined

    load_service("graph_db", GraphHooks, accept)
    return tuple(accepted)


def result() -> LoadResult:
    """What loading them gave, for a service that reports it."""
    from graph_db import neo4j_client  # noqa: F401 - building the client class loads them
    return load_service("graph_db", GraphHooks)
