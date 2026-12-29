"""What a Core plugin adds to the graph client: mixins whose methods join `Neo4jClient`.

A mixin follows the core's graph rules: every MERGE of a project's node carries `user_id` and
`project_id`, and every read filters on both. Its labels and properties are described to the
agent through the manifest's `generatorInputs.schema_catalog`, not here.
"""
from __future__ import annotations

__all__ = ["GraphHooks"]


class GraphHooks:
    """Passed to the graph package's `register(hooks)`."""

    def __init__(self, plugin_id: str) -> None:
        self.plugin_id = plugin_id
        self._mixins: list[type] = []

    @property
    def mixins(self) -> tuple[type, ...]:
        return tuple(self._mixins)

    def add_mixin(self, mixin: type) -> None:
        """A class whose methods use `self.driver`. A name the core client has is refused."""
        if not isinstance(mixin, type):
            raise ValueError("add_mixin takes a class")
        if mixin in self._mixins:
            raise ValueError(f"{mixin.__name__} is added twice")
        self._mixins.append(mixin)
