"""Drop the driver's warning about a declared property no node holds yet.

Neo4j warns ("property key does not exist", GQL status 01N52) whenever a query
names a property key the database has never stored. RedAmon reads many that only
some scans write, always through coalesce() or a NULL test: openapi_declared on a
project that imported no API document, agent_anchor_state before any agent
finding was anchored. Each such read logged a multi-line warning into the scan's
log on most projects. A property the graph schema declares
(graph_db/schema_sections.md) is not a typo, so its warning is dropped here; any
other name still warns, which keeps a misspelt key visible.
"""
from __future__ import annotations

import logging
import re

NOTIFICATION_LOGGER = "neo4j.notifications"
# The GQL wording (Neo4j 5.23+), then the classic notification's.
_MISSING_PROPERTY = (
    re.compile(r"The property `([^`]+)` does not exist"),
    re.compile(r"the missing property name is: ([A-Za-z_][A-Za-z0-9_]*)"),
)
_declared: frozenset | None = None


def declared_properties() -> frozenset:
    """Every property name the schema declares, on any label."""
    global _declared
    if _declared is None:
        from graph_db.schema_catalog import LABELS, label_properties
        _declared = frozenset(name for label in LABELS for name in label_properties(label))
    return _declared


def missing_property(record: logging.LogRecord) -> str | None:
    """The property a missing-property notification names, or None for any other record."""
    printer = record.args[0] if isinstance(record.args, tuple) and record.args else None
    notification = getattr(printer, "notification", None)
    text = str(getattr(notification, "status_description", None)
               or getattr(notification, "description", None) or "")
    for pattern in _MISSING_PROPERTY:
        found = pattern.search(text)
        if found:
            return found.group(1)
    return None


class DeclaredPropertyFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            name = missing_property(record)
            return name is None or name not in declared_properties()
        except Exception:  # noqa: BLE001 - a filter that fails must not hide the warning
            return True


def quiet_declared_property_warnings() -> None:
    """Install the filter on the driver's notification logger, once."""
    logger = logging.getLogger(NOTIFICATION_LOGGER)
    if not any(isinstance(f, DeclaredPropertyFilter) for f in logger.filters):
        logger.addFilter(DeclaredPropertyFilter())
