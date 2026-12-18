"""The filter that drops Neo4j's warning about a declared property no node holds yet.

A scan's log carried a multi-line "property key does not exist" warning for
every read of a property that only some scans write (openapi_declared,
agent_anchor_state, ...). The filter drops it for a property the schema
declares and keeps it for any other name, so a misspelt key still warns.

The records are built the way the driver builds them (neo4j/_sync/work/result.py
logs a NotificationPrinter as the single argument), so a driver that changes
that shape fails here rather than letting the warnings back into the logs.

Run: python -m pytest tests/test_graph_notifications.py   (inside the agent image)
"""

import logging
import os
import sys
import unittest
from types import SimpleNamespace

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from graph_db import notifications  # noqa: E402
from graph_db.notifications import (  # noqa: E402
    NOTIFICATION_LOGGER,
    DeclaredPropertyFilter,
    quiet_declared_property_warnings,
)

GQL = ("warn: property key does not exist. The property `{}` does not exist. "
       "Verify that the spelling is correct.")
LEGACY = ("One of the property names in your query is not available in the database, "
          "make sure you didn't misspell it (the missing property name is: {})")


def _printer(description):
    try:
        from neo4j._debug._notification_printer import NotificationPrinter
    except ImportError:
        return SimpleNamespace(notification=SimpleNamespace(status_description=description))
    return NotificationPrinter(SimpleNamespace(status_description=description),
                               "MATCH (n) RETURN n.x", one_line=True)


def _record(description, args=None):
    return logging.LogRecord(
        NOTIFICATION_LOGGER, logging.WARNING, __file__, 1,
        "Received notification from DBMS server: %s",
        (_printer(description),) if args is None else args, None)


class DeclaredPropertyFilterTest(unittest.TestCase):
    def setUp(self):
        self.keep = DeclaredPropertyFilter().filter

    def test_a_declared_property_is_dropped(self):
        for name in ("openapi_declared", "openapi_declared_only",
                     "agent_anchor_state", "is_ai_framework_detected"):
            with self.subTest(name=name):
                self.assertFalse(self.keep(_record(GQL.format(name))))
                self.assertFalse(self.keep(_record(LEGACY.format(name))))

    def test_an_undeclared_property_still_warns(self):
        self.assertTrue(self.keep(_record(GQL.format("openapi_declard"))))
        self.assertTrue(self.keep(_record(LEGACY.format("no_such_property_anywhere"))))

    def test_every_other_notification_still_warns(self):
        self.assertTrue(self.keep(_record(
            "warn: label does not exist. The label `Endpont` does not exist.")))
        self.assertTrue(self.keep(_record("", args=())))
        self.assertTrue(self.keep(_record("", args=("plain text",))))

    def test_a_failing_lookup_keeps_the_warning(self):
        original = notifications.declared_properties
        notifications.declared_properties = lambda: (_ for _ in ()).throw(RuntimeError("boom"))
        try:
            self.assertTrue(self.keep(_record(GQL.format("openapi_declared"))))
        finally:
            notifications.declared_properties = original

    def test_installed_once_on_import(self):
        logger = logging.getLogger(NOTIFICATION_LOGGER)
        quiet_declared_property_warnings()
        quiet_declared_property_warnings()
        installed = [f for f in logger.filters if isinstance(f, DeclaredPropertyFilter)]
        self.assertEqual(len(installed), 1)

    def test_the_logger_drops_it_end_to_end(self):
        logger = logging.getLogger(NOTIFICATION_LOGGER)
        with self.assertLogs(NOTIFICATION_LOGGER, level=logging.WARNING) as seen:
            logger.warning("Received notification from DBMS server: %s",
                           _printer(GQL.format("openapi_declared")))
            logger.warning("Received notification from DBMS server: %s",
                           _printer(GQL.format("openapi_declard")))
        self.assertEqual(len(seen.records), 1)
        self.assertIn("openapi_declard", seen.output[0])


if __name__ == "__main__":
    unittest.main()
