"""A Core plugin's graph methods join Neo4jClient, after the core's and never over them."""
import sys
from pathlib import Path
from unittest import mock

import pytest

from core_plugin_example_tree import EXAMPLE_ID, add_example, add_plugin, add_service, flip_one_byte, write_record


def mixin(body: str, name="Mixin", bases="") -> str:
    return f"class {name}{bases}:\n    {body}\n\ndef register(hooks):\n    hooks.add_mixin({name})\n"


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Builds the client class again, as a new process would, with these plugins installed."""
    monkeypatch.setenv("REDAMON_CORE_PLUGINS_DIR", str(tmp_path))

    def build(*entries):
        write_record(tmp_path, *entries)
        for name in [n for n in sys.modules if n.split(".")[0] in ("graph_db", "core_hooks") or
                     n.startswith("core_plugin_") and n != "core_plugin_example_tree"]:
            monkeypatch.delitem(sys.modules, name)
        from core_hooks._runtime.loader import load_service
        from graph_db.neo4j_client import Neo4jClient
        refused = load_service("graph_db", None).refused
        return Neo4jClient, {r.id: r.reason for r in refused}
    build.root = tmp_path
    return build


def test_without_a_plugin_the_client_is_the_cores(client):
    built, refused = client()
    assert refused == {}
    assert [c.__name__ for c in built.__mro__[1:3]] == ["BaseMixin", "ReconMixin"]
    assert not [c for c in built.__mro__ if c.__module__.startswith("core_plugin_")]


def test_the_examples_read_is_scoped_to_the_project(client):
    built, refused = client(add_example(client.root))
    assert refused == {}
    asked = {}

    class Session:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def run(self, query, **params):
            asked.update(params, query=query)
            return self
        def single(self): return {"found": 3}

    instance = object.__new__(built)
    instance.driver = type("Driver", (), {"session": lambda self: Session()})()
    assert instance.count_example_nodes("u1", "p1") == 3
    assert (asked["user_id"], asked["project_id"]) == ("u1", "p1")
    assert "user_id: $user_id" in asked["query"] and "project_id: $project_id" in asked["query"]


@pytest.mark.parametrize("body,reason", [
    ("def prune_unseen_findings(self): pass", "collision:prune_unseen_findings"),
    ("def __init__(self): pass", "collision:__init__"),
    ("def __enter__(self): pass", "collision:__enter__"),
    ("driver = property(lambda self: None)", "collision:driver"),
])
def test_a_method_the_client_has_is_never_replaced(client, body, reason):
    built, refused = client(add_service(client.root, "demo", "graph_db", mixin(body)))
    assert refused == {"demo": reason}
    assert not [c for c in built.__mro__ if c.__module__.startswith("core_plugin_")]


def test_an_inherited_name_counts_too(client):
    code = "class Base:\n    def verify_connection(self): return True\n\n" + mixin("pass", bases="(Base)")
    assert client(add_service(client.root, "demo", "graph_db", code))[1] == {"demo": "collision:verify_connection"}


def test_two_plugins_with_one_name_keep_the_first(client):
    first = add_service(client.root, "first", "graph_db", mixin("def shared(self): return 'first'"))
    second = add_service(client.root, "second", "graph_db", mixin("def shared(self): return 'second'"))
    built, refused = client(first, second)
    assert refused == {"second": "collision:shared"} and built.shared(None) == "first"


def test_a_class_that_cannot_be_combined_is_refused(client):
    code = mixin("__slots__ = ('a',)", name="A").replace("def register", "class B:\n    __slots__ = ('b',)\n\ndef register")
    code += "    hooks.add_mixin(B)\n"
    refused = client(add_service(client.root, "demo", "graph_db", code))[1]
    assert set(refused) == {"demo"}


def test_a_changed_file_leaves_the_plugin_out(client):
    entry = add_example(client.root)
    flip_one_byte(client.root / EXAMPLE_ID / "python/graph_db/__init__.py")
    built, refused = client(entry)
    assert refused == {EXAMPLE_ID: "tree_hash_mismatch"} and not hasattr(built, "count_example_nodes")


def test_an_image_without_the_contract_has_the_cores_client(client, monkeypatch):
    """The GVM and GitHub-hunt images carry graph_db and no core_hooks."""
    for name in [n for n in sys.modules if n.split(".")[0] in ("graph_db", "core_hooks")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "core_hooks", None)
    from graph_db.neo4j_client import Neo4jClient
    assert Neo4jClient.__mro__[1].__name__ == "BaseMixin"


def test_every_attribute_the_client_sets_is_reserved(client, monkeypatch):
    built, _ = client()
    from graph_db import core_plugin_mixins
    from graph_db.mixins import base_mixin
    monkeypatch.setattr(base_mixin, "GraphDatabase", mock.MagicMock())
    monkeypatch.setattr(base_mixin, "init_schema", lambda session: None)
    assert set(vars(built("bolt://x", "u", "p"))) == core_plugin_mixins._CLIENT_ATTRIBUTES


class _Asked:
    """A driver that only writes down what it was asked."""

    def __init__(self):
        self.queries = []

    def session(self): return self
    def __enter__(self): return self
    def __exit__(self, *a): return False

    def run(self, query, **params):
        self.queries.append(query)
        return self

    def single(self): return {"deleted": 0}
    def __getitem__(self, key): return 0


@pytest.mark.parametrize("loads", [True, False])
def test_a_scan_does_not_clear_a_plugins_own_nodes(client, loads):
    """Its own stage may not run again: the plugin can be locked, or be left out of this service."""
    entry = add_example(client.root)
    if not loads:
        flip_one_byte(client.root / EXAMPLE_ID / "python/graph_db/__init__.py")
    built, refused = client(entry)
    assert (refused == {}) is loads
    instance = object.__new__(built)
    instance.driver = _Asked()
    instance._sweep_orphan_reference_nodes = lambda session: 0
    instance.clear_recon_data("u1", "p1")
    [query] = instance.driver.queries
    assert "OR n:`ExampleNote`)" in query and "n:`GithubHunt`" in query


def test_without_a_plugin_a_scan_clears_what_it_always_did(client):
    built, _ = client()
    from graph_db.core_plugin_mixins import plugin_labels
    from graph_db.mixins.base_mixin import _PRESERVED_LABEL_PREDICATE
    instance = object.__new__(built)
    instance.driver = _Asked()
    instance._sweep_orphan_reference_nodes = lambda session: 0
    instance.clear_recon_data("u1", "p1")
    assert plugin_labels() == () and f"AND NOT ({_PRESERVED_LABEL_PREDICATE})\n" in instance.driver.queries[0]


def test_a_label_that_is_no_label_is_never_written_into_a_query(client):
    entry = add_plugin(client.root, "demo", {}, owns={"graphLabels": ["Demo", "X`) OR true //", 3]})
    client(entry)
    from graph_db.core_plugin_mixins import plugin_labels
    assert plugin_labels() == ("Demo",)
