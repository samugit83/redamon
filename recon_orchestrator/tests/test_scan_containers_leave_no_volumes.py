"""Every scan container leaves through _discard, and only through _discard.

The recon image declares VOLUME /data and /var/run/docker.sock, so every recon and partial-recon
container gets two anonymous volumes; a remove without v=True left them on the host for good
(six in one e2e run). And a removed container's Docker log is gone for good, so _discard hands it
to the log archive first. Both hold only while nothing in container_manager.py removes a container
any other way, so the static check below refuses every other way to reach a removal: a `remove`
attribute anywhere outside _discard (called, or handed off as in functools.partial(c.remove)),
the low-level remove_container, auto_remove=, and getattr / methodcaller / attrgetter by name.
"""
import ast
import pathlib
import textwrap
import unittest
from unittest.mock import MagicMock

SRC = pathlib.Path(__file__).resolve().parent.parent / "container_manager.py"

# A non-container object in container_manager.py that may call .remove() (a list, a set),
# allowed by its receiver's name with the reason it is no container. Empty: the module
# removes nothing but containers today.
ALLOWED_REMOVE_RECEIVERS: dict = {}

_BY_NAME = ("getattr", "methodcaller", "attrgetter")
_REMOVE_NAMES = ("remove", "remove_container")


def _callee(func) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _receiver(node: ast.Attribute) -> str:
    return _callee(node.value)


class _RemovalChecker(ast.NodeVisitor):
    def __init__(self, tree, allowed):
        self.allowed = allowed
        self.scope: list = []
        self.found: list = []
        self.called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}

    def _flag(self, node, why):
        self.found.append((node.lineno, why))

    def _in_discard(self) -> bool:
        # The module-level function only: a method, nested function or lambda named
        # _discard is not the one every removal is routed through.
        return self.scope == ["_discard"]

    def _scoped(self, name, node):
        self.scope.append(name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_FunctionDef(self, node):
        self._scoped(node.name, node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        self._scoped("<lambda>", node)

    def visit_ClassDef(self, node):
        self._scoped(f"<class {node.name}>", node)

    def visit_Call(self, node):
        if any(k.arg == "auto_remove" for k in node.keywords):
            self._flag(node, "auto_remove= lets Docker remove a container behind _discard's back")
        if _callee(node.func) in _BY_NAME and any(
                isinstance(a, ast.Constant) and a.value in _REMOVE_NAMES for a in node.args):
            self._flag(node, f"{_callee(node.func)}(..., 'remove') reaches a removal by name")
        if isinstance(node.func, ast.Attribute) and node.func.attr == "remove" and self._in_discard():
            v = next((k.value for k in node.keywords if k.arg == "v"), None)
            if not (isinstance(v, ast.Constant) and v.value is True):
                self._flag(node, "_discard must remove with v=True")
        self.generic_visit(node)

    def visit_Attribute(self, node):
        if node.attr == "remove_container":
            self._flag(node, "remove_container bypasses _discard")
        elif node.attr == "remove":
            if self._in_discard():
                if id(node) not in self.called:
                    self._flag(node, "_discard must call .remove itself, not hand it off")
            elif _receiver(node) not in self.allowed:
                self._flag(node, f".remove outside _discard (in {'.'.join(self.scope) or 'module'})")
        self.generic_visit(node)

    def visit_Name(self, node):
        if node.id == "remove_container":
            self._flag(node, "remove_container bypasses _discard")


def removal_violations(source: str, allowed_receivers=None) -> list:
    """(line, reason) for every way `source` reaches a container removal outside _discard."""
    tree = ast.parse(textwrap.dedent(source))
    checker = _RemovalChecker(tree, ALLOWED_REMOVE_RECEIVERS if allowed_receivers is None
                              else allowed_receivers)
    checker.visit(tree)
    return checker.found


class ScanContainersLeaveNoVolumesTests(unittest.TestCase):
    def test_discard_removes_the_anonymous_volumes(self):
        from container_manager import _discard

        c = MagicMock()
        _discard(c)
        c.remove.assert_called_once_with(force=False, v=True)
        c = MagicMock()
        _discard(c, force=True)
        c.remove.assert_called_once_with(force=True, v=True)

    def test_no_removal_bypasses_discard(self):
        self.assertEqual(removal_violations(SRC.read_text()), [],
                         "every container removal goes through _discard (v=True, log archived first)")

    def test_every_allowed_receiver_carries_a_reason(self):
        for name, reason in ALLOWED_REMOVE_RECEIVERS.items():
            self.assertTrue(isinstance(reason, str) and reason.strip(), name)


class RemovalCheckerSelfTest(unittest.TestCase):
    """The checker catches each form, so a later edit cannot weaken it silently."""

    CLEAN_DISCARD = """
        def _discard(container, *, force=False):
            archiver = current()
            if archiver is not None:
                archiver.finalize_sync(container)
            container.remove(force=force, v=True)
    """

    def assertCaught(self, source, *, allowed=None):
        self.assertNotEqual(removal_violations(source, allowed), [], source)

    def test_the_real_shape_of_discard_passes(self):
        self.assertEqual(removal_violations(self.CLEAN_DISCARD), [])

    def test_a_remove_call_outside_discard_even_with_v_true(self):
        self.assertCaught("""
            def stop(c):
                c.remove(force=True, v=True)
        """)

    def test_a_remove_at_module_level(self):
        self.assertCaught("c.remove(v=True)\n")

    def test_v_false_or_missing_inside_discard(self):
        self.assertCaught("def _discard(c):\n    c.remove(force=True, v=False)\n")
        self.assertCaught("def _discard(c):\n    c.remove(force=True)\n")
        self.assertCaught("def _discard(c, v):\n    c.remove(v=v)\n")

    def test_a_remove_handed_off_uncalled(self):
        self.assertCaught("""
            async def stop(self, c):
                await self._run_blocking(functools.partial(c.remove, force=True))
        """)
        self.assertCaught("def _discard(c):\n    later = c.remove\n")

    def test_getattr_methodcaller_and_attrgetter_by_name(self):
        self.assertCaught('def f(c):\n    getattr(c, "remove")(v=True)\n')
        self.assertCaught('def f(c):\n    getattr(c, "remove", None)\n')
        self.assertCaught('def f(c):\n    operator.methodcaller("remove", force=True)(c)\n')
        self.assertCaught('def f(c):\n    methodcaller("remove")(c)\n')
        self.assertCaught('def f(c):\n    operator.attrgetter("remove")(c)()\n')

    def test_the_low_level_api(self):
        self.assertCaught("def f(c):\n    c.client.api.remove_container(c.id, v=True)\n")
        self.assertCaught("def f(api):\n    fn = remove_container\n")

    def test_auto_remove(self):
        self.assertCaught('def f(client):\n    client.containers.run("img", auto_remove=True)\n')
        self.assertCaught('def f(client):\n    client.containers.run("img", auto_remove=False)\n')

    def test_a_method_nested_function_or_lambda_named_discard_is_not_discard(self):
        self.assertCaught("""
            class X:
                def _discard(self, c):
                    c.remove(v=True)
        """)
        self.assertCaught("""
            def outer(c):
                def _discard(c):
                    c.remove(v=True)
        """)
        self.assertCaught("def _discard(c):\n    (lambda: c.remove(v=True))()\n")

    def test_an_allowed_receiver_passes_and_only_that_one(self):
        source = "def f(pending, c):\n    pending.remove(1)\n"
        self.assertEqual(removal_violations(source, {"pending": "a list of ids"}), [])
        self.assertCaught(source, allowed={"other": "a set"})
        self.assertCaught("def f(c):\n    c.remove(v=True)\n", allowed={"pending": "a list"})


if __name__ == "__main__":
    unittest.main()
