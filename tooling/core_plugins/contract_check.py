#!/usr/bin/env python3
"""Check that the Python of a Core plugin keeps to the contract. It imports only RedAmon's hooks,
the modules in core_hooks/allowed_imports.yaml, the standard library, installed packages and itself,
and it uses no hook in a way that the example plugin does not, because only those ways are tested.

    python3 tooling/core_plugins/contract_check.py <plugin folder>

Prints one line per refusal and exits 1. The code is parsed, never run. It keeps an honest plugin
inside the contract, so that a change of RedAmon's own modules cannot break it; it is no sandbox. The
webapp's half is webapp/scripts/core-plugin-contract-check.mjs.
"""
from __future__ import annotations

import ast
import json
import sys
from collections.abc import Iterator
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for folder in (REPO, REPO / "tooling/scripts"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from core_hooks_snapshot import allowed_imports  # noqa: E402

HOOKS = "core_hooks"
EXAMPLE = REPO / "tests/fixtures/core_plugin_example"
#: Each value of these is a hook of its own: another place of the scan, another kind of route.
_BY_VALUE = {"ReconStage.place", "OrchestratorHooks.add_route.method"}
#: Where RedAmon's own top-level modules are: each folder is on some service's path.
ROOTS = (".", "agentic", "recon", "recon_orchestrator", "mcp/servers", "services", "services/*", "scanners", "scanners/*")
#: Folders of it with no Python file of their own. What is under them can still be imported.
_NAMESPACES = {"services", "scanners", "tooling"}
#: They reach what this check would never see, or a network path RedAmon does not control.
REFUSED = {"importlib", "imp", "runpy", "pkgutil", "builtins", "ctypes", "_ctypes", "socket", "_socket"}
_REFUSED_CALLS = {"__import__", "eval", "exec", "compile"}
#: An image's code runs in a container of its own.
_ELSEWHERE = {"images", "docs"}
#: No package holds them, so a service never sees them.
_NOT_PACKED = {"tests", "__pycache__"}


def core_modules() -> frozenset[str]:
    found = set()
    for root in ROOTS:
        for folder in REPO.glob(root) if "*" in root else [REPO / root]:
            for path in folder.iterdir():
                if path.suffix == ".py" or path.is_dir() and next(path.glob("*.py"), None):
                    found.add(path.stem)
    # A folder named like a standard module does not make that module RedAmon's.
    return frozenset((found | _NAMESPACES) - set(sys.stdlib_module_names) - {HOOKS})


class Contract:
    """The names and arguments of the hooks, as core_hooks/contract.snapshot.json has them."""

    def __init__(self) -> None:
        snapshot = json.loads((REPO / HOOKS / "contract.snapshot.json").read_text(encoding="utf-8"))
        #: "AgentTool" or "AgentHooks.add_tool": its arguments, in order.
        self.arguments: dict[str, list[str]] = {}
        #: "add_tool": "AgentHooks.add_tool". No two hooks objects share a method.
        self.methods: dict[str, str] = {}
        self.names: set[str] = set()
        for entries in snapshot["python"].values():
            self.names |= {key for key in entries if key.isidentifier()}
            for key, what in entries.items():
                if what == "dataclass":
                    self.arguments[key] = [k.partition(".")[2] for k in entries if k.startswith(f"{key}.")]
                elif key.endswith(")") or ".add_" not in key:
                    continue
                else:
                    self.methods[key.partition(".")[2]] = key
                    self.arguments[key] = [k[len(key) + 1:-1] for k in entries if k.startswith(f"{key}(")]


class _Check(ast.NodeVisitor):
    def __init__(self, depth: int, core: frozenset[str], allowed: dict[str, dict], contract: Contract) -> None:
        self.depth, self.core, self.allowed, self.contract = depth, core, allowed, contract
        self.found: list[tuple[int, str]] = []
        self.sys_names: set[str] = set()
        #: The names in this file that are RedAmon's: only to be used, never to be changed.
        self.core_names: set[str] = set()
        #: The names of the contract that this file imports, by what it calls them.
        self.hooks: dict[str, str] = {}
        #: Each use of a hook, and the first line that has it.
        self.uses: dict[str, int] = {}

    def say(self, node: ast.AST, what: str) -> None:
        self.found.append((node.lineno, what))

    def _module(self, node: ast.AST, module: str) -> bool:
        """Whether it is RedAmon's own, and may be imported."""
        top = module.partition(".")[0]
        if top in REFUSED:
            self.say(node, f"imports {module}")
        elif top == HOOKS:
            if any(part.startswith("_") for part in module.split(".")):
                self.say(node, f"imports {module}, which is not part of the contract")
            return True
        elif module in self.allowed:
            return True
        elif top.startswith("core_plugin_"):
            self.say(node, f"imports {module}: its own package by a dot, and another plugin's never")
        elif top in self.core:
            self.say(node, f"imports {module}, a module of RedAmon that core_hooks/allowed_imports.yaml does not list")
        return False

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name.partition(".")[0]
            if self._module(node, alias.name):
                self.core_names.add(bound)
                if alias.name in self.allowed:
                    self.say(node, f"imports {alias.name} whole: name what it takes from it")
            if alias.name == "sys":
                self.sys_names.add(bound)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level:
            if node.level > self.depth:
                self.say(node, "imports from outside its own package")
            return
        module = node.module or ""
        ours = self._module(node, module)
        for alias in node.names:
            if ours:
                self.core_names.add(alias.asname or alias.name)
                if module.startswith(f"{HOOKS}.") and alias.name in self.contract.names:
                    self.hooks[alias.asname or alias.name] = alias.name
                    self.uses.setdefault(alias.name, node.lineno)
                if alias.name == "*" or module in self.allowed and alias.name not in self.allowed[module]:
                    self.say(node, f"imports {alias.name} from {module}, which is not on the list")
                elif module == HOOKS and alias.name.startswith("_"):
                    self.say(node, f"imports {module}.{alias.name}, which is not part of the contract")
            elif module == "sys" and alias.name in ("modules", "*"):
                self.say(node, "uses sys.modules")

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in _REFUSED_CALLS or node.id == "__builtins__":
            self.say(node, f"uses {node.id}")

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr == "__import__":
            self.say(node, "uses __import__")
        elif node.attr == "modules" and isinstance(node.value, ast.Name) and node.value.id in self.sys_names:
            self.say(node, "uses sys.modules")
        elif node.attr == "__dict__" and self._is_core(node):
            self.say(node, "reaches into a module of RedAmon")
        elif isinstance(node.ctx, ast.Store | ast.Del) and self._is_core(node):
            self.say(node, "changes a module of RedAmon")
        elif node.attr in self.contract.names and self._is_core(node):
            self.uses.setdefault(node.attr, node.lineno)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ""
        target = node.args[0] if node.args else None
        if name in ("setattr", "delattr", "vars") and target is not None and self._is_core(target):
            self.say(node, "changes a module of RedAmon" if name != "vars" else "reaches into a module of RedAmon")
        elif name == "getattr" and isinstance(target, ast.Name) and target.id in self.sys_names:
            self.say(node, "reads sys by a name")
        if isinstance(node.func, ast.Name):
            hook = self.hooks.get(name, "")
        else:
            hook = self.contract.methods.get(name) or (name if self._is_core(node.func) else "")
        if hook in self.contract.arguments:
            self._use(node, hook)
        self.generic_visit(node)

    def _use(self, node: ast.Call, hook: str) -> None:
        self.uses.setdefault(hook, node.lineno)
        if any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
            self.say(node, f"passes the arguments of {hook} unnamed, so this check cannot read them")
            return
        given = [*zip(self.contract.arguments[hook], node.args), *((k.arg, k.value) for k in node.keywords)]
        for argument, value in given:
            use = f"{hook}.{argument}"
            if use in _BY_VALUE:
                if not isinstance(value, ast.Constant):
                    self.say(node, f"{use} is not a plain text, so this check cannot read it")
                    continue
                use = f"{use}={value.value}"
            self.uses.setdefault(use, node.lineno)

    def _is_core(self, node: ast.AST) -> bool:
        while isinstance(node, ast.Attribute):
            node = node.value
        return isinstance(node, ast.Name) and node.id in self.core_names


def check_source(source: str, depth: int, core: frozenset[str], allowed: dict[str, dict],
                 contract: Contract) -> tuple[list[tuple[int, str]], dict[str, int]]:
    """The refusals of one file, and its uses of the hooks. `depth`: how many leading dots stay in
    the plugin's own package."""
    visitor = _Check(depth, core, allowed, contract)
    tree = ast.parse(source)
    # Imports first, wherever they are: a name may be used above the line that binds it.
    for node in sorted(ast.walk(tree), key=lambda n: not isinstance(n, ast.Import | ast.ImportFrom)):
        if isinstance(node, ast.Import | ast.ImportFrom):
            visitor.visit(node)
    imports = list(visitor.found)
    visitor.visit(tree)
    return sorted(set(imports + visitor.found)), visitor.uses


def _python_files(plugin: Path) -> Iterator[Path]:
    for path in sorted(plugin.rglob("*.py")):
        parts = path.relative_to(plugin).parts
        if parts[0] not in _ELSEWHERE and not _NOT_PACKED & set(parts):
            yield path


def _read(plugin: Path) -> tuple[list[str], dict[str, str]]:
    """What is refused in the plugin, and where it first uses each hook."""
    manifest = json.loads((plugin / "core-plugin.json").read_text(encoding="utf-8"))
    packages = [plugin / folder for folder in (manifest.get("services") or {}).values()]
    core = core_modules()
    allowed = {m: names for m, names in allowed_imports().items() if not m.startswith("@/")}
    contract = Contract()
    out: list[str] = []
    uses: dict[str, str] = {}
    for path in _python_files(plugin):
        where = path.relative_to(plugin).as_posix()
        package = next((p for p in packages if path.is_relative_to(p)), None)
        # One dot is the file's own folder.
        depth = len(path.relative_to(package).parts) if package else 0
        try:
            found, used = check_source(path.read_text(encoding="utf-8"), depth, core, allowed, contract)
        except (SyntaxError, UnicodeDecodeError, ValueError) as e:
            out.append(f"{where}: cannot be read as Python ({type(e).__name__})")
            continue
        out += [f"{where}:{line}: {what}" for line, what in found]
        for use, line in used.items():
            uses.setdefault(use, f"{where}:{line}")
    return out, uses


def uses_of(plugin: Path) -> set[str]:
    return set(_read(plugin)[1])


def problems(plugin: Path) -> list[str]:
    found, uses = _read(plugin)
    tested = uses_of(EXAMPLE)
    return found + [f"{where}: uses {use}, which the example plugin does not use" for use, where in uses.items() if use not in tested]


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0].startswith("-"):
        print("usage: contract_check.py <plugin folder>", file=sys.stderr)
        return 2
    try:
        found = problems(Path(argv[0]).resolve())
    except (OSError, ValueError) as e:
        print(f"contract_check: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    for line in found:
        print(line)
    print(f"python contract: {len(found)} problem(s)" if found else "python contract: ok")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
