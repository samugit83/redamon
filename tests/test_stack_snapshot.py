"""tooling/core_plugins/stack_snapshot.py: it reads a running RedAmon and changes nothing, and no
leftover of a plugin can pass for something that was kept on purpose."""
import copy
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("stack_snapshot", REPO / "tooling/core_plugins/stack_snapshot.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

ID = "example-core-plugin"
PROJECT = "p1"
OWNS = {"models": ["CorePluginInstall"], "paths": ["workspace/{project}/example/notes/"], "graphLabels": ["ExampleNote"],
        "volumes": ["example-core-plugin-data"], "logGroups": ["example"]}


class Stack:
    """Answers the tool's commands as a small stack would, and keeps them."""

    def __init__(self, installs=(), images="redamon-agent latest <none>\n<none> <none> <none>\n"):
        self.commands = []
        self.installs = installs
        self.images = images

    def __call__(self, *args, stdin=None):
        self.commands.append((args, stdin))
        return self.answer(" ".join(args), stdin)

    def answer(self, said, stdin):
        if stdin:
            return "a warning\n" + json.dumps({"tools": {"query_graph": "d1"}, "skills": {"sqli": ""}, "docs": {"Home": ""}})
        for words, text in {
            "ps -a": "redamon-agent\trunning \n", "image ls": self.images, "image inspect": "<no value> \n" * len(said.split("}} ")[-1].split()),
            "volume ls": "redamon_plugins\t\n", "network ls": "redamon-network\t\n", "inspect -f": "/r/docker-compose.yml,/r/x.yml\n",
            "FROM core_plugin_installs i": "".join(f"{row['plugin_id']}\t{json.dumps(row)}\n" for row in self.installs),
            "query_to_xml": "audit_log\t3\nprojects\t1\n", "column_name": "projects.id\ttext NO \n",
            "cypher-shell": 'line\n"Domain=4"\n', "app-paths": '{"/login/page": "app/login/page.js"}',
            "sha256sum": "aa  state/state.json\nbb  status/updater.json\n", "/workspace": f"   2 {PROJECT}/notes\n",
            "/redamon-logs": f"   5 {PROJECT}/recon/run\n",
        }.items():
            if words in said:
                return text
        return ""


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "core-plugins").mkdir()
    (tmp_path / "core-plugins/README.md").write_text("What this folder is.\n")
    (tmp_path / "webapp/prisma").mkdir(parents=True)
    (tmp_path / "webapp/prisma/schema.prisma").write_text(
        'model CorePluginInstall {\n  id String @id\n  @@map("example_notes")\n}\n\nmodel Project {\n  id String @id\n  @@map("projects")\n}\n')
    return tmp_path


@pytest.fixture
def before(repo):
    return tool.take(Stack(), repo)


def after(before, removed=True, data_deleted=False, access_key=False, operation=None, **parts):
    """The same stack later: `part` -> what it has more, or None for what is gone."""
    now = copy.deepcopy(before)
    now["plugins"][ID] = {"removed": removed, "dataDeleted": data_deleted, "owns": OWNS, "accessKey": access_key, "operation": operation}
    for part, more in parts.items():
        now["parts"][part.replace("_", " ")] |= more
    now["parts"] = {p: {k: v for k, v in names.items() if v is not None} for p, names in now["parts"].items()}
    return now


def test_every_part_is_read(before):
    parts = before["parts"]
    assert parts["containers"] == {"redamon-agent": "running "}
    assert parts["images"] == {"redamon-agent:latest": "", "(without a name)": "1"}
    assert parts["tables"] == {"audit_log": "3", "projects": "1"} and parts["graph"] == {"Domain": "4"}
    assert parts["routes"] == {"/login/page": "app/login/page.js"} and list(parts["checkout"]) == ["README.md"]
    assert parts["compose"] == {"/r/docker-compose.yml": "", "/r/x.yml": ""}
    assert parts["agent tools"] == {"query_graph": "d1"} and parts["agent docs"] == {"Home": ""}
    assert parts["workspace"] == {f"{PROJECT}/notes": "2"} and parts["logs"] == {f"{PROJECT}/recon/run": "5"}
    # The updater writes its sign of life all the time.
    assert parts["updater"] == {"state/state.json": "aa"}
    assert all(parts.values())


def test_it_only_reads(repo):
    stack = Stack()
    tool.take(stack, repo)
    for args, stdin in stack.commands:
        said = " ".join(args)
        assert args[0] in {"ps", "inspect"} or args[:2] in {("image", "ls"), ("image", "inspect"), ("volume", "ls"), ("network", "ls")} \
            or args[0] in {"exec", "run"}, said
        assert "psql" not in said or "default_transaction_read_only=on" in said
        assert "cypher-shell" not in said or "--access-mode read" in said
        assert args[0] != "run" or {"--rm", "none"} <= set(args)
        assert not stdin or "open(" not in stdin


def test_the_plugins_and_what_they_own_come_from_the_record(repo):
    rows = [{"plugin_id": ID, "removed_at": "2027-01-01", "data_deleted_at": None, "owns": OWNS}, {"plugin_id": "older-plugin"}]
    assert tool.take(Stack(rows), repo)["plugins"] == {
        ID: {"removed": True, "dataDeleted": False, "owns": OWNS, "accessKey": False, "operation": None},
        "older-plugin": {"removed": False, "dataDeleted": False, "owns": {}, "accessKey": False, "operation": None}}


def test_an_image_without_a_tag_is_seen_too(repo):
    pinned = "registry.example/tool <none> sha256:aa\n"
    before = tool.take(Stack(), repo)
    now = tool.take(Stack(images="redamon-agent latest <none>\n<none> <none> <none>\n<none> <none> sha256:bb\n" + pinned), repo)
    left, _ = tool.compare(before, now, repo)
    assert left == ["images: (without a name): 1 -> 2", "images: registry.example/tool@sha256:aa: not there -> there"]


def test_its_own_look_into_the_recon_image_is_no_container_of_redamon(repo):
    stack = Stack()
    tool.take(stack, repo)
    [run] = [args for args, _ in stack.commands if args[0] == "run"]
    assert "com.docker.compose.project=" in run


def test_an_empty_folder_and_a_link_count(tmp_path):
    root = tmp_path / "w"
    (root / PROJECT / "empty/deep").mkdir(parents=True)
    (root / PROJECT / "links").mkdir()
    (root / PROJECT / "links/a").symlink_to("nowhere")
    listed = subprocess.run(["sh", "-c", tool._COUNT_FILES, "sh", str(root)], capture_output=True, text=True, check=True).stdout
    read = tool._project_files("/workspace")(lambda *a, **k: listed, tmp_path)
    assert read == {f"{PROJECT}/links": "1", f"{PROJECT}/empty/deep": "0"}


def test_the_same_stack_has_no_difference(before, repo):
    assert tool.compare(before, copy.deepcopy(before), repo) == ([], [])


def test_whatever_is_new_gone_or_changed_in_any_part_is_left_over(before, repo):
    for part, names in before["parts"].items():
        first = next(iter(names))
        for change in ({"something-new": "1"}, {first: None}, {first: "another"}):
            left, explained = tool.compare(before, after(before, **{part: change}), repo)
            assert len(left) == 1 and left[0].startswith(f"{part}: ") or (part, first) in tool.RETENTION, (part, change, left)
            assert not explained or (part, first) in tool.RETENTION


KEPT = {"graph": {"ExampleNote": "3"}, "tables": {"example_notes": "2"}, "volumes": {"redamon_example-core-plugin-data": ID},
        "workspace": {f"{PROJECT}/example/notes/a": "1"}, "logs": {f"{PROJECT}/example/run": "1"}}


@pytest.mark.parametrize("part", KEPT)
def test_the_data_of_a_plugin_that_was_only_removed_is_explained(before, repo, part):
    if part == "volumes":
        before["parts"]["volumes"].pop("redamon_example-core-plugin-data", None)
    left, explained = tool.compare(before, after(before, **{part: KEPT[part]}), repo)
    assert left == [] and len(explained) == 1 and ID in explained[0]


@pytest.mark.parametrize("state", [{"removed": False}, {"data_deleted": True}])
def test_it_is_left_over_once_the_data_should_be_gone_and_while_it_is_installed(before, repo, state):
    left, explained = tool.compare(before, after(before, **state, **KEPT), repo)
    assert len(left) == len(KEPT) and explained == []


@pytest.mark.parametrize("part, change", [
    ("graph", {"ExampleNotes": "1"}), ("graph", {"Domain": "5"}), ("tables", {"projects": "2"}), ("volumes", {"other-data": ""}),
    ("workspace", {f"{PROJECT}/example/other": "1"}), ("workspace", {f"{PROJECT}/example/notes2": "1"}),
    ("logs", {f"{PROJECT}/example2": "1"}), ("containers", {"example-core-plugin-data": "running"}),
    ("images", {"ExampleNote": ""}), ("columns", {"example_notes": "text"}), ("agent_tools", {"example": "d"}),
])
def test_a_plugin_s_list_explains_nothing_beside_what_it_names(before, repo, part, change):
    left, explained = tool.compare(before, after(before, **{part: change}), repo)
    assert len(left) == 1 and explained == []


def test_nothing_is_called_kept_while_an_operation_is_open(before, repo):
    left, _ = tool.compare(before, after(before, operation="delete_data", **KEPT), repo)
    assert left == [f"the delete_data of {ID} has not ended"]


def test_the_access_key_that_a_removed_plugin_keeps_is_explained_and_no_other(before, repo):
    more = {"tables": {"plugin_access_keys": "1"}}
    left, explained = tool.compare(before, after(before, access_key=True, **more), repo)
    assert left == [] and len(explained) == 1
    assert tool.compare(before, after(before, **more), repo)[0]
    assert tool.compare(before, after(before, access_key=True, data_deleted=True, **more), repo)[0]
    assert tool.compare(before, after(before, access_key=True, tables={"plugin_access_keys": "2"}), repo)[0]


def test_the_notices_people_closed_stay_with_the_data_and_go_with_it(before, repo):
    more = {"tables": {"core_plugin_user_notices": "1"}}
    assert tool.compare(before, after(before, **more), repo)[0] == []
    assert tool.compare(before, after(before, data_deleted=True, **more), repo)[0]


def test_what_a_failed_deletion_left_is_not_called_kept(repo):
    row = {"plugin_id": ID, "removed_at": "2027-01-01", "data_deleted_at": None, "owns": OWNS}
    assert not tool.take(Stack([row | {"deletion_asked": False}]), repo)["plugins"][ID]["dataDeleted"]
    before, now = tool.take(Stack(), repo), tool.take(Stack([row | {"deletion_asked": True}]), repo)
    now["parts"]["volumes"]["redamon_example-core-plugin-data"] = ID
    assert tool.compare(before, now, repo) == ([f"volumes: redamon_example-core-plugin-data: not there -> {ID}"], [])


def test_kept_data_that_shrank_is_not_explained(before, repo):
    before["parts"]["graph"]["ExampleNote"] = "3"
    for now in ("2", None):
        assert tool.compare(before, after(before, graph={"ExampleNote": now}), repo)[0]


def test_the_records_of_a_removal_are_explained_after_deleting_its_data_too(before, repo):
    more = {"tables": {"audit_log": "7", "core_plugin_installs": "1", "plugin_platform_state": "2"},
            "updater": {"state/state.json": "cc", "status/operations/ab.json": "dd"}}
    left, explained = tool.compare(before, after(before, data_deleted=True, **more), repo)
    assert left == [] and len(explained) == 5
    # Losing one is no record kept, but of a report: the updater forgets those with their plugin.
    assert tool.compare(before, after(before, tables={"audit_log": None}), repo)[0]
    assert tool.compare(after(before, **more), after(before, **more | {"updater": {"status/operations/ab.json": None}}), repo)[0] == []
    assert tool.compare(after(before, **more), after(before, **more | {"updater": {"state/state.json": None}}), repo)[0]


def test_from_the_command_line(before, repo, tmp_path, capsys):
    one, two = tmp_path / "1.json", tmp_path / "2.json"
    one.write_text(json.dumps(before))
    two.write_text(json.dumps(after(before, containers={"left": "running"}, tables={"audit_log": "9"})))
    assert tool.main(["compare", str(one), str(one)]) == 0
    capsys.readouterr()
    assert tool.main(["compare", str(one), str(two)]) == 1
    said = capsys.readouterr().out
    assert "LEFT OVER containers: left: not there -> running" in said and "kept      tables: audit_log" in said
    two.write_text(json.dumps({"parts": {}, "plugins": {}}))
    assert tool.main(["compare", str(one), str(two)]) == 2
