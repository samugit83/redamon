"""recon/helpers/tool_log.py: the per-run detail of each tool run (plan §5.2).

Normal writes nothing; verbose one JSON line per run; debug also the raw output
and copies of the tool's output files, under a per-file and a per-run cap. The
argv is masked by structure, the module never raises and never prints (stdout
is the live drawer, open at plain recon:read).

Every folder is a pytest tmp_path; every value below is a placeholder.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path
from unittest import mock

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from recon.helpers import tool_log  # noqa: E402

R = tool_log.REDACTED


@pytest.fixture
def detail(tmp_path, monkeypatch):
    """A detail folder at the level the test sets (verbose by default)."""
    folder = tmp_path / "run-logs"
    folder.mkdir()
    monkeypatch.setenv("REDAMON_DETAIL_DIR", str(folder))
    monkeypatch.setenv("REDAMON_LOG_LEVEL", "verbose")
    monkeypatch.delenv("LOGS_DETAIL_MAX_FILE_MB", raising=False)
    monkeypatch.delenv("LOGS_DETAIL_MAX_RUN_MB", raising=False)
    return folder


def _lines(folder: Path) -> list:
    path = folder / "tools.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def _record(**over):
    kw = dict(rc=0, duration_s=1.25, stdout="out\n", stderr="err\n")
    kw.update(over)
    tool = kw.pop("tool", "nuclei")
    argv = kw.pop("argv", ["docker", "run", "--rm", "img", "-u", "https://a.example.test"])
    tool_log.record(tool, argv, **kw)


# ---------------------------------------------------------------------------
# Normal, or nowhere to write: nothing at all
# ---------------------------------------------------------------------------

class TestNothingAtNormal:
    @pytest.mark.parametrize("level", ["normal", "", "NORMAL", "info", None])
    def test_normal_or_an_unknown_level_writes_nothing(self, detail, monkeypatch, level):
        if level is None:
            monkeypatch.delenv("REDAMON_LOG_LEVEL")
        else:
            monkeypatch.setenv("REDAMON_LOG_LEVEL", level)
        _record(files=[__file__])
        assert list(detail.iterdir()) == []

    @pytest.mark.parametrize("level", ["verbose", "debug"])
    def test_no_detail_dir_writes_nothing_and_does_not_raise(self, detail, monkeypatch, level):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", level)
        monkeypatch.delenv("REDAMON_DETAIL_DIR")
        _record()
        assert list(detail.iterdir()) == []

    @pytest.mark.parametrize("level", ["verbose", "debug"])
    def test_a_missing_detail_dir_is_not_created(self, detail, monkeypatch, level):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", level)
        gone = detail / "never-made"
        monkeypatch.setenv("REDAMON_DETAIL_DIR", str(gone))
        _record()
        assert not gone.exists()

    def test_a_detail_path_that_is_a_file_is_left_alone(self, detail, monkeypatch):
        f = detail / "a-file"
        f.write_text("x")
        monkeypatch.setenv("REDAMON_DETAIL_DIR", str(f))
        _record()
        assert f.read_text() == "x"


# ---------------------------------------------------------------------------
# Verbose: one JSON line per run
# ---------------------------------------------------------------------------

class TestVerbose:
    def test_the_line_has_exactly_the_documented_shape(self, detail):
        _record(tool="nuclei", argv=["nuclei", "-u", "https://a.example.test"], rc=2,
                duration_s=3.14159, stdout="0123456789", stderr="boom", timed_out=False)
        (line,) = _lines(detail)
        assert line == {"seq": 1, "tool": "nuclei", "argv": ["nuclei", "-u", "https://a.example.test"],
                        "rc": 2, "timed_out": False, "duration_s": 3.142, "stdout_bytes": 10,
                        "stderr_tail": "boom"}
        # Verbose writes the line and nothing else.
        assert sorted(p.name for p in detail.iterdir()) == ["tools.jsonl"]

    def test_a_timeout_has_no_exit_code(self, detail):
        _record(rc=None, timed_out=True)
        (line,) = _lines(detail)
        assert line["rc"] is None and line["timed_out"] is True

    def test_stdout_bytes_counts_utf8_bytes_and_accepts_bytes(self, detail):
        _record(stdout="é" * 3)
        _record(stdout=b"\x00\x01\x02\x03", stderr=b"warn")
        first, second = _lines(detail)
        assert first["stdout_bytes"] == 6
        assert second["stdout_bytes"] == 4 and second["stderr_tail"] == "warn"

    def test_the_stderr_tail_keeps_the_last_4kb(self, detail):
        _record(stderr="a" * 10_000 + "THE-END")
        (line,) = _lines(detail)
        assert len(line["stderr_tail"].encode()) <= 4096
        assert line["stderr_tail"].endswith("THE-END")

    def test_the_stderr_tail_never_splits_a_character_into_garbage(self, detail):
        _record(stderr="€" * 3000)
        (line,) = _lines(detail)
        tail = line["stderr_tail"]
        assert len(tail.encode()) <= 4096 and set(tail) == {"€"}

    def test_seq_increases_by_one_per_run(self, detail):
        for _ in range(3):
            _record()
        assert [line["seq"] for line in _lines(detail)] == [1, 2, 3]

    def test_a_tool_name_that_would_leave_the_folder_is_filtered(self, detail, monkeypatch):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", "debug")
        _record(tool="../../etc/passwd")
        (line,) = _lines(detail)
        assert line["tool"] == "______etc_passwd"
        assert all(p.parent == detail for p in detail.rglob("*"))
        assert (detail / "00001_______etc_passwd.out").is_file()

    def test_the_jsonl_file_is_capped_with_a_marker(self, detail, monkeypatch):
        monkeypatch.setenv("LOGS_DETAIL_MAX_FILE_MB", str(600 / (1024 * 1024)))
        for _ in range(10):
            _record(stderr="x" * 100)
        lines = _lines(detail)
        assert lines[-1] == {"marker": "file_cap", "file": "tools.jsonl",
                             "cap_mb": pytest.approx(600 / (1024 * 1024))}
        assert 1 <= len(lines) - 1 < 10
        assert all("seq" in line for line in lines[:-1])


# ---------------------------------------------------------------------------
# Debug: raw output, copied output files, both caps
# ---------------------------------------------------------------------------

class TestDebug:
    @pytest.fixture(autouse=True)
    def _debug(self, detail, monkeypatch):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", "debug")

    def test_the_out_file_holds_full_stdout_and_stderr(self, detail):
        _record(tool="httpx", stdout="line-1\nline-2\n", stderr="warn-1\n")
        (line,) = _lines(detail)
        assert line["seq"] == 1 and line["tool"] == "httpx"
        out = (detail / "00001_httpx.out").read_text()
        assert out == "===== stdout =====\nline-1\nline-2\n\n===== stderr =====\nwarn-1\n"

    def test_each_output_file_is_copied_beside_it(self, detail, tmp_path):
        produced = tmp_path / "nuclei_output.jsonl"
        produced.write_text('{"template-id": "x"}\n')
        _record(tool="nuclei", files=[str(produced)])
        assert (detail / "00001_nuclei_nuclei_output.jsonl").read_text() == '{"template-id": "x"}\n'
        # The tool's own file is left where it was.
        assert produced.exists()

    def test_two_output_files_with_one_name_do_not_overwrite_each_other(self, detail, tmp_path):
        (tmp_path / "a").mkdir()
        (tmp_path / "b").mkdir()
        (tmp_path / "a" / "out.json").write_text("A")
        (tmp_path / "b" / "out.json").write_text("B")
        _record(tool="tool", files=[str(tmp_path / "a" / "out.json"), str(tmp_path / "b" / "out.json")])
        assert (detail / "00001_tool_out.json").read_text() == "A"
        assert (detail / "00001_tool_out_2.json").read_text() == "B"

    def test_a_missing_output_file_is_skipped(self, detail, tmp_path):
        _record(files=[str(tmp_path / "never-written.json")])
        assert sorted(p.name for p in detail.iterdir()) == ["00001_nuclei.out", "tools.jsonl"]

    def test_a_symlinked_output_file_is_never_followed(self, detail, tmp_path):
        secret = tmp_path / "secret.txt"
        secret.write_text("do-not-copy")
        link = tmp_path / "output.json"
        link.symlink_to(secret)
        _record(files=[str(link)])
        assert "do-not-copy" not in "".join(p.read_text() for p in detail.iterdir())

    def test_a_fifo_as_output_file_is_skipped_without_blocking(self, detail, tmp_path):
        fifo = tmp_path / "output.fifo"
        os.mkfifo(fifo)
        _record(files=[str(fifo)])
        assert sorted(p.name for p in detail.iterdir()) == ["00001_nuclei.out", "tools.jsonl"]

    def test_a_copied_file_name_cannot_leave_the_folder(self, detail, tmp_path):
        odd = tmp_path / "we ird;$(x).json"
        odd.write_text("ok")
        _record(tool="t", files=[str(odd)])
        (copy,) = [p for p in detail.iterdir() if p.name.startswith("00001_t_")]
        assert copy.name == "00001_t_we_ird___x_.json" and copy.read_text() == "ok"

    def test_a_file_past_the_per_file_cap_is_cut_with_a_marker(self, detail, monkeypatch):
        cap = 1000
        monkeypatch.setenv("LOGS_DETAIL_MAX_FILE_MB", str(cap / (1024 * 1024)))
        _record(stdout="A" * 5000, stderr="")
        out = (detail / "00001_nuclei.out").read_bytes()
        body, marker = out[:cap], out[cap:].decode()
        assert body.startswith(b"===== stdout =====\nAAA")
        assert "per-file cap was reached" in marker
        assert b"A" * 2000 not in out

    def test_a_copied_file_past_the_per_file_cap_is_cut_with_a_marker(self, detail, monkeypatch, tmp_path):
        monkeypatch.setenv("LOGS_DETAIL_MAX_FILE_MB", str(1000 / (1024 * 1024)))
        big = tmp_path / "big.jsonl"
        big.write_bytes(b"B" * 4000)
        _record(stdout="", stderr="", files=[str(big)])
        copy = (detail / "00001_nuclei_big.jsonl").read_bytes()
        assert copy[:1000] == b"B" * 1000
        assert b"per-file cap was reached" in copy[1000:]

    def test_a_file_exactly_at_the_cap_gets_no_marker(self, detail, monkeypatch, tmp_path):
        monkeypatch.setenv("LOGS_DETAIL_MAX_FILE_MB", str(1000 / (1024 * 1024)))
        exact = tmp_path / "exact.txt"
        exact.write_bytes(b"C" * 1000)
        _record(stdout="", stderr="", files=[str(exact)])
        assert (detail / "00001_nuclei_exact.txt").read_bytes() == b"C" * 1000

    def test_the_run_cap_stops_every_later_write_with_one_marker(self, detail, monkeypatch, tmp_path):
        monkeypatch.setenv("LOGS_DETAIL_MAX_RUN_MB", str(3000 / (1024 * 1024)))
        big = tmp_path / "big.bin"
        big.write_bytes(b"D" * 10_000)
        _record(stdout="", stderr="", files=[str(big)])
        copy = (detail / "00001_nuclei_big.bin").read_bytes()
        assert b"detail cap was reached" in copy
        markers = [line for line in _lines(detail) if line.get("marker") == "run_cap"]
        assert len(markers) == 1
        names_before = sorted(p.name for p in detail.iterdir())
        _record(stdout="later")
        _record(stdout="even later")
        assert sorted(p.name for p in detail.iterdir()) == names_before
        assert [line for line in _lines(detail) if line.get("marker") == "run_cap"] == markers
        total = sum(p.stat().st_size for p in detail.iterdir())
        assert total < 3000 + 512  # the cap plus its two short markers

    def test_bytes_already_in_the_folder_count_against_the_run_cap(self, detail, monkeypatch):
        monkeypatch.setenv("LOGS_DETAIL_MAX_RUN_MB", str(2000 / (1024 * 1024)))
        (detail / "left-by-an-earlier-process.out").write_bytes(b"E" * 1990)
        _record(stdout="F" * 500)
        assert [line.get("marker") for line in _lines(detail)] == ["run_cap"]
        assert not (detail / "00001_nuclei.out").exists()

    def test_withheld_stdout_records_its_size_but_never_its_bytes(self, detail):
        _record(tool="jsluice-secrets", stdout=tool_log.withheld("PLACEHOLDER-SECRET-VALUE"))
        (line,) = _lines(detail)
        assert line["stdout_bytes"] == len("PLACEHOLDER-SECRET-VALUE")
        out = (detail / "00001_jsluice-secrets.out").read_text()
        assert "PLACEHOLDER-SECRET-VALUE" not in out
        assert "withheld: 24 bytes" in out

    def test_a_stream_capture_writes_the_lines_a_reader_collected(self, detail):
        capture = tool_log.StreamCapture()
        for line in ("https://a.example.test/1\n", "https://a.example.test/2\n"):
            capture.add(line)
        _record(tool="katana", stdout=capture)
        (line,) = _lines(detail)
        assert line["stdout_bytes"] == 50
        assert "https://a.example.test/2" in (detail / "00001_katana.out").read_text()

    def test_a_stream_capture_keeps_no_more_than_the_file_cap(self, detail, monkeypatch):
        monkeypatch.setenv("LOGS_DETAIL_MAX_FILE_MB", str(100 / (1024 * 1024)))
        capture = tool_log.StreamCapture()
        for _ in range(50):
            capture.add("x" * 20)
        assert capture.total == 1000
        assert len(capture.text()) <= 120

    def test_the_files_written_are_readable_by_the_folder_owner(self, detail, tmp_path):
        produced = tmp_path / "o.txt"
        produced.write_text("x")
        _record(files=[str(produced)])
        owner = os.stat(detail)
        for path in detail.iterdir():
            st = os.stat(path)
            assert oct(st.st_mode & 0o777) == oct(0o644)
            if os.geteuid() == 0:
                assert (st.st_uid, st.st_gid) == (owner.st_uid, owner.st_gid)


class TestStreamCaptureLevels:
    def test_normal_counts_and_keeps_nothing(self, detail, monkeypatch):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", "normal")
        capture = tool_log.StreamCapture()
        capture.add("abc")
        assert capture.total == 0 and capture.text() == ""

    def test_verbose_counts_and_keeps_nothing(self, detail):
        capture = tool_log.StreamCapture()
        capture.add("abc")
        assert capture.total == 3 and capture.text() == ""

    def test_debug_with_no_folder_keeps_nothing(self, detail, monkeypatch):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", "debug")
        monkeypatch.delenv("REDAMON_DETAIL_DIR")
        capture = tool_log.StreamCapture()
        capture.add("abc")
        assert capture.total == 0 and capture.text() == ""


# ---------------------------------------------------------------------------
# Structural argv masking
# ---------------------------------------------------------------------------

class TestMaskArgv:
    @pytest.mark.parametrize("argv, masked", [
        (["-H", "X-Api-Key: s3cr3t"], ["-H", f"X-Api-Key: {R}"]),
        (["--header", "Authorization: Bearer tok"], ["--header", f"Authorization: {R}"]),
        (["-header", "Cookie: sid=abc; theme=dark"], ["-header", f"Cookie: {R}"]),
        (["-H=X-Custom: v"], [f"-H=X-Custom: {R}"]),
        (["--header=Authorization: Basic Zm9vOmJhcg=="], [f"--header=Authorization: {R}"]),
        (["-header=X-Token: v"], [f"-header=X-Token: {R}"]),
        (["-HX-Api-Key: s3cr3t"], [f"-HX-Api-Key: {R}"]),
        (["-H", "no-colon-at-all"], ["-H", R]),
        (["-H", "not a header name: v"], ["-H", R]),
    ])
    def test_every_header_form_keeps_its_name_and_loses_its_value(self, argv, masked):
        assert tool_log.mask_argv(argv) == masked

    @pytest.mark.parametrize("flag", ["-key", "--api-key", "-token", "--token", "--registry-token",
                                      "--service-account", "-auth"])
    def test_the_argument_after_a_credential_flag_is_masked(self, flag):
        assert tool_log.mask_argv(["tool", flag, "s3cr3t", "-v"]) == ["tool", flag, R, "-v"]
        assert tool_log.mask_argv(["tool", f"{flag}=s3cr3t"]) == ["tool", f"{flag}={R}"]

    def test_arjun_newline_joined_headers_each_keep_their_name(self):
        assert tool_log.mask_argv(["--headers", "Authorization: Bearer t\nX-Redamon-Ctx: c"]) == \
            ["--headers", f"Authorization: {R}\nX-Redamon-Ctx: {R}"]

    def test_hakrawler_semicolon_joined_headers_each_keep_their_name(self):
        assert tool_log.mask_argv(["-h", "Cookie: a=b;;X-Redamon-Ctx: c"]) == \
            ["-h", f"Cookie: {R};;X-Redamon-Ctx: {R}"]

    def test_a_dash_h_that_is_not_followed_by_a_header_masks_nothing(self):
        assert tool_log.mask_argv(["ffuf", "-h", "-u", "https://a.example.test"]) == \
            ["ffuf", "-h", "-u", "https://a.example.test"]

    def test_a_graphql_cop_json_header_keeps_its_keys(self):
        assert tool_log.mask_argv(["-H", '{"Authorization": "Bearer t"}']) == \
            ["-H", json.dumps({"Authorization": R})]

    def test_a_password_in_a_url_is_masked(self):
        assert tool_log.mask_argv(["-proxy", "http://user:pa55@proxy.example.test:8080"]) == \
            ["-proxy", f"http://user:{R}@proxy.example.test:8080"]
        assert tool_log.mask_argv(["https://a.example.test:8443/x@y"]) == ["https://a.example.test:8443/x@y"]

    def test_everything_else_is_untouched(self):
        argv = ["docker", "run", "--rm", "--name", "nuclei-x", "-v", "/tmp/redamon:/tmp/redamon",
                "img", "-l", "/tmp/t.txt", "-rl", "10", "-o", "/tmp/o.jsonl"]
        assert tool_log.mask_argv(argv) == argv

    def test_non_string_arguments_are_stringified(self):
        assert tool_log.mask_argv(["-t", 5, Path("/tmp/x")]) == ["-t", "5", "/tmp/x"]

    def test_record_writes_the_masked_argv(self, detail):
        _record(argv=["katana", "-H", "Authorization: Bearer PLACEHOLDER-BEARER",
                      "--token", "PLACEHOLDER-TOKEN", "-u", "x"])
        (line,) = _lines(detail)
        assert line["argv"] == ["katana", "-H", f"Authorization: {R}", "--token", R, "-u", "x"]
        written = (detail / "tools.jsonl").read_text()
        assert "PLACEHOLDER-BEARER" not in written and "PLACEHOLDER-TOKEN" not in written


# ---------------------------------------------------------------------------
# Never raises, never prints, thread-safe
# ---------------------------------------------------------------------------

class TestNeverRaisesNeverPrints:
    @pytest.mark.parametrize("level", ["normal", "verbose", "debug"])
    def test_nothing_reaches_stdout_or_stderr(self, detail, monkeypatch, capfd, tmp_path, level):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", level)
        monkeypatch.setenv("LOGS_DETAIL_MAX_FILE_MB", str(50 / (1024 * 1024)))
        produced = tmp_path / "o.txt"
        produced.write_text("y" * 200)
        _record(stdout="x" * 200, stderr="e" * 200, files=[str(produced), str(tmp_path / "missing")])
        captured = capfd.readouterr()
        assert captured.out == "" and captured.err == ""

    @pytest.mark.parametrize("level", ["verbose", "debug"])
    def test_an_unwritable_folder_neither_raises_nor_prints(self, detail, monkeypatch, capfd, level):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", level)
        with mock.patch.object(tool_log.os, "open", side_effect=PermissionError(13, "read-only")):
            _record()
        assert capfd.readouterr() == ("", "")
        assert list(detail.iterdir()) == []

    def test_a_read_only_folder_neither_raises_nor_prints(self, detail, monkeypatch, capfd):
        if os.geteuid() == 0:
            pytest.skip("root writes through a read-only mode; the os.open refusal above covers it")
        monkeypatch.setenv("REDAMON_LOG_LEVEL", "debug")
        detail.chmod(0o500)
        try:
            _record()
        finally:
            detail.chmod(0o755)
        assert capfd.readouterr() == ("", "")

    def test_a_full_disk_mid_write_neither_raises_nor_prints(self, detail, monkeypatch, capfd):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", "debug")
        with mock.patch.object(tool_log.os, "write", side_effect=OSError(28, "No space left")):
            _record()
        assert capfd.readouterr() == ("", "")

    @pytest.mark.parametrize("bad", [
        dict(argv=None), dict(argv=[object()]), dict(rc="x"), dict(duration_s="soon"),
        dict(stdout=12345), dict(files="/not/a/list"), dict(files=[None, 3]),
    ])
    def test_odd_arguments_never_raise(self, detail, monkeypatch, bad):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", "debug")
        _record(**bad)

    def test_bad_cap_values_fall_back_to_the_defaults(self, detail, monkeypatch):
        monkeypatch.setenv("LOGS_DETAIL_MAX_FILE_MB", "lots")
        monkeypatch.setenv("LOGS_DETAIL_MAX_RUN_MB", "-4")
        _record()
        assert len(_lines(detail)) == 1

    def test_concurrent_records_get_distinct_increasing_seqs(self, detail, monkeypatch):
        monkeypatch.setenv("REDAMON_LOG_LEVEL", "debug")
        start = threading.Barrier(8)

        def worker(n):
            start.wait()
            for i in range(25):
                _record(tool=f"t{n}", stdout=f"{n}-{i}")

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        lines = _lines(detail)
        seqs = [line["seq"] for line in lines]
        assert sorted(seqs) == list(range(1, 201))
        assert seqs == sorted(seqs), "the lines land in seq order"
        outs = [p for p in detail.iterdir() if p.suffix == ".out"]
        assert len(outs) == 200
