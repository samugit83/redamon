"""#273: a ZAP Ajax phase whose seeds all succeed printed nothing until the last one ended."""
import time

from recon.helpers.docker_helpers import ToolContainerRun
from recon.helpers.resource_enum import zap_ajax_spider_helpers as zap


def _run(monkeypatch, capsys, seeds, fail=(), **kw):
    """(what each seed found printed when it started, everything printed, the metadata)"""
    printed, during = [], []

    def seed(cmd, *, name, **_):
        # One at a time, the next seed starts as the line of the one before is
        # printed: give that line a moment.
        wanted, deadline = f"Seed {len(during)}/", time.monotonic() + 5
        while True:
            printed.append(capsys.readouterr().out)
            if not during or wanted in "".join(printed) or kw or time.monotonic() > deadline:
                break
            time.sleep(0.01)
        during.append("".join(printed))
        return ToolContainerRun(name, 1 if len(during) in fail else 0, "", "", False)

    monkeypatch.setattr(zap, "run_tool_container", seed)
    _, meta = zap.run_zap_ajax_spider(
        [f"https://app.example.com/p{i}" for i in range(seeds)], "zap", {"app.example.com"},
        custom_headers=[], exclude_patterns=[], max_urls=100, max_duration=30, max_crawl_depth=5,
        max_crawl_states=0, number_of_browsers=4, browser_id="firefox-headless", event_wait=1,
        reload_wait=1, click_default_elems=True, click_elems_once=True, random_inputs=False,
        logout_avoidance=True, scope_check="Strict", max_seeds=250, **{"parallelism": 1, **kw})
    return during, "".join(printed) + capsys.readouterr().out, meta


def test_a_long_run_of_good_seeds_reports_progress(monkeypatch, capsys):
    during, out, meta = _run(monkeypatch, capsys, 12)
    assert meta["seeds_succeeded"] == 12
    assert "Crawling 12 seed URL(s), 1 at a time" in during[0], "nothing says the crawl has started"
    assert all(f"Seed {n}/12 done (0 failed)" in during[n] for n in range(1, 12)), during[-1]
    assert "Seed 12/12 done (0 failed)" in out
    assert "left" not in out.rsplit("Seed 12/12", 1)[1]


def test_a_failed_seed_is_counted(monkeypatch, capsys):
    _, out, _ = _run(monkeypatch, capsys, 3, fail={2})
    assert "Seed 3/3 done (1 failed)" in out


def test_the_bound_is_the_seeds_budget_times_the_rounds():
    seed = zap._zap_seed_timeout(30)
    assert seed == 35 * 60
    assert zap._zap_time_left(250, 4, 30) == 63 * seed     # the full maximum scan, the capped seed list
    assert zap._zap_time_left(0, 4, 30) == 0
    assert zap._duration(63 * seed) == "36h45m" and zap._duration(65) == "1m05s"


def test_no_more_workers_than_seeds(monkeypatch, capsys):
    _, out, _ = _run(monkeypatch, capsys, 2, parallelism=4)
    assert "2 at a time, at most 35m00s each: at most 35m00s in all" in out
