import stat

import pytest

from core_hooks._runtime.record import RecordedPlugin
from core_updater.errors import Busy, Refused
from core_updater.state import DOWNGRADE, State, check_replaces
from core_updater.verify import Catalog

SOURCE = "redamon-dist/redamon-dist-example"


def catalog(serial=5, key="k", source=SOURCE, plugin="example", signer="core"):
    return Catalog(plugin, source, serial, signer, key, {}, {})


@pytest.fixture
def state(tmp_path):
    return State(tmp_path)


def test_an_older_catalog_is_refused_and_the_same_one_is_not(state):
    state.accept_serial(catalog(5))
    state.accept_serial(catalog(5))
    state.accept_serial(catalog(9))
    with pytest.raises(Refused, match=r"older \(serial 8\) than one already accepted \(9\)"):
        state.accept_serial(catalog(8))
    assert State(state.folder).highest_serial(catalog()) == 9


@pytest.mark.parametrize("other", [{"key": "k2"}, {"source": "redamon-dist/other"}, {"plugin": "other"}], ids=str)
def test_a_serial_counts_for_its_plugin_key_and_source(state, other):
    state.accept_serial(catalog(9))
    state.accept_serial(catalog(1, **other))
    assert state.highest_serial(catalog()) == 9


def test_one_operation_at_a_time(state):
    with state.lock():
        with pytest.raises(Busy):
            with State(state.folder).lock():
                pytest.fail("two at once")
    with state.lock():
        pass


def test_what_became_of_an_operation_is_kept_and_does_not_grow_for_ever(state):
    state.accept_serial(catalog(3))
    assert state.outcome("a") is None
    state.mark_done("a", DOWNGRADE)
    assert State(state.folder).outcome("a") == DOWNGRADE
    state.mark_done("a", "done")
    for i in range(199):
        state.mark_done(str(i), "failed")
    assert state.outcome("a") == "done"
    state.mark_done("last", "done")
    assert state.outcome("a") is None and state.outcome("0") == "failed"
    assert state.highest_serial(catalog()) == 3
    assert stat.S_IMODE((state.folder / "state.json").stat().st_mode) == 0o600


def installed(version="1.10.0", source=SOURCE):
    return RecordedPlugin("example", version, "0" * 64, "core", "0" * 64, source)


def test_what_may_take_an_installed_ones_place():
    check_replaces(None, catalog(), "1.0.0", False)
    check_replaces(installed(), catalog(), "1.10.0", False)
    check_replaces(installed(), catalog(), "1.11.0", False)
    # A build of this machine and a release may replace each other.
    check_replaces(installed(source=None), catalog(), "1.10.0", False)
    check_replaces(installed(), catalog(signer="dev:k", source="local/dev"), "1.10.0", False)
    # GitHub's names have no case.
    check_replaces(installed(source=SOURCE.upper()), catalog(), "1.10.0", False)


def test_an_older_version_needs_the_flag():
    with pytest.raises(Refused, match="--allow-downgrade") as refused:
        check_replaces(installed("1.10.0"), catalog(), "1.9.0", False)
    assert refused.value.code == DOWNGRADE
    check_replaces(installed("1.10.0"), catalog(), "1.9.0", True)


def test_another_repository_is_refused_even_with_the_flag():
    with pytest.raises(Refused, match="remove it before") as refused:
        check_replaces(installed(), catalog(source="redamon-dist/other"), "2.0.0", True)
    assert refused.value.code is None
