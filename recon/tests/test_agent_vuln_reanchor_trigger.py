"""The agent-finding re-anchor at the end of full and partial recon.

Every full recon run deletes the recon nodes the agent's findings
(`Vulnerability {source: 'agent'}`) hang off, so the run re-attaches them at
its end. Pinned here:

  - it runs inside the registered sweep (`_apply_node_filters`), AFTER the
    rule sweep (the rules reach only recon sources written this run, so the
    order changes nothing for them, and a large re-anchor must not eat a
    stopped run's grace window before the rules run), so a STOPPED run, whose
    stopper thread runs that same callable instead of main()'s `finally`,
    re-anchors too, once;
  - the sweep and the re-anchor share one graph client, built once and closed
    once (every client build re-runs the schema DDL);
  - full recon re-anchors every agent finding of the project, and only when
    its clear ran (a run timestamp); partial recon only those its roots cover
    (every one in IP mode), and only once its dispatch started;
  - it never raises and never stops the rule sweep: a Neo4j outage logs one
    line and the next run or triage start re-anchors.

Every Neo4j client is a fake. Run: ./redamon.sh test unit   (recon section)
"""
import re
import sys
from pathlib import Path
from unittest import mock

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / 'recon'))

from recon.helpers import node_filter_sweep as nfs  # noqa: E402
from recon.helpers import shutdown  # noqa: E402

ARMED = {'mode': 'denylist', 'applyToScans': True, 'revision': 3,
         'rules': {'version': 1, 'kinds': {}}, 'exemptions': []}
STATS = {'selected': 2, 'pages': 1, 'moved': 2, 'missing': 0,
         'exact': 1, 'coarse': 0, 'host_gone': 1, 'unanchored': 0}


class _Client:
    """One fake for both graph calls of the sweep, recording their order."""

    def __init__(self, order, stats=None, raises=None):
        self.order, self.stats, self.raises = order, stats or dict(STATS), raises
        self.reanchors = []
        self.built = self.closed = 0

    def __call__(self):
        self.built += 1
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed += 1
        return False

    def reanchor_agent_vulnerabilities(self, user_id, project_id, **kwargs):
        self.order.append('reanchor')
        self.reanchors.append((user_id, project_id, kwargs))
        if self.raises:
            raise self.raises
        return self.stats

    def relink_injection_findings(self, user_id, project_id):
        self.order.append('relink')
        return 0

    def apply_node_filters(self, *args, **kwargs):
        self.order.append('sweep')
        return {'ok': True, 'mode': 'denylist', 'kinds': {}, 'totals': {}}


@pytest.fixture(autouse=True)
def _fresh_shutdown():
    yield
    shutdown._STOP.clear()
    shutdown.set_sweep(None)


@pytest.fixture
def recon_main(monkeypatch, tmp_path):
    stub = {
        'TARGET_DOMAIN': 'example.test', 'SUBDOMAIN_LIST': [], 'IP_MODE': False, 'TARGET_IPS': [],
        'DOMAIN_BATCH_MODE': False, 'DOMAIN_BATCH_GROUPS': [],
        'USE_BRUTEFORCE_FOR_SUBDOMAINS': False, 'SCAN_MODULES': ['domain_discovery'],
        'UPDATE_GRAPH_DB': True, 'USER_ID': 'u1', 'PROJECT_ID': 'p1',
        'VERIFY_DOMAIN_OWNERSHIP': False, 'STEALTH_MODE': False,
        'OWNERSHIP_TOKEN': '', 'OWNERSHIP_TXT_PREFIX': '',
    }
    with mock.patch('recon.project_settings.get_settings', return_value=dict(stub)):
        for mod in [m for m in list(sys.modules) if m in ('recon.main', 'main')]:
            del sys.modules[mod]
        import recon.main as rm
        monkeypatch.setattr(rm, 'OUTPUT_DIR', tmp_path)
        yield rm


class TestRunAgentReanchor:
    def test_it_re_anchors_the_project_and_logs_the_counts(self):
        client, lines = _Client([]), []
        out = nfs.run_agent_reanchor('u1', 'p1', client_factory=client, log=lines.append)
        assert out == STATS
        assert client.reanchors == [('u1', 'p1', {'roots': None})]
        assert lines == ['[*][AGENT-VULN] re-anchored 2 agent findings '
                         '(exact 1, coarse 0, host_gone 1, unanchored 0, moved 2)']

    def test_the_roots_reach_the_client(self):
        client = _Client([])
        nfs.run_agent_reanchor('u1', 'p1', roots=['example.test'], client_factory=client, log=lambda _l: None)
        assert client.reanchors == [('u1', 'p1', {'roots': ['example.test']})]

    def test_findings_with_no_recon_node_are_a_warning(self):
        client, lines = _Client([], stats={**STATS, 'unanchored': 1}), []
        nfs.run_agent_reanchor('u1', 'p1', client_factory=client, log=lines.append)
        assert lines[0].startswith('[!][AGENT-VULN]')
        assert '1 have no recon node to hang off' in lines[0]

    def test_it_never_raises(self):
        lines = []
        out = nfs.run_agent_reanchor('u1', 'p1', client_factory=_Client([], raises=RuntimeError('neo4j down')),
                                     log=lines.append)
        assert out == {'error': 'neo4j down'}
        assert lines == ['[!][AGENT-VULN] re-anchor failed: RuntimeError: neo4j down']

        def no_client():
            raise OSError('no route')
        assert nfs.run_agent_reanchor('u1', 'p1', client_factory=no_client, log=lambda _l: None) == {
            'error': 'no route'}

    def test_its_default_client_is_the_sweep_s(self):
        """One factory for the sweep's graph work: stubbing it stubs both."""
        client = _Client([])
        with mock.patch.object(nfs, '_default_client', client):
            nfs.run_agent_reanchor('u1', 'p1', log=lambda _l: None)
        assert client.reanchors


class TestRunInjectionRelink:
    def test_it_counts_and_never_raises(self):
        lines, client = [], _Client([])
        assert nfs.run_injection_relink('u1', 'p1', client_factory=client, log=lines.append) == 0
        assert lines == [], 'a run with nothing kept says nothing'
        client.relink_injection_findings = lambda *_a: 17
        assert nfs.run_injection_relink('u1', 'p1', client_factory=client, log=lines.append) == 17
        client.relink_injection_findings = mock.Mock(side_effect=OSError('no route'))
        assert nfs.run_injection_relink('u1', 'p1', client_factory=client, log=lines.append) == 0
        assert lines == ["[*][InjectionPoints] 17 kept finding(s) linked to this run's pages",
                         '[!][InjectionPoints] kept findings not linked again: OSError: no route']


class TestSharedClient:
    def test_one_build_for_both_calls_and_one_close(self):
        built = _Client([])
        shared = nfs.SharedClient(built)
        with shared() as first:
            pass
        with shared() as second:
            pass
        assert first is second is built
        assert (built.built, built.closed) == (1, 0), 'a caller leaving its `with` closes nothing'
        shared.close()
        shared.close()
        assert built.closed == 1

    def test_nothing_is_built_when_nobody_asks(self):
        factory = mock.Mock()
        nfs.SharedClient(factory).close()
        factory.assert_not_called()

    def test_a_failed_build_reaches_the_caller_and_close_never_raises(self):
        def broken():
            raise OSError('no route')
        shared = nfs.SharedClient(broken)
        lines = []
        assert nfs.run_agent_reanchor('u1', 'p1', client_factory=shared, log=lines.append) == {
            'error': 'no route'}
        shared.close()

        class BadClose(_Client):
            def __exit__(self, *exc):
                raise RuntimeError('socket gone')
        shared = nfs.SharedClient(BadClose([]))
        with shared():
            pass
        shared.close()


class TestFullRecon:
    def test_it_runs_inside_the_registered_sweep_after_the_rules(self, recon_main):
        order = []
        client = _Client(order)
        with mock.patch.object(recon_main, '_RUN_STARTED_AT', '2026-11-27T05:00:00+00:00'), \
             mock.patch.object(nfs, '_default_client', client), \
             mock.patch.object(nfs, '_default_fetch', return_value=ARMED):
            recon_main._apply_node_filters()
        assert order == ['sweep', 'relink', 'reanchor']
        assert client.reanchors == [('u1', 'p1', {'roots': None})], 'every agent finding of the project'
        assert (client.built, client.closed) == (1, 1), 'one client for both, closed once'

    def test_the_sweep_s_metadata_is_recorded_before_the_re_anchor(self, recon_main):
        order = []
        with mock.patch.object(recon_main, '_RUN_STARTED_AT', 'ts'), \
             mock.patch.object(recon_main, '_record_node_filter_metadata',
                               side_effect=lambda _stats: order.append('metadata')), \
             mock.patch.object(nfs, '_default_client', _Client(order)), \
             mock.patch.object(nfs, '_default_fetch', return_value=ARMED):
            recon_main._apply_node_filters()
        assert order == ['sweep', 'metadata', 'relink', 'reanchor']

    def test_main_s_finally_re_anchors_through_the_sweep(self, recon_main):
        order = []
        with mock.patch.object(recon_main, '_run_pipeline', return_value=0), \
             mock.patch.object(recon_main, '_RUN_STARTED_AT', 'ts'), \
             mock.patch.object(nfs, '_default_client', _Client(order)), \
             mock.patch.object(nfs, '_default_fetch', return_value=ARMED):
            assert recon_main.main() == 0
        assert order == ['sweep', 'relink', 'reanchor']

    def test_rules_that_are_not_armed_still_re_anchor_on_one_client(self, recon_main):
        order = []
        client = _Client(order)
        with mock.patch.object(recon_main, '_RUN_STARTED_AT', 'ts'), \
             mock.patch.object(nfs, '_default_client', client), \
             mock.patch.object(nfs, '_default_fetch', return_value={'applyToScans': False}):
            recon_main._apply_node_filters()
        assert order == ['relink', 'reanchor']
        assert (client.built, client.closed) == (1, 1)

    def test_a_stopped_run_re_anchors_from_the_stopper_once(self, recon_main):
        """A stop skips main()'s sweep_once; the stopper thread calls it instead."""
        order = []
        with mock.patch.object(recon_main, '_run_pipeline', side_effect=RuntimeError('killed')), \
             mock.patch.object(recon_main._shutdown, 'stop_requested', return_value=True), \
             mock.patch.object(recon_main, '_RUN_STARTED_AT', 'ts'), \
             mock.patch.object(nfs, '_default_client', _Client(order)), \
             mock.patch.object(nfs, '_default_fetch', return_value=ARMED):
            with pytest.raises(RuntimeError):
                recon_main.main()
            assert order == [], "main()'s finally leaves the sweep to the stopper"
            assert shutdown.sweep_once() is True      # what _stop_when_asked runs
            assert shutdown.sweep_once() is False
        assert order == ['sweep', 'relink', 'reanchor'], 'the rules first, inside the grace window'

    def test_no_clear_means_nothing_to_re_anchor_and_no_client(self, recon_main):
        order = []
        client = _Client(order)
        with mock.patch.object(recon_main, '_RUN_STARTED_AT', None), \
             mock.patch.object(nfs, '_default_client', client), \
             mock.patch.object(nfs, '_default_fetch', return_value=ARMED):
            recon_main._apply_node_filters()
        assert order == []
        assert client.built == 0

    def test_no_graph_writes_means_no_re_anchor(self, recon_main, monkeypatch):
        order = []
        monkeypatch.setattr(recon_main, 'UPDATE_GRAPH_DB', False)
        with mock.patch.object(recon_main, '_RUN_STARTED_AT', 'ts'), \
             mock.patch.object(nfs, '_default_client', _Client(order)):
            recon_main._apply_node_filters()
        assert order == []

    def test_a_failed_re_anchor_still_sweeps_and_keeps_the_exit_code(self, recon_main, capsys):
        order = []
        with mock.patch.object(recon_main, '_run_pipeline', return_value=0), \
             mock.patch.object(recon_main, '_RUN_STARTED_AT', 'ts'), \
             mock.patch.object(nfs, '_default_client', _Client(order, raises=RuntimeError('neo4j down'))), \
             mock.patch.object(nfs, '_default_fetch', return_value=ARMED):
            assert recon_main.main() == 0
        assert order == ['sweep', 'relink', 'reanchor']
        assert '[!][AGENT-VULN] re-anchor failed: RuntimeError: neo4j down' in capsys.readouterr().out

    def test_a_failed_sweep_still_re_anchors(self, recon_main, monkeypatch, capsys):
        order = []
        monkeypatch.setattr(nfs, 'run_node_filter_sweep', mock.Mock(side_effect=RuntimeError('rules broke')))
        with mock.patch.object(recon_main, '_RUN_STARTED_AT', 'ts'), \
             mock.patch.object(nfs, '_default_client', _Client(order)):
            recon_main._apply_node_filters()
        assert order == ['relink', 'reanchor']
        assert '[!][NODE-FILTER] sweep failed: rules broke' in capsys.readouterr().out

    def test_a_broken_re_anchor_import_does_not_stop_the_sweep(self, recon_main, monkeypatch, capsys):
        swept = []
        monkeypatch.setattr(nfs, 'run_agent_reanchor', mock.Mock(side_effect=ImportError('gone')))
        monkeypatch.setattr(nfs, 'run_node_filter_sweep', lambda *a, **k: swept.append(1) or {'skipped': 'x'})
        with mock.patch.object(recon_main, '_RUN_STARTED_AT', 'ts'):
            recon_main._apply_node_filters()
        assert swept == [1]
        assert '[!][AGENT-VULN] re-anchor failed: gone' in capsys.readouterr().out


class TestPartialRecon:
    @pytest.fixture
    def partial(self, monkeypatch):
        import importlib
        monkeypatch.setenv('USER_ID', 'u1')
        monkeypatch.setenv('PROJECT_ID', 'p1')
        return importlib.import_module('recon.partial_recon')

    def test_it_re_anchors_the_roots_hosts_after_the_rules(self, partial, monkeypatch):
        order = []
        client = _Client(order)
        monkeypatch.setattr(partial, '_REANCHOR_ROOTS', ['example.test'])
        with mock.patch.object(nfs, '_default_client', client), \
             mock.patch.object(nfs, '_default_fetch', return_value=ARMED):
            partial._apply_node_filters('2026-11-27T05:00:00+00:00')
        assert order == ['sweep', 'reanchor']
        assert client.reanchors == [('u1', 'p1', {'roots': ['example.test']})]
        assert (client.built, client.closed) == (1, 1), 'one client for both, closed once'

    def test_a_failed_sweep_still_re_anchors(self, partial, monkeypatch, capsys):
        order = []
        monkeypatch.setattr(nfs, 'run_node_filter_sweep', mock.Mock(side_effect=RuntimeError('rules broke')))
        with mock.patch.object(nfs, '_default_client', _Client(order)):
            partial._apply_node_filters('ts')
        assert order == ['reanchor']
        assert '[!][NODE-FILTER] sweep failed: rules broke' in capsys.readouterr().out

    def test_ip_mode_re_anchors_every_finding(self, partial, monkeypatch):
        client = _Client([])
        monkeypatch.setattr(partial, '_REANCHOR_ROOTS', None)
        with mock.patch.object(nfs, '_default_client', client), \
             mock.patch.object(nfs, '_default_fetch', return_value={'applyToScans': False}):
            partial._apply_node_filters('ts')
        assert client.reanchors == [('u1', 'p1', {'roots': None})]

    def test_a_job_stopped_before_its_dispatch_re_anchors_nothing(self, partial):
        order = []
        with mock.patch.object(nfs, '_default_client', _Client(order)):
            partial._apply_node_filters(None)
        assert 'reanchor' not in order

    def test_the_stopper_re_anchors_with_the_job_s_roots(self, partial, monkeypatch):
        order = []
        client = _Client(order)
        monkeypatch.setattr(partial, 'load_config', lambda: (_ for _ in ()).throw(RuntimeError('stop here')))
        with pytest.raises(RuntimeError):
            partial.main()
        monkeypatch.setattr(partial, '_STARTED_AT', '2026-11-27T05:00:00+00:00')
        monkeypatch.setattr(partial, '_REANCHOR_ROOTS', ['a.example.test'])
        with mock.patch.object(nfs, '_default_client', client), \
             mock.patch.object(nfs, '_default_fetch', return_value=ARMED):
            assert shutdown.sweep_once() is True
        assert order == ['sweep', 'reanchor']
        assert client.reanchors == [('u1', 'p1', {'roots': ['a.example.test']})]

    def test_main_sets_the_roots_from_the_kept_scope_before_the_dispatch(self):
        src = (PROJECT_ROOT / 'recon' / 'partial_recon.py').read_text(encoding='utf-8')
        main = src[src.index('def main('):src.index('def _apply_node_filters(')]
        assert 'global _STARTED_AT, _REANCHOR_ROOTS' in main
        roots = main.index('_REANCHOR_ROOTS = None if config.get("ip_mode") else list(scope_roots(config))')
        assert main.index('refused = _prepare_scope(config, settings, project_id)') < roots
        assert roots < main.index('_STARTED_AT = run_timestamp()')
        assert re.search(r'_STARTED_AT = run_timestamp\(\)\s+try:', main)
