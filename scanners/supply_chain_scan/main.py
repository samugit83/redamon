#!/usr/bin/env python3
"""RedAmon - Supply-Chain Scan (L1 "Other Scans") entry point.

Runs a standalone supply-chain audit of an operator-uploaded SBOM / lockfile
against the OFFLINE OSV database, writes Package / MalPackageFinding graph nodes,
and saves a JSON artifact. This is the CLEAN writer: it holds Neo4j creds but
only ever runs a static, no-install, offline osv-scanner pass (plan S1).

Env (set by the orchestrator):
    PROJECT_ID, USER_ID, WEBAPP_API_URL,
    SUPPLY_CHAIN_UPLOADS_DIR (default /data/supply-chain-uploads),
    OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY (default /osv-db),
    SUPPLY_CHAIN_OUTPUT_DIR (default /app/supply_chain_scan/output)
"""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

PROJECT_ID = os.environ.get("PROJECT_ID", "")
USER_ID = os.environ.get("USER_ID", "")

try:
    from supply_chain_scan.project_settings import get_setting, load_project_settings
    from supply_chain_scan.supply_chain_runner import SupplyChainRunner
except ImportError:
    from project_settings import get_setting, load_project_settings
    from supply_chain_runner import SupplyChainRunner

_MB = 1024 * 1024
_TOOLS_LOG = "tools.jsonl"
_STDERR_TAIL = 4096
#: Masked in every recorded argv, as recon's tool_log masks them: the value of a
#: header flag, and the argument after a credential flag.
_HEADER_FLAGS = {"-H", "--header", "-header"}
_SECRET_FLAGS = {"-key", "--api-key", "-token", "--token", "--registry-token",
                 "--service-account", "-auth"}


def _masked_argv(argv) -> list:
    out, pending = [], None
    for arg in map(str, argv):
        if pending:
            out.append(_masked_value(pending, arg))
            pending = None
            continue
        flag, eq, value = arg.partition("=")
        if eq and flag in _HEADER_FLAGS | _SECRET_FLAGS:
            out.append(f"{flag}={_masked_value(flag, value)}")
            continue
        if arg in _HEADER_FLAGS | _SECRET_FLAGS:
            pending = arg
        out.append(arg)
    return out


def _masked_value(flag: str, value: str) -> str:
    name, colon, _ = value.partition(":")
    return f"{name}: [REDACTED]" if flag in _HEADER_FLAGS and colon else "[REDACTED]"


def _env_cap(name: str, default_mb: int) -> int:
    try:
        mb = float(os.environ.get(name) or default_mb)
    except ValueError:
        mb = default_mb
    return int((mb if mb > 0 else default_mb) * _MB)


def _byte_len(text) -> int:
    if text is None:
        return 0
    return len(text) if isinstance(text, bytes) else len(str(text).encode("utf-8", "replace"))


def _tail(text) -> str:
    if not text:
        return ""
    data = text if isinstance(text, bytes) else str(text).encode("utf-8", "replace")
    return data[-_STDERR_TAIL:].decode("utf-8", "replace")


class _JobRecorder:
    """The analyzer jobs of a Verbose / Debug run: one line each in tools.jsonl,
    the line recon's tool_log writes, and at Debug a copy of each job's artifact.
    Every file stops at LOGS_DETAIL_MAX_FILE_MB and the folder at
    LOGS_DETAIL_MAX_RUN_MB, with a marker. Called by run_analyzer_job; never raises
    and never prints."""

    def __init__(self, folder: str, debug: bool):
        self._folder = folder
        self._debug = debug
        self._seq = 0
        self._capped: set = set()

    @classmethod
    def from_env(cls):
        level = (os.environ.get("REDAMON_LOG_LEVEL") or "").strip().lower()
        folder = os.environ.get("REDAMON_DETAIL_DIR") or ""
        if level not in ("verbose", "debug") or not folder or not os.path.isdir(folder):
            return None
        return cls(folder, level == "debug")

    def __call__(self, *, tool, argv, rc, duration_s, stdout=None, stderr=None,
                 timed_out=False, files=()):
        try:
            self._seq += 1
            sizes = [os.path.getsize(f) for f in files or () if os.path.isfile(f)]
            line = {"seq": self._seq, "tool": tool, "argv": _masked_argv(argv or ()),
                    "rc": rc, "timed_out": bool(timed_out),
                    "duration_s": round(float(duration_s or 0), 3),
                    "stdout_bytes": _byte_len(stdout), "stderr_tail": _tail(stderr),
                    "artifact_bytes": sum(sizes) if sizes else None}
            self._write(_TOOLS_LOG, [(json.dumps(line) + "\n").encode()],
                        json.dumps({"capped": True}).encode() + b"\n")
            if self._debug:
                for path in files or ():
                    if os.path.isfile(path):
                        self._copy(path, f"{self._seq}_{tool}_{os.path.basename(path)}")
        except Exception:
            pass

    def _room(self, name: str) -> int:
        used = 0
        for entry in os.scandir(self._folder):
            if entry.is_file(follow_symlinks=False):
                used += entry.stat(follow_symlinks=False).st_size
        own = os.path.getsize(os.path.join(self._folder, name)) \
            if os.path.isfile(os.path.join(self._folder, name)) else 0
        return min(_env_cap("LOGS_DETAIL_MAX_FILE_MB", 32) - own,
                   _env_cap("LOGS_DETAIL_MAX_RUN_MB", 512) - used)

    def _write(self, name: str, chunks, marker: bytes) -> None:
        if name in self._capped:
            return
        path = os.path.join(self._folder, name)
        room = self._room(name)
        left = room - len(marker)
        if room <= 0:
            self._capped.add(name)
            return
        fresh = not os.path.exists(path)
        with open(path, "ab") as fh:
            if left < 0:
                # Too little room for the whole marker: as much of it as fits, so
                # the cap still shows.
                fh.write(marker[:room])
                self._capped.add(name)
                chunks = ()
            for chunk in chunks:
                if len(chunk) > left:
                    fh.write(marker)
                    self._capped.add(name)
                    break
                fh.write(chunk)
                left -= len(chunk)
        if fresh:
            self._own(path)

    def _copy(self, src: str, name: str) -> None:
        def chunks():
            with open(src, "rb") as fh:
                while chunk := fh.read(_MB):
                    yield chunk
        self._write(name, chunks(), b"\n[redamon] detail cap reached: the rest was not copied\n")

    def _own(self, path: str) -> None:
        try:
            st = os.stat(self._folder)
            os.chown(path, st.st_uid, st.st_gid)
        except OSError:
            pass
        try:
            os.chmod(path, 0o644)
        except OSError:
            pass


class _RecordedDispatch:
    """analyzer_dispatch, with the run's recorder on every job."""

    def __init__(self, dispatch, recorder):
        self._dispatch = dispatch
        self._recorder = recorder

    def __getattr__(self, name):
        return getattr(self._dispatch, name)

    def run_analyzer_job(self, *args, **kwargs):
        kwargs.setdefault("recorder", self._recorder)
        return self._dispatch.run_analyzer_job(*args, **kwargs)


def _analyzer_dispatch():
    """At Verbose / Debug, the dispatch deep_analyze sends its jobs through; None
    (its own default) at normal or with no usable detail folder."""
    try:
        recorder = _JobRecorder.from_env()
        if recorder is None:
            return None
        from supply_chain_common import analyzer_dispatch
        return _RecordedDispatch(analyzer_dispatch, recorder)
    except Exception:
        return None


def run_supply_chain_scan(project_id: str) -> dict:
    # There is no SUPPLY_CHAIN_ENABLED gate. The scan is launched explicitly
    # from Other Scans, so reaching this code IS the operator's intent; a second
    # switch that had to be flipped first only ever produced a scan that
    # silently did nothing. (The setting existed, was parsed, and was never
    # read - it gated nothing even when it was present.)
    input_mode = get_setting("SUPPLY_CHAIN_INPUT_MODE", "upload")
    sbom_file = get_setting("SUPPLY_CHAIN_SBOM_FILE", "")
    repo_url = get_setting("SUPPLY_CHAIN_REPO_URL", "")
    repo_ref = get_setting("SUPPLY_CHAIN_REPO_REF", "")
    ecosystems_raw = get_setting("SUPPLY_CHAIN_ECOSYSTEMS", "")
    ecosystems = [e.strip() for e in (ecosystems_raw or "").split(",") if e.strip()]

    uploads_dir = os.environ.get("SUPPLY_CHAIN_UPLOADS_DIR", "/data/supply-chain-uploads")
    db_path = os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", "/osv-db")
    output_dir = os.environ.get("SUPPLY_CHAIN_OUTPUT_DIR",
                                str(Path(__file__).parent / "output"))

    print("\n" + "=" * 70)
    print("           RedAmon - Supply-Chain Scan (L1)")
    print("=" * 70)
    if input_mode == "github":
        print(f"  Repository:     {repo_url or '(not set)'}")
        print(f"  Host:           {get_setting('SUPPLY_CHAIN_GITHUB_HOST', 'github.com')}")
        print(f"  Ref:            {repo_ref or '(default branch)'}")
    else:
        print(f"  Input file:     {sbom_file or '(not set)'}")
    print(f"  Ecosystems:     {', '.join(ecosystems) or '(all)'}")
    print(f"  OSV DB:         {db_path}")
    print("=" * 70 + "\n")

    # Repository input: clone first, then scan the checkout as a directory so
    # osv-scanner picks up EVERY lockfile in the tree, not just one file.
    repo_dir = None
    repo_scratch = None
    repo_slug = None
    if input_mode == "github":
        if not repo_url:
            print("[!] ERROR: no repository configured (set one in Other Scans -> Supply Chain)")
            return {"error": "no repository configured"}
        try:
            from supply_chain_scan.repo_clone import clone_repo, parse_repo_target, RepoCloneError
        except ImportError:
            from repo_clone import clone_repo, parse_repo_target, RepoCloneError
        try:
            # github.com plus, if the operator configured one, their GitHub
            # Enterprise host. Nothing else may be cloned from, whatever the URL
            # or the batch override says.
            allowed_hosts = [h for h in (get_setting("SUPPLY_CHAIN_GHE_HOST", ""),) if h]
            host, owner, name = parse_repo_target(repo_url, allowed_hosts)
            repo_slug = f"{owner}/{name}"
            token = get_setting("GITHUB_ACCESS_TOKEN", "") or None
            print(f"[*] Cloning {repo_slug} from {host}"
                  f"{' @ ' + repo_ref if repo_ref else ''}"
                  f"{' (authenticated)' if token else ' (anonymous)'}...")
            repo_dir = clone_repo(repo_url, ref=repo_ref or None, token=token,
                                  allowed_hosts=allowed_hosts)
            repo_scratch = os.path.dirname(repo_dir)
            print(f"[+] Cloned to {repo_dir}")
        except RepoCloneError as exc:
            # Never a silent empty scan: a clone that did not happen is an
            # error, not a repository with no dependencies.
            print(f"[!] ERROR: {exc}")
            return {"error": f"clone failed: {exc}"}
    elif not sbom_file:
        print("[!] ERROR: no SBOM/lockfile configured (upload one in Other Scans -> Supply Chain)")
        return {"error": "no input file configured"}

    try:
        runner = SupplyChainRunner(
            uploads_dir=uploads_dir, sbom_file=sbom_file, db_path=db_path,
            project_id=project_id, ecosystems=ecosystems, repo_dir=repo_dir)
        artifact = runner.run()
    finally:
        # The checkout is attacker-authored content on a shared filesystem.
        # Remove it whether or not the scan succeeded.
        if repo_scratch:
            import shutil as _shutil
            _shutil.rmtree(repo_scratch, ignore_errors=True)

    # Deep behavioural analysis (GuardDog), opt-in. Dispatched to the DIRTY
    # analyzer over the broker socket: this process holds the Neo4j creds and
    # must never unpack an attacker-authored tarball itself.
    deep_stats = None
    if get_setting("SUPPLY_CHAIN_DEEP_ANALYSIS_ENABLED", False):
        try:
            # Same dual-context dance as the project_settings import at the top
            # of this module: the container runs main.py both as a package
            # member and as a plain script. Without the fallback the import
            # raises, the outer `except Exception` swallows it, and deep
            # analysis silently never runs.
            try:
                from supply_chain_scan.deep_analysis import (
                    deep_analyze, flagged_specs, _soft_error,
                )
            except ImportError:
                from deep_analysis import deep_analyze, flagged_specs, _soft_error
            from supply_chain_common.security import validate_artifact, ArtifactError
            from supply_chain_common.deep_recovery import recover_invalid_deep_artifact
            artifact, deep_stats = deep_analyze(artifact, dispatch=_analyzer_dispatch())
            try:
                # GuardDog output quotes attacker-authored package source, so it
                # must clear the boundary gate too.
                artifact = validate_artifact(artifact)
            except ArtifactError as exc:
                # This used to do `artifact["suspicious"] = []`, which erased the
                # soft-error markers for packages GuardDog never analysed and so
                # reported them as behaviourally CLEAN. L2 was fixed for exactly
                # that (D1); L1 was not. Both now share one implementation.
                print(f"[!] deep analysis artifact invalid: {exc}")
                artifact = recover_invalid_deep_artifact(
                    artifact, exc, validate=validate_artifact,
                    flagged_specs=flagged_specs, add_soft_error=_soft_error)
        except Exception as exc:
            print(f"[!] deep analysis failed: {exc}")
            artifact.setdefault("errors", []).append(f"deep analysis failed: {exc}")

    # Incident context (B). MUST come after the LAST validate_artifact above: the
    # incident_* properties are deliberately absent from the artifact allowlist,
    # so enriching before the gate would fail validation. Mirrors L2 exactly -
    # the two paths have drifted before and share one implementation now.
    try:
        from supply_chain_common.intel import enrich_findings, load_intel

        _intel = load_intel()
        enrich_findings(artifact, _intel)
        if not _intel.available:
            print("[!] incident intel unavailable; findings carry no incident context")
    except Exception as exc:
        print(f"[!] incident enrichment failed: {exc}")
        artifact.setdefault("errors", []).append(f"incident enrichment failed: {exc}")

    print("\n" + "=" * 70)
    print("                    SCAN SUMMARY")
    print("=" * 70)
    print(f"  Packages:       {runner.stats['packages']}")
    print(f"  MALICIOUS:      {runner.stats['malicious']}")
    print(f"  Vulnerable:     {runner.stats['vulnerable']}")
    if deep_stats:
        print(f"  Deep analysis:  scanned={deep_stats['scanned']} "
              f"suspicious={deep_stats['suspicious']} "
              f"soft_errors={deep_stats['soft_errors']} failed={deep_stats['failed']}")
    if artifact.get("errors"):
        print(f"  Errors:         {artifact['errors']}")
    print("=" * 70 + "\n")

    # Save the artifact.
    os.makedirs(output_dir, exist_ok=True)
    out_file = os.path.join(output_dir, f"supply_chain_{project_id}.json")
    with open(out_file, "w") as fh:
        json.dump({
            "project_id": project_id,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "input_mode": input_mode,
            "input_file": repo_slug or sbom_file,
            "repository": repo_slug,
            "repository_ref": repo_ref if repo_slug else None,
            "artifact": artifact,
        }, fh, indent=2)
    print(f"[+] Saved artifact to {out_file}")

    # Write the graph (CLEAN writer holds Neo4j creds). Every package gets a
    # parent: a repo scan anchors to its GithubRepository, an upload to the
    # SbomDocument for the file it came from.
    try:
        from graph_db import Neo4jClient

        with Neo4jClient() as client:
            if client.verify_connection():
                if repo_slug:
                    # A repo scan anchors to the repository it cloned.
                    repo_id = client.ensure_github_repository(
                        USER_ID, project_id, repo_slug)
                    gstats = client.update_graph_from_supply_chain(
                        artifact, USER_ID, project_id,
                        anchor_label="GithubRepository", anchor_key="id",
                        anchor_value=repo_id)
                else:
                    # An UPLOAD anchors to the file itself. It used to anchor
                    # to nothing, which left every uploaded package - and its
                    # vulnerabilities - as an island in the graph, against the
                    # schema's own "No Isolated Nodes" rule. The file is the
                    # honest parent: it is what the operator supplied and what
                    # the packages were read out of.
                    doc_id = client.ensure_sbom_document(
                        USER_ID, project_id, sbom_file)
                    gstats = client.update_graph_from_supply_chain(
                        artifact, USER_ID, project_id,
                        anchor_label="SbomDocument", anchor_key="id",
                        anchor_value=doc_id)
                print(f"[+] Graph updated: {gstats}")
            else:
                print("[!] Could not connect to Neo4j - skipping graph update")
    except ImportError:
        print("[!] Neo4j client not available - skipping graph update")
    except Exception as e:
        print(f"[!] Graph update failed (non-fatal): {e}")

    return {
        "input_mode": input_mode,
        "input_file": repo_slug or sbom_file,
        "statistics": runner.stats,
        "output_file": out_file,
    }


def main() -> int:
    if not PROJECT_ID:
        print("[!] ERROR: PROJECT_ID environment variable not set")
        return 1

    load_project_settings(PROJECT_ID)
    start = datetime.now()
    try:
        results = run_supply_chain_scan(project_id=PROJECT_ID)
        if "error" in results:
            print(f"\n[!] Scan failed: {results['error']}")
            return 1
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        return 130
    except Exception as e:
        print(f"\n[!] Unexpected error: {e}")
        raise

    print(f"\n[*] Total scan time: {(datetime.now() - start).total_seconds():.2f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
