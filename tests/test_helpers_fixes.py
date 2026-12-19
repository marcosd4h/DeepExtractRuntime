"""Regression tests for helper, concurrency, QA, OMP, and pipeline fixes.

Covers:
- Bug #4:  helpers/cleanup_workspace.py direct CLI relative-import crashes
- Bug #6:  helpers/workspace.py cross-process manifest locking & helpers/cache.py Windows replace retries
- Bug #11: helpers/unified_search.py structured NOT_FOUND error on missing DB
- Bug #13: helpers/findings_store.py closing SQLite connections (Windows WinError 32)
- Bug #23: helpers/pipeline_schema.py fallback resolution relative to .claude/
- Bug #28: helpers/omp_rpc_client.py resolve_module_db support for extracted dir stems
- Bug #29: helpers/qa_runner.py --list/--list-runnable mkdir side effect & <mod:...> resolution
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

_TESTS_DIR = Path(__file__).resolve().parent
_RUNTIME_ROOT = _TESTS_DIR.parent
_WORKSPACE_ROOT = _RUNTIME_ROOT.parent


# ---------------------------------------------------------------------------
# Bug #4: cleanup_workspace.py direct CLI invocation
# ---------------------------------------------------------------------------


class TestCleanupWorkspaceDirectCli:
    def test_dry_run_default_args_no_relative_import_error(self):
        proc = subprocess.run(
            [sys.executable, str(_RUNTIME_ROOT / "helpers" / "cleanup_workspace.py"), "--dry-run", "--json"],
            capture_output=True,
            text=True,
            cwd=str(_WORKSPACE_ROOT),
            timeout=30,
        )
        assert proc.returncode == 0, f"stderr: {proc.stderr}"
        assert "ImportError" not in proc.stderr
        payload = json.loads(proc.stdout.strip())
        assert payload["status"] == "ok"
        assert payload["dry_run"] is True

    def test_non_dry_run_isolated_workspace_no_relative_import_error(self, tmp_path: Path):
        (tmp_path / ".claude" / "workspace").mkdir(parents=True)
        (tmp_path / ".claude" / "cache").mkdir(parents=True)
        proc = subprocess.run(
            [
                sys.executable,
                str(_RUNTIME_ROOT / "helpers" / "cleanup_workspace.py"),
                "--workspace-root",
                str(tmp_path),
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=str(_WORKSPACE_ROOT),
            timeout=30,
        )
        assert proc.returncode == 0, f"stderr: {proc.stderr}"
        assert "ImportError" not in proc.stderr
        payload = json.loads(proc.stdout.strip())
        assert payload["status"] == "ok"
        assert payload["dry_run"] is False


# ---------------------------------------------------------------------------
# Bug #6: workspace.py cross-process manifest locking & cache.py replace retry
# ---------------------------------------------------------------------------


class TestManifestConcurrencyAndCacheReplace:
    def test_update_manifest_concurrent_threads_no_lost_updates(self, tmp_path: Path):
        from helpers.workspace import json_load, update_manifest

        run_dir = tmp_path / "run_threads"
        run_dir.mkdir()
        n_steps = 16
        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                update_manifest(run_dir, f"step_{idx}", "ok", run_dir / f"step_{idx}" / "summary.json")
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(n_steps)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        assert not errors, f"Thread errors: {errors}"
        manifest = json_load(run_dir / "manifest.json", default={})
        assert len(manifest.get("steps", {})) == n_steps
        for i in range(n_steps):
            assert f"step_{i}" in manifest["steps"]

    def test_update_manifest_concurrent_subprocesses_no_lost_updates(self, tmp_path: Path):
        from helpers.workspace import json_load

        run_dir = tmp_path / "run_procs"
        run_dir.mkdir()
        n_procs = 8
        child_code = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "from pathlib import Path; "
            "from helpers.workspace import update_manifest; "
            "rd = Path(sys.argv[2]); name = sys.argv[3]; "
            "update_manifest(rd, name, 'ok', rd / name / 'summary.json')"
        )
        procs = [
            subprocess.Popen(
                [sys.executable, "-c", child_code, str(_RUNTIME_ROOT), str(run_dir), f"proc_step_{i}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for i in range(n_procs)
        ]
        for p in procs:
            _, stderr = p.communicate(timeout=30)
            assert p.returncode == 0, f"Child failed: {stderr}"

        manifest = json_load(run_dir / "manifest.json", default={})
        assert len(manifest.get("steps", {})) == n_procs
        for i in range(n_procs):
            assert f"proc_step_{i}" in manifest["steps"]

    def test_cache_result_retries_transient_permission_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        from helpers import cache as cache_mod

        monkeypatch.setattr(cache_mod, "_CACHE_ROOT", tmp_path / "cache")
        monkeypatch.setattr(cache_mod, "_estimated_cache_size", None)
        fake_db = tmp_path / "sample_dll_1234567890.db"
        fake_db.write_bytes(b"sqlite")

        real_replace = os.replace
        calls = {"n": 0}

        def _flaky_replace(src: str, dst: str) -> None:
            calls["n"] += 1
            if calls["n"] <= 3:
                raise PermissionError(5, "Access is denied", src, None, dst)
            real_replace(src, dst)

        monkeypatch.setattr(os, "replace", _flaky_replace)
        written = cache_mod.cache_result(str(fake_db), "triage", {"ok": True})
        assert calls["n"] == 4
        assert written.is_file()
        assert cache_mod.get_cached(str(fake_db), "triage") == {"ok": True}
        # No stray .tmp files left behind
        assert not list(written.parent.glob("*.tmp"))

    def test_cache_result_persistent_contention_keeps_existing_entry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from helpers import cache as cache_mod

        monkeypatch.setattr(cache_mod, "_CACHE_ROOT", tmp_path / "cache")
        monkeypatch.setattr(cache_mod, "_estimated_cache_size", None)
        fake_db = tmp_path / "sample_dll_1234567890.db"
        fake_db.write_bytes(b"sqlite")

        # Pre-populate existing valid cache entry
        existing = cache_mod.cache_result(str(fake_db), "triage", {"winner": 1})
        assert existing.is_file()

        def _always_denied(src: str, dst: str) -> None:
            raise PermissionError(5, "Access is denied", src, None, dst)

        monkeypatch.setattr(os, "replace", _always_denied)
        monkeypatch.setattr(cache_mod.time, "sleep", lambda _s: None)
        # Should NOT crash when existing entry is already present; temp file cleaned up
        path = cache_mod.cache_result(str(fake_db), "triage", {"loser": 2})
        assert path == existing
        assert not list(existing.parent.glob("*.tmp"))
        assert cache_mod.get_cached(str(fake_db), "triage") == {"winner": 1}

    def test_cache_result_persistent_permission_error_without_existing_reraises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from helpers import cache as cache_mod

        monkeypatch.setattr(cache_mod, "_CACHE_ROOT", tmp_path / "cache")
        monkeypatch.setattr(cache_mod, "_estimated_cache_size", None)
        fake_db = tmp_path / "sample_dll_1234567890.db"
        fake_db.write_bytes(b"sqlite")

        def _always_denied(src: str, dst: str) -> None:
            raise PermissionError(5, "Access is denied", src, None, dst)

        monkeypatch.setattr(os, "replace", _always_denied)
        monkeypatch.setattr(cache_mod.time, "sleep", lambda _s: None)
        with pytest.raises(PermissionError):
            cache_mod.cache_result(str(fake_db), "triage", {"v": 1})


# ---------------------------------------------------------------------------
# Bug #11: unified_search.py structured NOT_FOUND on missing DB
# ---------------------------------------------------------------------------


class TestUnifiedSearchMissingDb:
    def test_run_search_missing_db_raises_script_error(self, tmp_path: Path):
        from helpers.errors import ErrorCode, ScriptError
        from helpers.unified_search import run_search

        missing = str(tmp_path / "nonexistent_xyz.db")
        with pytest.raises(ScriptError) as exc_info:
            run_search(missing, "AvSet")
        assert exc_info.value.code == ErrorCode.NOT_FOUND

    def test_cli_missing_db_emits_structured_not_found(self):
        proc = subprocess.run(
            [
                sys.executable,
                str(_RUNTIME_ROOT / "helpers" / "unified_search.py"),
                "extracted_dbs/nonexistent_xyz_999999.db",
                "--query",
                "Av",
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=str(_WORKSPACE_ROOT),
            timeout=30,
        )
        assert proc.returncode == 1
        assert "Traceback" not in proc.stderr
        err_lines = [line for line in proc.stderr.strip().splitlines() if line.strip().startswith("{")]
        assert err_lines, f"Expected JSON error on stderr, got: {proc.stderr}"
        err = json.loads(err_lines[-1])
        assert err["code"] == "NOT_FOUND"
        assert "nonexistent_xyz_999999.db" in err["error"]


# ---------------------------------------------------------------------------
# Bug #13: findings_store.py closes SQLite connections (no WinError 32)
# ---------------------------------------------------------------------------


class TestFindingsStoreClosesHandles:
    def test_all_operations_release_file_handles_for_immediate_rmtree(self):
        from helpers.finding_schema import Finding
        from helpers.findings_store import (
            get_summary,
            load_findings,
            load_findings_for_run,
            purge_old_findings,
            update_exploitability,
            update_verification,
            upsert_finding,
        )

        td = Path(tempfile.mkdtemp(prefix="findings_lock_test_"))
        try:
            dbp = td / "findings.db"
            f = Finding(
                module="avrt.dll",
                function_name="AvSetMmThreadCharacteristicsW",
                function_id=1,
                source_type="taint",
                source_category="external_input",
                sink="memcpy",
                sink_category="memory_unsafe",
                severity="HIGH",
                score=0.85,
                summary="Test finding",
            )
            upsert_finding(f, run_id="run_1", db_path=dbp)
            assert len(load_findings(module="avrt.dll", db_path=dbp)) == 1
            assert len(load_findings_for_run("run_1", db_path=dbp)) == 1
            update_verification(f.dedup_key, "CONFIRMED", 0.9, db_path=dbp)
            update_exploitability(f.dedup_key, 8.5, "HIGH", db_path=dbp)
            summary = get_summary(module="avrt.dll", db_path=dbp)
            assert summary["total"] == 1
            assert summary["verified_count"] == 1
            assert purge_old_findings(older_than_days=30, db_path=dbp) == 0
            # Immediate rmtree must succeed on Windows with zero WinError 32 locks
            shutil.rmtree(td)
            assert not td.exists()
        finally:
            if td.exists():
                shutil.rmtree(td, ignore_errors=True)


# ---------------------------------------------------------------------------
# Bug #23: pipeline_schema.py fallback relative to .claude/
# ---------------------------------------------------------------------------


class TestPipelineSchemaRelativeFallback:
    def test_load_pipeline_unprefixed_config_path_resolves_via_runtime(self, monkeypatch: pytest.MonkeyPatch):
        from helpers.pipeline_schema import load_pipeline

        monkeypatch.chdir(_WORKSPACE_ROOT)
        p = load_pipeline("config/pipelines/quick-triage.yaml")
        assert p.name
        assert Path(p.source_path).is_file()
        assert Path(p.source_path).resolve() == (_RUNTIME_ROOT / "config" / "pipelines" / "quick-triage.yaml").resolve()

    def test_load_pipeline_missing_file_still_raises_not_found(self, monkeypatch: pytest.MonkeyPatch):
        from helpers.errors import ErrorCode, ScriptError
        from helpers.pipeline_schema import load_pipeline

        monkeypatch.chdir(_WORKSPACE_ROOT)
        with pytest.raises(ScriptError) as exc_info:
            load_pipeline("config/pipelines/does_not_exist_999.yaml")
        assert exc_info.value.code == ErrorCode.NOT_FOUND


# ---------------------------------------------------------------------------
# Bug #28: omp_rpc_client.py resolve_module_db supports directory stems
# ---------------------------------------------------------------------------


class TestOmpResolveModuleDbDirStem:
    def test_resolve_module_db_accepts_dir_stem_and_multidot_stem(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        from helpers import omp_rpc_client

        ws = tmp_path / "ws"
        dbs_dir = ws / "extracted_dbs"
        dbs_dir.mkdir(parents=True)
        avrt_db = dbs_dir / "avrt_dll_6d013266ceaedf9c.db"
        avrt_db.write_bytes(b"")
        multi_db = dbs_dir / "windows_ui_fileexplorer_dll_0057101561e86560.db"
        multi_db.write_bytes(b"")

        def _fake_run(cmd, **_kwargs):
            mod_arg = cmd[cmd.index("--module") + 1]
            if mod_arg.lower() == "avrt.dll":
                out = json.dumps({
                    "status": "ok",
                    "modules": [{"file_name": "avrt.dll", "analysis_db_path": avrt_db.name}],
                })
            else:
                out = json.dumps({"status": "ok", "modules": []})
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

        monkeypatch.setattr(subprocess, "run", _fake_run)

        resolved_avrt = omp_rpc_client.resolve_module_db(str(_RUNTIME_ROOT), "avrt_dll", workspace_root=str(ws))
        assert Path(resolved_avrt) == avrt_db

        resolved_multi = omp_rpc_client.resolve_module_db(
            str(_RUNTIME_ROOT), "windows_ui_fileexplorer_dll", workspace_root=str(ws)
        )
        assert Path(resolved_multi) == multi_db

    def test_resolve_module_db_still_rejects_fuzzy_partial_name(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        from helpers import omp_rpc_client

        ws = tmp_path / "ws"
        dbs_dir = ws / "extracted_dbs"
        dbs_dir.mkdir(parents=True)
        avrt_db = dbs_dir / "avrt_dll_6d013266ceaedf9c.db"
        avrt_db.write_bytes(b"")

        def _fake_run(cmd, **_kwargs):
            out = json.dumps({
                "status": "ok",
                "modules": [{"file_name": "avrt.dll", "analysis_db_path": avrt_db.name}],
            })
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

        monkeypatch.setattr(subprocess, "run", _fake_run)
        with pytest.raises(omp_rpc_client.RpcError, match="closest"):
            omp_rpc_client.resolve_module_db(str(_RUNTIME_ROOT), "avr", workspace_root=str(ws))


# ---------------------------------------------------------------------------
# Bug #29: qa_runner.py --list side effect & <mod:...> resolution
# ---------------------------------------------------------------------------


class TestQaRunnerListAndModPlaceholder:
    @pytest.mark.parametrize("flag", ["--list", "--list-runnable"])
    def test_list_flags_do_not_create_output_dir(self, tmp_path: Path, flag: str):
        out_dir = tmp_path / "should_not_exist" / "nested"
        proc = subprocess.run(
            [
                sys.executable,
                str(_RUNTIME_ROOT / "helpers" / "qa_runner.py"),
                flag,
                "--output-dir",
                str(out_dir),
            ],
            capture_output=True,
            text=True,
            cwd=str(_WORKSPACE_ROOT),
            timeout=30,
        )
        assert proc.returncode == 0, f"stderr: {proc.stderr}"
        assert not out_dir.exists(), f"{flag} unexpectedly created {out_dir}"

    def test_resolve_command_handles_mod_placeholder(self, tmp_path: Path):
        from helpers.qa_runner import resolve_command

        cmd = "python .claude/skills/function-index/scripts/index_functions.py <mod:srvsvc> --stats --json"
        # Absent -> skipped (None)
        assert resolve_command(cmd, {"avrt": "extracted_dbs/avrt_dll_6d013266ceaedf9c.db"}, tmp_path) is None
        # Present -> resolves to srvsvc.dll
        parts = resolve_command(cmd, {"srvsvc": "extracted_dbs/srvsvc_dll_7af81c0428.db"}, tmp_path)
        assert parts is not None
        assert "srvsvc.dll" in parts

        # <mod:any> resolves to any available module via module_aliases
        pipe_cmd = "python .claude/helpers/pipeline_cli.py validate .claude/config/pipelines/quick-triage.yaml --modules <mod:any>"
        parts_any = resolve_command(
            pipe_cmd,
            {"avrt_dll": "extracted_dbs/avrt_dll_6d013266ceaedf9c.db"},
            tmp_path,
            module_aliases={"avrt_dll": "avrt.dll"},
        )
        assert parts_any is not None
        assert "avrt.dll" in parts_any
        assert resolve_command(pipe_cmd, {}, tmp_path) is None

    def test_testing_guide_parameterizes_srvsvc_in_skill_tests(self):
        from helpers.qa_runner import parse_qa_plan

        tests = {t.test_id: t for t in parse_qa_plan(_RUNTIME_ROOT / "docs" / "testing_guide.md")}
        for tid in ("TEST-SKILL-010", "TEST-SKILL-011", "TEST-SKILL-013", "TEST-SKILL-034"):
            assert tid in tests
            assert "<mod:srvsvc>" in tests[tid].command, f"{tid} should use <mod:srvsvc>, got: {tests[tid].command}"
