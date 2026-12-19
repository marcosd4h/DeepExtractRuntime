"""Regression tests for agent orchestration, handoff, script, and doc fixes.

Covers Bugs #1, #2, #7, #8, #9, #15, #21, #22, #26, #34 across:
- .claude/agents/_shared/pipeline_helpers.py
- .claude/agents/type-reconstructor/scripts/{reconstruct_all,merge_evidence,validate_layout}.py
- .claude/agents/security-auditor/scripts/run_security_scan.py
- .claude/agents/triage-coordinator/scripts/{analyze_module,generate_analysis_plan}.py
- .claude/agents/code-lifter/scripts/{batch_extract,track_shared_state}.py
- .claude/agents/re-analyst/scripts/{re_query,explain_function}.py
- .claude/agents/{logic-scanner,memory-corruption-scanner,taint-scanner}/scripts/_common.py
- .claude/agents/registry.json & README.md
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
AGENTS_DIR = AGENT_DIR / "agents"
WORKSPACE_ROOT = AGENT_DIR.parent


def _run_py(
    script: Path,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess:
    cmd = [sys.executable, str(script)] + args
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        cwd=str(WORKSPACE_ROOT),
        env=env,
        timeout=timeout,
    )


def _load_module(name: str, path: Path):
    parent_dir = str(path.parent)
    prev_common = sys.modules.pop("_common", None)
    sys.path.insert(0, parent_dir)
    try:
        spec = importlib.util.spec_from_file_location(name, str(path))
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)
        return mod
    finally:
        if parent_dir in sys.path:
            sys.path.remove(parent_dir)
        sys.modules.pop("_common", None)
        if prev_common is not None:
            sys.modules["_common"] = prev_common


# ===================================================================
# Bug #1 (CRITICAL): extract_top_entrypoints workspace summary fallback
# ===================================================================


class TestExtractTopEntrypoints:
    def _import_fn(self):
        if str(AGENTS_DIR) not in sys.path:
            sys.path.insert(0, str(AGENTS_DIR))
        from _shared.pipeline_helpers import extract_top_entrypoints
        return extract_top_entrypoints

    def test_falls_back_to_workspace_on_triage_summary_dict(self, tmp_path):
        extract = self._import_fn()
        step_dir = tmp_path / "rank_entrypoints"
        step_dir.mkdir()
        (step_dir / "results.json").write_text(
            json.dumps({
                "output_type": "json",
                "stdout": {
                    "status": "ok",
                    "ranked": [
                        {"function_name": "ExportA", "attack_score": 0.9},
                        {"function_name": "ExportB", "attack_score": 0.7},
                        {"function_name": "ExportC", "attack_score": 0.5},
                    ],
                },
            }),
            encoding="utf-8",
        )
        # triage-coordinator stores compact workspace summary directly under results["rank_entrypoints"]
        results = {
            "rank_entrypoints": {
                "step_name": "rank_entrypoints",
                "status": "ok",
                "output_type": "json",
                "results_path": str(step_dir / "results.json"),
            }
        }
        names = extract(results, str(tmp_path), top_n=2)
        assert names == ["ExportA", "ExportB"]

    def test_falls_back_to_workspace_on_security_auditor_envelope(self, tmp_path):
        extract = self._import_fn()
        step_dir = tmp_path / "rank_entrypoints"
        step_dir.mkdir()
        (step_dir / "results.json").write_text(
            json.dumps({
                "output_type": "json",
                "stdout": {
                    "status": "ok",
                    "ranked": [{"function_name": "RpcEntry1"}],
                },
            }),
            encoding="utf-8",
        )
        # security-auditor stores run_skill_script envelope wrapping compact summary
        results = {
            "rank_entrypoints": {
                "success": True,
                "json_data": {
                    "step_name": "rank_entrypoints",
                    "status": "ok",
                    "output_type": "json",
                },
            }
        }
        names = extract(results, str(tmp_path), top_n=5)
        assert names == ["RpcEntry1"]

    def test_uses_in_memory_ranked_without_disk_read(self):
        extract = self._import_fn()
        called = []

        def fake_loader(ws, step):
            called.append((ws, step))
            return None

        results = {
            "rank_entrypoints": {
                "status": "ok",
                "ranked": [{"function_name": "DirectFn"}],
            }
        }
        assert extract(results, "/unused", top_n=5, read_results_fn=fake_loader) == ["DirectFn"]
        assert called == []

    def test_empty_ranked_list_in_memory_does_not_fail(self):
        extract = self._import_fn()
        results = {"rank_entrypoints": {"status": "ok", "ranked": []}}
        assert extract(results, "", top_n=5) == []


# ===================================================================
# Bug #2 & #8: type-reconstructor workspace mode, bad DB, merge/validate JSON
# ===================================================================


class TestTypeReconstructorFixes:
    def test_unwrap_step_payload_reads_workspace_results(self, tmp_path):
        script_dir = AGENTS_DIR / "type-reconstructor" / "scripts"
        if str(script_dir) not in sys.path:
            sys.path.insert(0, str(script_dir))
        mod = _load_module("reconstruct_all_test_mod", script_dir / "reconstruct_all.py")

        step_dir = tmp_path / "discover_types"
        step_dir.mkdir()
        full_payload = {"status": "ok", "module": "apphelp.dll", "total_classes": 14}
        (step_dir / "results.json").write_text(
            json.dumps({"output_type": "json", "stdout": full_payload}),
            encoding="utf-8",
        )
        summary_envelope = {"step_name": "discover_types", "status": "ok", "output_type": "json"}
        unwrapped = mod._unwrap_step_payload(summary_envelope, str(tmp_path), "discover_types")
        assert unwrapped == full_payload

    def test_reconstruct_all_nonexistent_db_exits_nonzero_not_found(self):
        script = AGENTS_DIR / "type-reconstructor" / "scripts" / "reconstruct_all.py"
        res = _run_py(script, ["extracted_dbs/does_not_exist_xyz_999.db", "--json"])
        assert res.returncode == 1
        err = json.loads(res.stderr.strip().splitlines()[-1])
        assert err["code"] == "NOT_FOUND"
        assert res.stdout.strip() == ""

    def test_validate_layout_nonexistent_db_exits_nonzero_not_found(self, tmp_path):
        header = tmp_path / "test.h"
        header.write_text("struct Foo {\n    uint64_t f0; // +0x00 (8B)\n};\n", encoding="utf-8")
        script = AGENTS_DIR / "type-reconstructor" / "scripts" / "validate_layout.py"
        res = _run_py(script, ["extracted_dbs/does_not_exist_xyz_999.db", "--header", str(header), "--json"])
        assert res.returncode == 1
        err = json.loads(res.stderr.strip().splitlines()[-1])
        assert err["code"] == "NOT_FOUND"

    def test_merge_evidence_json_has_status_ok_and_workspace_mode_is_json(self, tmp_path):
        scan_file = tmp_path / "scan.json"
        scan_payload = {
            "status": "ok",
            "module": "sample.dll",
            "merged_types": {
                "CFoo": {
                    "total_source_functions": 2,
                    "fields": [
                        {
                            "byte_offset": 0,
                            "size": 8,
                            "access_types": ["_QWORD"],
                            "source_functions": ["CFoo::Init"],
                            "asm_verified": True,
                        }
                    ],
                }
            },
        }
        # Also test UTF-8 BOM tolerance
        scan_file.write_text("\ufeff" + json.dumps(scan_payload), encoding="utf-8")
        script = AGENTS_DIR / "type-reconstructor" / "scripts" / "merge_evidence.py"

        res = _run_py(script, ["--scan-output", str(scan_file), "--json"])
        assert res.returncode == 0, res.stderr
        data = json.loads(res.stdout)
        assert data["status"] == "ok"
        assert data["types_merged"] == 1

        ws_dir = tmp_path / "ws_merge"
        res_ws = _run_py(
            script,
            ["--scan-output", str(scan_file), "--workspace-dir", str(ws_dir), "--workspace-step", "merge_step"],
        )
        assert res_ws.returncode == 0, res_ws.stderr
        summary = json.loads(res_ws.stdout)
        assert summary["output_type"] == "json"
        results = json.loads((ws_dir / "merge_step" / "results.json").read_text(encoding="utf-8"))
        assert results["output_type"] == "json"
        assert results["stdout"]["status"] == "ok"


# ===================================================================
# Bug #7: security-auditor run_security_scan fixes
# ===================================================================


class TestSecurityAuditorFixes:
    def test_nonexistent_db_exits_nonzero_not_found(self, tmp_path):
        script = AGENTS_DIR / "security-auditor" / "scripts" / "run_security_scan.py"
        res = _run_py(
            script,
            ["extracted_dbs/does_not_exist_xyz_999.db", "--goal", "scan", "--json", "--workspace-run-dir", str(tmp_path / "ws")],
        )
        assert res.returncode == 1
        err = json.loads(res.stderr.strip().splitlines()[-1])
        assert err["code"] == "NOT_FOUND"
        assert res.stdout.strip() == ""
        assert not (tmp_path / "ws").exists()

    def test_phase_step_status_is_strict_and_progress_never_exceeds_100(self, tmp_path):
        script_dir = AGENTS_DIR / "security-auditor" / "scripts"
        if str(script_dir) not in sys.path:
            sys.path.insert(0, str(script_dir))
        mod = _load_module("run_security_scan_test_mod", script_dir / "run_security_scan.py")

        # Partial failure (3 ok, 3 timeout) MUST be marked failed, not ok
        partial = {
            "mem_threat_model": {"success": True},
            "mem_context": {"success": False, "error": "Timeout after 180s"},
            "logic_threat_model": {"success": True},
        }
        ok, failed_steps, err_msg = mod._phase_step_status(partial)
        assert ok is False
        assert failed_steps == ["mem_context"]
        assert "Timeout after 180s" in (err_msg or "")

        # Verify pipeline progress calls update(1) x4 (total=4) and includes workspace_manifest
        captured_updates: list[int] = []

        class FakeProgress:
            def __init__(self, total, label=""):
                self.total = total

            def update(self, n=1):
                captured_updates.append(n)

        fake_db = tmp_path / "fake.db"
        fake_db.write_bytes(b"")
        ws_dir = tmp_path / "run_ws"
        ws_dir.mkdir()

        with (
            patch.object(mod, "ProgressReporter", FakeProgress),
            patch.object(mod, "_get_function_count", return_value=10),
            patch.object(mod, "_phase_recon", return_value={"classify_triage": {"success": True}}),
            patch.object(mod, "_phase_vuln_scan", return_value={
                "mem_threat_model": {"success": True},
                "mem_context": {"success": False, "error": "timeout"},
            }),
            patch.object(mod, "_phase_taint", return_value={"taint_Foo": {"success": True}}),
            patch.object(mod, "_phase_report", return_value={"findings": [], "summary": {}, "report_path": str(ws_dir / "ranked" / "results.json")}),
        ):
            out = mod.run_security_pipeline(
                str(fake_db),
                goal="audit",
                function_name="Foo",
                workspace_run_dir=str(ws_dir),
            )

        assert captured_updates == [1, 1, 1, 1]
        assert sum(captured_updates) == 4
        assert out["pipeline_complete"] is False
        assert out["pipeline_summary"]["failed"] == 1
        assert out["workspace_manifest"] == str(ws_dir / "manifest.json")
        assert out["entrypoints_analyzed"] == ["Foo"]


# ===================================================================
# Bug #9: triage-coordinator plan & analyze_module validation
# ===================================================================


class TestTriageCoordinatorFixes:
    def test_types_plan_uses_valid_generate_header_all_flag(self, sample_db):
        script = AGENTS_DIR / "triage-coordinator" / "scripts" / "generate_analysis_plan.py"
        res = _run_py(script, [str(sample_db), "--goal", "types", "--json"])
        assert res.returncode == 0, res.stderr
        plan = json.loads(res.stdout)
        assert plan["status"] == "ok"
        header_tasks = [
            t
            for ph in plan["phases"]
            for t in ph.get("tasks", [])
            if t.get("script") == "generate_header.py"
        ]
        assert len(header_tasks) == 1
        assert "--all" in header_tasks[0]["args"]
        assert "--all-classes" not in header_tasks[0]["args"]

    def test_full_plan_has_no_phantom_module_context_input(self, sample_db):
        script = AGENTS_DIR / "triage-coordinator" / "scripts" / "generate_analysis_plan.py"
        res = _run_py(script, [str(sample_db), "--goal", "full", "--json"])
        assert res.returncode == 0, res.stderr
        plan = json.loads(res.stdout)
        synth_tasks = [
            t for ph in plan["phases"] for t in ph.get("tasks", []) if t.get("action") == "synthesize"
        ]
        assert synth_tasks
        for t in synth_tasks:
            assert "module_context" not in t.get("inputs", [])

    def test_analyze_module_validates_function_before_creating_workspace_dir(self, sample_db, tmp_path):
        script = AGENTS_DIR / "triage-coordinator" / "scripts" / "analyze_module.py"
        ws_dir = tmp_path / "should_not_exist"
        res = _run_py(
            script,
            [str(sample_db), "--goal", "understand-function", "--json", "--workspace-run-dir", str(ws_dir)],
        )
        assert res.returncode == 1
        err = json.loads(res.stderr.strip().splitlines()[-1])
        assert err["code"] == "INVALID_ARGS"
        assert not ws_dir.exists()


# ===================================================================
# Bug #15 & #21: code-lifter & re-analyst ScriptError & JSON fixes
# ===================================================================


class TestCodeLifterAndReAnalystFixes:
    def test_batch_extract_invalid_id_list_emits_structured_json_error(self, sample_db):
        script = AGENTS_DIR / "code-lifter" / "scripts" / "batch_extract.py"
        res = _run_py(script, [str(sample_db), "--id-list", "abc", "--json"])
        assert res.returncode == 1
        assert "Traceback" not in res.stderr
        err = json.loads(res.stderr.strip().splitlines()[-1])
        assert err["code"] == "INVALID_ARGS"

    def test_batch_extract_summary_json_is_valid_json(self, sample_db):
        script = AGENTS_DIR / "code-lifter" / "scripts" / "batch_extract.py"
        res = _run_py(script, [str(sample_db), "--id-list", "1", "--summary", "--json"])
        assert res.returncode == 0, res.stderr
        data = json.loads(res.stdout)
        assert data["status"] == "ok"
        assert data["function_count"] == 1
        assert "summary" in data

    def test_track_shared_state_all_mutations_honor_json(self, tmp_path):
        script = AGENTS_DIR / "code-lifter" / "scripts" / "track_shared_state.py"
        cls = "TestFixDummyClass_98765"
        try:
            r_init = _run_py(script, ["--init", cls, "--json"])
            assert r_init.returncode == 0, r_init.stderr
            assert json.loads(r_init.stdout)["status"] == "ok"

            r_field = _run_py(script, ["--record-field", cls, "0x10", "myField", "uint32_t", "--json"])
            assert r_field.returncode == 0, r_field.stderr
            d_field = json.loads(r_field.stdout)
            assert d_field["status"] == "ok" and d_field["recorded"] is True

            r_const = _run_py(script, ["--class", cls, "--record-constant", "MY_CONST", "0x42", "--json"])
            assert r_const.returncode == 0, r_const.stderr
            d_const = json.loads(r_const.stdout)
            assert d_const["status"] == "ok" and d_const["value"] == 0x42

            r_name = _run_py(script, ["--class", cls, "--record-naming", "field_10", "myField", "--json"])
            assert r_name.returncode == 0, r_name.stderr
            assert json.loads(r_name.stdout)["status"] == "ok"

            r_mark = _run_py(script, ["--class", cls, "--mark-lifted", "TestFn", "--json"])
            assert r_mark.returncode == 0, r_mark.stderr
            assert json.loads(r_mark.stdout)["status"] == "ok"

            r_sig = _run_py(script, ["--class", cls, "--record-signature", "TestFn", "void TestFn()", "--json"])
            assert r_sig.returncode == 0, r_sig.stderr
            assert json.loads(r_sig.stdout)["status"] == "ok"

            r_reset = _run_py(script, ["--reset", cls, "--json"])
            assert r_reset.returncode == 0, r_reset.stderr
            d_reset = json.loads(r_reset.stdout)
            assert d_reset["status"] == "ok" and d_reset["reset"] is True
        finally:
            state_dir = AGENTS_DIR / "code-lifter" / "state"
            if state_dir.exists():
                for f in state_dir.glob(f"{cls}_*"):
                    f.unlink(missing_ok=True)
                if not any(state_dir.iterdir()):
                    state_dir.rmdir()

    def test_re_query_standalone_id_and_negative_id_and_zero_exports(self, sample_db):
        script = AGENTS_DIR / "re-analyst" / "scripts" / "re_query.py"

        # Standalone --id works without --function
        r_ok = _run_py(script, [str(sample_db), "--id", "1", "--json"])
        assert r_ok.returncode == 0, r_ok.stderr
        d_ok = json.loads(r_ok.stdout)
        assert d_ok["status"] == "ok"
        assert d_ok["identity"]["function_id"] == 1

        # Negative --id emits structured INVALID_ARGS, no traceback
        r_neg = _run_py(script, [str(sample_db), "--id", "-1", "--json"])
        assert r_neg.returncode == 1
        assert "Traceback" not in r_neg.stderr
        err = json.loads(r_neg.stderr.strip().splitlines()[-1])
        assert err["code"] == "INVALID_ARGS"

    def test_explain_function_negative_id_and_output_file_json(self, sample_db, tmp_path):
        script = AGENTS_DIR / "re-analyst" / "scripts" / "explain_function.py"

        r_neg = _run_py(script, [str(sample_db), "--id", "-1", "--json"])
        assert r_neg.returncode == 1
        assert "Traceback" not in r_neg.stderr
        err = json.loads(r_neg.stderr.strip().splitlines()[-1])
        assert err["code"] == "INVALID_ARGS"

        out_file = tmp_path / "explained.json"
        r_out = _run_py(script, [str(sample_db), "--id", "1", "--depth", "0", "--output-file", str(out_file), "--json"])
        assert r_out.returncode == 0, r_out.stderr
        stdout_data = json.loads(r_out.stdout)
        assert stdout_data["status"] == "ok"
        assert out_file.is_file()
        file_data = json.loads(out_file.read_text(encoding="utf-8"))
        assert file_data["status"] == "ok"


# ===================================================================
# Bug #22: LLM scanner _common.py stubs run directly without PYTHONPATH
# ===================================================================


class TestScannerCommonStubs:
    @pytest.mark.parametrize("agent", ["logic-scanner", "memory-corruption-scanner", "taint-scanner"])
    def test_scanner_common_runs_directly_without_pythonpath(self, agent):
        script = AGENTS_DIR / agent / "scripts" / "_common.py"
        clean_env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
        res = _run_py(script, [], env=clean_env)
        assert res.returncode == 0, f"{agent}/_common.py failed: {res.stderr}"


# ===================================================================
# Bugs #26 & #34: Registry flag sync, README tree, no bare stderr prints
# ===================================================================


class TestAgentRegistryAndHygiene:
    def test_registry_flags_cover_all_implemented_script_flags(self):
        reg = json.loads((AGENTS_DIR / "registry.json").read_text(encoding="utf-8"))
        for aname, adata in reg["agents"].items():
            for entry in adata.get("entry_scripts", []):
                spath = AGENTS_DIR / aname / "scripts" / entry["script"]
                assert spath.is_file(), f"Missing script {spath}"
                help_out = subprocess.check_output(
                    [sys.executable, str(spath), "--help"],
                    text=True,
                    stderr=subprocess.STDOUT,
                    cwd=str(WORKSPACE_ROOT),
                )
                # Extract only declared argparse option names from the left column of options:
                opts_section = help_out.split("\noptions:", 1)[-1].split("\n\n", 1)[0]
                help_flags: set[str] = set()
                for line in opts_section.splitlines():
                    m = re.match(r"^\s+(?:-[A-Za-z],\s+)?(--[a-z][a-z0-9-]+)(?:,\s+(--[a-z][a-z0-9-]+))?", line)
                    if m:
                        help_flags.add(m.group(1))
                        if m.group(2):
                            help_flags.add(m.group(2))
                reg_flags = {k for k in entry.get("accepts", {}) if k.startswith("--")}
                missing = sorted(help_flags - reg_flags - {"--help"})
                assert not missing, f"{aname}/{entry['script']} missing flags in registry.json: {missing}"

    def test_agents_readme_file_tree_lists_taint_scanner_and_shared(self):
        readme = (AGENTS_DIR / "README.md").read_text(encoding="utf-8")
        assert "taint-scanner.md" in readme
        assert "_shared/" in readme
        assert "pipeline_helpers.py" in readme

    def test_no_bare_stderr_prints_in_agent_scripts(self):
        for py in sorted(AGENTS_DIR.rglob("*.py")):
            text = py.read_text(encoding="utf-8")
            for idx, line in enumerate(text.splitlines(), 1):
                if "file=sys.stderr" in line and "print(" in line:
                    pytest.fail(f"Bare stderr print at {py.relative_to(AGENTS_DIR)}:{idx}: {line.strip()}")
