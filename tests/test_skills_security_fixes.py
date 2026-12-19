"""Regression tests for security, IPC, and AI scanner skill fixes.

Covers:
- Bug #3: ai-taint-scanner/prepare_context.py workspace handoff preserves full results.json
- Bug #5: All 3 AI scanner prepare_context.py hoist CrossModuleGraph once & validate --function upfront
- Bug #12: All 6 AI scanner scripts use rank_entrypoints.py (real attack_score & dangerous_ops_reachable)
- Bug #19: rpc-interface-analysis/trace_rpc_chain.py NOT_FOUND on missing target, --id & bare positional
- Bug #24: COM & WinRT --context validation rejects invalid values with INVALID_ARGS
- Bug #25: ai-logic-scanner computes shared globals directly from DB (no data-flow-tracer) & wires --threat-model
- Bug #26: Doc fixes (/taint in ai-taint-scanner/SKILL.md, no dead verify-decompiled link in map-attack-surface/README.md)
- Bug #32: audit_winrt_security.py closes DB handle via context manager & SKILL.md matches behavior
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

RUNTIME_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RUNTIME_DIR))

from conftest import _create_sample_db, import_skill_module  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _populate_test_db(db_path: Path, module_name: str = "sample_test.dll") -> Path:
    """Create a minimal populated Schema v1 analysis DB with shared globals and xrefs."""
    _create_sample_db(db_path)
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        INSERT INTO file_info (
            file_path, base_dir, file_name, file_extension, file_size_bytes,
            imports, exports, entry_point, file_description, company_name
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            f"C:\\Windows\\System32\\{module_name}",
            "C:\\Windows\\System32",
            module_name,
            ".dll",
            4096,
            json.dumps([]),
            json.dumps([{"name": "EntryFunc", "ordinal": 1}]),
            json.dumps([{"name": "EntryFunc", "address": "0x180001000"}]),
            "Sample Test Module",
            "Test Corp",
        ),
    )
    shared_global_r = json.dumps([
        {"name": "g_SharedState", "address": "0x180010000", "access_type": "Read"},
        {"name": "g_OnlyOnce", "address": "0x180010008", "access_type": "Read"},
    ])
    shared_global_w = json.dumps([
        {"name": "g_SharedState", "address": "0x180010000", "access_type": "Write"},
    ])
    conn.execute(
        """
        INSERT INTO functions (
            function_id, function_signature, function_signature_extended,
            mangled_name, function_name, assembly_code, decompiled_code,
            simple_outbound_xrefs, global_var_accesses, dangerous_api_calls
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            1,
            "int EntryFunc(void *a1)",
            "int __fastcall EntryFunc(void *a1)",
            "EntryFunc",
            "EntryFunc",
            "mov rax, rcx\ncall HelperFunc\nret",
            "int EntryFunc(void *a1) { return HelperFunc(a1); }",
            json.dumps([{"function_name": "HelperFunc", "module_name": module_name}]),
            shared_global_r,
            json.dumps([]),
        ),
    )
    conn.execute(
        """
        INSERT INTO functions (
            function_id, function_signature, function_signature_extended,
            mangled_name, function_name, assembly_code, decompiled_code,
            simple_outbound_xrefs, global_var_accesses, dangerous_api_calls
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            2,
            "int HelperFunc(void *a1)",
            "int __fastcall HelperFunc(void *a1)",
            "HelperFunc",
            "HelperFunc",
            "call memcpy\nret",
            "int HelperFunc(void *a1) { return memcpy(a1, 0, 8); }",
            json.dumps([{"function_name": "memcpy", "module_name": "ucrtbase.dll"}]),
            shared_global_w,
            json.dumps(["memcpy"]),
        ),
    )
    conn.commit()
    conn.close()
    return db_path


# ---------------------------------------------------------------------------
# Bug #3: ai-taint-scanner/prepare_context.py workspace handoff
# ---------------------------------------------------------------------------

class TestBug3TaintWorkspaceHandoff:
    def test_no_duplicate_workspace_cli_handling(self):
        src = (RUNTIME_DIR / "skills" / "ai-taint-scanner" / "scripts" / "prepare_context.py").read_text(encoding="utf-8")
        assert "--workspace-dir" not in src
        assert "complete_step(" not in src

    def test_workspace_mode_preserves_full_results_json(self, tmp_path):
        db_path = _populate_test_db(tmp_path / "sample_test_dll.db")
        ws_dir = tmp_path / "ws_run"
        script = RUNTIME_DIR / "skills" / "ai-taint-scanner" / "scripts" / "prepare_context.py"

        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                str(db_path),
                "--function",
                "EntryFunc",
                "--depth",
                "2",
                "--with-code",
                "--json",
                "--workspace-dir",
                str(ws_dir),
                "--workspace-step",
                "context",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr}"

        summary_stdout = json.loads(proc.stdout)
        assert summary_stdout["status"] == "ok"
        assert summary_stdout["step_name"] == "context"

        results_path = ws_dir / "context" / "results.json"
        assert results_path.is_file()
        full_envelope = json.loads(results_path.read_text(encoding="utf-8"))
        payload = full_envelope.get("stdout", {})
        assert "callgraph" in payload
        assert "taint_enrichment" in payload
        assert "preloaded_code" in payload
        assert payload["status"] == "ok"


# ---------------------------------------------------------------------------
# Bug #5: Hoist CrossModuleGraph once & upfront --function validation
# ---------------------------------------------------------------------------

class TestBug5GraphHoistingAndValidation:
    @pytest.mark.parametrize(
        "skill_name",
        ["ai-logic-scanner", "ai-memory-corruption-scanner", "ai-taint-scanner"],
    )
    def test_missing_function_fails_before_graph_load(self, skill_name, tmp_path):
        db_path = _populate_test_db(tmp_path / "sample_test_dll.db")
        mod = import_skill_module(skill_name, "prepare_context")

        with patch.object(mod.CrossModuleGraph, "from_tracking_db") as mock_cmg:
            with pytest.raises(SystemExit) as exc_info:
                mod.prepare_context(str(db_path), function_name="NoSuchFunctionXYZ", max_depth=2)
            assert exc_info.value.code != 0
            mock_cmg.assert_not_called()

    @pytest.mark.parametrize(
        "skill_name",
        ["ai-logic-scanner", "ai-memory-corruption-scanner", "ai-taint-scanner"],
    )
    def test_entry_points_opens_graph_once_for_multiple_roots(self, skill_name, tmp_path):
        db_path = _populate_test_db(tmp_path / "sample_test_dll.db")
        mod = import_skill_module(skill_name, "prepare_context")

        fake_eps = [
            {"function_name": "EntryFunc", "entry_type": "EXPORT_DLL", "attack_score": 0.9, "dangerous_ops_reachable": 3},
            {"function_name": "HelperFunc", "entry_type": "EXPORT_DLL", "attack_score": 0.5, "dangerous_ops_reachable": 1},
        ]
        open_calls = []
        orig_open = mod._open_cross_module_graph

        def _spy_open(*args, **kwargs):
            open_calls.append((args, kwargs))
            return orig_open(*args, **kwargs)

        with patch.object(mod, "_discover_entry_points", return_value=fake_eps), \
             patch.object(mod, "resolve_tracking_db", return_value=None), \
             patch.object(mod, "_open_cross_module_graph", side_effect=_spy_open):
            result = mod.prepare_context(str(db_path), entry_points_mode=True, max_depth=2)

        assert result["status"] == "ok"
        assert len(open_calls) == 1, f"{skill_name} opened CrossModuleGraph {len(open_calls)} times for 2 roots"
        assert set(result["root_functions"]) == {"EntryFunc", "HelperFunc"}


# ---------------------------------------------------------------------------
# Bug #12: All 6 AI scanner scripts use rank_entrypoints.py
# ---------------------------------------------------------------------------

class TestBug12RankedEntryPoints:
    @pytest.mark.parametrize(
        "skill_name,script_mod",
        [
            ("ai-logic-scanner", "build_threat_model"),
            ("ai-logic-scanner", "prepare_context"),
            ("ai-memory-corruption-scanner", "build_threat_model"),
            ("ai-memory-corruption-scanner", "prepare_context"),
            ("ai-taint-scanner", "build_threat_model"),
            ("ai-taint-scanner", "prepare_context"),
        ],
    )
    def test_discover_entry_points_uses_rank_entrypoints(self, skill_name, script_mod):
        mod = import_skill_module(skill_name, script_mod)
        ranked_payload = {
            "success": True,
            "json_data": {
                "status": "ok",
                "ranked": [
                    {
                        "function_name": "TopHandler",
                        "entry_type": "RPC_HANDLER",
                        "attack_score": 0.85,
                        "dangerous_ops_reachable": 14,
                    }
                ],
            },
        }
        with patch.object(mod, "run_skill_script", return_value=ranked_payload) as mock_run:
            eps = mod._discover_entry_points("fake.db")
        assert len(eps) == 1
        assert eps[0]["attack_score"] == 0.85
        assert eps[0]["dangerous_ops_reachable"] == 14
        assert mock_run.call_args[0][1] == "rank_entrypoints.py"

    def test_discover_entry_points_falls_back_when_rank_fails(self):
        mod = import_skill_module("ai-logic-scanner", "build_threat_model")
        side_effects = [
            {"success": False, "json_data": None},
            {"success": True, "json_data": {"entrypoints": [{"function_name": "FallbackFn"}]}},
        ]
        with patch.object(mod, "run_skill_script", side_effect=side_effects) as mock_run:
            eps = mod._discover_entry_points("fake.db")
        assert eps == [{"function_name": "FallbackFn"}]
        assert mock_run.call_count == 2


# ---------------------------------------------------------------------------
# Bug #19: rpc-interface-analysis/trace_rpc_chain.py
# ---------------------------------------------------------------------------

class TestBug19TraceRpcChain:
    def test_missing_function_emits_not_found(self, tmp_path):
        db_path = _populate_test_db(tmp_path / "sample_test_dll.db")
        script = RUNTIME_DIR / "skills" / "rpc-interface-analysis" / "scripts" / "trace_rpc_chain.py"
        proc = subprocess.run(
            [sys.executable, str(script), str(db_path), "--function", "NoSuchFuncXYZ", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode != 0
        assert "NOT_FOUND" in proc.stderr

    def test_invalid_id_emits_invalid_args_no_traceback(self, tmp_path):
        db_path = _populate_test_db(tmp_path / "sample_test_dll.db")
        script = RUNTIME_DIR / "skills" / "rpc-interface-analysis" / "scripts" / "trace_rpc_chain.py"
        proc = subprocess.run(
            [sys.executable, str(script), str(db_path), "--id", "-1", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode != 0
        assert "INVALID_ARGS" in proc.stderr
        assert "Traceback" not in proc.stderr

    def test_supports_id_and_bare_positional(self, tmp_path):
        db_path = _populate_test_db(tmp_path / "sample_test_dll.db")
        script = RUNTIME_DIR / "skills" / "rpc-interface-analysis" / "scripts" / "trace_rpc_chain.py"

        for extra_args in (["--id", "1"], ["EntryFunc"], ["--function", "EntryFunc"]):
            proc = subprocess.run(
                [sys.executable, str(script), str(db_path), *extra_args, "--depth", "2", "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert proc.returncode == 0, f"args={extra_args} stderr={proc.stderr}"
            data = json.loads(proc.stdout)
            assert data["status"] == "ok"
            assert data["function_name"] == "EntryFunc"
            assert data["function_id"] == 1


# ---------------------------------------------------------------------------
# Bug #24: COM & WinRT --context validation
# ---------------------------------------------------------------------------

class TestBug24ContextValidation:
    def test_com_parse_context_rejects_invalid(self):
        mod = import_skill_module("com-interface-analysis", "_common")
        assert mod.parse_context(None) is None
        assert mod.parse_context("") is None
        assert mod.parse_context("medium-il-privileged") is not None
        with pytest.raises(SystemExit) as exc_info:
            mod.parse_context("invalid_context_xyz")
        assert exc_info.value.code != 0

    def test_winrt_parse_context_rejects_invalid(self):
        mod = import_skill_module("winrt-interface-analysis", "_common")
        assert mod.parse_context(None) is None
        assert mod.parse_context("") is None
        assert mod.parse_context("HIGH-IL-ALL") is not None
        with pytest.raises(SystemExit) as exc_info:
            mod.parse_context("invalid_context_xyz")
        assert exc_info.value.code != 0

    @pytest.mark.parametrize(
        "rel_script,extra_args",
        [
            ("com-interface-analysis/scripts/resolve_com_server.py", ["explorerframe.dll"]),
            ("com-interface-analysis/scripts/map_com_surface.py", ["explorerframe.dll"]),
            ("com-interface-analysis/scripts/classify_com_entrypoints.py", ["explorerframe.dll"]),
            ("com-interface-analysis/scripts/audit_com_security.py", ["explorerframe.dll"]),
            ("com-interface-analysis/scripts/find_com_privesc.py", []),
            ("winrt-interface-analysis/scripts/resolve_winrt_server.py", ["AppXDeploymentClient.dll"]),
            ("winrt-interface-analysis/scripts/map_winrt_surface.py", ["AppXDeploymentClient.dll"]),
            ("winrt-interface-analysis/scripts/classify_winrt_entrypoints.py", ["AppXDeploymentClient.dll"]),
            ("winrt-interface-analysis/scripts/find_winrt_privesc.py", []),
        ],
    )
    def test_cli_rejects_invalid_context(self, rel_script, extra_args):
        script = RUNTIME_DIR / "skills" / rel_script
        proc = subprocess.run(
            [sys.executable, str(script), *extra_args, "--context", "bogus_ctx", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode != 0
        assert "INVALID_ARGS" in proc.stderr


# ---------------------------------------------------------------------------
# Bug #25: ai-logic-scanner shared globals from DB & --threat-model wiring
# ---------------------------------------------------------------------------

class TestBug25LogicScannerFixes:
    def test_shared_globals_computed_directly_without_data_flow_tracer(self, tmp_path):
        db_path = _populate_test_db(tmp_path / "sample_test_dll.db")
        tm_mod = import_skill_module("ai-logic-scanner", "build_threat_model")
        ctx_mod = import_skill_module("ai-logic-scanner", "prepare_context")

        profile = tm_mod._build_shared_state_profile(str(db_path))
        assert profile["shared_globals_count"] == 1
        assert profile["top_shared_globals"][0]["name"] == "g_SharedState"
        assert profile["top_shared_globals"][0]["readers"] == 1
        assert profile["top_shared_globals"][0]["writers"] == 1

        by_func = ctx_mod._load_shared_globals_by_function(str(db_path))
        assert by_func == {"EntryFunc": ["g_SharedState"], "HelperFunc": ["g_SharedState"]}

        tm_src = (RUNTIME_DIR / "skills" / "ai-logic-scanner" / "scripts" / "build_threat_model.py").read_text(encoding="utf-8")
        ctx_src = (RUNTIME_DIR / "skills" / "ai-logic-scanner" / "scripts" / "prepare_context.py").read_text(encoding="utf-8")
        assert "data-flow-tracer" not in tm_src
        assert "data-flow-tracer" not in ctx_src

    def test_prepare_context_wires_threat_model_flag(self, tmp_path):
        db_path = _populate_test_db(tmp_path / "sample_test_dll.db")
        ctx_mod = import_skill_module("ai-logic-scanner", "prepare_context")

        # Write a workspace-wrapped threat model JSON to verify envelope unwrapping too
        tm_file = tmp_path / "tm_results.json"
        tm_file.write_text(
            json.dumps({
                "output_type": "json",
                "stdout": {
                    "status": "ok",
                    "module": "sample_test.dll",
                    "service_type": "library",
                    "attacker_model": "depends on caller",
                    "entry_point_count": 1,
                    "top_entry_points": [
                        {
                            "function": "EntryFunc",
                            "type": "EXPORT_DLL",
                            "attack_score": 0.77,
                            "dangerous_ops_reachable": 4,
                        }
                    ],
                    "shared_state_profile": {"shared_globals_count": 1},
                },
            }),
            encoding="utf-8",
        )

        with patch.object(ctx_mod, "_discover_entry_points") as mock_disc, \
             patch.object(ctx_mod, "resolve_tracking_db", return_value=None):
            result = ctx_mod.prepare_context(
                str(db_path),
                entry_points_mode=True,
                max_depth=2,
                threat_model_path=str(tm_file),
            )
            mock_disc.assert_not_called()

        assert result["status"] == "ok"
        assert result["root_functions"] == ["EntryFunc"]
        assert result["entry_points"][0]["attack_score"] == 0.77
        assert result["threat_model"]["shared_globals_count"] == 1

    def test_missing_threat_model_emits_not_found(self, tmp_path):
        ctx_mod = import_skill_module("ai-logic-scanner", "prepare_context")
        with pytest.raises(SystemExit) as exc_info:
            ctx_mod._load_threat_model_file(str(tmp_path / "nonexistent_tm.json"))
        assert exc_info.value.code != 0


# ---------------------------------------------------------------------------
# Bugs #26 & #32: Docs and audit_winrt_security DB handle cleanup
# ---------------------------------------------------------------------------

class TestBug26And32DocsAndWinrtHandle:
    def test_taint_skill_md_uses_taint_command(self):
        text = (RUNTIME_DIR / "skills" / "ai-taint-scanner" / "SKILL.md").read_text(encoding="utf-8")
        assert "/taint-scan" not in text
        assert "(`/taint`)" in text

    def test_map_attack_surface_readme_no_dead_verify_link(self):
        text = (RUNTIME_DIR / "skills" / "map-attack-surface" / "README.md").read_text(encoding="utf-8")
        assert "verify-decompiled" not in text
        assert "../reconstruct-types/SKILL.md" in text

    def test_audit_winrt_security_uses_context_manager(self):
        src = (RUNTIME_DIR / "skills" / "winrt-interface-analysis" / "scripts" / "audit_winrt_security.py").read_text(encoding="utf-8")
        assert "with open_individual_analysis_db(db_resolved) as db:" in src

    def test_winrt_skill_md_documents_not_found_on_missing_db(self):
        text = (RUNTIME_DIR / "skills" / "winrt-interface-analysis" / "SKILL.md").read_text(encoding="utf-8")
        assert "NOT_FOUND" in text
        assert "Fall back\n   to metadata-only audit" not in text
