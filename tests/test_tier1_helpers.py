"""Tests for Tier-1 upstreamed helpers (Slices A-D) and helpers.__all__ integrity."""

from __future__ import annotations

import base64
import importlib
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

_AGENT_DIR = Path(__file__).resolve().parent.parent
_WORKSPACE_ROOT = _AGENT_DIR.parent
_EXTRACTED_DBS = _WORKSPACE_ROOT / "extracted_dbs"

_PORTED_HELPERS = [
    "ipc_audit_common",
    "security_patterns",
    "dispatch_table_discovery",
    "callgraph_classify",
    "workspace_bootstrap",
    "symbol_aliases",
    "module_name",
    "scratchpad",
    "function_resolver",
    "assembly_citation",
    "data_flow_tracer",
    "field_lifecycle_tracer",
    "write_large_file",
    "workflow_artifacts",
]

_PRIVATE_LEAK_TERMS = (
    "bug-oracle",
    "bug_oracle",
    "msrc-",
    "msrc_",
    "bounty_program",
    "bounty_validation",
    "proxmox-remote",
    "hyperv-kernel-debug",
    "vmbus-inject",
    "exploit-development",
    "poc-generator",
    "poc-developer",
    "dos-scanner",
    "freeform-scanner",
    "/ai-scanner-",
    "wesp_insider",
    "escrow",
)


def _find_sample_db(prefix: str = "avrt_dll_") -> Path | None:
    if not _EXTRACTED_DBS.is_dir():
        return None
    matches = sorted(_EXTRACTED_DBS.glob(f"{prefix}*.db"))
    return matches[0] if matches else None


# ---------------------------------------------------------------------------
# Package export & hygiene checks
# ---------------------------------------------------------------------------


class TestPackageExportsAndHygiene:
    def test_helpers_all_resolves_without_errors(self):
        import helpers

        broken = []
        for sym in helpers.__all__:
            try:
                getattr(helpers, sym)
            except Exception as exc:
                broken.append((sym, f"{type(exc).__name__}: {exc}"))
        assert broken == [], f"Broken helpers.__all__ exports: {broken}"

    @pytest.mark.parametrize("helper_name", _PORTED_HELPERS)
    def test_ported_helper_imports_lf_and_zero_private_leaks(self, helper_name: str):
        mod = importlib.import_module(f"helpers.{helper_name}")
        assert mod is not None

        path = _AGENT_DIR / "helpers" / f"{helper_name}.py"
        raw = path.read_bytes()
        assert b"\r" not in raw, f"{helper_name}.py contains CR bytes"
        assert not raw.startswith(b"\xef\xbb\xbf"), f"{helper_name}.py has UTF-8 BOM"

        text = raw.decode("utf-8").lower()
        leaks = [term for term in _PRIVATE_LEAK_TERMS if term in text]
        assert leaks == [], f"{helper_name}.py leaked private terms: {leaks}"


# ---------------------------------------------------------------------------
# Slice A: IPC audit, security patterns, dispatch discovery, callgraph classify
# ---------------------------------------------------------------------------


class TestSliceAHelpers:
    def test_callgraph_classify_app_vs_library(self):
        from helpers.callgraph_classify import classify_callgraph_node

        fidx = {
            "MyHandler": {"library": None},
            "memcpy": {"library": "CRT"},
        }
        assert classify_callgraph_node("demo.dll", "MyHandler", fidx, "demo.dll") == "MUST_READ"
        assert classify_callgraph_node("demo.dll", "memcpy", fidx, "demo.dll") != "MUST_READ"
        assert classify_callgraph_node("kernel32.dll", "CreateFileW", fidx, "demo.dll") != "MUST_READ"

    def test_security_patterns_extract_and_auth_level(self):
        from helpers.security_patterns import (
            extract_callee_names,
            infer_auth_level,
        )

        callees = extract_callee_names(
            {
                "simple_outbound_xrefs": [
                    {"function_name": "RpcImpersonateClient"},
                    {"function_name": "CreateFileW"},
                ]
            }
        )
        assert "RpcImpersonateClient" in callees
        assert "CreateFileW" in callees
        level = infer_auth_level(
            {"has_impersonation": True, "has_access_check": True, "has_admin_check": False}
        )
        assert isinstance(level, str) and level

    def test_ipc_audit_common_utilities_and_real_db(self):
        from helpers.ipc_audit_common import (
            is_delay_load_stub,
            load_module_metadata,
        )

        assert (
            is_delay_load_stub(
                [{"function_name": "__tailMerge_ole32_dll"}],
                [],
                "__imp_load_CoCreateInstance",
            )
            is True
        )
        assert is_delay_load_stub([], [], "AvSetMmThreadCharacteristicsW") is False

        sample_db = _find_sample_db("avrt_dll_")
        if sample_db is not None:
            meta = load_module_metadata(str(sample_db))
            assert isinstance(meta, dict)
            assert meta.get("file_name")

    def test_dispatch_table_discovery_on_real_db(self):
        from helpers.dispatch_table_discovery import discover_dispatch_tables

        sample_db = _find_sample_db("avrt_dll_")
        if sample_db is None:
            pytest.skip("avrt_dll DB not present in extracted_dbs/")
        result = discover_dispatch_tables(str(sample_db))
        assert isinstance(result, dict)
        assert result.get("status") == "ok"
        assert isinstance(result.get("dispatch_tables"), list)


# ---------------------------------------------------------------------------
# Slice B: workspace_bootstrap, symbol_aliases, module_name, scratchpad, resolver
# ---------------------------------------------------------------------------


class TestSliceBHelpers:
    def test_module_name_normalization(self):
        from helpers.module_name import normalize_module_stem

        assert normalize_module_stem("Explorer.exe") == "explorer"
        assert normalize_module_stem("apphelp.dll") == "apphelp"
        assert normalize_module_stem("wesp.sys") == "wesp"

    def test_workspace_bootstrap_prepare_and_complete_step(self, tmp_path: Path):
        from helpers.workspace_bootstrap import complete_step, prepare_step

        run_dir = tmp_path / "run_001"
        paths = prepare_step(run_dir, "step_a")
        assert Path(paths["step_path"]).is_dir()

        done = complete_step(
            run_dir,
            "step_a",
            {"status": "ok", "items": [1, 2, 3]},
            {"status": "ok", "count": 3},
        )
        assert Path(done["results_path"]).is_file()
        assert Path(done["summary_path"]).is_file()
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        assert "step_a" in manifest.get("steps", {})

    def test_symbol_aliases_and_function_resolver_integration(self, tmp_path: Path):
        from helpers.function_resolver import resolve_function
        from helpers.symbol_aliases import (
            get_aliases_for_va,
            invalidate_symbol_alias_cache,
            load_module_symbol_aliases,
            resolve_alias_to_vas,
        )

        # Create minimal workspace layout with tools/**/symbol_aliases.json
        (tmp_path / "extracted_dbs").mkdir()
        alias_dir = tmp_path / "tools" / "demo_lookup"
        alias_dir.mkdir(parents=True)
        alias_payload = {
            "schema_version": 1,
            "modules": {
                "demo.dll": {
                    "image_base": "0x180000000",
                    "aliases": [
                        {
                            "name": "DemoCustomAlias",
                            "va": "0x180001234",
                            "source": "unit_test",
                        }
                    ],
                }
            },
        }
        (alias_dir / "symbol_aliases.json").write_text(
            json.dumps(alias_payload), encoding="utf-8"
        )
        invalidate_symbol_alias_cache()

        table = load_module_symbol_aliases("demo.dll", tmp_path)
        assert table is not None
        vas = resolve_alias_to_vas("DemoCustomAlias", "demo.dll", tmp_path)
        assert vas == [0x180001234]
        aliases = get_aliases_for_va(0x180001234, "demo.dll", tmp_path)
        assert any(a["name"] == "DemoCustomAlias" for a in aliases)

        # Verify resolve_function falls back to external symbol alias -> get_function_by_address
        fake_rec = MagicMock()
        fake_rec.function_id = 42
        fake_rec.function_name = "sub_180001234"
        fake_db = MagicMock()
        fake_db.db_path = str(tmp_path / "extracted_dbs" / "demo_dll_1234567890abcdef.db")
        fake_fi = MagicMock()
        fake_fi.file_name = "demo.dll"
        fake_fi.sha256_hash = None
        fake_fi.ida_image_base = 0x180000000
        fake_db.get_file_info.return_value = fake_fi
        fake_db.get_function_by_name.return_value = []
        fake_db.get_function_by_mangled_name.return_value = []
        fake_db.search_functions.return_value = []
        fake_db.get_function_by_address.side_effect = (
            lambda va: fake_rec if va == 0x180001234 else None
        )

        rec, err = resolve_function(fake_db, name="DemoCustomAlias")
        assert err is None
        assert rec is fake_rec

    def test_scratchpad_lifecycle_and_validation(self, tmp_path: Path, monkeypatch):
        from helpers.errors import ScriptError
        from helpers.scratchpad import (
            close_scratchpad,
            create_scratchpad,
            registered_scratchpad_path,
            update_scratchpad,
        )

        monkeypatch.delenv("AGENT_SESSION_ID", raising=False)
        with pytest.raises(ScriptError):
            create_scratchpad("Missing session ID", workspace_root=tmp_path)
        with pytest.raises(ScriptError):
            create_scratchpad("Placeholder SID", session_id="<SID>", workspace_root=tmp_path)

        sid = "session-12345678-abcd"
        pad = create_scratchpad(
            "Verify helper task",
            session_id=sid,
            workflow_id="tier1_test",
            workspace_root=tmp_path,
        )
        assert pad.is_file()
        assert registered_scratchpad_path(f"{sid}_tier1_test", workspace_root=tmp_path) == pad

        update_scratchpad(
            pad,
            content=pad.read_text(encoding="utf-8") + "\n- [x] Phase 1\n",
            session_id=sid,
            workspace_root=tmp_path,
        )
        assert "- [x] Phase 1" in pad.read_text(encoding="utf-8")

        close_scratchpad(pad, status="DONE", session_id=sid, workspace_root=tmp_path)
        assert "DONE" in pad.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Slice C: assembly_citation, data_flow_tracer, field_lifecycle_tracer, write_large_file
# ---------------------------------------------------------------------------


class TestSliceCHelpers:
    def test_assembly_citation_matching(self):
        from helpers.assembly_citation import (
            instruction_fragments,
            instruction_in_assembly,
            normalize_hex_variants,
        )

        assert normalize_hex_variants("cmp rax, 108h") == normalize_hex_variants("cmp rax, 0x108")
        frags = instruction_fragments("mov rcx, [rbx+108h]")
        assert frags
        asm = "0x180001000: mov rcx, [rbx+108h]\n0x180001007: test rcx, rcx\n"
        assert instruction_in_assembly("mov rcx, [rbx+0x108]", asm, normalize_hex=True) is True
        assert instruction_in_assembly("xor rax, rax", asm, normalize_hex=True) is False

    def test_data_flow_and_field_lifecycle_tracers_on_real_db(self):
        sample_db = _find_sample_db("avrt_dll_")
        if sample_db is None:
            pytest.skip("avrt_dll DB not present in extracted_dbs/")

        from helpers.data_flow_tracer import trace_field_lifecycle as trace_fn_lifecycle
        from helpers.field_lifecycle_tracer import trace_field_lifecycle

        res = trace_field_lifecycle(str(sample_db), "0x10")
        assert isinstance(res, dict)
        assert res.get("field_offset") == "0x10"
        assert res.get("total_functions_scanned", 0) > 0
        assert "summary" in res

        fn_res = trace_fn_lifecycle(str(sample_db), "AvSetMmThreadCharacteristicsW", "0x10")
        assert isinstance(fn_res, dict)
        assert fn_res.get("function") == "AvSetMmThreadCharacteristicsW"

        for script_name in ("data_flow_tracer.py", "field_lifecycle_tracer.py"):
            proc = subprocess.run(
                [sys.executable, str(_AGENT_DIR / "helpers" / script_name), "--help"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert proc.returncode == 0

    def test_write_large_file_parts_roundtrip_and_confinement(self, tmp_path: Path, monkeypatch):
        import helpers.write_large_file as wlf
        from helpers.errors import ScriptError
        from helpers.write_large_file import (
            atomic_write_bytes,
            confine_path,
            finalize_parts,
            load_b64_parts,
        )

        monkeypatch.setattr(wlf, "workspace_root", lambda: tmp_path)

        # Path traversal must be rejected
        with pytest.raises(ScriptError):
            confine_path(tmp_path / ".." / "escape.txt", root=tmp_path)

        # Roundtrip chunked base64 staging -> atomic finalize (0-based parts)
        payload = ("deepextract-tier1-" * 500).encode("utf-8")
        encoded = base64.b64encode(payload).decode("ascii")
        mid = len(encoded) // 2
        staging = tmp_path / "staging"
        staging.mkdir()
        (staging / "part_000.b64").write_text(encoded[:mid], encoding="utf-8")
        (staging / "part_001.b64").write_text(encoded[mid:], encoding="utf-8")

        loaded = load_b64_parts(staging, 2)
        assert loaded == payload

        out_path = tmp_path / "out" / "assembled.txt"
        finalized = finalize_parts(out_path, staging, 2, mode="text")
        assert finalized == out_path
        assert out_path.read_bytes() == payload

        # Direct atomic_write_bytes check
        direct = tmp_path / "direct.bin"
        atomic_write_bytes(direct, b"hello-atomic")
        assert direct.read_bytes() == b"hello-atomic"


# ---------------------------------------------------------------------------
# Slice D: workflow_artifacts
# ---------------------------------------------------------------------------


class TestSliceDWorkflowArtifacts:
    def test_workflow_artifacts_stores_and_end_to_end(self, tmp_path: Path):
        from helpers.workflow_artifacts import (
            STORES,
            catalog_workflow_artifacts,
            search_workflow_artifacts,
            show_workflow_artifact,
        )

        assert "bounty_validation" not in STORES
        assert "scanner_report" in STORES
        assert "workspace_run" in STORES

        # Populate synthetic workspace with scanner report + workspace run manifest
        rep_dir = tmp_path / "reports" / "demo_dll"
        rep_dir.mkdir(parents=True)
        (rep_dir / "demo_logic.findings.json").write_text(
            json.dumps(
                {
                    "module": "demo.dll",
                    "true_positives": [
                        {
                            "finding_id": "DEMO-LOGIC-001",
                            "function": "DemoAuthCheck",
                            "bug_class": "auth_bypass",
                            "verdict": "CONFIRMED",
                            "title": "Missing privilege check in DemoAuthCheck",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        run_dir = tmp_path / ".claude" / "workspace" / "demo_run_1"
        run_dir.mkdir(parents=True)
        (run_dir / "manifest.json").write_text(
            json.dumps(
                {
                    "run_id": "demo_run_1",
                    "module_name": "demo.dll",
                    "goal": "triage",
                    "steps": {"classify": {"status": "ok"}},
                }
            ),
            encoding="utf-8",
        )

        cat = catalog_workflow_artifacts(tmp_path)
        assert cat["stores"]["scanner_report"]["records"] == 1
        assert cat["stores"]["workspace_run"]["records"] == 1

        found = search_workflow_artifacts(tmp_path, function="DemoAuthCheck")
        assert found["hit_count"] == 1
        assert found["hits"][0]["finding_id"] == "DEMO-LOGIC-001"

        # Module stem matching works across .dll / bare stem via helpers.module_name
        by_stem = search_workflow_artifacts(tmp_path, module="demo")
        assert by_stem["hit_count"] >= 1
        by_ext = search_workflow_artifacts(tmp_path, module="demo.dll")
        assert by_ext["hit_count"] >= 1

        shown = show_workflow_artifact(tmp_path, finding_id="DEMO-LOGIC-001")
        assert shown["match_count"] == 1

    def test_workflow_artifacts_cli_catalog_on_real_workspace(self):
        proc = subprocess.run(
            [
                sys.executable,
                str(_AGENT_DIR / "helpers" / "workflow_artifacts.py"),
                "catalog",
                "--root",
                str(_WORKSPACE_ROOT),
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout)
        assert "stores" in data
        assert "bounty_validation" not in data["stores"]


# ---------------------------------------------------------------------------
# QA Runner integration test-plan registration for Tier-1 skills & helpers
# ---------------------------------------------------------------------------


class TestQaRunnerTier1IntegrationCases:
    EXPECTED_TIER1_IDS = (
        "TEST-SKILL-130",
        "TEST-SKILL-131",
        "TEST-SKILL-132",
        "TEST-SKILL-133",
        "TEST-SKILL-134",
        "TEST-SKILL-135",
        "TEST-SKILL-136",
        "TEST-SKILL-137",
        "TEST-SKILL-138",
        "TEST-SKILL-139",
        "TEST-SKILL-140",
        "TEST-SKILL-141",
        "TEST-INFRA-023",
        "TEST-INFRA-024",
        "TEST-INFRA-025",
    )

    def test_testing_guide_registers_all_tier1_cases_as_runnable(self):
        from helpers.qa_runner import parse_qa_plan

        plan_path = _AGENT_DIR / "docs" / "testing_guide.md"
        cases = {tc.test_id: tc for tc in parse_qa_plan(plan_path)}
        for test_id in self.EXPECTED_TIER1_IDS:
            assert test_id in cases, f"Missing {test_id} in docs/testing_guide.md"
            tc = cases[test_id]
            assert tc.is_runnable is True, f"{test_id} is not runnable"
            assert tc.expects_json is True, f"{test_id} does not use --json"

        # workspace-agents-md QA case must be non-mutating (--dry-run)
        assert "--dry-run" in cases["TEST-SKILL-139"].command
        assert "--write" not in cases["TEST-SKILL-139"].command

    def test_qa_runner_resolves_all_tier1_cases_on_real_workspace(self):
        if not (_EXTRACTED_DBS / "analyzed_files.db").is_file():
            pytest.skip("Real extracted_dbs/analyzed_files.db not present")

        from helpers.qa_runner import (
            _resolve_db_and_module_aliases,
            parse_qa_plan,
            resolve_command,
        )

        plan_path = _AGENT_DIR / "docs" / "testing_guide.md"
        cases = {tc.test_id: tc for tc in parse_qa_plan(plan_path)}
        db_aliases, mod_aliases = _resolve_db_and_module_aliases(_WORKSPACE_ROOT)

        assert "small" in db_aliases
        for test_id in self.EXPECTED_TIER1_IDS:
            resolved = resolve_command(
                cases[test_id].command,
                db_aliases,
                _WORKSPACE_ROOT,
                module_aliases=mod_aliases,
            )
            assert resolved is not None, f"{test_id} failed to resolve: {cases[test_id].command}"
            joined = " ".join(resolved)
            assert "<db:" not in joined and "<mod:" not in joined and "<fn:" not in joined

    def test_qa_runner_stderr_ignores_benign_status_probe_lines(self):
        from helpers.qa_runner import _stderr_has_real_issues

        benign = (
            "[status] Loading module metadata...\n"
            '[status] [list_functions.py] {"error": "No functions", "code": "NO_DATA"}\n'
        )
        assert _stderr_has_real_issues(benign) is False
        assert _stderr_has_real_issues('{"error": "fatal", "code": "UNKNOWN"}\n') is True
        assert _stderr_has_real_issues("[status] Traceback (most recent call last):\n") is True

