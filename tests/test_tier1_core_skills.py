"""Tests for Tier-1 Slice B & D core skills and registry integration.

Covers:
  - Slice B:
      - skills._shared._workspace: mark_results_written() preserves external
        results.json during atexit finalize(), ensure_bootstrap_stdout_active().
      - skills._shared.finding_base: load_exports() skips JSON truncation sentinels.
      - reconstruct-types/scripts/generate_header.py: Workspace Baseline Headers
        (--discover-baseline-headers, --baseline-header, --emit-overlapping).
      - decompiled-code-extractor/scripts/extract_function_data.py: read-only
        external symbol_aliases integration in JSON and text outputs.
  - Slice D:
      - workspace-lookup/scripts/run_lookup.py
      - workspace-agents-md/scripts/build_agents_md.py
      - workflow-artifacts/scripts/query_artifacts.py
  - Registry & Zero Private Leakage:
      - skills/registry.json has all 24 public skills cleanly registered.
      - Zero private-only terms leaked into Slice B & D skill files.
"""

from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import _create_sample_db, import_skill_module

_CLAUDE_DIR = Path(__file__).resolve().parents[1]
_SKILLS_DIR = _CLAUDE_DIR / "skills"
_SUBPROCESS_ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}

_FORBIDDEN_PRIVATE_TERMS = (
    "bug-oracle",
    "msrc-",
    "bounty_program",
    "bounty_query",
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
)


def _load_skill_isolated(skill_name: str, module_name: str):
    scripts_dir = str(_SKILLS_DIR / skill_name / "scripts")
    prev_common = sys.modules.pop("_common", None)
    inserted = False
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
        inserted = True
    try:
        common_mod = import_skill_module(skill_name, "_common")
        sys.modules["_common"] = common_mod
        return import_skill_module(skill_name, module_name)
    finally:
        if inserted and scripts_dir in sys.path:
            sys.path.remove(scripts_dir)
        if prev_common is not None:
            sys.modules["_common"] = prev_common
        else:
            sys.modules.pop("_common", None)


# ===================================================================
# Slice B.1: skills._shared mark_results_written & finding_base
# ===================================================================


class TestSharedWorkspaceMarkResultsWritten:
    def test_mark_results_written_preserves_external_results_json(self, tmp_path):
        import skills._shared._workspace as ws_mod

        run_dir = tmp_path / "run_001"
        step_name = "my_step"
        step_dir = run_dir / step_name
        step_dir.mkdir(parents=True)
        external_results = step_dir / "results.json"
        original_payload = {"full_data": [1, 2, 3], "preserved": True}
        external_results.write_text(json.dumps(original_payload), encoding="utf-8")

        fake_stdout = io.StringIO()
        state = ws_mod._BootstrapState(
            script_path=Path(__file__),
            workspace_root=tmp_path,
            process_stdout=fake_stdout,
        )
        prev_state = ws_mod._BOOTSTRAP_STATE
        orig_stdout = sys.stdout
        try:
            ws_mod._BOOTSTRAP_STATE = state
            state.activate(str(run_dir), step_name)
            print(json.dumps({"compact_summary": True}))
            ws_mod.mark_results_written(str(external_results))
            state.finalize()
        finally:
            ws_mod._BOOTSTRAP_STATE = prev_state
            sys.stdout = orig_stdout

        # Full results.json must NOT be overwritten by compact stdout
        assert json.loads(external_results.read_text(encoding="utf-8")) == original_payload
        # summary.json and manifest.json must be written
        assert (step_dir / "summary.json").is_file()
        assert (run_dir / "manifest.json").is_file()
        # Final stdout reports the real external results_path
        emitted = json.loads(fake_stdout.getvalue().strip())
        assert emitted["status"] == "ok"
        assert Path(emitted["results_path"]).resolve() == external_results.resolve()

    def test_exports_from_skills_shared_package(self):
        from skills._shared import ensure_bootstrap_stdout_active, mark_results_written

        assert callable(mark_results_written)
        assert callable(ensure_bootstrap_stdout_active)

    def test_finding_base_load_exports_skips_json_sentinels(self, tmp_path):
        from skills._shared.finding_base import load_exports

        db_path = tmp_path / "exp_dll_1122334455.db"
        _create_sample_db(db_path)
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO file_info (file_name, file_extension, file_size_bytes, exports) "
            "VALUES ('exp.dll', '.dll', 1024, ?)",
            (json.dumps([
                {"function_name": "RealExport", "ordinal": 1},
                {"_truncated": True, "omitted_items": 5},
            ]),),
        )
        conn.commit()
        conn.close()

        exports = load_exports(str(db_path))
        names = [e.get("function_name") for e in exports if isinstance(e, dict)]
        assert names == ["RealExport"]


# ===================================================================
# Slice B.2: reconstruct-types Workspace Baseline Headers
# ===================================================================


class TestReconstructTypesBaselineHeaders:
    def test_parse_baseline_header_types_ignores_forward_decls_and_comments(self, tmp_path):
        mod = _load_skill_isolated("reconstruct-types", "generate_header")
        hdr = tmp_path / "baseline.h"
        hdr.write_text(
            """
            // struct CommentedOut { int a; };
            /* typedef struct BlockCommented { int b; } BLOCK_T; */
            #define MACRO_STRUCT struct MacroOnly { int m; }
            struct ForwardOnly;
            struct RealStruct {
                int x;
                struct { int nested; } inner;
            };
            typedef struct _TYPEDEF_TAG {
                uint64_t val;
            } TYPEDEF_ALIAS, *PTYPEDEF_ALIAS;
            """,
            encoding="utf-8",
        )
        types = mod.parse_baseline_header_types(hdr)
        assert "RealStruct" in types
        assert "_TYPEDEF_TAG" in types
        assert "TYPEDEF_ALIAS" in types
        assert "PTYPEDEF_ALIAS" not in types
        assert "ForwardOnly" not in types
        assert "CommentedOut" not in types
        assert "BlockCommented" not in types

    def test_cli_discover_baseline_headers_and_emit_overlapping(self, tmp_path):
        ws = tmp_path / "ws"
        inc = ws / "tools" / "suite" / "include"
        inc.mkdir(parents=True)
        (inc / "known.h").write_text(
            "typedef struct KnownType { uint32_t a; } KnownType;\n",
            encoding="utf-8",
        )
        scan_json = tmp_path / "scan.json"
        scan_json.write_text(
            json.dumps({
                "status": "ok",
                "module": "test.dll",
                "merged_types": {
                    "KnownType": {
                        "total_source_functions": 1,
                        "fields": [{"byte_offset": 0, "size": 4, "access_types": ["_DWORD"], "source_functions": ["Foo"]}],
                    },
                    "NewType": {
                        "total_source_functions": 1,
                        "fields": [{"byte_offset": 0, "size": 8, "access_types": ["_QWORD"], "source_functions": ["Bar"]}],
                    },
                },
            }),
            encoding="utf-8",
        )

        script = _SKILLS_DIR / "reconstruct-types" / "scripts" / "generate_header.py"
        # Default: KnownType omitted, NewType emitted
        p1 = subprocess.run(
            [
                sys.executable, str(script),
                "--from-json", str(scan_json),
                "--discover-baseline-headers",
                "--workspace-root", str(ws),
                "--json",
            ],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p1.returncode == 0, p1.stderr
        d1 = json.loads(p1.stdout)
        assert d1["status"] == "ok"
        assert d1["baseline_headers"] == ["tools/suite/include/known.h"]
        assert d1["baseline_defined_types"] == ["KnownType"]
        assert d1["reconstructed_only_types"] == ["NewType"]
        assert '#include "tools/suite/include/known.h"' in d1["header"]
        assert "struct NewType {" in d1["header"]
        assert "struct KnownType {" not in d1["header"]

        # With --emit-overlapping: both structs emitted
        p2 = subprocess.run(
            [
                sys.executable, str(script),
                "--from-json", str(scan_json),
                "--baseline-header", "tools/suite/include/known.h",
                "--workspace-root", str(ws),
                "--emit-overlapping",
                "--json",
            ],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p2.returncode == 0, p2.stderr
        d2 = json.loads(p2.stdout)
        assert "struct KnownType {" in d2["header"]
        assert "struct NewType {" in d2["header"]


# ===================================================================
# Slice B.3: extract_function_data.py symbol_aliases integration
# ===================================================================


class TestExtractFunctionDataSymbolAliases:
    def test_extract_includes_external_aliases_from_workspace(self, tmp_path):
        ws = tmp_path / "ws"
        dbs_dir = ws / "extracted_dbs"
        data_dir = ws / "tools" / "suite" / "data"
        dbs_dir.mkdir(parents=True)
        data_dir.mkdir(parents=True)

        db_path = dbs_dir / "sample_dll_1122334455.db"
        _create_sample_db(db_path)
        conn = sqlite3.connect(str(db_path))
        conn.execute("DELETE FROM functions")
        conn.execute("ALTER TABLE functions ADD COLUMN function_address INTEGER")
        conn.execute("ALTER TABLE functions ADD COLUMN function_end_address INTEGER")
        conn.execute("ALTER TABLE functions ADD COLUMN function_size INTEGER")
        conn.execute("ALTER TABLE functions ADD COLUMN function_flags INTEGER")
        conn.execute(
            "INSERT INTO file_info (file_name, file_extension, file_size_bytes) "
            "VALUES ('sample.dll', '.dll', 4096)"
        )
        conn.execute(
            "INSERT INTO functions (function_id, function_name, decompiled_code, assembly_code, function_address) "
            "VALUES (7, 'sub_180001000', 'int sub_180001000() { return 0; }', 'xor eax, eax\nret\n', ?)",
            (0x180001000,),
        )
        conn.commit()
        conn.close()

        (data_dir / "symbol_aliases.json").write_text(
            json.dumps({
                "schema_version": 1,
                "modules": {
                    "sample.dll": {
                        "image_base": "0x180000000",
                        "aliases": [
                            {
                                "va": "0x180001000",
                                "name": "HandleSampleIoctl",
                                "kind": "ioctl_handler",
                                "code": "0x220004",
                            }
                        ],
                    }
                },
            }),
            encoding="utf-8",
        )

        script = _SKILLS_DIR / "decompiled-code-extractor" / "scripts" / "extract_function_data.py"
        p_json = subprocess.run(
            [sys.executable, str(script), str(db_path), "--id", "7", "--json"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_json.returncode == 0, p_json.stderr
        data = json.loads(p_json.stdout)
        assert data["status"] == "ok"
        assert "external_aliases" in data
        assert data["external_aliases"][0]["name"] == "HandleSampleIoctl"

        p_text = subprocess.run(
            [sys.executable, str(script), str(db_path), "--id", "7"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_text.returncode == 0, p_text.stderr
        assert "External Aliases: HandleSampleIoctl" in p_text.stdout


# ===================================================================
# Slice D.1: workspace-lookup
# ===================================================================


class TestWorkspaceLookupSkill:
    def test_list_tools_and_invoke_discovered_cli(self, tmp_path):
        ws = tmp_path / "ws"
        tool_dir = ws / "tools" / "demo" / "scripts"
        tool_dir.mkdir(parents=True)
        tool_script = tool_dir / "demo_lookup.py"
        tool_script.write_text(
            "import json, sys\n"
            "print(json.dumps({'echo': sys.argv[1:]}))\n",
            encoding="utf-8",
        )
        runner = _SKILLS_DIR / "workspace-lookup" / "scripts" / "run_lookup.py"

        p_list = subprocess.run(
            [sys.executable, str(runner), "--workspace", str(ws), "--list-tools", "--json"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_list.returncode == 0, p_list.stderr
        d_list = json.loads(p_list.stdout)
        assert d_list["status"] == "ok"
        assert d_list["count"] == 1
        assert d_list["tools"] == ["tools/demo/scripts/demo_lookup.py"]

        p_run = subprocess.run(
            [sys.executable, str(runner), "--workspace", str(ws), "--json", "--", "--code", "0x220004"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_run.returncode == 0, p_run.stderr
        d_run = json.loads(p_run.stdout)
        assert d_run["status"] == "ok"
        assert d_run["exit_code"] == 0
        assert "--code" in d_run["result"]["echo"]
        assert "0x220004" in d_run["result"]["echo"]

    def test_empty_workspace_returns_not_found(self, tmp_path):
        runner = _SKILLS_DIR / "workspace-lookup" / "scripts" / "run_lookup.py"
        p = subprocess.run(
            [sys.executable, str(runner), "--workspace", str(tmp_path), "--json", "--", "--self-test"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p.returncode != 0
        err = json.loads(p.stderr.strip().splitlines()[-1])
        assert err["code"] == "NOT_FOUND"


# ===================================================================
# Slice D.2: workspace-agents-md
# ===================================================================


class TestWorkspaceAgentsMdSkill:
    def test_write_check_preserve_custom_and_refuse_hand_authored(self, tmp_path):
        ws = tmp_path / "sample_ws"
        (ws / "docs" / "arch").mkdir(parents=True)
        (ws / "docs" / "README.md").write_text("# Docs\n", encoding="utf-8")
        (ws / "docs" / "arch" / "overview.md").write_text("# Overview\n", encoding="utf-8")
        (ws / "tools" / "demo" / "include").mkdir(parents=True)
        (ws / "tools" / "demo" / "include" / "types.h").write_text("struct S { int x; };\n", encoding="utf-8")

        script = _SKILLS_DIR / "workspace-agents-md" / "scripts" / "build_agents_md.py"
        out_path = ws / "AGENTS.md"

        # 1. --write creates managed AGENTS.md
        p_w = subprocess.run(
            [sys.executable, str(script), "--workspace", str(ws), "--write", "--json"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_w.returncode == 0, p_w.stderr
        dw = json.loads(p_w.stdout)
        assert dw["status"] == "ok" and dw["written"] is True
        text = out_path.read_text(encoding="utf-8")
        assert "<!-- GENERATED-BY: workspace-agents-md -->" in text
        assert "docs/README.md" in text
        assert "tools/demo/include/types.h" in text

        # 2. --check passes
        p_chk = subprocess.run(
            [sys.executable, str(script), "--workspace", str(ws), "--check", "--json"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_chk.returncode == 0, p_chk.stderr
        assert json.loads(p_chk.stdout)["up_to_date"] is True

        # 3. Custom notes preserved across regeneration
        updated = text.replace(
            "<!-- CUSTOM:END -->",
            "My custom workspace note.\n<!-- CUSTOM:END -->",
        )
        out_path.write_text(updated, encoding="utf-8")
        p_w2 = subprocess.run(
            [sys.executable, str(script), "--workspace", str(ws), "--write", "--json"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_w2.returncode == 0, p_w2.stderr
        assert json.loads(p_w2.stdout)["preserved_custom_block"] is True
        assert "My custom workspace note." in out_path.read_text(encoding="utf-8")

        # 4. Refuses hand-authored file without --force
        out_path.write_text("# Hand-written guide\n\nCustom content.\n", encoding="utf-8")
        p_refuse = subprocess.run(
            [sys.executable, str(script), "--workspace", str(ws), "--write", "--json"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_refuse.returncode != 0
        err = json.loads(p_refuse.stderr.strip().splitlines()[-1])
        assert err["code"] == "INVALID_ARGS"


# ===================================================================
# Slice D.3: workflow-artifacts
# ===================================================================


class TestWorkflowArtifactsSkill:
    def test_catalog_search_and_show_on_isolated_workspace(self, tmp_path):
        ws = tmp_path / "ws"
        reports_dir = ws / "reports" / "scan_01"
        reports_dir.mkdir(parents=True)
        (reports_dir / "mod.findings.json").write_text(
            json.dumps({
                "module": "sample.dll",
                "true_positives": [
                    {
                        "finding_id": "FIND-001",
                        "function_name": "ParsePacket",
                        "vulnerability_class": "oob_read",
                        "verdict": "CONFIRMED",
                    }
                ],
            }),
            encoding="utf-8",
        )

        script = _SKILLS_DIR / "workflow-artifacts" / "scripts" / "query_artifacts.py"

        p_cat = subprocess.run(
            [sys.executable, str(script), "catalog", "--root", str(ws), "--json"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_cat.returncode == 0, p_cat.stderr
        d_cat = json.loads(p_cat.stdout)
        assert d_cat["status"] == "ok"

        p_search = subprocess.run(
            [sys.executable, str(script), "search", "--root", str(ws), "--function", "ParsePacket", "--json"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_search.returncode == 0, p_search.stderr
        d_search = json.loads(p_search.stdout)
        assert d_search["status"] == "ok"
        assert d_search["hit_count"] >= 1
        assert d_search["hits"][0]["finding_id"] == "FIND-001"

        p_show = subprocess.run(
            [sys.executable, str(script), "show", "--root", str(ws), "--finding-id", "FIND-001", "--json"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_show.returncode == 0, p_show.stderr
        d_show = json.loads(p_show.stdout)
        assert d_show["status"] == "ok"

        # No filter -> INVALID_ARGS
        p_err = subprocess.run(
            [sys.executable, str(script), "search", "--root", str(ws), "--json"],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert p_err.returncode != 0
        err = json.loads(p_err.stderr.strip().splitlines()[-1])
        assert err["code"] == "INVALID_ARGS"


# ===================================================================
# Registry Integrity & Zero Private Leakage
# ===================================================================


class TestRegistryAndZeroPrivateLeakage:
    def test_registry_contains_all_24_public_skills(self):
        data = json.loads((_SKILLS_DIR / "registry.json").read_text(encoding="utf-8"))
        skills = data["skills"]
        assert len(skills) == 24
        for name in (
            "com-security-audit",
            "rpc-security-audit",
            "winrt-security-audit",
            "dispatch-table-audit",
            "workspace-lookup",
            "workspace-agents-md",
            "workflow-artifacts",
        ):
            assert name in skills, f"Missing skill in registry.json: {name}"
            assert (_SKILLS_DIR / name / "SKILL.md").is_file()

    def test_no_private_leakage_in_slice_b_and_d_files(self):
        checked_paths = [
            _SKILLS_DIR / "_shared" / "_workspace.py",
            _SKILLS_DIR / "_shared" / "__init__.py",
            _SKILLS_DIR / "_shared" / "finding_base.py",
            _SKILLS_DIR / "reconstruct-types" / "SKILL.md",
            _SKILLS_DIR / "reconstruct-types" / "scripts" / "generate_header.py",
            _SKILLS_DIR / "decompiled-code-extractor" / "scripts" / "extract_function_data.py",
            _SKILLS_DIR / "batch-lift" / "SKILL.md",
            _SKILLS_DIR / "registry.json",
            _SKILLS_DIR / "README.md",
        ]
        for s in ("workspace-lookup", "workspace-agents-md", "workflow-artifacts"):
            checked_paths.extend(p for p in (_SKILLS_DIR / s).rglob("*") if p.is_file() and "__pycache__" not in str(p))

        leaks: list[str] = []
        for path in checked_paths:
            raw = path.read_bytes()
            assert b"\r\n" not in raw, f"CRLF found in {path}"
            assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {path}"
            text_l = raw.decode("utf-8").lower()
            for term in _FORBIDDEN_PRIVATE_TERMS:
                if term in text_l:
                    leaks.append(f"{path.relative_to(_CLAUDE_DIR)}: {term}")
        assert not leaks, "Private-only references leaked:\n" + "\n".join(leaks)
