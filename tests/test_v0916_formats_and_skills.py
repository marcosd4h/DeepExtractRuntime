"""Unit and regression tests for DeepExtractIDA v0.9.16 artifact formats
(function_index FLIRT_LIB & asm_files, module_profile GS cookie & sibling
fallback) and skill/helper regressions (build_dossier, generate_report,
analyze_detailed_xrefs, no_cache non-mutation, decode_wrl_templates,
verify_base, scan_struct_fields, index_functions, and query_function).
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

import helpers.cache as cache_mod
from conftest import _make_function_record
from helpers.callgraph import CallGraph
from helpers.function_index import (
    LIBRARY_TAGS,
    compute_stats,
    filter_application_functions,
    filter_by_library,
    get_address,
    get_asm_files,
    get_library_tag,
    get_primary_asm_file,
    is_application_function,
    is_flirt_lib,
    is_library_function,
    lookup_function,
    resolve_asm_file,
)
from helpers.individual_analysis_db import to_sqlite_int64
from helpers.module_profile import (
    get_flirt_lib_count,
    get_flirt_lib_ratio,
    get_gs_cookie_coverage,
    load_profile_for_db,
)
from helpers.script_runner import get_skills_dir, load_skill_module
from skills._shared.verify_base import verify_generic


_REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_skill_clean(skill_name: str, module_name: str):
    """Load a skill script module while preserving sys.path isolation."""
    saved_path = list(sys.path)
    try:
        load_skill_module(skill_name, "_common")
        return load_skill_module(skill_name, module_name)
    finally:
        sys.path[:] = saved_path


def _seed_v4_skill_db(db_path: Path) -> Path:
    """Create a realistic Schema v4 SQLite DB for skill regression tests."""
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (4)")
    conn.execute(
        """
        CREATE TABLE file_info (
            file_path TEXT, base_dir TEXT, file_name TEXT, file_extension TEXT,
            file_size_bytes INTEGER, md5_hash TEXT, sha256_hash TEXT, imports TEXT,
            exports TEXT, entry_point TEXT, file_version TEXT, product_version TEXT,
            company_name TEXT, file_description TEXT, internal_name TEXT,
            original_filename TEXT, legal_copyright TEXT, product_name TEXT,
            time_date_stamp_str TEXT, file_modified_date_str TEXT, sections TEXT,
            pdb_path TEXT, rich_header TEXT, tls_callbacks TEXT, is_net_assembly BOOLEAN,
            clr_metadata TEXT, idb_cache_path TEXT, dll_characteristics TEXT,
            security_features TEXT, exception_info TEXT, load_config TEXT,
            analysis_timestamp TEXT,
            pe_image_base INTEGER, ida_image_base INTEGER, pe_header_blob BLOB,
            data_directories TEXT, tls_directory TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE functions (
            function_id INTEGER PRIMARY KEY, function_signature TEXT,
            function_signature_extended TEXT, mangled_name TEXT, function_name TEXT,
            assembly_code TEXT, decompiled_code TEXT, inbound_xrefs TEXT,
            outbound_xrefs TEXT, simple_inbound_xrefs TEXT, simple_outbound_xrefs TEXT,
            vtable_contexts TEXT, global_var_accesses TEXT, dangerous_api_calls TEXT,
            string_literals TEXT, stack_frame TEXT, loop_analysis TEXT,
            analysis_errors TEXT, created_at TEXT,
            function_address INTEGER, function_end_address INTEGER,
            function_size INTEGER, function_flags INTEGER
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE segments (
            seg_index INTEGER PRIMARY KEY, name TEXT NOT NULL,
            start_ea INTEGER NOT NULL, end_ea INTEGER NOT NULL,
            virtual_size INTEGER NOT NULL, perm INTEGER NOT NULL,
            seg_type INTEGER NOT NULL, compression TEXT NOT NULL DEFAULT 'zlib',
            data_blob BLOB NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO segments VALUES (0, '.text', ?, ?, 4096, 5, 2, 'zlib', ?)",
        (0x180001000, 0x180002000, zlib.compress(b"\x90\xc3" * 8)),
    )

    exports = json.dumps([
        {"function_name": "ExportedRoot", "ordinal": 1, "address": "0x180001000", "is_forwarded": False}
    ])
    imports = json.dumps([
        {
            "module_name": "KERNEL32.dll",
            "functions": [{"function_name": "CreateProcessW", "address": "0x180040000", "ordinal": 0}],
        }
    ])
    sec_features = json.dumps({"aslr_enabled": True, "dep_enabled": True, "cfg_enabled": True, "seh_enabled": True})
    load_cfg = json.dumps({
        "present": True,
        "security_cookie": "0x180050000",
        "guard_cf_check_function": "0x180001800",
        "guard_cf_dispatch": "0x180001810",
    })
    conn.execute(
        "INSERT INTO file_info (file_path, base_dir, file_name, file_extension, file_size_bytes, "
        "md5_hash, sha256_hash, imports, exports, entry_point, file_version, product_version, "
        "company_name, file_description, security_features, load_config, pe_image_base, ida_image_base) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "C:\\Windows\\System32\\svc.dll",
            "C:\\Windows\\System32",
            "svc.dll",
            ".dll",
            65536,
            "11223344556677889900aabbccddeeff",
            "a" * 64,
            imports,
            exports,
            "[]",
            "10.0.26100.1",
            "10.0.26100.1",
            "Test Corp",
            "Test Service DLL",
            sec_features,
            load_cfg,
            0x180000000,
            0x180000000,
        ),
    )

    # Function 1: ExportedRoot -> calls CService::HandleRequest (ID 2)
    conn.execute(
        "INSERT INTO functions (function_id, function_name, function_signature, assembly_code, "
        "decompiled_code, simple_outbound_xrefs, function_address, function_end_address, function_size) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            1,
            "ExportedRoot",
            "long __fastcall ExportedRoot(void *ctx)",
            "sub rsp, 28h\ncall CService::HandleRequest\nadd rsp, 28h\nret",
            "long __fastcall ExportedRoot(void *ctx) { return CService::HandleRequest(ctx); }",
            json.dumps([
                {
                    "function_name": "CService::HandleRequest",
                    "function_id": 2,
                    "module_name": "internal",
                    "function_type": 1,
                    "xref_type": "Call Near",
                }
            ]),
            0x180001000,
            0x180001040,
            0x40,
        ),
    )

    # Function 2: CService::HandleRequest -> >500 asm instructions, >5 global writes,
    # stack_frame v2, switches, hexrays_warning + real error, calls CService::Helper (ID 3)
    big_asm = "mov rax, [rcx+10h]\n" + "\n".join(["nop"] * 505) + "\nret"
    globals_writes = json.dumps([
        {"name": f"g_State{i}", "address": f"0x1800600{i:02X}", "access_type": "Write"}
        for i in range(6)
    ])
    stack_v2 = json.dumps({
        "local_vars_size": 64,
        "args_size": 32,
        "saved_regs_size": 16,
        "has_exception_handler": True,
        "exception_handler": "__C_specific_handler",
        "has_gs_cookie": True,
        "canary_evidence": "xor_rsp_cookie",
        "calling_convention": "__fastcall",
    })
    loop_switches = json.dumps({
        "loop_count": 1,
        "loops": [{"cyclomatic_complexity": 4, "is_infinite": False}],
        "switches": [{"ea": "0x180001120", "cases": 5, "default_ea": "0x180001190"}],
        "chunk_count": 2,
    })
    diag_payload = json.dumps([
        {"stage": "hexrays_warning", "message": "benign variable alias warning"},
        {"stage": "decompilation", "error": "partial basic block truncation"},
    ])
    vtable_ctx = json.dumps([
        {"rtti_vtable": {"class_name": "CService", "address": "0x180051000", "slot_count": 2, "source": "msvc_rtti"}}
    ])
    conn.execute(
        "INSERT INTO functions (function_id, function_name, mangled_name, function_signature, "
        "assembly_code, decompiled_code, simple_inbound_xrefs, simple_outbound_xrefs, outbound_xrefs, "
        "vtable_contexts, global_var_accesses, dangerous_api_calls, stack_frame, loop_analysis, "
        "analysis_errors, function_address, function_end_address, function_size) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            2,
            "CService::HandleRequest",
            "?HandleRequest@CService@@QEAAJPEAX@Z",
            "long __fastcall CService::HandleRequest(CService *this, void *req)",
            big_asm,
            "long __fastcall CService::HandleRequest(CService *this, void *req)\n{\n  return CService::Helper(this);\n}",
            json.dumps([
                {
                    "function_name": "ExportedRoot",
                    "function_id": 1,
                    "module_name": "internal",
                    "function_type": 1,
                    "xref_type": "Call Near",
                }
            ]),
            json.dumps([
                {
                    "function_name": "CService::Helper",
                    "function_id": 3,
                    "module_name": "internal",
                    "function_type": 1,
                    "xref_type": "Call Near",
                },
                {
                    "function_name": "CreateProcessW",
                    "function_id": None,
                    "module_name": "KERNEL32.dll",
                    "function_type": 3,
                    "xref_type": "Call Near",
                },
            ]),
            json.dumps([
                {
                    "function_name": "CService::Helper",
                    "function_id": 3,
                    "call_confidence": 65,
                    "is_vtable_call": True,
                    "is_cfg_dispatch": True,
                    "is_tail_call": False,
                    "is_thunk_resolved": True,
                    "original_target_name": "thunk_Helper",
                    "vtable_info": {"vtable_address": "0x180051000", "method_offset": 8, "vtable_size": 4},
                },
                {
                    "function_name": "CreateProcessW",
                    "function_id": None,
                    "call_confidence": 95,
                    "is_tail_call": True,
                },
            ]),
            vtable_ctx,
            globals_writes,
            json.dumps(["CreateProcessW"]),
            stack_v2,
            loop_switches,
            diag_payload,
            0x180001100,
            0x180001400,
            0x300,
        ),
    )

    # Function 3: CService::Helper -> calls LeafCallee (ID 4) for depth=2 transitive test
    conn.execute(
        "INSERT INTO functions (function_id, function_name, mangled_name, function_signature, "
        "assembly_code, decompiled_code, simple_inbound_xrefs, simple_outbound_xrefs, "
        "function_address, function_end_address, function_size) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            3,
            "CService::Helper",
            "?Helper@CService@@QEAAJXZ",
            "long __fastcall CService::Helper(CService *this)",
            "mov eax, [rcx+18h]\ncall LeafCallee\nret",
            "long __fastcall CService::Helper(CService *this) { return LeafCallee(); }",
            json.dumps([
                {
                    "function_name": "CService::HandleRequest",
                    "function_id": 2,
                    "module_name": "internal",
                    "function_type": 1,
                    "xref_type": "Call Near",
                }
            ]),
            json.dumps([
                {
                    "function_name": "LeafCallee",
                    "function_id": 4,
                    "module_name": "internal",
                    "function_type": 1,
                    "xref_type": "Call Near",
                }
            ]),
            0x180001500,
            0x180001540,
            0x40,
        ),
    )

    # Function 4: LeafCallee -> blacklisted decompilation sentinel, no signature params, valid asm
    conn.execute(
        "INSERT INTO functions (function_id, function_name, function_signature, "
        "assembly_code, decompiled_code, simple_inbound_xrefs, "
        "function_address, function_end_address, function_size) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            4,
            "LeafCallee",
            "",
            "mov eax, [rcx+10h]\nret",
            "Decompilation skipped (blacklisted)",
            json.dumps([
                {
                    "function_name": "CService::Helper",
                    "function_id": 3,
                    "module_name": "internal",
                    "function_type": 1,
                    "xref_type": "Call Near",
                }
            ]),
            0x180001600,
            0x180001620,
            0x20,
        ),
    )

    conn.commit()
    conn.close()
    return db_path


# ===========================================================================
# 1. function_index (FLIRT_LIB, stats keys, asm_files, resolve_asm_file)
# ===========================================================================


class TestFunctionIndexV0916:
    def test_flirt_lib_tags_filtering_and_exact_compute_stats_keys(self):
        assert "FLIRT_LIB" in LIBRARY_TAGS

        sample_idx: dict[str, dict[str, Any]] = {
            "AppHandler": {
                "function_id": 1,
                "files": ["mod_standalone_0.cpp"],
                "asm_files": ["mod_standalone_0.asm"],
                "address": "0x180001000",
                "has_decompiled": True,
                "has_assembly": True,
                "library": None,
                "is_flirt_lib": False,
            },
            "_security_check_cookie": {
                "function_id": 2,
                "files": ["mod_crt_0.cpp"],
                "asm_files": ["mod_crt_0.asm"],
                "address": to_sqlite_int64(0xFFFFF80000002000),
                "has_decompiled": True,
                "has_assembly": True,
                "library": None,
                "is_flirt_lib": True,
            },
            "memcpy_flirt": {
                "function_id": 3,
                "files": [],
                "asm_file": "mod_flirt_legacy.asm",
                "has_decompiled": False,
                "has_assembly": True,
                "library": "FLIRT_LIB",
            },
            "WilLogHelper": {
                "function_id": 4,
                "files": ["mod_wil_0.cpp"],
                "has_decompiled": True,
                "has_assembly": True,
                "library": "WIL",
                "is_flirt_lib": True,  # explicit WIL tag wins in get_library_tag
            },
        }

        assert is_flirt_lib(sample_idx["AppHandler"]) is False
        assert is_flirt_lib(sample_idx["_security_check_cookie"]) is True
        assert is_flirt_lib(sample_idx["memcpy_flirt"]) is True
        assert is_flirt_lib(sample_idx["WilLogHelper"]) is True

        assert get_library_tag(sample_idx["AppHandler"]) is None
        assert get_library_tag(sample_idx["_security_check_cookie"]) == "FLIRT_LIB"
        assert get_library_tag(sample_idx["memcpy_flirt"]) == "FLIRT_LIB"
        assert get_library_tag(sample_idx["WilLogHelper"]) == "WIL"

        assert is_library_function(sample_idx["AppHandler"]) is False
        assert is_application_function(sample_idx["AppHandler"]) is True
        assert is_library_function(sample_idx["_security_check_cookie"]) is True
        assert is_application_function(sample_idx["_security_check_cookie"]) is False

        assert list(filter_application_functions(sample_idx).keys()) == ["AppHandler"]
        assert set(filter_by_library(sample_idx, library="FLIRT_LIB").keys()) == {
            "_security_check_cookie",
            "memcpy_flirt",
        }
        assert list(filter_by_library(sample_idx, app_only=True).keys()) == ["AppHandler"]
        assert set(filter_by_library(sample_idx, lib_only=True).keys()) == {
            "_security_check_cookie",
            "memcpy_flirt",
            "WilLogHelper",
        }

        assert get_asm_files(sample_idx["AppHandler"]) == ["mod_standalone_0.asm"]
        assert get_asm_files(sample_idx["memcpy_flirt"]) == ["mod_flirt_legacy.asm"]
        assert get_primary_asm_file(sample_idx["AppHandler"]) == "mod_standalone_0.asm"
        assert get_primary_asm_file(sample_idx["WilLogHelper"]) is None
        assert get_address(sample_idx["AppHandler"]) == "0x180001000"
        assert get_address(sample_idx["_security_check_cookie"]) == "0xFFFFF80000002000"

        stats = compute_stats(sample_idx)
        assert set(stats.keys()) == {
            "total_functions",
            "app_functions",
            "library_functions",
            "library_breakdown",
            "flirt_lib_count",
            "file_count",
            "files",
            "decompiled_count",
            "assembly_count",
            "no_decompiled_count",
        }
        assert stats["total_functions"] == 4
        assert stats["app_functions"] == 1
        assert stats["library_functions"] == 3
        assert stats["flirt_lib_count"] == 3
        assert stats["library_breakdown"] == {"FLIRT_LIB": 2, "WIL": 1}
        assert stats["decompiled_count"] == 3
        assert stats["no_decompiled_count"] == 1
        assert stats["assembly_count"] == 4

    def test_resolve_asm_file_and_lookup_in_detached_workspace(self, tmp_path: Path):
        ws = tmp_path / "detached"
        mod_dir = ws / "extracted_code" / "svc_dll"
        mod_dir.mkdir(parents=True)
        cpp_file = mod_dir / "svc_dll_group_0.cpp"
        asm_file = mod_dir / "svc_dll_group_0.asm"
        cpp_file.write_text("// cpp\n", encoding="utf-8")
        asm_file.write_text("; asm\n", encoding="utf-8")

        idx_data = {
            "SvcEntry": {
                "function_id": 1,
                "files": ["svc_dll_group_0.cpp"],
                "asm_files": ["svc_dll_group_0.asm"],
                "address": "0x180001000",
                "has_decompiled": True,
                "has_assembly": True,
                "library": None,
                "is_flirt_lib": False,
            },
            "_flirt_stub": {
                "function_id": 2,
                "files": [],
                "asm_files": ["svc_dll_group_0.asm"],
                "has_decompiled": False,
                "has_assembly": True,
                "library": None,
                "is_flirt_lib": True,
            },
        }
        (mod_dir / "function_index.json").write_text(json.dumps(idx_data), encoding="utf-8")

        resolved_asm = resolve_asm_file("SvcEntry", "svc.dll", workspace_root=ws)
        assert resolved_asm == asm_file

        matches = lookup_function("_flirt_stub", "svc_dll", workspace_root=ws)
        assert len(matches) == 1
        assert matches[0]["library"] == "FLIRT_LIB"
        assert matches[0]["is_flirt_lib"] is True
        assert matches[0]["asm_file"] == "svc_dll_group_0.asm"
        assert Path(matches[0]["asm_file_path"]) == asm_file


# ===========================================================================
# 2. module_profile (FLIRT getters, GS cookie coverage, DB-sibling fallback)
# ===========================================================================


class TestModuleProfileV0916:
    def test_flirt_and_gs_cookie_getters(self):
        profile = {
            "identity": {"module_name": "svc_dll", "file_name": "svc.dll"},
            "library_profile": {"flirt_lib_count": 47, "flirt_lib_ratio": 0.235, "noise_ratio": 0.4},
            "security_posture": {"gs_cookie_coverage_pct": 87.5},
        }
        assert get_flirt_lib_count(profile) == 47
        assert get_flirt_lib_ratio(profile) == pytest.approx(0.235)
        assert get_gs_cookie_coverage(profile) == pytest.approx(87.5)

        # Missing or boolean fields degrade cleanly without treating bool as int/float
        empty_or_bool = {
            "library_profile": {"flirt_lib_count": True, "flirt_lib_ratio": True},
            "security_posture": {"gs_cookie_coverage_pct": False},
        }
        assert get_flirt_lib_count(empty_or_bool) == 0
        assert get_flirt_lib_ratio(empty_or_bool) == 0.0
        assert get_gs_cookie_coverage(empty_or_bool) is None
        assert get_gs_cookie_coverage({}) is None

    def test_db_sibling_identity_verified_fallback(self, tmp_path: Path):
        # Workspace with extracted_dbs/ ONLY (simulating --generate-cpp disabled)
        ws = tmp_path / "db_only_ws"
        dbs_dir = ws / "extracted_dbs"
        dbs_dir.mkdir(parents=True)
        db_path = _seed_v4_skill_db(dbs_dir / "svc_dll_1122334455667788.db")

        # 1. Matching sibling module_profile.json -> loaded!
        matching_profile = {
            "identity": {"module_name": "svc_dll", "file_name": "svc.dll"},
            "library_profile": {"flirt_lib_count": 12},
        }
        (dbs_dir / "module_profile.json").write_text(json.dumps(matching_profile), encoding="utf-8")
        loaded = load_profile_for_db(db_path)
        assert loaded is not None
        assert get_flirt_lib_count(loaded) == 12

        # 2. Mismatched sibling module_profile.json belonging to a different binary -> rejected!
        wrong_profile = {
            "identity": {"module_name": "other_dll", "file_name": "other.dll"},
            "library_profile": {"flirt_lib_count": 99},
        }
        (dbs_dir / "module_profile.json").write_text(json.dumps(wrong_profile), encoding="utf-8")
        assert load_profile_for_db(db_path) is None


# ===========================================================================
# 3. D1 Regressions: build_dossier.py format_text() & generate_report.py
# ===========================================================================


class TestDossierAndReportFormattingRegressions:
    def test_build_dossier_format_text_handles_callers_methods_callees_and_v2_stack(self, tmp_path: Path):
        dossier_mod = _load_skill_clean("security-dossier", "build_dossier")
        db_path = _seed_v4_skill_db(tmp_path / "svc_dll_1122334455667788.db")

        from helpers.individual_analysis_db import open_individual_analysis_db

        with open_individual_analysis_db(db_path) as db:
            fi = db.get_file_info()
            all_funcs = db.get_all_functions()
            target = db.get_function_by_id(2)
            segs = db.get_segments()

        builder = dossier_mod.DossierBuilder(
            db_path=str(db_path),
            func=target,
            file_info=fi,
            all_functions=all_funcs,
            callee_depth=2,
            segments=segs,
        )
        dossier = builder.build()

        # Verify hexrays_warning was NOT counted as an error (only the 1 real error)
        assert dossier["data_quality"]["error_count"] == 1
        assert dossier["complexity"]["has_gs_cookie"] is True
        assert dossier["complexity"]["canary_evidence"] == "xor_rsp_cookie"
        assert dossier["complexity"]["switch_count"] == 1

        # format_text previously crashed with KeyError: 'id' / 'name'
        rendered = dossier_mod.format_text(dossier, str(db_path))
        assert "ExportedRoot [internal, ID=1]" in rendered
        assert "CService::Helper (ID=3)" in rendered
        assert "CService::Helper [internal, ID=3]" in rendered
        assert "CreateProcessW [KERNEL32.dll]" in rendered
        assert "GS Cookie:          Yes (xor_rsp_cookie)" in rendered
        assert "Switches:           1" in rendered
        assert "partial basic block truncation" in rendered

    def test_generate_report_markdown_formatting_end_to_end(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(cache_mod, "_CACHE_ROOT", tmp_path / "cache")
        gen_scripts_dir = get_skills_dir() / "generate-re-report" / "scripts"
        monkeypatch.syspath_prepend(str(gen_scripts_dir))

        gen_common = load_skill_module("generate-re-report", "_common")
        monkeypatch.setitem(sys.modules, "_common", gen_common)
        gen_mod = load_skill_module("generate-re-report", "generate_report")

        db_path = _seed_v4_skill_db(tmp_path / "svc_dll_1122334455667788.db")
        markdown = gen_mod.generate_report(str(db_path), top_n=10, summary_mode=False, no_cache=True)

        # Verify all 4 previously crashing D1 sites rendered cleanly with function_name
        assert "### Analysis Errors (1 functions)" in markdown
        assert "`CService::HandleRequest`: partial basic block truncation" in markdown
        assert "### Unusually Large Functions (1)" in markdown
        assert "### Heavy Global State Writers (1)" in markdown
        assert "### Entry Points by Coverage" in markdown
        assert "`ExportedRoot`: reaches" in markdown
        assert "### Load Configuration (CFG / XFG / Security Cookie)" in markdown
        assert "### IDA Segments (1 segments" in markdown


# ===========================================================================
# 4. D6: analyze_detailed_xrefs.py (0..100 confidence, vtable_size, switches, --depth 2)
# ===========================================================================


class TestAnalyzeDetailedXrefsV0916:
    def test_confidence_scale_vtable_size_flags_switches_and_depth_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(cache_mod, "_CACHE_ROOT", tmp_path / "cache")
        xrefs_mod = _load_skill_clean("callgraph-tracer", "analyze_detailed_xrefs")

        # 0..1 vs 0..100 scale normalization
        c_low_pct = xrefs_mod.classify_xref({"function_name": "A", "call_confidence": 65})
        c_high_pct = xrefs_mod.classify_xref({"function_name": "B", "call_confidence": 95})
        c_low_unit = xrefs_mod.classify_xref({"function_name": "C", "call_confidence": 0.4})
        c_high_unit = xrefs_mod.classify_xref({"function_name": "D", "call_confidence": 0.9})
        assert c_low_pct["confidence"] == 65.0
        assert c_high_pct["confidence"] == 95.0
        assert c_low_unit["confidence"] == 40.0
        assert c_high_unit["confidence"] == 90.0

        db_path = _seed_v4_skill_db(tmp_path / "svc_dll_1122334455667788.db")
        from helpers.individual_analysis_db import open_individual_analysis_db

        with open_individual_analysis_db(db_path) as db:
            func2 = db.get_function_by_id(2)

        res = xrefs_mod.analyze_function_xrefs(
            func2, depth=2, db_path=str(db_path), no_cache=True
        )
        assert res["low_confidence_edges"] == 1
        assert res["vtable_calls"] == 1
        assert res["vtable_details"][0]["vtable_size"] == 4
        assert res["cfg_dispatch_calls"] == 1
        assert res["tail_calls"] == 1
        assert res["thunk_resolved_calls"] == 1
        assert res["vtable_details"][0]["original_target_name"] == "thunk_Helper"
        assert res["switch_count"] == 1
        assert len(res["switches"]) == 1

        # depth=2 transitive callees from CService::HandleRequest -> CService::Helper (1) -> LeafCallee (2)
        assert res["max_depth"] == 2
        by_name = {tc["name"]: tc["depth"] for tc in res["transitive_callees"]}
        assert by_name["CService::Helper"] == 1
        assert by_name["CreateProcessW"] == 1
        assert by_name["LeafCallee"] == 2


# ===========================================================================
# 5. D8: no_cache=True Non-Mutation Verification
# ===========================================================================


class TestNoCacheNonMutation:
    def test_no_cache_never_creates_or_overwrites_disk_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        isolated_cache = tmp_path / "isolated_cache"
        monkeypatch.setattr(cache_mod, "_CACHE_ROOT", isolated_cache)

        db_path = _seed_v4_skill_db(tmp_path / "svc_dll_1122334455667788.db")
        xrefs_mod = _load_skill_clean("callgraph-tracer", "analyze_detailed_xrefs")
        struct_mod = _load_skill_clean("reconstruct-types", "scan_struct_fields")

        CallGraph.from_db(str(db_path), no_cache=True)
        xrefs_mod.analyze_module_xrefs(str(db_path), no_cache=True)
        struct_mod.scan_module(str(db_path), all_classes=True, no_cache=True)

        gen_scripts_dir = get_skills_dir() / "generate-re-report" / "scripts"
        with monkeypatch.context() as mp:
            mp.syspath_prepend(str(gen_scripts_dir))
            mp.setitem(sys.modules, "_common", load_skill_module("generate-re-report", "_common"))
            gen_mod = load_skill_module("generate-re-report", "generate_report")
            gen_mod.generate_report(str(db_path), no_cache=True)

        assert not isolated_cache.exists() or list(isolated_cache.rglob("*.json")) == []

        # Pre-seed a sentinel cache file and verify no_cache=True neither reads nor overwrites it
        sentinel_path = cache_mod.cache_result(str(db_path), "call_graph", {"sentinel": "untouched"})
        original_bytes = sentinel_path.read_bytes()

        graph = CallGraph.from_db(str(db_path), no_cache=True)
        assert "ExportedRoot" in graph.all_nodes
        assert sentinel_path.read_bytes() == original_bytes


# ===========================================================================
# 6. Skill Fixes: decode_wrl_templates, verify_base, scan_struct_fields,
#    index_functions --workspace-root, and query_function --workspace-root
# ===========================================================================


class TestSkillFixesAndDetachedCLIs:
    def test_decode_wrl_templates_activation_factory_decoding(self, tmp_path: Path):
        wrl_mod = _load_skill_clean("com-interface-reconstruction", "decode_wrl_templates")
        db_path = tmp_path / "broker_dll_1122334455667788.db"
        _seed_v4_skill_db(db_path)

        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO functions (function_id, function_name, function_signature, mangled_name) "
            "VALUES (?, ?, ?, ?)",
            (
                10,
                "Microsoft::WRL::Details::CreateActivationFactory<CSecurityMitigationsBroker>",
                "long __fastcall Microsoft::WRL::Details::CreateActivationFactory<CSecurityMitigationsBroker>(unsigned int *, void *)",
                "??$CreateActivationFactory@VCSecurityMitigationsBroker@@@Details@WRL@Microsoft@@YAJPEAIPEAX@Z",
            ),
        )
        conn.execute(
            "INSERT INTO functions (function_id, function_name, function_signature, vtable_contexts) "
            "VALUES (?, ?, ?, ?)",
            (
                11,
                "CSecurityMitigationsBroker::GetTrustLevel",
                "long __fastcall Microsoft::WRL::ActivationFactory<ABI::Windows::Internal::ISecurityBrokerStatics, Microsoft::WRL::FtmBase>::GetTrustLevel(void *)",
                json.dumps([
                    {
                        "rtti_vtable": {
                            "class_name": "Microsoft::WRL::AgileActivationFactory<ABI::Windows::Internal::IAgileBrokerStatics>",
                        }
                    }
                ]),
            ),
        )
        conn.commit()
        conn.close()

        decoded = wrl_mod.decode_wrl_module(str(db_path))
        assert decoded["wrl_summary"]["wrl_activation_factories"] >= 2
        classes = decoded["wrl_classes"]
        broker_factories = [
            c for c in classes
            if any("ISecurityBrokerStatics" in iface or "IAgileBrokerStatics" in iface for iface in c["interfaces"])
        ]
        assert len(broker_factories) == 2
        for bf in broker_factories:
            assert "IActivationFactory" in bf["interfaces"]
            assert bf["has_ftm_base"] is True
            assert bf["class_name"] == "CSecurityMitigationsBroker"

    def test_verify_base_rejects_decompilation_sentinels(self):
        finding = {"function_id": 1, "function_name": "Foo", "category": "auth_bypass", "score": 0.8}
        for sentinel in (
            "Decompilation skipped (blacklisted)",
            "Decompilation failed: stack frame too big",
            "Decompiler returned None",
            "   ",
            None,
        ):
            res = verify_generic(finding, {"decompiled_code": sentinel})
            assert res.confidence == "UNCERTAIN"
            assert res.confidence_score == pytest.approx(0.3)

        real_res = verify_generic(finding, {"decompiled_code": "int Foo(int x) { return x; }"})
        assert real_res.confidence == "LIKELY"
        assert real_res.confidence_score == pytest.approx(0.7)

    def test_scan_struct_fields_rejects_blacklisted_sentinel_parens(self, tmp_path: Path):
        struct_mod = _load_skill_clean("reconstruct-types", "scan_struct_fields")
        db_path = _seed_v4_skill_db(tmp_path / "svc_dll_1122334455667788.db")

        # Function ID 4 has empty signature, assembly "mov eax, [rcx+10h]\nret",
        # and decompiled_code = "Decompilation skipped (blacklisted)"
        res = struct_mod.scan_module(str(db_path), function_id=4, no_cache=True)
        fn_entry = res["per_function"]["LeafCallee"]
        assert fn_entry["param_types"] == {}
        assert "blacklisted" not in fn_entry["fields_by_base"]
        assert "rcx" in fn_entry["fields_by_base"]
        assert fn_entry["fields_by_base"]["rcx"]["fields"][0]["byte_offset"] == 0x10

    def test_index_functions_and_query_function_detached_workspace_root(self, tmp_path: Path):
        index_script = _REPO_ROOT / "skills" / "function-index" / "scripts" / "index_functions.py"
        query_script = _REPO_ROOT / "skills" / "import-export-resolver" / "scripts" / "query_function.py"

        # 1. Empty detached workspace: index_functions.py --all --json exits 0 with empty JSON
        empty_ws = tmp_path / "empty_ws"
        empty_ws.mkdir()
        proc_empty = subprocess.run(
            [sys.executable, str(index_script), "--workspace-root", str(empty_ws), "--all", "--json"],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            check=False,
        )
        assert proc_empty.returncode == 0, proc_empty.stderr
        assert json.loads(proc_empty.stdout) == {
            "status": "ok",
            "module_count": 0,
            "total_functions": 0,
            "modules": {},
        }

        # 2. Populated detached workspace (no .claude/ overlay!)
        det_ws = tmp_path / "detached_ws"
        code_dir = det_ws / "extracted_code" / "svc_dll"
        dbs_dir = det_ws / "extracted_dbs"
        code_dir.mkdir(parents=True)
        dbs_dir.mkdir(parents=True)

        (code_dir / "function_index.json").write_text(
            json.dumps({
                "ExportedRoot": {
                    "function_id": 1,
                    "files": ["svc_0.cpp"],
                    "has_decompiled": True,
                    "has_assembly": True,
                    "library": None,
                    "is_flirt_lib": False,
                },
                "_crt_flirt": {
                    "function_id": 99,
                    "files": ["svc_crt.cpp"],
                    "has_decompiled": True,
                    "has_assembly": True,
                    "library": None,
                    "is_flirt_lib": True,
                },
            }),
            encoding="utf-8",
        )

        mod_db = _seed_v4_skill_db(dbs_dir / "svc_dll_1122334455667788.db")
        tracking_db = dbs_dir / "analyzed_files.db"
        tconn = sqlite3.connect(str(tracking_db))
        tconn.execute(
            "CREATE TABLE analyzed_files (file_path TEXT PRIMARY KEY, base_dir TEXT, file_name TEXT, "
            "file_extension TEXT, md5_hash TEXT, sha256_hash TEXT, analysis_db_path TEXT, status TEXT, "
            "analysis_flags TEXT, analysis_start_timestamp TEXT, analysis_completion_timestamp TEXT)"
        )
        tconn.execute(
            "INSERT INTO analyzed_files (file_path, file_name, analysis_db_path, status) "
            "VALUES ('C:\\Windows\\System32\\svc.dll', 'svc.dll', ?, 'COMPLETE')",
            (mod_db.name,),
        )
        tconn.commit()
        tconn.close()

        proc_stats = subprocess.run(
            [sys.executable, str(index_script), "svc.dll", "--stats", "--workspace-root", str(det_ws), "--json"],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            check=False,
        )
        assert proc_stats.returncode == 0, proc_stats.stderr
        stats_json = json.loads(proc_stats.stdout)
        assert stats_json["total_functions"] == 2
        assert stats_json["flirt_lib_count"] == 1
        assert stats_json["app_functions"] == 1

        proc_query_ws = subprocess.run(
            [
                sys.executable,
                str(query_script),
                "--workspace-root",
                str(det_ws),
                "--function",
                "CreateProcessW",
                "--no-cache",
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            check=False,
        )
        assert proc_query_ws.returncode == 0, proc_query_ws.stderr
        q_data = json.loads(proc_query_ws.stdout)
        assert q_data["status"] == "ok"
        assert len(q_data["importers"]) == 1
        assert q_data["importers"][0]["importing_module"] == "svc.dll"
        assert q_data["importers"][0]["iat_ea"] == 0x180040000

        # Also test --db pointing to a module DB in extracted_dbs/ (resolves sibling analyzed_files.db)
        proc_query_db = subprocess.run(
            [
                sys.executable,
                str(query_script),
                "--db",
                str(mod_db),
                "--function",
                "ExportedRoot",
                "--direction",
                "export",
                "--no-cache",
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            check=False,
        )
        assert proc_query_db.returncode == 0, proc_query_db.stderr
        exp_data = json.loads(proc_query_db.stdout)
        assert len(exp_data["exporters"]) == 1
        assert exp_data["exporters"][0]["module"] == "svc.dll"

    def test_vtable_neighbor_bleed_filtered_structurally_across_skills(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(cache_mod, "_CACHE_ROOT", tmp_path / "cache")
        wrl_mod = _load_skill_clean("com-interface-reconstruction", "decode_wrl_templates")
        ep_mod = _load_skill_clean("map-attack-surface", "discover_entrypoints")

        db_path = tmp_path / "bleed_dll_1122334455667788.db"
        _seed_v4_skill_db(db_path)

        neighbor_vtc = json.dumps([
            {
                "source_ea": "0x180009100",
                "reconstructed_classes": [
                    "class long Microsoft::WRL::ActivationFactory<struct Windows::Internal::IBrokerStatics, class Microsoft::WRL::Details::Nil, class Microsoft::WRL::Details::Nil, 0> {\n"
                    "public:\n"
                    "    virtual QueryInterface(struct _GUID const &, void * *) = 0;\n"
                    "    virtual GetIids(unsigned long *, struct _GUID * *) = 0;\n"
                    "    virtual GetTrustLevel(enum TrustLevel *) = 0;\n"
                    "};"
                ],
            }
        ])

        conn = sqlite3.connect(str(db_path))
        # Seed PE LoadConfig guard_cf_check_function -> 0x180050010 -> stripped sub_180007770
        rdata = bytearray(0x40)
        rdata[0x10:0x18] = (0x180007770).to_bytes(8, "little")
        conn.execute(
            "UPDATE file_info SET load_config = ?, data_directories = ?",
            (
                json.dumps({"guard_cf_check_function": "0x180050010"}),
                json.dumps({"machine": 0x8664}),
            ),
        )
        conn.execute(
            "INSERT INTO segments (seg_index, name, start_ea, end_ea, virtual_size, perm, seg_type, compression, data_blob) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (5, ".rdata", 0x180050000, 0x180050040, 0x40, 4, 2, "zlib", zlib.compress(bytes(rdata))),
        )
        # Neighbor-contaminated non-virtual / thunk / CFG functions:
        contaminants = [
            # BSTR_UserFree64_0 import thunk (FUNC_THUNK = 0x80)
            (
                20, "BSTR_UserFree64_0", "BSTR_UserFree64_0",
                "void __stdcall BSTR_UserFree64_0(unsigned int *, BSTR *)",
                "void __stdcall BSTR_UserFree64_0(unsigned int *, BSTR *)",
                neighbor_vtc, 0x180007700, 0x14C0,
            ),
            # Stripped sub_* CFG guard target at 0x180007770 (flags=0x5400, no thunk bit!)
            (
                21, "sub_180007770", "sub_180007770",
                "__int64 __fastcall sub_180007770()",
                "__int64 __fastcall sub_180007770()",
                neighbor_vtc, 0x180007770, 0x5400,
            ),
            # Free template function CreateActivationFactory<CBrokerStatics>
            (
                22,
                "Microsoft::WRL::Details::CreateActivationFactory<CBrokerStatics>",
                "??$CreateActivationFactory@VCBrokerStatics@@@Details@WRL@Microsoft@@YAJPEAIPEAX@Z",
                "long Microsoft::WRL::Details::CreateActivationFactory<class CBrokerStatics>(unsigned int *, void *)",
                "long __fastcall Microsoft::WRL::Details::CreateActivationFactory<CBrokerStatics>(unsigned int *, void *)",
                neighbor_vtc, 0x180007800, 0x5400,
            ),
            # public: static CreatorMap helper InternalGetRuntimeClassNameStatic
            (
                23,
                "CBrokerStatics::InternalGetRuntimeClassNameStatic",
                "?InternalGetRuntimeClassNameStatic@CBrokerStatics@@SAPEBGXZ",
                "public: static unsigned short const * CBrokerStatics::InternalGetRuntimeClassNameStatic(void)",
                "static const unsigned __int16 *__fastcall CBrokerStatics::InternalGetRuntimeClassNameStatic()",
                neighbor_vtc, 0x180007850, 0x5400,
            ),
            # Genuine virtual method on CBrokerStatics
            (
                24,
                "CBrokerStatics::GetTrustLevel",
                "?GetTrustLevel@CBrokerStatics@@UEAAJPEAW4TrustLevel@@@Z",
                "public: virtual long CBrokerStatics::GetTrustLevel(enum TrustLevel *)",
                "int __fastcall CBrokerStatics::GetTrustLevel(CBrokerStatics *this, enum TrustLevel *)",
                neighbor_vtc, 0x180007900, 0x5400,
            ),
        ]
        for row in contaminants:
            conn.execute(
                "INSERT INTO functions (function_id, function_name, mangled_name, function_signature, "
                "function_signature_extended, vtable_contexts, function_address, function_flags) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                row,
            )
        conn.commit()
        conn.close()

        decoded = wrl_mod.decode_wrl_module(str(db_path))
        src_names = {
            s["function_name"]
            for wc in decoded["wrl_classes"]
            for s in wc["source_functions"]
        }
        assert "CBrokerStatics::GetTrustLevel" in src_names
        assert "BSTR_UserFree64_0" not in src_names
        assert "sub_180007770" not in src_names
        assert "Microsoft::WRL::Details::CreateActivationFactory<CBrokerStatics>" not in src_names
        assert "CBrokerStatics::InternalGetRuntimeClassNameStatic" not in src_names

        from helpers.individual_analysis_db import open_individual_analysis_db

        with open_individual_analysis_db(db_path) as db:
            vtable_eps = ep_mod.discover_com_vtable_methods(db)
        ep_names = {ep.function_name for ep in vtable_eps}
        assert "CBrokerStatics::GetTrustLevel" in ep_names
        assert "BSTR_UserFree64_0" not in ep_names
        assert "sub_180007770" not in ep_names
        assert "Microsoft::WRL::Details::CreateActivationFactory<CBrokerStatics>" not in ep_names
        assert "CBrokerStatics::InternalGetRuntimeClassNameStatic" not in ep_names
