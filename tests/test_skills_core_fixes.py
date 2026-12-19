"""Regression tests for core skill bug fixes (#16, #17, #18, #30, #31, #34).

Covers:
  - Bug #16: callgraph-tracer/scripts/generate_diagram.py excludes data/vtable
    xrefs and sanitizes '&'/unsafe chars in Mermaid node IDs, labels, and style
    statements.
  - Bug #17: import-export-resolver/scripts/build_index.py emits structured
    NOT_FOUND error with non-zero exit when the tracking DB does not exist.
  - Bug #18: reconstruct-types/scripts/scan_struct_fields.py emits NOT_FOUND on
    missing --id / --function in CLI mode, removes the bogus
    has_decompiled_code=True filter on --function (assembly is sole evidence),
    and reconstruct-types/SKILL.md no longer documents nonexistent --no-asm.
  - Bug #30: callgraph-tracer/scripts/module_dependencies.py scale warning does
    not reference nonexistent --modules flag.
  - Bug #31: function-index/scripts/resolve_function_file.py has consistent
    exit-0 behavior across text and --json modes on zero matches.
  - Bug #34: skills/README.md Further Reading links resolve to ../docs/*.md.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from conftest import _create_sample_db, import_skill_module

_CLAUDE_DIR = Path(__file__).resolve().parents[1]
_SKILLS_DIR = _CLAUDE_DIR / "skills"
_SUBPROCESS_ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}


def _load_skill_isolated(skill_name: str, module_name: str):
    """Load a skill script module with an isolated `_common` binding."""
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


def _seed_diagram_db(db_path: Path) -> Path:
    """Create a minimal analysis DB with internal, external, data, and vtable xrefs."""
    _create_sample_db(db_path)
    conn = sqlite3.connect(str(db_path))
    conn.execute("DELETE FROM functions")
    conn.execute(
        "INSERT INTO file_info (file_name, file_extension, file_size_bytes) "
        "VALUES ('mod.dll', '.dll', 1024)"
    )

    tpl_name = (
        "_tlgWriteTemplate<long (void *),&_tlgWriteTransfer(void *)>::"
        "Write<int, const char *>"
    )
    xrefs = [
        # Valid internal call
        {
            "function_name": "HelperFunc",
            "function_id": 2,
            "module_name": "internal",
            "function_type": 1,
        },
        # Valid external call
        {
            "function_name": "EventWriteTransfer",
            "function_id": None,
            "module_name": "ntdll.dll",
            "function_type": 0,
        },
        # Data sentinel (function_type=4, module_name='data') -> MUST be excluded
        {
            "function_name": "unk_180063851",
            "function_id": None,
            "module_name": "data",
            "function_type": 4,
        },
        # Vtable sentinel (function_type=8, module_name='vtable') -> MUST be excluded
        {
            "function_name": "vftable_slot_0",
            "function_id": None,
            "module_name": "vtable",
            "function_type": 8,
        },
        # Data sentinel with only function_type=4 -> MUST be excluded
        {
            "function_name": "g_GlobalFlag",
            "function_id": None,
            "module_name": "",
            "function_type": 4,
        },
    ]
    conn.execute(
        "INSERT INTO functions (function_id, function_name, simple_outbound_xrefs) "
        "VALUES (?, ?, ?)",
        (1, tpl_name, json.dumps(xrefs)),
    )
    conn.execute(
        "INSERT INTO functions (function_id, function_name, simple_outbound_xrefs) "
        "VALUES (?, ?, ?)",
        (2, "HelperFunc", json.dumps([])),
    )
    conn.commit()
    conn.close()
    return db_path


def _seed_asm_only_db(db_path: Path) -> Path:
    """Create a minimal analysis DB containing an assembly-only (failed decomp) function."""
    _create_sample_db(db_path)
    conn = sqlite3.connect(str(db_path))
    conn.execute("DELETE FROM functions")
    conn.execute(
        "INSERT INTO file_info (file_name, file_extension, file_size_bytes) "
        "VALUES ('asmtest.dll', '.dll', 1024)"
    )
    conn.execute(
        "INSERT INTO functions "
        "(function_id, function_name, function_signature, decompiled_code, assembly_code) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            10,
            "AsmOnlyStructFunc",
            "__int64 __fastcall AsmOnlyStructFunc(struct Foo *a1)",
            None,
            "mov eax, dword ptr [rcx+10h]\nmov qword ptr [rcx+18h], rax\nret\n",
        ),
    )
    conn.execute(
        "INSERT INTO functions "
        "(function_id, function_name, function_signature, decompiled_code, assembly_code) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            11,
            "NoStructAccessFunc",
            "void __fastcall NoStructAccessFunc(void)",
            "void NoStructAccessFunc() {}",
            "xor eax, eax\nret\n",
        ),
    )
    conn.commit()
    conn.close()
    return db_path


# ===================================================================
# Bug #16: generate_diagram.py filters data/vtable & valid Mermaid IDs
# ===================================================================


class TestBug16GenerateDiagram:
    def test_build_subgraph_excludes_data_and_vtable_xrefs(self, tmp_path):
        mod = _load_skill_isolated("callgraph-tracer", "generate_diagram")
        db_path = _seed_diagram_db(tmp_path / "mod_dll_1122334455.db")

        edges, internal, external = mod.build_subgraph(
            str(db_path), start_func_id=1, max_depth=1
        )
        all_targets = {tgt for _, tgt, _ in edges}
        assert "HelperFunc" in all_targets
        assert "EventWriteTransfer" in all_targets
        assert "unk_180063851" not in all_targets
        assert "vftable_slot_0" not in all_targets
        assert "g_GlobalFlag" not in all_targets
        assert "unk_180063851" not in external
        assert "vftable_slot_0" not in external

    def test_sanitize_mermaid_id_handles_ampersand_and_punctuation(self):
        mod = _load_skill_isolated("callgraph-tracer", "generate_diagram")
        tricky_names = [
            "_tlgWriteTemplate<long (void *),&_tlgWriteTransfer(void *)>::Write<int>",
            "CClass::~CClass",
            "operator[]()",
            "123_starts_with_digit",
            "end",
            "foo/bar:baz`qux'\"+=$!%|{}",
        ]
        id_re = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
        for name in tricky_names:
            mid = mod._sanitize_mermaid_id(name)
            assert id_re.match(mid), f"Invalid Mermaid ID {mid!r} for {name!r}"
            assert "&" not in mid
            assert mid.lower() != "end"

    def test_emit_mermaid_quotes_labels_and_valid_style_statements(self, tmp_path):
        mod = _load_skill_isolated("callgraph-tracer", "generate_diagram")
        db_path = _seed_diagram_db(tmp_path / "mod_dll_1122334455.db")

        edges, internal, external = mod.build_subgraph(
            str(db_path), start_func_id=1, max_depth=1
        )
        diagram = mod.emit_mermaid(edges, internal, external, title="Test")

        # No data/vtable labels anywhere
        assert "|data|" not in diagram
        assert '|"data"|' not in diagram
        assert "|vtable|" not in diagram
        assert '|"vtable"|' not in diagram

        # Style statements must never combine nodes with '&' (invalid Mermaid)
        style_lines = [
            line.strip() for line in diagram.splitlines()
            if line.strip().startswith("style ")
        ]
        assert len(style_lines) >= 2
        for sline in style_lines:
            assert " & " not in sline, f"Invalid Mermaid style line: {sline}"
            parts = sline.split()
            assert re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", parts[1]), (
                f"Invalid node ID in style statement: {sline}"
            )

        # Edge lines must not contain raw '&' in node IDs
        edge_lines = [
            line.strip() for line in diagram.splitlines()
            if " -->" in line
        ]
        assert len(edge_lines) == 2
        for eline in edge_lines:
            src_token = eline.split()[0]
            tgt_token = eline.split()[-1]
            assert "&" not in src_token
            assert "&" not in tgt_token


# ===================================================================
# Bug #17: build_index.py emits NOT_FOUND on missing tracking DB
# ===================================================================


class TestBug17BuildIndexMissingTrackingDb:
    def test_nonexistent_tracking_db_emits_not_found_and_exits_nonzero(self, tmp_path):
        script = _SKILLS_DIR / "import-export-resolver" / "scripts" / "build_index.py"
        missing = tmp_path / "does_not_exist_analyzed_files.db"
        proc = subprocess.run(
            [sys.executable, str(script), str(missing), "--json", "--no-cache"],
            capture_output=True,
            text=True,
            timeout=30,
            env=_SUBPROCESS_ENV,
        )
        assert proc.returncode != 0
        assert proc.stdout.strip() == ""
        err = json.loads(proc.stderr.strip().splitlines()[-1])
        assert err["code"] == "NOT_FOUND"
        assert "not found" in err["error"].lower()


# ===================================================================
# Bug #18: scan_struct_fields.py NOT_FOUND, asm-only --function, SKILL.md
# ===================================================================


class TestBug18ScanStructFields:
    def test_cli_missing_id_emits_not_found(self, tmp_path):
        script = _SKILLS_DIR / "reconstruct-types" / "scripts" / "scan_struct_fields.py"
        db_path = _seed_asm_only_db(tmp_path / "asmtest_dll_1122334455.db")
        proc = subprocess.run(
            [sys.executable, str(script), str(db_path), "--id", "999999", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            env=_SUBPROCESS_ENV,
        )
        assert proc.returncode != 0
        assert proc.stdout.strip() == ""
        err = json.loads(proc.stderr.strip().splitlines()[-1])
        assert err["code"] == "NOT_FOUND"

    def test_cli_missing_function_emits_not_found(self, tmp_path):
        script = _SKILLS_DIR / "reconstruct-types" / "scripts" / "scan_struct_fields.py"
        db_path = _seed_asm_only_db(tmp_path / "asmtest_dll_1122334455.db")
        proc = subprocess.run(
            [sys.executable, str(script), str(db_path), "--function", "NoSuchFuncXYZ", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            env=_SUBPROCESS_ENV,
        )
        assert proc.returncode != 0
        assert proc.stdout.strip() == ""
        err = json.loads(proc.stderr.strip().splitlines()[-1])
        assert err["code"] == "NOT_FOUND"

    def test_cli_existing_function_with_no_struct_accesses_succeeds(self, tmp_path):
        script = _SKILLS_DIR / "reconstruct-types" / "scripts" / "scan_struct_fields.py"
        db_path = _seed_asm_only_db(tmp_path / "asmtest_dll_1122334455.db")
        proc = subprocess.run(
            [sys.executable, str(script), str(db_path), "--id", "11", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            env=_SUBPROCESS_ENV,
        )
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout)
        assert data["status"] == "ok"
        assert data["functions_scanned"] == 0

    def test_function_flag_scans_asm_only_function_without_decompiled_code(self, tmp_path):
        script = _SKILLS_DIR / "reconstruct-types" / "scripts" / "scan_struct_fields.py"
        db_path = _seed_asm_only_db(tmp_path / "asmtest_dll_1122334455.db")
        proc = subprocess.run(
            [sys.executable, str(script), str(db_path), "--function", "AsmOnlyStructFunc", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            env=_SUBPROCESS_ENV,
        )
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout)
        assert data["status"] == "ok"
        assert data["functions_scanned"] == 1
        assert "AsmOnlyStructFunc" in data["per_function"]

    def test_skill_md_does_not_reference_removed_no_asm_flag(self):
        skill_md = (_SKILLS_DIR / "reconstruct-types" / "SKILL.md").read_text(encoding="utf-8")
        assert "--no-asm" not in skill_md


# ===================================================================
# Bug #30: module_dependencies.py scale warning does not cite --modules
# ===================================================================


class TestBug30ModuleDependenciesWarning:
    def test_scale_warning_cites_valid_flags_not_nonexistent_modules_flag(self, capsys):
        mod = _load_skill_isolated("callgraph-tracer", "module_dependencies")
        mapper = mod.ModuleDependencyMapper(tracking_db="dummy.db")
        mapper._modules = {
            f"m{i}.dll": (f"/fake/m{i}.db", f"m{i}.dll")
            for i in range(5)
        }
        with (
            patch.object(mapper, "_load_modules", return_value=None),
            patch("helpers.config.get_config_value", return_value=2),
            patch.object(mod, "open_individual_analysis_db") as mock_open,
        ):
            mock_db = mock_open.return_value.__enter__.return_value
            mock_db.get_file_info.return_value = None
            mock_db.count_functions.return_value = 0
            mock_db.get_outbound_xrefs_only.return_value = []
            mapper.build()

        stderr = capsys.readouterr().err
        assert "--modules" not in stderr
        assert "--module" in stderr


# ===================================================================
# Bug #31: resolve_function_file.py consistent 0-match exit code
# ===================================================================


class TestBug31ResolveFunctionFileZeroMatches:
    def test_text_and_json_modes_both_exit_zero_on_zero_matches(self, tmp_path):
        ws = tmp_path / "ws"
        mod_dir = ws / "extracted_code" / "tiny_dll"
        mod_dir.mkdir(parents=True)
        (mod_dir / "function_index.json").write_text(
            json.dumps({
                "RealFunc": {
                    "files": ["tiny_dll_standalone_group_1.cpp"],
                    "library": None,
                    "function_id": 1,
                    "has_decompiled": True,
                    "has_assembly": True,
                }
            }),
            encoding="utf-8",
        )
        script = _SKILLS_DIR / "function-index" / "scripts" / "resolve_function_file.py"

        text_proc = subprocess.run(
            [
                sys.executable, str(script), "MissingFuncXYZ",
                "--module", "tiny_dll", "--workspace-root", str(ws),
            ],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        json_proc = subprocess.run(
            [
                sys.executable, str(script), "MissingFuncXYZ",
                "--module", "tiny_dll", "--workspace-root", str(ws), "--json",
            ],
            capture_output=True, text=True, timeout=30, env=_SUBPROCESS_ENV,
        )
        assert text_proc.returncode == 0, text_proc.stderr
        assert text_proc.stdout.strip() == ""
        assert "No matches found" in text_proc.stderr

        assert json_proc.returncode == 0, json_proc.stderr
        data = json.loads(json_proc.stdout)
        assert data["status"] == "ok"
        assert data["results"] == []


# ===================================================================
# Bug #34: skills/README.md Further Reading links resolve cleanly
# ===================================================================


class TestBug34SkillsReadmeLinks:
    def test_further_reading_doc_links_exist(self):
        readme = _SKILLS_DIR / "README.md"
        text = readme.read_text(encoding="utf-8")
        assert "../../docs/" not in text
        for rel in (
            "../docs/skill_authoring_guide.md",
            "../docs/architecture.md",
            "../docs/helper_api_reference.md",
        ):
            assert rel in text
            assert (readme.parent / rel).resolve().is_file()
