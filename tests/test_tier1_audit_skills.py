"""Tests for Tier-1 Slice A interface & dispatch security audit skills.

Covers:
- com-security-audit
- rpc-security-audit
- winrt-security-audit
- dispatch-table-audit

Verifies structure, strict LF / no BOM, zero private-only leakage, _common.py
exports, CLI --help, error handling on nonexistent DBs, graceful behavior on
synthetic DBs, and live execution against real workspace extracted_dbs/.
"""

from __future__ import annotations

import ast
import importlib
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

RUNTIME_DIR = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = RUNTIME_DIR.parent
sys.path.insert(0, str(RUNTIME_DIR))

from conftest import _create_sample_db, import_skill_module  # noqa: E402

SLICE_A_SKILLS = [
    "com-security-audit",
    "rpc-security-audit",
    "winrt-security-audit",
    "dispatch-table-audit",
]

ENTRY_SCRIPTS = [
    ("com-security-audit", "build_com_threat_model.py"),
    ("com-security-audit", "prepare_com_audit_context.py"),
    ("rpc-security-audit", "build_rpc_threat_model.py"),
    ("rpc-security-audit", "prepare_rpc_audit_context.py"),
    ("winrt-security-audit", "build_winrt_threat_model.py"),
    ("winrt-security-audit", "prepare_winrt_audit_context.py"),
    ("dispatch-table-audit", "build_dispatch_threat_model.py"),
    ("dispatch-table-audit", "prepare_dispatch_audit_context.py"),
]

PRIVATE_LEAK_RE = re.compile(
    r"(bug[_-]?oracle|msrc-|bounty_program|proxmox-remote|hyperv-kernel-debug|"
    r"vmbus-inject|exploit-development|poc-generator|poc-developer|dos-scanner|"
    r"freeform-scanner|/ai-scanner-|wesp_insider|\bpython3\b|discover_dispatch_tables\.py)",
    re.IGNORECASE,
)


def _make_minimal_db(db_path: Path, module_name: str = "empty_test.dll") -> Path:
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
            json.dumps([{"name": "DllMain", "ordinal": 1}]),
            json.dumps([{"name": "DllMain", "address": "0x180001000"}]),
            "Minimal Test DLL",
            "Test",
        ),
    )
    conn.execute(
        """
        INSERT INTO functions (
            function_id, function_signature, function_name, assembly_code,
            decompiled_code, simple_outbound_xrefs
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            1,
            "int DllMain(void *a1, int a2, void *a3)",
            "DllMain",
            "mov eax, 1\nret",
            "int DllMain(void *a1, int a2, void *a3) { return 1; }",
            json.dumps([]),
        ),
    )
    conn.commit()
    conn.close()
    return db_path


class TestSliceAStructureAndHygiene:
    @pytest.mark.parametrize("skill", SLICE_A_SKILLS)
    def test_skill_files_exist(self, skill: str):
        sdir = RUNTIME_DIR / "skills" / skill
        assert (sdir / "SKILL.md").is_file()
        assert (sdir / "README.md").is_file()
        assert (sdir / "scripts" / "_common.py").is_file()
        assert (sdir / "reference").is_dir()

    @pytest.mark.parametrize("skill", SLICE_A_SKILLS)
    def test_strict_lf_no_bom_and_no_private_leakage(self, skill: str):
        sdir = RUNTIME_DIR / "skills" / skill
        files = [f for f in sdir.rglob("*") if f.is_file() and "__pycache__" not in f.parts]
        assert files, f"No files found in {sdir}"
        for f in files:
            raw = f.read_bytes()
            assert b"\r" not in raw, f"CR line ending found in {f}"
            assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {f}"
            text = raw.decode("utf-8")
            match = PRIVATE_LEAK_RE.search(text)
            assert match is None, f"Private leakage '{match.group(0)}' in {f}"

    @pytest.mark.parametrize("skill", SLICE_A_SKILLS)
    def test_common_exports(self, skill: str):
        mod = import_skill_module(skill, "_common")
        for sym in (
            "WORKSPACE_ROOT",
            "CrossModuleGraph",
            "resolve_db_path",
            "open_scoped_cross_module_graph",
            "emit_json",
            "emit_error",
            "status_message",
        ):
            assert hasattr(mod, sym), f"{skill}/_common.py missing {sym}"


class TestSliceAScriptCliContracts:
    @pytest.mark.parametrize("skill,script", ENTRY_SCRIPTS)
    def test_help_succeeds(self, skill: str, script: str):
        path = RUNTIME_DIR / "skills" / skill / "scripts" / script
        proc = subprocess.run(
            [sys.executable, str(path), "--help"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"{skill}/{script} --help failed: {proc.stderr}"
        assert "usage:" in proc.stdout.lower()

    @pytest.mark.parametrize("skill,script", ENTRY_SCRIPTS)
    def test_missing_db_emits_structured_error(self, skill: str, script: str, tmp_path: Path):
        path = RUNTIME_DIR / "skills" / skill / "scripts" / script
        missing = tmp_path / "does_not_exist_xyz.db"
        extra = ["--from-function", "DummyFunc"] if script == "prepare_dispatch_audit_context.py" else []
        proc = subprocess.run(
            [sys.executable, str(path), str(missing), *extra, "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode != 0
        assert "Traceback" not in proc.stderr
        assert "NOT_FOUND" in proc.stderr or "NO_DATA" in proc.stderr

    def test_dispatch_threat_model_graceful_on_tableless_db(self, tmp_path: Path):
        db_path = _make_minimal_db(tmp_path / "empty_test_dll.db")
        script = RUNTIME_DIR / "skills" / "dispatch-table-audit" / "scripts" / "build_dispatch_threat_model.py"
        proc = subprocess.run(
            [sys.executable, str(script), str(db_path), "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr}"
        data = json.loads(proc.stdout)
        assert data["status"] == "ok"
        assert data["tables"] == []


class TestSliceAInternalModules:
    def test_security_analysis_modules_import(self):
        for skill in ("com-security-audit", "rpc-security-audit", "winrt-security-audit"):
            mod = import_skill_module(skill, "_security_analysis")
            assert mod is not None

    def test_rpc_callback_decode_imports(self):
        mod = import_skill_module("rpc-security-audit", "_callback_decode")
        assert mod is not None

    @pytest.mark.parametrize("skill", SLICE_A_SKILLS)
    def test_all_nested_helper_imports_resolve(self, skill: str):
        sdir = RUNTIME_DIR / "skills" / skill / "scripts"
        for py in sorted(sdir.glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("helpers"):
                    mod = importlib.import_module(node.module)
                    for alias in node.names:
                        if alias.name != "*":
                            assert hasattr(mod, alias.name), (
                                f"{skill}/{py.name}:L{node.lineno} missing {alias.name} in {node.module}"
                            )

    @pytest.mark.parametrize("skill", SLICE_A_SKILLS)
    def test_no_unknown_individual_db_methods(self, skill: str):
        """Ensure db.<method>(...) calls exist on IndividualAnalysisDB."""
        from helpers.individual_analysis_db.db import IndividualAnalysisDB

        db_attrs = set(dir(IndividualAnalysisDB))
        scripts_dir = RUNTIME_DIR / "skills" / skill / "scripts"
        for py in sorted(scripts_dir.glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in ("db", "_db")
                ):
                    assert node.func.attr in db_attrs, (
                        f"{skill}/{py.name}:L{node.lineno} calls missing "
                        f"IndividualAnalysisDB.{node.func.attr}"
                    )


class TestSliceALiveWorkspaceSmoke:
    """Live smoke tests against real extracted_dbs/ when available in workspace."""

    @staticmethod
    def _find_db(prefix: str) -> Path | None:
        dbs_dir = WORKSPACE_ROOT / "extracted_dbs"
        if not dbs_dir.is_dir():
            return None
        matches = sorted(dbs_dir.glob(f"{prefix}_*.db"))
        return matches[0] if matches else None

    def test_com_audit_live_aepic(self):
        db = self._find_db("aepic_dll")
        if db is None:
            pytest.skip("aepic_dll DB not present")
        tm_script = RUNTIME_DIR / "skills" / "com-security-audit" / "scripts" / "build_com_threat_model.py"
        proc = subprocess.run(
            [sys.executable, str(tm_script), str(db), "--json"],
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr}"
        data = json.loads(proc.stdout)
        assert data["status"] == "ok"

    def test_rpc_audit_live_combase(self):
        db = self._find_db("combase_dll")
        if db is None:
            pytest.skip("combase_dll DB not present")
        tm_script = RUNTIME_DIR / "skills" / "rpc-security-audit" / "scripts" / "build_rpc_threat_model.py"
        proc = subprocess.run(
            [sys.executable, str(tm_script), str(db), "--json"],
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr}"
        data = json.loads(proc.stdout)
        assert data["status"] == "ok"

    def test_winrt_audit_live_aepic(self, tmp_path: Path):
        db = self._find_db("aepic_dll")
        if db is None:
            pytest.skip("aepic_dll DB not present")
        tm_script = RUNTIME_DIR / "skills" / "winrt-security-audit" / "scripts" / "build_winrt_threat_model.py"
        ctx_script = RUNTIME_DIR / "skills" / "winrt-security-audit" / "scripts" / "prepare_winrt_audit_context.py"
        proc = subprocess.run(
            [sys.executable, str(tm_script), str(db), "--json"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr}"
        data = json.loads(proc.stdout)
        assert data["status"] == "ok"
        tm_file = tmp_path / "winrt_tm.json"
        tm_file.write_text(proc.stdout, encoding="utf-8")
        proc2 = subprocess.run(
            [
                sys.executable, str(ctx_script), str(db),
                "--threat-model-path", str(tm_file),
                "--depth", "2", "--with-code", "--json",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert proc2.returncode == 0, f"stderr={proc2.stderr}"
        ctx = json.loads(proc2.stdout)
        assert ctx["status"] == "ok"
        proc3 = subprocess.run(
            [
                sys.executable, str(ctx_script), str(db),
                "--threat-model-path", str(tm_file),
                "--depth", "1",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc3.returncode == 0 and proc3.stdout.strip(), f"stderr={proc3.stderr}"

    def test_dispatch_audit_live_apphelp(self):
        db = self._find_db("apphelp_dll")
        if db is None:
            pytest.skip("apphelp_dll DB not present")
        tm_script = RUNTIME_DIR / "skills" / "dispatch-table-audit" / "scripts" / "build_dispatch_threat_model.py"
        proc = subprocess.run(
            [sys.executable, str(tm_script), str(db), "--json"],
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr}"
        data = json.loads(proc.stdout)
        assert data["status"] == "ok"
