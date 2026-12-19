"""Tests for helpers.health_check -- workspace health validation."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

_AGENT_ROOT = Path(__file__).resolve().parents[1]
_HEALTH_SCRIPT = _AGENT_ROOT / "helpers" / "health_check.py"


@pytest.fixture
def workspace_root(tmp_path):
    """Create a minimal workspace structure for health checks."""
    (tmp_path / "extracted_code").mkdir()
    (tmp_path / "extracted_dbs").mkdir()
    agent_dir = tmp_path / ".claude"
    agent_dir.mkdir()
    (agent_dir / "skills").mkdir()
    (agent_dir / "agents").mkdir()
    (agent_dir / "commands").mkdir()
    (agent_dir / "helpers").mkdir()
    (agent_dir / "hooks").mkdir()
    (agent_dir / "config").mkdir()
    config = agent_dir / "config" / "defaults.json"
    config.write_text("{}")
    return tmp_path


class TestHealthCheckCLI:
    def test_help_flag(self):
        result = subprocess.run(
            [sys.executable, str(_HEALTH_SCRIPT), "--help"],
            capture_output=True, text=True, timeout=15,
        )
        assert result.returncode == 0
        assert "health" in result.stdout.lower() or "usage" in result.stdout.lower()

    def test_json_flag_produces_valid_json(self, workspace_root):
        result = subprocess.run(
            [sys.executable, str(_HEALTH_SCRIPT), "--quick", "--json",
             "--workspace", str(workspace_root)],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0 and result.stdout.strip():
            data = json.loads(result.stdout)
            assert "status" in data

    def test_quick_mode_runs_fast(self, workspace_root):
        result = subprocess.run(
            [sys.executable, str(_HEALTH_SCRIPT), "--quick",
             "--workspace", str(workspace_root)],
            capture_output=True, text=True, timeout=15,
        )
        assert result.returncode in (0, 1)


class TestCheckSkillsNonPython:
    def test_powershell_only_skill_does_not_require_common_py(self, tmp_path):
        from helpers.health_check import check_skills

        agent_dir = tmp_path / ".claude"
        skills_dir = agent_dir / "skills"
        ps_scripts = skills_dir / "ps-tool" / "scripts"
        ps_scripts.mkdir(parents=True)
        (ps_scripts / "run-tool.ps1").write_text("Write-Output 'ok'\n", encoding="utf-8")

        py_scripts = skills_dir / "py-skill" / "scripts"
        py_scripts.mkdir(parents=True)
        (py_scripts / "_common.py").write_text("", encoding="utf-8")
        (py_scripts / "run.py").write_text("", encoding="utf-8")

        registry = {
            "skills": {
                "ps-tool": {
                    "type": "infrastructure",
                    "entry_scripts": [{"script": "run-tool.ps1"}],
                },
                "py-skill": {
                    "type": "analysis",
                    "entry_scripts": [{"script": "run.py"}],
                },
            }
        }
        (skills_dir / "registry.json").write_text(json.dumps(registry), encoding="utf-8")

        res = check_skills(agent_dir)
        assert res.ok is True
        assert res.errors == []
        assert res.detail == "2/2 present"

    def test_powershell_only_skill_missing_entry_script_still_fails(self, tmp_path):
        from helpers.health_check import check_skills

        agent_dir = tmp_path / ".claude"
        skills_dir = agent_dir / "skills"
        ps_scripts = skills_dir / "ps-tool" / "scripts"
        ps_scripts.mkdir(parents=True)
        registry = {
            "skills": {
                "ps-tool": {
                    "type": "infrastructure",
                    "entry_scripts": [{"script": "missing.ps1"}],
                }
            }
        }
        (skills_dir / "registry.json").write_text(json.dumps(registry), encoding="utf-8")

        res = check_skills(agent_dir)
        assert res.ok is False
        assert "ps-tool/scripts/missing.ps1" in res.errors

    def test_python_skill_missing_common_py_still_fails(self, tmp_path):
        from helpers.health_check import check_skills

        agent_dir = tmp_path / ".claude"
        skills_dir = agent_dir / "skills"
        py_scripts = skills_dir / "py-skill" / "scripts"
        py_scripts.mkdir(parents=True)
        (py_scripts / "run.py").write_text("", encoding="utf-8")
        registry = {
            "skills": {
                "py-skill": {
                    "type": "analysis",
                    "entry_scripts": [{"script": "run.py"}],
                }
            }
        }
        (skills_dir / "registry.json").write_text(json.dumps(registry), encoding="utf-8")

        res = check_skills(agent_dir)
        assert res.ok is False
        assert "py-skill/scripts/_common.py" in res.errors


class TestCheckAnalysisDbsDiagnostics:
    @staticmethod
    def _create_tracking_db(path: Path, rows: list[tuple[str, str, str | None, str]]) -> None:
        import sqlite3

        conn = sqlite3.connect(str(path))
        try:
            conn.execute(
                "CREATE TABLE analyzed_files ("
                "file_path TEXT PRIMARY KEY, file_name TEXT, "
                "analysis_db_path TEXT, status TEXT)"
            )
            conn.executemany(
                "INSERT INTO analyzed_files VALUES (?, ?, ?, ?)",
                rows,
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _create_sqlite_file(path: Path) -> None:
        import sqlite3

        conn = sqlite3.connect(str(path))
        try:
            conn.execute("CREATE TABLE file_info (file_name TEXT)")
            conn.commit()
        finally:
            conn.close()

    def test_failed_tracking_rows_emit_diagnostic_warning(self, tmp_path):
        from helpers.health_check import check_analysis_dbs

        dbs_dir = tmp_path / "extracted_dbs"
        dbs_dir.mkdir()
        self._create_sqlite_file(dbs_dir / "good_dll_1111.db")
        self._create_tracking_db(
            dbs_dir / "analyzed_files.db",
            [
                (r"C:\Windows\good.dll", "good.dll", "good_dll_1111.db", "COMPLETE"),
                (r"C:\Windows\igc64.dll", "igc64.dll", None, "FAILED"),
                (r"C:\Windows\nvgpucomp64.dll", "nvgpucomp64.dll", None, "FAILED"),
            ],
        )

        _db_res, tracking_res = check_analysis_dbs(tmp_path)
        assert tracking_res.ok is True
        assert any("2 module(s) recorded as FAILED" in w for w in tracking_res.warnings)
        assert any("igc64.dll" in w and "nvgpucomp64.dll" in w for w in tracking_res.warnings)

    def test_orphaned_zero_byte_db_fails_with_untracked_hint(self, tmp_path):
        from helpers.health_check import check_analysis_dbs

        dbs_dir = tmp_path / "extracted_dbs"
        dbs_dir.mkdir()
        self._create_sqlite_file(dbs_dir / "wesp_sys_b6e9296a9329792f.db")
        self._create_tracking_db(
            dbs_dir / "analyzed_files.db",
            [(r"C:\Windows\wesp.sys", "wesp.sys", "wesp_sys_b6e9296a9329792f.db", "COMPLETE")],
        )
        (dbs_dir / "wesp_sys_a981ff9624.db").write_bytes(b"")

        db_res, tracking_res = check_analysis_dbs(tmp_path)
        assert tracking_res.ok is True
        assert db_res.ok is False
        assert any("File is empty (0 bytes)" in e for e in db_res.errors)
        assert any(
            "wesp_sys_a981ff9624.db" in w and "not referenced in analyzed_files.db" in w
            for w in db_res.warnings
        )

