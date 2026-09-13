"""Detached-workspace and ID-helper tests for the extractor port."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from helpers.command_validation import validate_command_args
from helpers.function_index import (
    apply_db_function_ids,
    list_extracted_modules,
    load_all_function_indexes,
    load_function_index,
    lookup_function,
    resolve_function_batch,
    resolve_function_file,
)
from helpers.function_resolver import lookup_db_function_id

REPO = Path(__file__).resolve().parents[1]
LOOKUP_CLI = REPO / "skills" / "function-index" / "scripts" / "lookup_function.py"
RESOLVE_CLI = REPO / "skills" / "function-index" / "scripts" / "resolve_function_file.py"
VALIDATE_CLI = REPO / "helpers" / "validate_command_args.py"


def test_unknown_command_library_still_ok():
    result = validate_command_args("nonexistent-command", {})
    assert result.ok is True
    assert result.warnings


def test_lookup_db_function_id_unique():
    rec = SimpleNamespace(function_id=7, function_name="Foo", mangled_name="?Foo")
    db = SimpleNamespace(
        get_function_by_name=lambda name: [rec],
        get_function_by_mangled_name=lambda name: [],
    )
    assert lookup_db_function_id(db, "Foo") == 7


def test_lookup_db_function_id_missing():
    db = SimpleNamespace(
        get_function_by_name=lambda name: [],
        get_function_by_mangled_name=lambda name: [],
    )
    assert lookup_db_function_id(db, "Nope") is None
    assert lookup_db_function_id(db, "") is None


def test_lookup_db_function_id_overload_none():
    a = SimpleNamespace(function_id=1, function_name="Foo", mangled_name="?Foo@a")
    b = SimpleNamespace(function_id=2, function_name="Foo", mangled_name="?Foo@b")
    db = SimpleNamespace(
        get_function_by_name=lambda name: [a, b],
        get_function_by_mangled_name=lambda name: [],
    )
    assert lookup_db_function_id(db, "Foo") is None


def test_lookup_db_function_id_casefold_exact_among_ci_hits():
    a = SimpleNamespace(function_id=1, function_name="FooHelper", mangled_name=None)
    b = SimpleNamespace(function_id=2, function_name="Foo", mangled_name=None)
    db = SimpleNamespace(
        get_function_by_name=lambda name: [a, b],
        get_function_by_mangled_name=lambda name: [],
    )
    assert lookup_db_function_id(db, "foo") == 2


def _tmp_extraction(tmp_path: Path, module: str = "other_mod") -> Path:
    code = tmp_path / "extracted_code" / module
    code.mkdir(parents=True)
    (code / "function_index.json").write_text(
        json.dumps({
            "OnlyHere": {
                "function_id": 99,
                "files": ["only.cpp"],
                "has_decompiled": True,
                "has_assembly": False,
            },
            "WilFoo": {
                "function_id": 7,
                "files": ["wil.cpp"],
                "library": "WIL",
                "has_decompiled": True,
                "has_assembly": False,
            },
        }),
        encoding="utf-8",
    )
    (tmp_path / "extracted_dbs").mkdir()
    return tmp_path


def _run_cli(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        cwd=str(REPO),
    )


def test_list_extracted_modules_honors_workspace_root(tmp_path):
    root = _tmp_extraction(tmp_path)
    modules = list_extracted_modules(root)
    assert modules == ["other_mod"]
    overlay = list_extracted_modules()
    assert "other_mod" not in overlay


def test_lookup_workspace_root_without_module_does_not_list_overlay(tmp_path):
    root = _tmp_extraction(tmp_path)
    hits = lookup_function("OnlyHere", workspace_root=root)
    assert len(hits) == 1
    assert hits[0]["module"] == "other_mod"
    # No analysis DB in the tmp tree → DB-authoritative id is None
    assert hits[0]["function_id"] is None

    missing = lookup_function("DriverEntry", workspace_root=root)
    assert missing == []


def test_resolve_function_batch_workspace_root(tmp_path):
    root = _tmp_extraction(tmp_path)
    result = resolve_function_batch(
        ["OnlyHere", "Missing"],
        workspace_root=root,
        skip_library=False,
    )
    assert result["status"] == "ok"
    assert result["total"] == 2
    assert result["resolved"] == 1
    assert result["unresolved_names"] == ["Missing"]
    assert "functions" in result
    assert "by_function_id" in result
    assert result.get("ambiguous_names") == []


def test_resolve_function_file_workspace_root(tmp_path):
    root = _tmp_extraction(tmp_path)
    path = resolve_function_file("OnlyHere", workspace_root=root)
    assert path is not None
    assert path.name == "only.cpp"
    assert resolve_function_file("DriverEntry", workspace_root=root) is None


def test_find_module_db_json_keeps_tracking_filename():
    import json
    import subprocess
    import sys
    from pathlib import Path

    extraction = Path(r"C:/tools/extractions/wesp_insider")
    if not (extraction / "extracted_dbs" / "analyzed_files.db").is_file():
        import pytest
        pytest.skip("detached WESP extraction not present")
    script = Path(__file__).resolve().parents[1] / "skills" / "decompiled-code-extractor" / "scripts" / "find_module_db.py"
    proc = subprocess.run(
        [
            sys.executable,
            str(script),
            "--module",
            "wesp.sys",
            "--json",
            "--workspace-root",
            str(extraction),
        ],
        capture_output=True,
        text=True,
        cwd=str(Path(__file__).resolve().parents[1]),
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert "db_path" not in data
    path = data["modules"][0]["analysis_db_path"]
    assert path.endswith(".db")
    assert Path(path).name == path
    assert not path.startswith("extracted_dbs/")


def test_load_function_index_workspace_root(tmp_path):
    root = _tmp_extraction(tmp_path)
    idx = load_function_index("other_mod", workspace_root=root)
    assert idx is not None
    assert "OnlyHere" in idx


def test_lookup_db_function_id_exported_from_function_index():
    from helpers.function_index import lookup_db_function_id as exported
    assert exported is lookup_db_function_id


def test_apply_db_function_ids_ignores_entry_db_path(tmp_path, monkeypatch):
    root = _tmp_extraction(tmp_path)
    opened: list[str] = []

    def _fake_open(path):
        opened.append(str(path))
        raise AssertionError(f"must not open entry db_path {path}")

    monkeypatch.setattr(
        "helpers.individual_analysis_db.open_individual_analysis_db",
        _fake_open,
    )
    entries = [{
        "function_name": "OnlyHere",
        "module": "other_mod",
        "function_id": 99,
        "db_path": str(tmp_path / "evil.db"),
    }]
    apply_db_function_ids(entries, workspace_root=root)
    assert entries[0]["function_id"] is None
    assert opened == []


def test_load_all_function_indexes_does_not_write_overlay_cache(tmp_path, monkeypatch):
    root = _tmp_extraction(tmp_path)
    written: list[bool] = []
    monkeypatch.setattr(
        "helpers.function_index.index._save_consolidated_cache",
        lambda *a, **k: written.append(True),
    )
    indexes = load_all_function_indexes(workspace_root=root)
    assert "other_mod" in indexes
    assert written == []


def test_lookup_from_file_requires_json(tmp_path):
    root = _tmp_extraction(tmp_path)
    names = tmp_path / "names.txt"
    names.write_text("OnlyHere\n", encoding="utf-8")
    proc = _run_cli(
        LOOKUP_CLI,
        "--from-file",
        str(names),
        "--workspace-root",
        str(root),
    )
    assert proc.returncode != 0
    assert "--from-file requires --json" in proc.stderr


def test_lookup_from_file_emit_json_skip_library_defaults_off(tmp_path):
    root = _tmp_extraction(tmp_path)
    names = tmp_path / "names.txt"
    names.write_text("OnlyHere\nWilFoo\n", encoding="utf-8")
    proc = _run_cli(
        LOOKUP_CLI,
        "--from-file",
        str(names),
        "--json",
        "--workspace-root",
        str(root),
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["status"] == "ok"
    assert "functions" in data
    assert data.get("skipped_library", 0) == 0
    found = {f["function_name"] for f in data["functions"]}
    assert found == {"OnlyHere", "WilFoo"}
    assert data.get("ambiguous_names") == []
    assert data["functions"][0]["module"] == "other_mod"


def test_lookup_from_file_reports_ambiguous_modules(tmp_path):
    root = _tmp_extraction(tmp_path)
    second = tmp_path / "extracted_code" / "alt_mod"
    second.mkdir()
    (second / "function_index.json").write_text(
        json.dumps({
            "OnlyHere": {
                "function_id": 3,
                "files": ["alt.cpp"],
                "has_decompiled": True,
                "has_assembly": False,
            },
        }),
        encoding="utf-8",
    )
    names = tmp_path / "names.txt"
    names.write_text("OnlyHere\n", encoding="utf-8")
    all_mods = _run_cli(
        LOOKUP_CLI,
        "--from-file",
        str(names),
        "--json",
        "--workspace-root",
        str(root),
    )
    assert all_mods.returncode == 0, all_mods.stderr
    data = json.loads(all_mods.stdout)
    assert data["ambiguous_names"] == ["OnlyHere"]
    assert set(data["functions"][0]["candidate_modules"]) == {"alt_mod", "other_mod"}
    assert data["functions"][0]["module"] in {"alt_mod", "other_mod"}

    pinned = _run_cli(
        LOOKUP_CLI,
        "--from-file",
        str(names),
        "--json",
        "--module",
        "other_mod",
        "--workspace-root",
        str(root),
    )
    assert pinned.returncode == 0, pinned.stderr
    pinned_data = json.loads(pinned.stdout)
    assert pinned_data["ambiguous_names"] == []
    assert pinned_data["functions"][0]["module"] == "other_mod"
    assert "candidate_modules" not in pinned_data["functions"][0]


def test_lookup_cli_workspace_root_without_module(tmp_path):
    root = _tmp_extraction(tmp_path)
    hit = _run_cli(
        LOOKUP_CLI, "OnlyHere", "--json", "--workspace-root", str(root),
    )
    assert hit.returncode == 0, hit.stderr
    data = json.loads(hit.stdout)
    assert {r["module"] for r in data["results"]} == {"other_mod"}

    miss = _run_cli(
        LOOKUP_CLI, "DriverEntry", "--json", "--workspace-root", str(root),
    )
    assert miss.returncode == 0, miss.stderr
    empty = json.loads(miss.stdout)
    assert empty["results"] == []


def test_resolve_function_file_cli_workspace_root_without_module(tmp_path):
    root = _tmp_extraction(tmp_path)
    hit = _run_cli(
        RESOLVE_CLI, "OnlyHere", "--json", "--workspace-root", str(root),
    )
    assert hit.returncode == 0, hit.stderr
    data = json.loads(hit.stdout)
    assert {r["module"] for r in data["results"]} == {"other_mod"}

    miss = _run_cli(
        RESOLVE_CLI, "DriverEntry", "--json", "--workspace-root", str(root),
    )
    assert miss.returncode == 0, miss.stderr
    empty = json.loads(miss.stdout)
    assert empty["results"] == []


def test_validate_command_args_cli_workspace_root(tmp_path):
    proc = _run_cli(
        VALIDATE_CLI,
        "nonexistent-command",
        "--module",
        "x.dll",
        "--workspace-root",
        str(tmp_path),
        "--json",
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["ok"] is True
    assert data["warnings"]


def test_validate_command_args_cli_refuses_workspace_dir(tmp_path):
    proc = _run_cli(
        VALIDATE_CLI,
        "health",
        "--workspace-dir",
        str(tmp_path),
        "--json",
    )
    assert proc.returncode != 0
