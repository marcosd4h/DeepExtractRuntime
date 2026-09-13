"""Live read of C:\\tools\\extractions\\wesp_insider via this repo's helpers.

Skipped when that extraction is absent. Never writes extraction DBs.

Isolation is path-based. An installed overlay may sit inside another
extraction that also has wesp.sys -- name overlap is legal. Results from
``--workspace-root`` must stay under the detached tree. No-arg discovery
must not resolve *into* wesp_insider unless the auto-root *is* that tree.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from helpers.assembly_prefix import has_ea_prefix
from helpers.db_paths import _auto_workspace_root, resolve_module_db
from helpers.extract_payload import EXTRACT_ROW_KEYS, function_record_to_extract_dict
from helpers.function_index import (
    list_extracted_modules,
    load_function_index,
    load_function_index_for_db,
    lookup_function,
    resolve_function_file,
    resolve_module_dir,
)
from helpers.health_check import check_analysis_dbs, check_extraction_data, check_function_indexes
from helpers.individual_analysis_db import IMPORT_ROW_KEYS, open_individual_analysis_db
from helpers.module_profile import load_profile_for_db

REPO = Path(__file__).resolve().parents[1]
EXTRACTION = Path(r"C:/tools/extractions/wesp_insider")
TRACKING = EXTRACTION / "extracted_dbs" / "analyzed_files.db"
WESP_DB = EXTRACTION / "extracted_dbs" / "wesp_sys_0d25567514.db"

FIND_CLI = REPO / "skills" / "decompiled-code-extractor" / "scripts" / "find_module_db.py"
LIST_CLI = REPO / "skills" / "decompiled-code-extractor" / "scripts" / "list_functions.py"
EXTRACT_CLI = REPO / "skills" / "decompiled-code-extractor" / "scripts" / "extract_function_data.py"
LOOKUP_CLI = REPO / "skills" / "function-index" / "scripts" / "lookup_function.py"
RESOLVE_CLI = REPO / "skills" / "function-index" / "scripts" / "resolve_function_file.py"
VALIDATE_CLI = REPO / "helpers" / "validate_command_args.py"
SEARCH_CLI = REPO / "helpers" / "unified_search.py"

pytestmark = pytest.mark.skipif(
    not TRACKING.is_file(),
    reason="detached WESP extraction not present",
)


def _analysis_dbs() -> list[Path]:
    return sorted(
        p for p in (EXTRACTION / "extracted_dbs").glob("*.db")
        if p.name != "analyzed_files.db"
    )


def _run(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        cwd=str(REPO),
    )


def _overlay_root() -> Path:
    return _auto_workspace_root().resolve()


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _overlay_has_wesp() -> bool:
    return (_overlay_root() / "extracted_code" / "wesp_sys").is_dir()


def test_list_extracted_modules_matches_code_dirs():
    modules = list_extracted_modules(EXTRACTION)
    code_dirs = sorted(
        p.name for p in (EXTRACTION / "extracted_code").iterdir() if p.is_dir()
    )
    assert modules
    assert set(modules) == set(code_dirs)
    assert "wesp_sys" in modules
    overlay = list_extracted_modules()
    # Name overlap is legal: an installed overlay may sit on another extraction
    # that also has wesp.sys. Isolation is path-based, not name-based.
    if _overlay_root() == EXTRACTION.resolve():
        assert "wesp_sys" in overlay
        return
    overlay_wesp = resolve_module_dir("wesp_sys")
    if overlay_wesp is not None:
        assert not _is_under(overlay_wesp, EXTRACTION)
    else:
        assert "wesp_sys" not in overlay


@pytest.mark.parametrize("db_path", _analysis_dbs() if TRACKING.is_file() else [])
def test_every_analysis_db_readable(db_path: Path):
    with open_individual_analysis_db(str(db_path)) as db:
        info = db.get_file_info()
        assert info is not None
        assert info.file_name

        rec = db.get_function_by_id(1)
        if rec is None:
            page = db.get_all_functions(limit=1)
            rec = page.items[0] if page.items else None
        assert rec is not None
        row = function_record_to_extract_dict(rec)
        assert tuple(k for k in row if k != "slice_applied") == EXTRACT_ROW_KEYS
        if rec.function_address is not None:
            assert rec.function_address != rec.function_id
            first_asm = next(
                (ln for ln in (rec.assembly_code or "").splitlines() if ln.strip()),
                "",
            )
            if first_asm:
                assert has_ea_prefix(first_asm)

        imports = db.get_imports()
        if imports:
            assert set(imports[0]) == set(IMPORT_ROW_KEYS)

        idx = load_function_index_for_db(str(db_path))
        assert idx
        stem = Path(db_path).stem
        module_guess = stem.rsplit("_", 1)[0]
        if (EXTRACTION / "extracted_code" / module_guess / "module_profile.json").is_file():
            profile = load_profile_for_db(db_path)
            assert profile is not None, f"profile missing for {db_path.name}"


def test_every_function_index_loads():
    missing = []
    empty = []
    for mod in list_extracted_modules(EXTRACTION):
        idx = load_function_index(mod, workspace_root=EXTRACTION)
        if idx is None:
            missing.append(mod)
        elif not idx:
            empty.append(mod)
    assert not missing, f"index missing: {missing}"
    assert not empty, f"index empty: {empty}"


def test_resolve_module_db_and_lookup_driver_entry():
    db_path = resolve_module_db("wesp.sys", EXTRACTION, require_complete=False)
    assert db_path is not None
    assert Path(db_path).name == "wesp_sys_0d25567514.db"

    hits = lookup_function("DriverEntry", workspace_root=EXTRACTION)
    assert hits
    assert all(h["module"] != "appinfo_dll" for h in hits)
    wesp = [h for h in hits if h["module"] == "wesp_sys"]
    assert wesp
    fid = wesp[0]["function_id"]
    assert fid is not None
    with open_individual_analysis_db(str(WESP_DB)) as db:
        rec = db.get_function_by_id(fid)
        assert rec is not None
        assert rec.function_name == "DriverEntry"

    cpp = resolve_function_file("DriverEntry", "wesp_sys", workspace_root=EXTRACTION)
    assert cpp is not None
    assert cpp.is_file()


def test_health_helpers_see_extraction_data():
    extraction = check_extraction_data(EXTRACTION)
    assert extraction.ok, extraction.errors
    db_result, tracking = check_analysis_dbs(EXTRACTION, full=False)
    assert db_result.ok, db_result.errors
    assert tracking.ok, tracking.errors
    indexes = check_function_indexes(EXTRACTION, full=False)
    assert indexes.ok, indexes.errors


def test_find_cli_workspace_root_and_db():
    via_root = _run(
        FIND_CLI, "--module", "wesp.sys", "--json",
        "--workspace-root", str(EXTRACTION),
    )
    assert via_root.returncode == 0, via_root.stderr
    data = json.loads(via_root.stdout)
    assert "db_path" not in data
    assert data["modules"][0]["analysis_db_path"] == "wesp_sys_0d25567514.db"

    via_db = _run(
        FIND_CLI, "--module", "wesp.sys", "--json", "--db", str(TRACKING),
    )
    assert via_db.returncode == 0, via_db.stderr
    assert json.loads(via_db.stdout)["modules"][0]["analysis_db_path"] == (
        "wesp_sys_0d25567514.db"
    )

    alone = _run(FIND_CLI, "--module", "wesp.sys", "--json")
    overlay_root = _overlay_root()
    if overlay_root == EXTRACTION.resolve():
        assert alone.returncode == 0, alone.stderr
        names = [m.get("file_name") for m in json.loads(alone.stdout).get("modules", [])]
        assert "wesp.sys" in names
    elif alone.returncode == 0:
        body = json.loads(alone.stdout)
        names = [m.get("file_name") for m in body.get("modules", [])]
        # Overlay auto-root may itself be an extraction with wesp.sys. Only
        # fail when this checkout has no such module (source-checkout isolation).
        if not _overlay_has_wesp():
            assert "wesp.sys" not in names
    elif _overlay_has_wesp():
        raise AssertionError(f"overlay has wesp.sys but find --module failed: {alone.stderr}")


def test_extract_list_lookup_search_cli():
    extract = _run(
        EXTRACT_CLI, str(WESP_DB), "--function", "DriverEntry", "--json",
    )
    assert extract.returncode == 0, extract.stderr
    payload = json.loads(extract.stdout)
    for key in EXTRACT_ROW_KEYS:
        assert key in payload
    assert payload["status"] == "ok"
    assert payload["function_address"] != payload["function_id"]
    assert "slice_applied" not in payload
    first_asm = (payload.get("assembly_code") or "").splitlines()[0]
    assert has_ea_prefix(first_asm)

    listed = _run(LIST_CLI, str(WESP_DB), "--search", "DriverEntry", "--json")
    assert listed.returncode == 0, listed.stderr
    listed_data = json.loads(listed.stdout)
    rows = listed_data.get("functions") or listed_data.get("matches") or []
    assert rows
    for row in rows:
        assert {"function_id", "function_name", "has_assembly", "has_decompiled"} <= set(row)

    lookup = _run(
        LOOKUP_CLI, "DriverEntry", "--json", "--workspace-root", str(EXTRACTION),
    )
    assert lookup.returncode == 0, lookup.stderr
    lookup_data = json.loads(lookup.stdout)
    modules = {r["module"] for r in lookup_data["results"]}
    assert "wesp_sys" in modules
    overlay_root = _overlay_root()
    for row in lookup_data["results"]:
        file_path = row.get("file_path")
        assert file_path, row
        resolved = Path(file_path)
        assert _is_under(resolved, EXTRACTION), file_path
        if overlay_root != EXTRACTION.resolve():
            assert not _is_under(resolved, overlay_root), file_path

    resolve = _run(
        RESOLVE_CLI, "DriverEntry", "--json", "--workspace-root", str(EXTRACTION),
    )
    assert resolve.returncode == 0, resolve.stderr
    resolve_data = json.loads(resolve.stdout)
    assert resolve_data["results"]
    assert Path(resolve_data["results"][0]["file_path"]).is_file()

    search = _run(
        SEARCH_CLI, str(WESP_DB), "--query", "FltCloseCommunicationPort", "--json",
    )
    assert search.returncode == 0, search.stderr
    search_data = json.loads(search.stdout)
    assert search_data.get("status") == "ok"

    all_search = _run(
        SEARCH_CLI,
        "--all",
        "--query",
        "DriverEntry",
        "--json",
        "--workspace-root",
        str(EXTRACTION),
    )
    assert all_search.returncode == 0, all_search.stderr
    all_data = json.loads(all_search.stdout)
    assert all_data.get("status") == "ok"

    bad_slice = _run(
        EXTRACT_CLI, str(WESP_DB), "--function", "DriverEntry", "--slice", "0:2", "--json",
    )
    assert bad_slice.returncode != 0
    assert "INVALID_ARGS" in bad_slice.stderr


def test_validate_command_args_cli_detached():
    proc = _run(
        VALIDATE_CLI,
        "triage",
        "--module",
        "wesp.sys",
        "--workspace-root",
        str(EXTRACTION),
        "--json",
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["ok"] is True
    assert data.get("db_path")
    assert Path(data["db_path"]).name == "wesp_sys_0d25567514.db"
