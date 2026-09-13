"""Live smoke against C:\\tools\\extractions\\wesp_insider (skipped if absent)."""

from pathlib import Path
import warnings

import pytest

from helpers.assembly_prefix import has_ea_prefix
from helpers.individual_analysis_db import (
    IMPORT_ROW_KEYS,
    GLOBALS_ROW_KEYS,
    import_function_name,
    open_individual_analysis_db,
)
from helpers.module_profile import load_profile_for_db
from helpers.function_index import load_function_index_for_db
from helpers.validation import (
    validate_analysis_db,
    validate_function_id_consistency,
)

_WESP_ROOT = Path(r"C:\tools\extractions\wesp_insider\extracted_dbs")
_TARGETS = (
    "wesp_sys_0d25567514.db",
    "espclient_dll_34d7e9793a.db",
    "wdboot_26080_sys_5fef664005.db",
)


def _db(name: str) -> Path:
    return _WESP_ROOT / name


pytestmark = pytest.mark.skipif(
    not _db(_TARGETS[0]).is_file(),
    reason="WESP insider extraction is not present on this machine",
)


@pytest.mark.parametrize("name", _TARGETS)
def test_validate_v3_has_no_version_warning(name):
    result = validate_analysis_db(str(_db(name)))
    assert result.ok
    assert not any("Schema version" in w for w in result.warnings)


@pytest.mark.parametrize("name", _TARGETS)
def test_open_has_address_and_full_imports(name):
    path = _db(name)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with open_individual_analysis_db(str(path)) as db:
            rec = db.get_function_by_id(1)
            assert rec is not None
            assert rec.function_address_column_present is True
            assert rec.function_address is not None
            assert rec.start_address == rec.function_address
            assert rec.function_id != rec.start_address
            rows = db.get_imports()
            assert rows
            assert set(rows[0]) == IMPORT_ROW_KEYS
            assert import_function_name(rows[0])
            globals_rows = db.get_globals()
            assert globals_rows
            assert set(globals_rows[0]) == GLOBALS_ROW_KEYS
            asm = (rec.assembly_code or "").splitlines()
            first = next((line for line in asm if line.strip()), "")
            assert has_ea_prefix(first)
    assert not any("schema version" in str(w.message).lower() for w in caught)


def test_wesp_sys_json_table_import_count_matches():
    path = _db("wesp_sys_0d25567514.db")
    with open_individual_analysis_db(str(path)) as db:
        rows = db.get_imports()
        assert len(rows) == 282
        assert all(r["ordinal"] == 0 or isinstance(r["ordinal"], int) for r in rows)
        assert any(r["ordinal"] == 0 for r in rows)
        iat_eas = {r["iat_ea"] for r in rows if r["iat_ea"] is not None}
        glob_eas = {g["address"] for g in db.get_globals()}
        assert iat_eas <= glob_eas


def test_taint_name_helper_sees_espclient_imports():
    path = _db("espclient_dll_34d7e9793a.db")
    with open_individual_analysis_db(str(path)) as db:
        names = {import_function_name(r).lower() for r in db.get_imports()}
    assert "eventunregister" in names
    assert "" not in names


def test_detached_sidecar_helpers_read_wesp():
    """load_*_for_db must work when the extraction is not the runtime repo."""
    path = _db("espclient_dll_34d7e9793a.db")
    profile = load_profile_for_db(path)
    assert profile is not None
    idx = load_function_index_for_db(path)
    assert idx
    code_dir = Path(r"C:\tools\extractions\wesp_insider\extracted_code\espclient_dll")
    result = validate_function_id_consistency(str(path), code_dir)
    assert result.ok, result.errors
