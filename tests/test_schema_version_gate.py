"""Schema version gate & Schema v4 compatibility tests."""

import json
import sqlite3
import warnings
import zlib
from pathlib import Path

import pytest

from helpers.individual_analysis_db import (
    ACCEPTED_SCHEMA_VERSIONS,
    LATEST_KNOWN_SCHEMA_VERSION,
    open_individual_analysis_db,
)
from helpers.validation import (
    ACCEPTED_SCHEMA_VERSIONS as VAL_ACCEPTED,
    LATEST_KNOWN_SCHEMA_VERSION as VAL_LATEST,
    _ALLOWED_TABLES,
    _get_columns,
    _open_readonly,
    validate_analysis_db,
)


_FUNC_COLS = """
function_id INTEGER PRIMARY KEY, function_signature TEXT,
function_signature_extended TEXT, mangled_name TEXT, function_name TEXT,
assembly_code TEXT, decompiled_code TEXT, inbound_xrefs TEXT,
outbound_xrefs TEXT, simple_inbound_xrefs TEXT, simple_outbound_xrefs TEXT,
vtable_contexts TEXT, global_var_accesses TEXT, dangerous_api_calls TEXT,
string_literals TEXT, stack_frame TEXT, loop_analysis TEXT,
analysis_errors TEXT, created_at TEXT
"""

_FILE_INFO_COLS = """
file_path TEXT, base_dir TEXT, file_name TEXT, file_extension TEXT,
file_size_bytes INTEGER, md5_hash TEXT, sha256_hash TEXT, imports TEXT,
exports TEXT, entry_point TEXT, file_version TEXT, product_version TEXT,
company_name TEXT, file_description TEXT, internal_name TEXT,
original_filename TEXT, legal_copyright TEXT, product_name TEXT,
time_date_stamp_str TEXT, file_modified_date_str TEXT, sections TEXT,
pdb_path TEXT, rich_header TEXT, tls_callbacks TEXT, is_net_assembly BOOLEAN,
clr_metadata TEXT, idb_cache_path TEXT, dll_characteristics TEXT,
security_features TEXT, exception_info TEXT, load_config TEXT,
analysis_timestamp TEXT
"""

_FILE_INFO_V4_COLS = (
    _FILE_INFO_COLS
    + ", pe_image_base INTEGER, ida_image_base INTEGER, pe_header_blob BLOB, "
    "data_directories TEXT, tls_directory TEXT"
)


def _make_db(path: Path, version: int, extra_tables: str = "", *, v4_cols: bool = False) -> Path:
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (?)", (version,))
    fi_cols = _FILE_INFO_V4_COLS if v4_cols else _FILE_INFO_COLS
    conn.execute(f"CREATE TABLE file_info ({fi_cols})")
    conn.execute(
        "INSERT INTO file_info (file_path, file_name) VALUES ('x', 'x.dll')"
    )
    conn.execute(f"CREATE TABLE functions ({_FUNC_COLS})")
    conn.execute(
        "INSERT INTO functions (function_id, function_name, function_signature, "
        "mangled_name) VALUES (1, 'Foo', 'void Foo()', 'Foo')"
    )
    if extra_tables:
        conn.executescript(extra_tables)
    conn.commit()
    conn.close()
    return path


def test_accepted_set_is_derived_consistently():
    assert ACCEPTED_SCHEMA_VERSIONS == {1, 2, 3, 4}
    assert LATEST_KNOWN_SCHEMA_VERSION == 4
    assert VAL_ACCEPTED == ACCEPTED_SCHEMA_VERSIONS
    assert VAL_LATEST == LATEST_KNOWN_SCHEMA_VERSION


@pytest.mark.parametrize("version", [1, 2, 3, 4])
def test_validate_accepts_known_versions_without_warning(tmp_path, version):
    db = _make_db(tmp_path / f"v{version}.db", version, v4_cols=(version >= 4))
    result = validate_analysis_db(str(db))
    assert result.ok
    assert not any("Schema version" in w for w in result.warnings)


def test_validate_warns_only_for_newer_than_latest(tmp_path):
    db = _make_db(tmp_path / "v99.db", 99)
    result = validate_analysis_db(str(db))
    assert result.ok
    assert any("latest known" in w for w in result.warnings)


@pytest.mark.parametrize("version", [3, 4])
def test_open_v3_and_v4_do_not_warn(tmp_path, version):
    db = _make_db(tmp_path / f"v{version}.db", version, v4_cols=(version >= 4))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with open_individual_analysis_db(str(db)) as conn:
            assert conn.get_function_by_id(1) is not None
    assert not any("schema version" in str(w.message).lower() for w in caught)


def test_allowed_tables_include_imports_globals_and_segments(tmp_path):
    assert "imports" in _ALLOWED_TABLES
    assert "globals" in _ALLOWED_TABLES
    assert "segments" in _ALLOWED_TABLES
    assert "function_xrefs" in _ALLOWED_TABLES
    db = _make_db(
        tmp_path / "v4tables.db",
        4,
        v4_cols=True,
        extra_tables=(
            "CREATE TABLE imports (function_name TEXT, module_name TEXT);"
            "CREATE TABLE globals (ea INTEGER, name TEXT);"
            "CREATE TABLE segments (seg_index INTEGER PRIMARY KEY, name TEXT NOT NULL, "
            "start_ea INTEGER NOT NULL, end_ea INTEGER NOT NULL, virtual_size INTEGER NOT NULL, "
            "perm INTEGER NOT NULL, seg_type INTEGER NOT NULL, "
            "compression TEXT NOT NULL DEFAULT 'zlib', data_blob BLOB NOT NULL);"
            "CREATE TABLE function_xrefs (id INTEGER PRIMARY KEY, source_id INTEGER, "
            "target_id INTEGER, target_name TEXT, target_module TEXT, "
            "function_type INTEGER, xref_type TEXT, direction TEXT);"
        ),
    )
    conn = _open_readonly(str(db))
    assert conn is not None
    try:
        assert "function_name" in _get_columns(conn, "imports")
        assert "ea" in _get_columns(conn, "globals")
        assert {"seg_index", "name", "start_ea", "end_ea", "compression", "data_blob"} <= _get_columns(conn, "segments")
        assert {"source_id", "target_id", "target_name", "direction"} <= _get_columns(conn, "function_xrefs")
    finally:
        conn.close()
    val_res = validate_analysis_db(str(db))
    assert val_res.ok
    assert val_res.errors == []


def test_validate_analysis_db_catches_missing_cols_in_function_xrefs_or_segments(tmp_path):
    bad_db = _make_db(
        tmp_path / "v4_bad_opt_tables.db",
        4,
        v4_cols=True,
        extra_tables=(
            "CREATE TABLE segments (seg_index INTEGER PRIMARY KEY, name TEXT);"
            "CREATE TABLE function_xrefs (source_id INTEGER, target_id INTEGER);"
        ),
    )
    res = validate_analysis_db(str(bad_db))
    assert not res.ok
    assert any("Missing columns in 'segments' table" in err for err in res.errors)
    assert any("Missing columns in 'function_xrefs' table" in err for err in res.errors)


def test_file_info_record_v4_fields_and_v1_backward_compat(tmp_path):
    # v1 DB (no v4 columns) -> v4 attributes default to None cleanly
    v1_db = _make_db(tmp_path / "v1_compat.db", 1, v4_cols=False)
    with open_individual_analysis_db(str(v1_db)) as db:
        fi = db.get_file_info()
        assert fi is not None
        assert fi.pe_image_base is None
        assert fi.ida_image_base is None
        assert fi.pe_header_blob is None
        assert fi.data_directories is None
        assert fi.tls_directory is None
        assert fi.parsed_data_directories is None
        assert fi.parsed_tls_directory is None
        assert db.get_segments() == []

    # v4 DB with populated v4 columns + segments table
    v4_db = _make_db(
        tmp_path / "v4_full.db",
        4,
        v4_cols=True,
        extra_tables=(
            "CREATE TABLE segments (seg_index INTEGER PRIMARY KEY, name TEXT NOT NULL, "
            "start_ea INTEGER NOT NULL, end_ea INTEGER NOT NULL, virtual_size INTEGER NOT NULL, "
            "perm INTEGER NOT NULL, seg_type INTEGER NOT NULL, "
            "compression TEXT NOT NULL DEFAULT 'zlib', data_blob BLOB NOT NULL);"
        ),
    )
    dd_payload = {
        "machine": 0x8664,
        "subsystem": 3,
        "directories": [{"index": 9, "name": "IMAGE_DIRECTORY_ENTRY_TLS", "rva": 0x5CF08, "size": 40}],
    }
    tls_payload = {
        "present": True,
        "directory_rva": "0x5CF08",
        "directory_size": 40,
        "address_of_index_ea": "0x180076210",
        "address_of_callbacks_ea": None,
    }
    raw_seg = b"\x90\x90\xc3\x00"
    conn = sqlite3.connect(str(v4_db))
    conn.execute(
        "UPDATE file_info SET pe_image_base = ?, ida_image_base = ?, pe_header_blob = ?, "
        "data_directories = ?, tls_directory = ?",
        (0x180000000, 0x180000000, b"MZ\x90\x00", json.dumps(dd_payload), json.dumps(tls_payload)),
    )
    conn.execute(
        "INSERT INTO segments VALUES (0, '.text', ?, ?, 4, 5, 2, 'zlib', ?)",
        (0x180001000, 0x180001004, zlib.compress(raw_seg, level=6)),
    )
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(v4_db)) as db:
        fi = db.get_file_info()
        assert fi is not None
        assert fi.pe_image_base == 0x180000000
        assert fi.ida_image_base == 0x180000000
        assert fi.pe_header_blob == b"MZ\x90\x00"
        assert fi.parsed_data_directories["machine"] == 0x8664
        assert fi.parsed_tls_directory["present"] is True
        assert fi.parsed_tls_directory["address_of_callbacks_ea"] is None
        segs = db.get_segments(decompress=True)
        assert len(segs) == 1
        assert segs[0]["name"] == ".text"
        assert segs[0]["data"] == raw_seg
