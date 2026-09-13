"""P2: set-driven schema version gate."""

import sqlite3
import warnings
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


def _make_db(path: Path, version: int, extra_tables: str = "") -> Path:
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (?)", (version,))
    conn.execute(f"CREATE TABLE file_info ({_FILE_INFO_COLS})")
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
    assert ACCEPTED_SCHEMA_VERSIONS == {1, 2, 3}
    assert LATEST_KNOWN_SCHEMA_VERSION == 3
    assert VAL_ACCEPTED == ACCEPTED_SCHEMA_VERSIONS
    assert VAL_LATEST == LATEST_KNOWN_SCHEMA_VERSION


@pytest.mark.parametrize("version", [1, 2, 3])
def test_validate_accepts_known_versions_without_warning(tmp_path, version):
    db = _make_db(tmp_path / f"v{version}.db", version)
    result = validate_analysis_db(str(db))
    assert result.ok
    assert not any("Schema version" in w for w in result.warnings)


def test_validate_warns_only_for_newer_than_latest(tmp_path):
    db = _make_db(tmp_path / "v99.db", 99)
    result = validate_analysis_db(str(db))
    assert result.ok
    assert any("latest known" in w for w in result.warnings)


def test_open_v3_does_not_warn(tmp_path):
    db = _make_db(tmp_path / "v3.db", 3)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with open_individual_analysis_db(str(db)) as conn:
            assert conn.get_function_by_id(1) is not None
    assert not any("schema version" in str(w.message).lower() for w in caught)


def test_allowed_tables_include_imports_and_globals(tmp_path):
    assert "imports" in _ALLOWED_TABLES
    assert "globals" in _ALLOWED_TABLES
    db = _make_db(
        tmp_path / "v3imp.db",
        3,
        extra_tables=(
            "CREATE TABLE imports (function_name TEXT, module_name TEXT);"
            "CREATE TABLE globals (ea INTEGER, name TEXT);"
        ),
    )
    conn = _open_readonly(str(db))
    assert conn is not None
    try:
        assert "function_name" in _get_columns(conn, "imports")
        assert "ea" in _get_columns(conn, "globals")
    finally:
        conn.close()
