"""P4: get_globals reader."""

import sqlite3
from pathlib import Path

from helpers.individual_analysis_db import GLOBALS_ROW_KEYS, open_individual_analysis_db


_V1_FUNCS = """
function_id INTEGER PRIMARY KEY, function_signature TEXT,
function_signature_extended TEXT, mangled_name TEXT, function_name TEXT,
assembly_code TEXT, decompiled_code TEXT, inbound_xrefs TEXT,
outbound_xrefs TEXT, simple_inbound_xrefs TEXT, simple_outbound_xrefs TEXT,
vtable_contexts TEXT, global_var_accesses TEXT, dangerous_api_calls TEXT,
string_literals TEXT, stack_frame TEXT, loop_analysis TEXT,
analysis_errors TEXT, created_at TEXT
"""

_FILE_INFO = (
    "file_path TEXT, base_dir TEXT, file_name TEXT, file_extension TEXT, "
    "file_size_bytes INTEGER, md5_hash TEXT, sha256_hash TEXT, imports TEXT, "
    "exports TEXT, entry_point TEXT, file_version TEXT, product_version TEXT, "
    "company_name TEXT, file_description TEXT, internal_name TEXT, "
    "original_filename TEXT, legal_copyright TEXT, product_name TEXT, "
    "time_date_stamp_str TEXT, file_modified_date_str TEXT, sections TEXT, "
    "pdb_path TEXT, rich_header TEXT, tls_callbacks TEXT, is_net_assembly BOOLEAN, "
    "clr_metadata TEXT, idb_cache_path TEXT, dll_characteristics TEXT, "
    "security_features TEXT, exception_info TEXT, load_config TEXT, "
    "analysis_timestamp TEXT"
)


def _seed(conn):
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (3)")
    conn.execute(f"CREATE TABLE file_info ({_FILE_INFO})")
    conn.execute("INSERT INTO file_info (file_path, file_name) VALUES ('x', 'x.sys')")
    conn.execute(f"CREATE TABLE functions ({_V1_FUNCS})")


def test_get_globals_pinned_keys_and_idata_kept(tmp_path: Path):
    path = tmp_path / "g.db"
    conn = sqlite3.connect(str(path))
    _seed(conn)
    conn.execute(
        "CREATE TABLE globals ("
        "ea INTEGER, name TEXT, size INTEGER, section TEXT, "
        "writable BOOLEAN, access_types TEXT)"
    )
    conn.execute(
        "INSERT INTO globals VALUES (6446350336, 'FltCloseCommunicationPort', "
        "8, '.idata', 1, 'w')"
    )
    conn.execute(
        "INSERT INTO globals VALUES (6442455040, '0x180001000', 8, '.data', 1, 'rw')"
    )
    conn.execute(
        "INSERT INTO globals VALUES (1, NULL, 8, '.data', 0, '')"
    )
    conn.execute(
        "INSERT INTO globals VALUES (2, 'empty_size', 0, '.data', 0, '')"
    )
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        rows = db.get_globals()
    assert len(rows) == 2
    assert all(set(r) == GLOBALS_ROW_KEYS for r in rows)
    by_name = {r["name"]: r for r in rows}
    assert by_name["FltCloseCommunicationPort"]["address"] == 6446350336
    assert by_name["FltCloseCommunicationPort"]["section"] == ".idata"
    assert by_name["0x180001000"]["name"] == "0x180001000"


def test_get_globals_absent_table_is_empty(tmp_path: Path):
    path = tmp_path / "v1.db"
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (1)")
    conn.execute(f"CREATE TABLE file_info ({_FILE_INFO})")
    conn.execute("INSERT INTO file_info (file_path, file_name) VALUES ('x', 'x.dll')")
    conn.execute(f"CREATE TABLE functions ({_V1_FUNCS})")
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        assert db.get_globals() == []
