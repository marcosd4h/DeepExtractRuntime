"""P4: get_imports dual-source reader with the full key set."""

import json
import sqlite3
from pathlib import Path

from helpers.individual_analysis_db import (
    IMPORT_ROW_KEYS,
    import_function_name,
    import_source_dll,
    open_individual_analysis_db,
)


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

_NESTED_JSON = [
    {
        "functions": [
            {
                "address": "0x1803B8000",
                "function_name": "FltCloseCommunicationPort",
                "function_signature_extended": "void (__stdcall *FltCloseCommunicationPort)()",
                "is_delay_loaded": False,
                "mangled_name": "FltCloseCommunicationPort",
                "ordinal": 0,
                "raw_name": "FltCloseCommunicationPort",
                "raw_name_mangled": "FltCloseCommunicationPort",
            }
        ],
        "is_api_set": True,
        "module_name": "FLTMGR.dll",
        "raw_module_name": "FLTMGR",
        "resolved_module": "FLTMGR.dll",
    },
    {
        "functions": [
            {
                "address": "0x1803B8100",
                "function_name": "SysAllocString",
                "function_signature_extended": "BSTR SysAllocString()",
                "is_delay_loaded": True,
                "mangled_name": "SysAllocString",
                "ordinal": 2,
                "raw_name": "SysAllocString",
                "raw_name_mangled": "SysAllocString",
            }
        ],
        "is_api_set": True,
        "module_name": "OLEAUT32.dll",
        "raw_module_name": "OLEAUT32",
        "resolved_module": "OLEAUT32.dll",
    },
]


def _seed(conn, version: int, imports_json=None):
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (?)", (version,))
    conn.execute(f"CREATE TABLE file_info ({_FILE_INFO})")
    conn.execute(
        "INSERT INTO file_info (file_path, file_name, imports) VALUES (?,?,?)",
        ("x", "x.sys", json.dumps(imports_json) if imports_json is not None else None),
    )
    conn.execute(f"CREATE TABLE functions ({_V1_FUNCS})")


def test_table_path_full_keys(tmp_path: Path):
    path = tmp_path / "v3.db"
    conn = sqlite3.connect(str(path))
    _seed(conn, 3, [])
    conn.execute(
        "CREATE TABLE imports ("
        "id INTEGER, module_name TEXT, raw_module_name TEXT, is_api_set BOOLEAN, "
        "is_delay_loaded BOOLEAN, function_name TEXT, mangled_name TEXT, "
        "ordinal INTEGER, iat_ea INTEGER, function_signature_extended TEXT)"
    )
    conn.execute(
        "INSERT INTO imports VALUES (1, 'FLTMGR.dll', 'FLTMGR', 1, 0, "
        "'FltCloseCommunicationPort', 'FltCloseCommunicationPort', 0, "
        "6446350336, 'void (__stdcall *FltCloseCommunicationPort)()')"
    )
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        rows = db.get_imports()
    assert len(rows) == 1
    assert set(rows[0]) == IMPORT_ROW_KEYS
    row = rows[0]
    assert row["name"] == "FltCloseCommunicationPort"
    assert row["source_dll"] == "FLTMGR.dll"
    assert row["function_name"] == "FltCloseCommunicationPort"
    assert row["module_name"] == "FLTMGR.dll"
    assert row["raw_module_name"] == "FLTMGR"
    assert row["is_api_set"] is True
    assert row["is_delay_loaded"] is False
    assert row["ordinal"] == 0
    assert row["iat_ea"] == 6446350336
    assert row["mangled_name"] == "FltCloseCommunicationPort"
    assert row["function_signature_extended"].startswith("void")
    assert row["raw_name"] == "FltCloseCommunicationPort"
    assert row["raw_name_mangled"] == "FltCloseCommunicationPort"


def test_json_fallback_same_keys_and_module_is_api_set(tmp_path: Path):
    path = tmp_path / "v1.db"
    conn = sqlite3.connect(str(path))
    _seed(conn, 1, _NESTED_JSON)
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        rows = db.get_imports()
    assert {frozenset(r) for r in rows} == {IMPORT_ROW_KEYS}
    assert len(rows) == 2
    first = rows[0]
    assert first["function_name"] == "FltCloseCommunicationPort"
    assert first["iat_ea"] == 0x1803B8000
    assert first["is_api_set"] is True
    assert first["ordinal"] == 0
    delay = rows[1]
    assert delay["is_delay_loaded"] is True
    assert delay["ordinal"] == 2
    assert delay["module_name"] == "OLEAUT32.dll"


def test_table_and_json_key_sets_match(tmp_path: Path):
    table_db = tmp_path / "table.db"
    json_db = tmp_path / "json.db"

    conn = sqlite3.connect(str(table_db))
    _seed(conn, 3, [])
    conn.execute(
        "CREATE TABLE imports ("
        "module_name TEXT, raw_module_name TEXT, is_api_set BOOLEAN, "
        "is_delay_loaded BOOLEAN, function_name TEXT, mangled_name TEXT, "
        "ordinal INTEGER, iat_ea INTEGER, function_signature_extended TEXT)"
    )
    conn.execute(
        "INSERT INTO imports VALUES ('FLTMGR.dll', 'FLTMGR', 1, 0, "
        "'FltCloseCommunicationPort', 'FltCloseCommunicationPort', 0, "
        "6446350336, 'void (__stdcall *FltCloseCommunicationPort)()')"
    )
    conn.commit()
    conn.close()

    conn = sqlite3.connect(str(json_db))
    _seed(conn, 1, _NESTED_JSON[:1])
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(table_db)) as db:
        table_keys = frozenset(db.get_imports()[0])
    with open_individual_analysis_db(str(json_db)) as db:
        json_keys = frozenset(db.get_imports()[0])
    assert table_keys == json_keys == IMPORT_ROW_KEYS


def test_empty_imports_table_falls_back_to_json(tmp_path: Path):
    path = tmp_path / "migrated.db"
    conn = sqlite3.connect(str(path))
    _seed(conn, 3, _NESTED_JSON)
    conn.execute(
        "CREATE TABLE imports (function_name TEXT, module_name TEXT)"
    )
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        rows = db.get_imports()
    assert len(rows) == 2
    assert rows[0]["function_name"] == "FltCloseCommunicationPort"


def test_missing_imports_column_returns_empty(tmp_path: Path):
    path = tmp_path / "nodef.db"
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (1)")
    conn.execute("CREATE TABLE file_info (file_path TEXT, file_name TEXT)")
    conn.execute("INSERT INTO file_info VALUES ('x', 'x.dll')")
    conn.execute(f"CREATE TABLE functions ({_V1_FUNCS})")
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        assert db.get_imports() == []


def test_malformed_json_returns_empty(tmp_path: Path):
    path = tmp_path / "bad.db"
    conn = sqlite3.connect(str(path))
    _seed(conn, 1, None)
    conn.execute("UPDATE file_info SET imports = '{not-json'")
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        assert db.get_imports() == []


def test_ordinal_zero_preserved(tmp_path: Path):
    path = tmp_path / "ord.db"
    conn = sqlite3.connect(str(path))
    _seed(conn, 3, [])
    conn.execute(
        "CREATE TABLE imports (function_name TEXT, module_name TEXT, ordinal INTEGER)"
    )
    conn.execute(
        "INSERT INTO imports VALUES ('NtClose', 'ntoskrnl.dll', 0)"
    )
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        row = db.get_imports()[0]
    assert row["ordinal"] == 0
    assert row["ordinal"] is not None


def test_v2_without_imports_table_uses_json(tmp_path: Path):
    path = tmp_path / "v2.db"
    conn = sqlite3.connect(str(path))
    _seed(conn, 2, _NESTED_JSON)
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        rows = db.get_imports()
    assert len(rows) == 2
    assert set(rows[0]) == IMPORT_ROW_KEYS


def test_ordinal_only_empty_function_name(tmp_path: Path):
    path = tmp_path / "ord_only.db"
    conn = sqlite3.connect(str(path))
    _seed(conn, 3, [])
    conn.execute(
        "CREATE TABLE imports (function_name TEXT, module_name TEXT, ordinal INTEGER)"
    )
    conn.execute("INSERT INTO imports VALUES ('', 'OLEAUT32.dll', 7)")
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        row = db.get_imports()[0]
    assert row["function_name"] == "ord_7"
    assert row["ordinal"] == 7


def test_name_helpers():
    row = {
        "function_name": "CreateFileW",
        "raw_name": "CreateFileW",
        "name": None,
        "module_name": "KERNEL32.dll",
        "source_dll": "KERNEL32.dll",
        "raw_module_name": "KERNEL32",
    }
    assert import_function_name(row) == "CreateFileW"
    assert import_source_dll(row) == "KERNEL32.dll"
    assert import_function_name({"name": "OnlyName"}) == "OnlyName"
    assert import_function_name({"function_name": ""}) == ""
    assert import_function_name({
        "function_name": "Preferred",
        "raw_name": "OtherRaw",
        "name": "OtherName",
    }) == "Preferred"


def test_json_is_api_set_false_copied_not_inferred(tmp_path: Path):
    payload = [{
        "functions": [{
            "address": "0x180001000",
            "function_name": "NtClose",
            "is_delay_loaded": False,
            "ordinal": 0,
            "raw_name": "NtClose",
        }],
        "is_api_set": False,
        "module_name": "ntdll.dll",
        "raw_module_name": "ntdll.dll",
        "resolved_module": None,
    }]
    path = tmp_path / "api_false.db"
    conn = sqlite3.connect(str(path))
    _seed(conn, 1, payload)
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        row = db.get_imports()[0]
    assert row["is_api_set"] is False
    assert row["raw_module_name"] == "ntdll.dll"
