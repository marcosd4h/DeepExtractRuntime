"""P3: FunctionRecord v3 identity and start_address."""

import json
import sqlite3
from pathlib import Path

from helpers.individual_analysis_db import open_individual_analysis_db
from helpers.individual_analysis_db.records import FunctionRecord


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


def _base_kwargs(**overrides):
    data = dict(
        function_id=1,
        function_signature=None,
        function_signature_extended=None,
        mangled_name=None,
        function_name="DriverEntry",
        assembly_code=None,
        decompiled_code=None,
        inbound_xrefs=None,
        outbound_xrefs=None,
        simple_inbound_xrefs=None,
        simple_outbound_xrefs=None,
        vtable_contexts=None,
        global_var_accesses=None,
        dangerous_api_calls=None,
        string_literals=None,
        stack_frame=None,
        loop_analysis=None,
        analysis_errors=None,
        created_at=None,
    )
    data.update(overrides)
    return data


def test_to_identity_dict_omits_code_bodies():
    rec = FunctionRecord(**_base_kwargs(
        decompiled_code="void DriverEntry() {}",
        assembly_code="ret",
        function_address=0x140001000,
    ))
    identity = rec.to_identity_dict()
    assert identity["function_id"] == 1
    assert identity["function_name"] == "DriverEntry"
    assert identity["function_address"] == 0x140001000
    assert "decompiled_code" not in identity
    assert "assembly_code" not in identity
    json.dumps(identity)


def test_existing_constructor_without_v3_fields():
    rec = FunctionRecord(**_base_kwargs())
    assert rec.function_address is None
    assert rec.function_address_column_present is False
    assert rec.start_address == 1


def test_v1_start_address_is_function_id():
    rec = FunctionRecord(
        **_base_kwargs(function_id=0x180001000, function_address_column_present=False)
    )
    assert rec.start_address == 0x180001000


def test_v3_fresh_start_address_is_function_address():
    rec = FunctionRecord(
        **_base_kwargs(
            function_id=1,
            function_address=0x180001000,
            function_end_address=0x180001285,
            function_size=645,
            function_flags=21504,
            function_address_column_present=True,
        )
    )
    assert rec.start_address == 0x180001000
    assert rec.function_id != rec.start_address


def test_v3_migrated_null_address_is_not_function_id():
    rec = FunctionRecord(
        **_base_kwargs(
            function_id=1,
            function_address=None,
            function_address_column_present=True,
        )
    )
    assert rec.start_address is None


def _seed_file_info(conn):
    conn.execute(f"CREATE TABLE file_info ({_FILE_INFO})")
    conn.execute(
        "INSERT INTO file_info (file_path, file_name) VALUES ('x', 'x.sys')"
    )


def test_row_to_function_v1_db(tmp_path: Path):
    path = tmp_path / "v1.db"
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (1)")
    _seed_file_info(conn)
    conn.execute(f"CREATE TABLE functions ({_V1_FUNCS})")
    conn.execute(
        "INSERT INTO functions (function_id, function_name, function_signature, "
        "mangled_name) VALUES (6442455040, 'DriverEntry', 'NTSTATUS DriverEntry()', "
        "'DriverEntry')"
    )
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        rec = db.get_function_by_id(6442455040)
        assert rec is not None
        assert rec.function_address_column_present is False
        assert rec.function_address is None
        assert rec.start_address == 6442455040


def test_row_to_function_v3_fresh_db(tmp_path: Path):
    path = tmp_path / "v3.db"
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (3)")
    _seed_file_info(conn)
    conn.execute(
        f"CREATE TABLE functions ({_V1_FUNCS}, function_address INTEGER, "
        "function_end_address INTEGER, function_size INTEGER, function_flags INTEGER)"
    )
    conn.execute(
        "INSERT INTO functions (function_id, function_name, function_signature, "
        "mangled_name, function_address, function_end_address, function_size, "
        "function_flags) VALUES (1, 'DriverEntry', 'NTSTATUS DriverEntry()', "
        "'DriverEntry', 6442455040, 6442455685, 645, 21504)"
    )
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        rec = db.get_function_by_id(1)
        assert rec is not None
        assert rec.function_address_column_present is True
        assert rec.function_address == 6442455040
        assert rec.function_end_address == 6442455685
        assert rec.function_size == 645
        assert rec.function_flags == 21504
        assert rec.start_address == 6442455040
        assert rec.function_id != rec.start_address


def test_row_to_function_v2_has_address_column(tmp_path: Path):
    """v2 is the intermediate migration: address column present, no v3 extras required."""
    path = tmp_path / "v2.db"
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (2)")
    _seed_file_info(conn)
    conn.execute(
        f"CREATE TABLE functions ({_V1_FUNCS}, function_address INTEGER)"
    )
    conn.execute(
        "INSERT INTO functions (function_id, function_name, function_signature, "
        "mangled_name, function_address) VALUES (1, 'Foo', 'void Foo()', 'Foo', "
        "6442455040)"
    )
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        rec = db.get_function_by_id(1)
        assert rec is not None
        assert rec.function_address_column_present is True
        assert rec.start_address == 6442455040
        assert rec.function_end_address is None
        assert rec.function_flags is None


def test_row_to_function_v3_migrated_null_address(tmp_path: Path):
    path = tmp_path / "v3m.db"
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (3)")
    _seed_file_info(conn)
    conn.execute(
        f"CREATE TABLE functions ({_V1_FUNCS}, function_address INTEGER, "
        "function_end_address INTEGER, function_size INTEGER, function_flags INTEGER)"
    )
    conn.execute(
        "INSERT INTO functions (function_id, function_name, function_signature, "
        "mangled_name, function_address) VALUES (1, 'Foo', 'void Foo()', 'Foo', NULL)"
    )
    conn.commit()
    conn.close()

    with open_individual_analysis_db(str(path)) as db:
        rec = db.get_function_by_id(1)
        assert rec is not None
        assert rec.function_address_column_present is True
        assert rec.function_address is None
        assert rec.start_address is None
