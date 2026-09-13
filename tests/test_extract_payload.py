"""Tests for helpers.extract_payload and extract CLI schema."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from helpers.errors import ErrorCode, ScriptError
from helpers.extract_payload import (
    EXTRACT_ROW_KEYS,
    function_record_to_extract_dict,
    parse_slice_spec,
)
from helpers.individual_analysis_db.records import FunctionRecord

REPO = Path(__file__).resolve().parents[1]
EXTRACT_CLI = REPO / "skills" / "decompiled-code-extractor" / "scripts" / "extract_function_data.py"


def _record(**overrides) -> FunctionRecord:
    defaults = dict(
        function_id=42,
        function_signature="void Foo(void)",
        function_signature_extended="void Foo(void)",
        mangled_name="?Foo@@YAXXZ",
        function_name="Foo",
        assembly_code="1: xor eax, eax\n2: ret",
        decompiled_code="void Foo(void)\n{\n  return;\n}",
        inbound_xrefs=None,
        outbound_xrefs=None,
        simple_inbound_xrefs="[]",
        simple_outbound_xrefs="[]",
        vtable_contexts="[]",
        global_var_accesses="[]",
        dangerous_api_calls="[]",
        string_literals="[]",
        stack_frame='{"args": [], "has_canary": true}',
        loop_analysis="{}",
        analysis_errors=None,
        created_at=None,
    )
    defaults.update(overrides)
    return FunctionRecord(**defaults)


def test_extract_keys_match_tuple():
    row = function_record_to_extract_dict(_record(function_address=0x140001000))
    assert tuple(k for k in row if k != "slice_applied") == EXTRACT_ROW_KEYS


def test_v1_addresses_are_none():
    row = function_record_to_extract_dict(
        _record(function_address_column_present=False)
    )
    assert row["function_address"] is None
    assert row["function_end_address"] is None
    assert row["function_size"] is None
    assert row["function_flags"] is None
    assert row["function_id"] == 42


def test_v3_fresh_addresses_are_ints():
    row = function_record_to_extract_dict(
        _record(
            function_address=0x140001000,
            function_end_address=0x140001040,
            function_size=0x40,
            function_flags=0,
            function_address_column_present=True,
        )
    )
    assert row["function_address"] == 0x140001000
    assert row["function_end_address"] == 0x140001040
    assert row["function_size"] == 0x40
    assert row["function_flags"] == 0
    assert row["function_address"] != row["function_id"]


def test_v3_migrated_null_address_is_none_not_function_id():
    row = function_record_to_extract_dict(
        _record(function_address=None, function_address_column_present=True)
    )
    assert row["function_address"] is None
    assert row["function_address"] != row["function_id"]


def test_strip_has_canary_default():
    row = function_record_to_extract_dict(_record())
    assert "has_canary" not in (row["stack_frame"] or {})


def test_keep_has_canary():
    row = function_record_to_extract_dict(_record(), strip_has_canary=False)
    assert row["stack_frame"]["has_canary"] is True


def test_parse_slice_spec_ok():
    assert parse_slice_spec("1:3") == (1, 3)
    assert parse_slice_spec("2:2") == (2, 2)


def test_parse_slice_start_lt_1():
    with pytest.raises(ScriptError) as exc:
        parse_slice_spec("0:2")
    assert exc.value.code == ErrorCode.INVALID_ARGS.value


def test_parse_slice_start_gt_end():
    with pytest.raises(ScriptError):
        parse_slice_spec("4:2")


def test_parse_slice_missing_colon():
    with pytest.raises(ScriptError):
        parse_slice_spec("12")


def test_slice_start_eq_end_one_line():
    row = function_record_to_extract_dict(_record(), slice_range=(1, 1))
    assert row["decompiled_code"] == "void Foo(void)"
    assert row["slice_applied"] == {
        "start": 1,
        "end": 1,
        "total_dec_lines": 4,
        "total_asm_lines": 2,
    }


def test_slice_end_past_last_keeps_requested_end():
    row = function_record_to_extract_dict(_record(), slice_range=(1, 99))
    assert row["slice_applied"]["end"] == 99
    assert "return;" in row["decompiled_code"]


def test_slice_empty_assembly():
    row = function_record_to_extract_dict(
        _record(assembly_code=""),
        slice_range=(1, 2),
    )
    assert row["assembly_code"] == ""
    assert row["slice_applied"]["total_asm_lines"] == 1


def test_func_to_lift_record_keeps_extras():
    import importlib.util

    common_path = REPO / "agents" / "code-lifter" / "scripts" / "_common.py"
    spec = importlib.util.spec_from_file_location("code_lifter_common", common_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    func_to_lift_record = mod.func_to_lift_record

    rec = _record(
        function_address=0x140001000,
        function_address_column_present=True,
        mangled_name="??0Foo@@QEAA@XZ",
    )
    row = func_to_lift_record(rec, module_name="mod.dll")
    assert row["role"] is not None
    assert row["has_decompiled"] is True
    assert row["module_name"] == "mod.dll"
    assert row["dangerous_api_calls"] == []
    assert row["stack_frame"]["has_canary"] is True
    assert row["function_address"] == 0x140001000
    for key in EXTRACT_ROW_KEYS:
        assert key in row


def test_prepare_batch_lift_rows_keep_v3_and_canary():
    src = (
        REPO / "skills" / "batch-lift" / "scripts" / "prepare_batch_lift.py"
    ).read_text(encoding="utf-8")
    assert "function_record_to_extract_dict(func, strip_has_canary=False)" in src
    assert 'row["module_name"] = module_name' in src

    rec = _record(
        function_address=0x140001000,
        function_end_address=0x140001040,
        function_size=0x40,
        function_flags=0,
        function_address_column_present=True,
    )
    row = function_record_to_extract_dict(rec, strip_has_canary=False)
    row["module_name"] = "mod.dll"
    assert row["function_address"] == 0x140001000
    assert row["function_end_address"] == 0x140001040
    assert row["function_size"] == 0x40
    assert row["function_flags"] == 0
    assert row["module_name"] == "mod.dll"
    assert row["stack_frame"]["has_canary"] is True
    for key in EXTRACT_ROW_KEYS:
        assert key in row


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(EXTRACT_CLI), *args],
        capture_output=True,
        text=True,
        cwd=str(REPO),
    )


@pytest.mark.skipif(
    not Path(r"C:/tools/extractions/wesp_insider/extracted_dbs/wesp_sys_0d25567514.db").is_file(),
    reason="detached WESP extraction not present",
)
def test_extract_cli_live_wesp_json_keys():
    db = r"C:/tools/extractions/wesp_insider/extracted_dbs/wesp_sys_0d25567514.db"
    proc = _cli(db, "--function", "DriverEntry", "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    for key in EXTRACT_ROW_KEYS:
        assert key in data
    assert data["status"] == "ok"
    assert "db_path" in data
    assert "slice_applied" not in data
    assert data["function_address"] != data["function_id"]
    first_asm = (data.get("assembly_code") or "").splitlines()[0]
    from helpers.assembly_prefix import has_ea_prefix
    assert has_ea_prefix(first_asm)


@pytest.mark.skipif(
    not Path(r"C:/tools/extractions/wesp_insider/extracted_dbs/wesp_sys_0d25567514.db").is_file(),
    reason="detached WESP extraction not present",
)
def test_extract_cli_human_slice_and_header():
    db = r"C:/tools/extractions/wesp_insider/extracted_dbs/wesp_sys_0d25567514.db"
    proc = _cli(db, "--function", "DriverEntry", "--slice", "1:2")
    assert proc.returncode == 0, proc.stderr
    assert "Address: 0x" in proc.stdout
    assert "DECOMPILED C++ CODE" in proc.stdout
    json_proc = _cli(db, "--function", "DriverEntry", "--json")
    full = json.loads(json_proc.stdout)
    dec_lines = (full.get("decompiled_code") or "").splitlines()
    if len(dec_lines) > 2:
        assert dec_lines[2] not in proc.stdout.split("ASSEMBLY CODE")[0]
