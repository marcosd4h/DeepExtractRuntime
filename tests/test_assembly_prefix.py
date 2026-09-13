"""P1: EA-prefix assembly normalizer."""

import importlib.util
import sys
from pathlib import Path

from helpers.assembly_prefix import (
    has_ea_prefix,
    strip_ea_prefix,
    strip_ea_prefix_multiline,
)
from helpers.struct_scanner import scan_assembly_struct_accesses


def _load_validate_layout():
    path = (
        Path(__file__).resolve().parents[1]
        / "agents"
        / "type-reconstructor"
        / "scripts"
        / "validate_layout.py"
    )
    scripts = str(path.parent)
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    spec = importlib.util.spec_from_file_location("validate_layout_under_test", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStripEaPrefix:
    def test_strips_v3_line(self):
        assert strip_ea_prefix("0x180001000  push    rsi") == "push    rsi"

    def test_uppercase_hex_prefix(self):
        assert strip_ea_prefix("0X140001000  test    rdx, rdx") == "test    rdx, rdx"

    def test_v1_raw_unchanged(self):
        line = "mov dword ptr [rcx+8h], eax"
        assert strip_ea_prefix(line) == line

    def test_empty_and_comment(self):
        assert strip_ea_prefix("") == ""
        assert strip_ea_prefix("; comment") == "; comment"

    def test_bare_hex_without_whitespace_unchanged(self):
        assert strip_ea_prefix("0x180001000") == "0x180001000"

    def test_has_ea_prefix(self):
        assert has_ea_prefix("0x180001000  ret")
        assert not has_ea_prefix("ret")


class TestStripEaPrefixMultiline:
    def test_strips_every_line(self):
        raw = "0x180001000  push    rsi\n0x180001001  push    rdi\nret"
        assert strip_ea_prefix_multiline(raw) == "push    rsi\npush    rdi\nret"

    def test_v1_block_unchanged(self):
        raw = "push rsi\npush rdi"
        assert strip_ea_prefix_multiline(raw) == raw


class TestStructScannerPrefixParity:
    def test_prefixed_and_raw_yield_same_accesses(self):
        raw = "mov dword ptr [rcx+8h], eax"
        prefixed = "0x180001010  mov dword ptr [rcx+8h], eax"
        assert scan_assembly_struct_accesses(raw) == scan_assembly_struct_accesses(
            prefixed
        )


class TestValidateLayoutPrefixParity:
    def test_prefixed_and_raw_yield_same_accesses(self):
        mod = _load_validate_layout()
        raw = "mov dword ptr [rcx+8h], eax"
        prefixed = "0x180001010  mov dword ptr [rcx+8h], eax"
        assert mod._scan_asm_for_accesses(raw) == mod._scan_asm_for_accesses(prefixed)
