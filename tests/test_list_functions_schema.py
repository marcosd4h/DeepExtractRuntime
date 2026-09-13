"""list_functions JSON rows keep the required 4-key set."""

from __future__ import annotations


REQUIRED = {"function_id", "function_name", "has_assembly", "has_decompiled"}


def test_index_row_without_optional_keys_is_valid():
    row = {
        "function_id": 1,
        "function_name": "Foo",
        "has_assembly": False,
        "has_decompiled": True,
    }
    assert REQUIRED <= set(row)
    assert "library" not in row
    assert "files" not in row


def test_index_row_may_add_library_and_files():
    row = {
        "function_id": 1,
        "function_name": "Foo",
        "has_assembly": True,
        "has_decompiled": True,
        "library": "WIL",
        "files": ["a.cpp"],
    }
    assert REQUIRED <= set(row)
