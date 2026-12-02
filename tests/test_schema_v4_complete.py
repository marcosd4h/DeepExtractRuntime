"""Comprehensive unit tests for Schema v4 database layer, unsigned 64-bit EAs,
bounded segment decompression, decompilation sentinels, ISO C++ / MSVC ABI
vtable parsing, diagnostics partitioning, AnalyzedFilesDB, and ImportExportIndex.
"""

from __future__ import annotations

import json
import sqlite3
import tracemalloc
import zlib
from pathlib import Path
from typing import Any

import pytest

import helpers.cache as cache_mod
from helpers.analyzed_files_db import AnalyzedFileRecord, open_analyzed_files_db
from helpers.import_export_index import (
    ImportEntry,
    ImportExportIndex,
    _parse_exports_list,
    _parse_imports_list,
)
from helpers.individual_analysis_db import (
    DECOMPILATION_FAILURE_EXACT,
    DECOMPILATION_FAILURE_PREFIX,
    DECOMPILATION_FAILURE_SQL_FILTER,
    DECOMPILATION_FAILURE_SQL_MATCH,
    FunctionRecord,
    IDA_FUNC_LIB,
    IDA_FUNC_THUNK,
    IMPORT_ROW_KEYS,
    INT64_SIGN_BIT,
    MAX_SEGMENT_DECOMPRESS_BYTES,
    UINT64_MASK,
    UINT64_MOD,
    has_real_decompiled,
    is_analysis_warning,
    is_decompilation_failure,
    is_json_sentinel_dict,
    is_vtable_slot_function,
    open_individual_analysis_db,
    parse_vtable_context_classes,
    partition_analysis_diagnostics,
    to_sqlite_int64,
    to_unsigned_ea,
)
from helpers.individual_analysis_db.db import _decompress_segment_blob


# ---------------------------------------------------------------------------
# Schema DDL helpers
# ---------------------------------------------------------------------------

_FILE_INFO_V1_DDL = """
CREATE TABLE file_info (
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
)
"""

_FILE_INFO_V4_DDL = """
CREATE TABLE file_info (
    file_path TEXT, base_dir TEXT, file_name TEXT, file_extension TEXT,
    file_size_bytes INTEGER, md5_hash TEXT, sha256_hash TEXT, imports TEXT,
    exports TEXT, entry_point TEXT, file_version TEXT, product_version TEXT,
    company_name TEXT, file_description TEXT, internal_name TEXT,
    original_filename TEXT, legal_copyright TEXT, product_name TEXT,
    time_date_stamp_str TEXT, file_modified_date_str TEXT, sections TEXT,
    pdb_path TEXT, rich_header TEXT, tls_callbacks TEXT, is_net_assembly BOOLEAN,
    clr_metadata TEXT, idb_cache_path TEXT, dll_characteristics TEXT,
    security_features TEXT, exception_info TEXT, load_config TEXT,
    analysis_timestamp TEXT,
    pe_image_base INTEGER, ida_image_base INTEGER, pe_header_blob BLOB,
    data_directories TEXT, tls_directory TEXT
)
"""

_FUNCTIONS_V1_DDL = """
CREATE TABLE functions (
    function_id INTEGER PRIMARY KEY, function_signature TEXT,
    function_signature_extended TEXT, mangled_name TEXT, function_name TEXT,
    assembly_code TEXT, decompiled_code TEXT, inbound_xrefs TEXT,
    outbound_xrefs TEXT, simple_inbound_xrefs TEXT, simple_outbound_xrefs TEXT,
    vtable_contexts TEXT, global_var_accesses TEXT, dangerous_api_calls TEXT,
    string_literals TEXT, stack_frame TEXT, loop_analysis TEXT,
    analysis_errors TEXT, created_at TEXT
)
"""

_FUNCTIONS_V4_DDL = """
CREATE TABLE functions (
    function_id INTEGER PRIMARY KEY, function_signature TEXT,
    function_signature_extended TEXT, mangled_name TEXT, function_name TEXT,
    assembly_code TEXT, decompiled_code TEXT, inbound_xrefs TEXT,
    outbound_xrefs TEXT, simple_inbound_xrefs TEXT, simple_outbound_xrefs TEXT,
    vtable_contexts TEXT, global_var_accesses TEXT, dangerous_api_calls TEXT,
    string_literals TEXT, stack_frame TEXT, loop_analysis TEXT,
    analysis_errors TEXT, created_at TEXT,
    function_address INTEGER, function_end_address INTEGER,
    function_size INTEGER, function_flags INTEGER
)
"""

_SEGMENTS_V4_DDL = """
CREATE TABLE segments (
    seg_index INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    start_ea INTEGER NOT NULL,
    end_ea INTEGER NOT NULL,
    virtual_size INTEGER NOT NULL,
    perm INTEGER NOT NULL,
    seg_type INTEGER NOT NULL,
    compression TEXT NOT NULL DEFAULT 'zlib',
    data_blob BLOB NOT NULL
)
"""

_IMPORTS_V4_DDL = """
CREATE TABLE imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module_name TEXT,
    raw_module_name TEXT,
    function_name TEXT,
    mangled_name TEXT,
    ordinal INTEGER,
    iat_ea INTEGER,
    is_api_set INTEGER,
    is_delay_loaded INTEGER,
    function_signature_extended TEXT,
    UNIQUE(module_name, mangled_name, iat_ea)
)
"""

_GLOBALS_V4_DDL = """
CREATE TABLE globals (
    ea INTEGER PRIMARY KEY,
    name TEXT,
    size INTEGER,
    section TEXT,
    writable INTEGER,
    access_types TEXT
)
"""

_FUNCTION_XREFS_V4_DDL = """
CREATE TABLE function_xrefs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER,
    target_id INTEGER,
    target_name TEXT,
    target_module TEXT,
    function_type INTEGER,
    xref_type TEXT,
    direction TEXT
)
"""


def _create_v4_db(
    db_path: Path,
    *,
    with_segments: bool = True,
    with_imports: bool = True,
    with_globals: bool = True,
    with_xrefs: bool = True,
) -> Path:
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (4)")
    conn.execute(_FILE_INFO_V4_DDL)
    conn.execute(_FUNCTIONS_V4_DDL)
    if with_segments:
        conn.execute(_SEGMENTS_V4_DDL)
    if with_imports:
        conn.execute(_IMPORTS_V4_DDL)
    if with_globals:
        conn.execute(_GLOBALS_V4_DDL)
    if with_xrefs:
        conn.execute(_FUNCTION_XREFS_V4_DDL)
    conn.commit()
    conn.close()
    return db_path


def _make_50kib_zip_bomb() -> bytes:
    """Build a deterministic >= 50 KiB zlib stream that inflates to > 50 MiB of zeros."""
    comp = zlib.compressobj(level=1)
    chunk = b"\x00" * (64 * 1024)
    parts: list[bytes] = []
    compressed_len = 0
    while compressed_len < 50 * 1024:
        piece = comp.compress(chunk)
        if piece:
            parts.append(piece)
            compressed_len += len(piece)
    parts.append(comp.flush())
    blob = b"".join(parts)
    assert len(blob) >= 50 * 1024
    return blob


# ===========================================================================
# 1. Unsigned 64-bit Kernel VAs & Signed SQLite INT64 Conversion
# ===========================================================================


class TestUnsigned64BitKernelVAs:
    def test_to_unsigned_ea_and_to_sqlite_int64_primitives(self):
        kernel_va = 0xFFFFF80000001000
        signed_va = to_sqlite_int64(kernel_va)
        assert signed_va < 0
        assert signed_va == kernel_va - UINT64_MOD
        assert to_unsigned_ea(signed_va) == kernel_va
        assert to_unsigned_ea(kernel_va) == kernel_va
        assert to_unsigned_ea("0xFFFFF80000001000") == kernel_va
        assert to_unsigned_ea(str(signed_va)) == kernel_va
        assert to_unsigned_ea("-0x1") == UINT64_MASK
        assert to_unsigned_ea(0) == 0
        assert to_unsigned_ea(INT64_SIGN_BIT) == INT64_SIGN_BIT
        assert to_sqlite_int64(INT64_SIGN_BIT) == -INT64_SIGN_BIT
        assert to_sqlite_int64(UINT64_MOD) == 0

        # Invalid / rejected inputs
        assert to_unsigned_ea(None) is None
        assert to_unsigned_ea(True) is None
        assert to_unsigned_ea(False) is None
        assert to_unsigned_ea("") is None
        assert to_unsigned_ea("   ") is None
        assert to_unsigned_ea("not_an_addr") is None
        assert to_unsigned_ea([123]) is None
        with pytest.raises(TypeError):
            to_sqlite_int64(True)

    def test_kernel_va_round_trip_across_all_v4_tables(self, tmp_path: Path):
        db_path = _create_v4_db(tmp_path / "ntoskrnl_exe_1122334455667788.db")
        pe_base = 0xFFFFF80000000000
        ida_base = 0xFFFFF80000000000
        fn_start = 0xFFFFF80000001000
        fn_end = 0xFFFFF80000001180
        imp_iat = 0xFFFFF80000050008
        glob_ea = 0xFFFFF80000060000
        seg_start = 0xFFFFF80000001000
        seg_end = 0xFFFFF80000002000

        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO file_info (file_path, file_name, pe_image_base, ida_image_base, pe_header_blob) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                "C:\\Windows\\System32\\ntoskrnl.exe",
                "ntoskrnl.exe",
                to_sqlite_int64(pe_base),
                to_sqlite_int64(ida_base),
                b"MZ\x90\x00",
            ),
        )
        conn.execute(
            "INSERT INTO functions (function_id, function_name, function_address, "
            "function_end_address, function_size, function_flags) VALUES (?, ?, ?, ?, ?, ?)",
            (
                1,
                "NtQuerySystemInformation",
                to_sqlite_int64(fn_start),
                to_sqlite_int64(fn_end),
                0x180,
                0,
            ),
        )
        conn.execute(
            "INSERT INTO imports (module_name, raw_module_name, function_name, mangled_name, "
            "ordinal, iat_ea, is_api_set, is_delay_loaded) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("HAL.dll", "HAL.dll", "KeStallExecutionProcessor", "KeStallExecutionProcessor", 0, to_sqlite_int64(imp_iat), 0, 0),
        )
        conn.execute(
            "INSERT INTO globals (ea, name, size, section, writable, access_types) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (to_sqlite_int64(glob_ea), "PsInitialSystemProcess", 8, ".data", 1, "rw"),
        )
        conn.execute(
            "INSERT INTO segments VALUES (0, '.text', ?, ?, ?, 5, 2, 'zlib', ?)",
            (
                to_sqlite_int64(seg_start),
                to_sqlite_int64(seg_end),
                0x1000,
                zlib.compress(b"\xcc" * 16),
            ),
        )
        # Verify raw SQLite storage actually uses negative two's-complement integers
        raw_pe = conn.execute("SELECT pe_image_base FROM file_info").fetchone()[0]
        raw_fn = conn.execute("SELECT function_address FROM functions WHERE function_id=1").fetchone()[0]
        assert raw_pe < 0
        assert raw_fn < 0
        conn.commit()
        conn.close()

        with open_individual_analysis_db(db_path) as db:
            fi = db.get_file_info()
            assert fi is not None
            assert fi.pe_image_base == pe_base
            assert fi.ida_image_base == ida_base

            fn = db.get_function_by_id(1)
            assert fn is not None
            assert fn.function_address == fn_start
            assert fn.function_end_address == fn_end
            assert fn.start_address == fn_start

            imps = db.get_imports()
            assert len(imps) == 1
            assert set(imps[0].keys()) == IMPORT_ROW_KEYS
            assert imps[0]["iat_ea"] == imp_iat

            globs = db.get_globals()
            assert len(globs) == 1
            assert globs[0]["address"] == glob_ea

            segs = db.get_segments(decompress=True)
            assert len(segs) == 1
            assert segs[0]["start_ea"] == seg_start
            assert segs[0]["end_ea"] == seg_end
            assert segs[0]["data"] == b"\xcc" * 16

    def test_start_address_across_v1_v3_migrated_and_v4_fresh(self, tmp_path: Path):
        kernel_va = 0xFFFFF80000001000

        # 1. v1 DB: no function_address column -> function_id IS the EA (stored signed in SQLite)
        v1_path = tmp_path / "v1_kernel.db"
        conn = sqlite3.connect(str(v1_path))
        conn.execute("CREATE TABLE schema_version (version INTEGER)")
        conn.execute("INSERT INTO schema_version VALUES (1)")
        conn.execute(_FILE_INFO_V1_DDL)
        conn.execute("INSERT INTO file_info (file_path, file_name) VALUES ('k.sys', 'k.sys')")
        conn.execute(_FUNCTIONS_V1_DDL)
        conn.execute(
            "INSERT INTO functions (function_id, function_name) VALUES (?, ?)",
            (to_sqlite_int64(kernel_va), "DriverEntry"),
        )
        conn.commit()
        conn.close()

        with open_individual_analysis_db(v1_path) as db:
            rec_v1 = db.get_function_by_address(kernel_va)
            assert rec_v1 is not None
            assert rec_v1.function_address_column_present is False
            assert rec_v1.function_address is None
            assert rec_v1.start_address == kernel_va

        # 2. v3/v4 migrated DB: function_address column exists as NULL; sequential function_id != EA
        mig_path = _create_v4_db(tmp_path / "v4_migrated.db")
        conn = sqlite3.connect(str(mig_path))
        conn.execute("INSERT INTO file_info (file_path, file_name) VALUES ('m.dll', 'm.dll')")
        conn.execute(
            "INSERT INTO functions (function_id, function_name, function_address, function_end_address) "
            "VALUES (42, 'MigratedFunc', NULL, NULL)"
        )
        conn.commit()
        conn.close()

        with open_individual_analysis_db(mig_path) as db:
            rec_mig = db.get_function_by_id(42)
            assert rec_mig is not None
            assert rec_mig.function_address_column_present is True
            assert rec_mig.function_address is None
            assert rec_mig.start_address is None
            # Must NOT mistake sequential function_id 42 for an address
            assert db.get_function_by_address(42) is None
            assert db.get_function_containing_ea(42) is None


# ===========================================================================
# 2. Unsigned [0, 2^64] Range Queries (get_function_by_address / containing_ea)
# ===========================================================================


class TestFunctionAddressAndRangeQueries:
    def test_all_quadrants_overlapping_chunks_and_nulls(self, tmp_path: Path):
        db_path = _create_v4_db(tmp_path / "quadrants.db")
        conn = sqlite3.connect(str(db_path))
        conn.execute("INSERT INTO file_info (file_path, file_name) VALUES ('q.sys', 'q.sys')")

        rows = [
            # 1: User-mode [0x180001000, 0x180001100)
            (1, "UserFunc", to_sqlite_int64(0x180001000), to_sqlite_int64(0x180001100), 0x100),
            # 2: Kernel-mode [0xFFFFF80000001000, 0xFFFFF80000001200)
            (2, "KernelFunc", to_sqlite_int64(0xFFFFF80000001000), to_sqlite_int64(0xFFFFF80000001200), 0x200),
            # 3: 2^63-straddling [0x7FFFFFFFFFFFFF00, 0x8000000000000100)
            (3, "StraddleFunc", to_sqlite_int64(0x7FFFFFFFFFFFFF00), to_sqlite_int64(0x8000000000000100), 0x200),
            # 4: 2^64-ending [0xFFFFFFFFFFFFF000, 2^64) -> raw_end stored as 0, size=0x1000
            (4, "TopEndFunc", to_sqlite_int64(0xFFFFFFFFFFFFF000), 0, 0x1000),
            # 5 & 6: Overlapping outer [0x180002000, 0x180003000) and inner chunk [0x180002400, 0x180002500)
            (5, "OuterFunc", to_sqlite_int64(0x180002000), to_sqlite_int64(0x180003000), 0x1000),
            (6, "InnerChunk", to_sqlite_int64(0x180002400), to_sqlite_int64(0x180002500), 0x100),
            # 7: v3-migrated NULL addresses
            (7, "NullAddrFunc", None, None, None),
            # 8: Degenerate raw_end=0 with non-top size (must NOT wrap to 2^64)
            (8, "ZeroEndMalformed", to_sqlite_int64(0x180009000), 0, 0x20),
        ]
        for fid, name, start_s64, end_s64, fsize in rows:
            conn.execute(
                "INSERT INTO functions (function_id, function_name, function_address, "
                "function_end_address, function_size) VALUES (?, ?, ?, ?, ?)",
                (fid, name, start_s64, end_s64, fsize),
            )
        conn.commit()
        conn.close()

        with open_individual_analysis_db(db_path) as db:
            # User-mode
            assert db.get_function_by_address(0x180001000).function_name == "UserFunc"
            assert db.get_function_by_address("0x180001000").function_name == "UserFunc"
            assert db.get_function_containing_ea(0x180001000).function_name == "UserFunc"
            assert db.get_function_containing_ea(0x1800010FF).function_name == "UserFunc"
            assert db.get_function_containing_ea(0x180001100) is None
            assert db.get_function_containing_ea(0x180000FFF) is None

            # Kernel-mode
            assert db.get_function_by_address(0xFFFFF80000001000).function_name == "KernelFunc"
            assert db.get_function_containing_ea(0xFFFFF80000001080).function_name == "KernelFunc"
            assert db.get_function_containing_ea("0xFFFFF800000011FF").function_name == "KernelFunc"
            assert db.get_function_containing_ea(0xFFFFF80000001200) is None

            # 2^63-straddling
            assert db.get_function_containing_ea(0x7FFFFFFFFFFFFEFF) is None
            assert db.get_function_containing_ea(0x7FFFFFFFFFFFFF00).function_name == "StraddleFunc"
            assert db.get_function_containing_ea(0x7FFFFFFFFFFFFFFF).function_name == "StraddleFunc"
            assert db.get_function_containing_ea(0x8000000000000000).function_name == "StraddleFunc"
            assert db.get_function_containing_ea(0x80000000000000FF).function_name == "StraddleFunc"
            assert db.get_function_containing_ea(0x8000000000000100) is None

            # 2^64-ending
            assert db.get_function_containing_ea(0xFFFFFFFFFFFFEFFF) is None
            assert db.get_function_containing_ea(0xFFFFFFFFFFFFF000).function_name == "TopEndFunc"
            assert db.get_function_containing_ea(0xFFFFFFFFFFFFFFFF).function_name == "TopEndFunc"

            # Nested/overlapping chunks -> tightest span wins
            assert db.get_function_containing_ea(0x180002100).function_name == "OuterFunc"
            assert db.get_function_containing_ea(0x180002450).function_name == "InnerChunk"
            assert db.get_function_containing_ea(0x180002600).function_name == "OuterFunc"

            # Malformed raw_end=0 where start + size != 2^64 must NOT match high addresses
            assert db.get_function_containing_ea(0x180009010) is None

            # Invalid EA inputs
            assert db.get_function_by_address("invalid") is None
            assert db.get_function_containing_ea("invalid") is None


# ===========================================================================
# 3. Bounded Zlib Segment Decompression & Caching
# ===========================================================================


class TestSegmentsAndBoundedDecompression:
    def test_valid_segments_bss_padding_cross_segment_and_close_cache(self, tmp_path: Path):
        db_path = _create_v4_db(tmp_path / "segs.db")
        seg0_bytes = b"\x48\x89\x5c\x24\x08\xc3"
        seg1_bytes = b"\x11\x22\x33\x44"
        conn = sqlite3.connect(str(db_path))
        conn.execute("INSERT INTO file_info (file_path, file_name) VALUES ('s.dll', 's.dll')")
        # seg 0: [0x180001000, 0x180001008), virtual_size=8, raw=6 bytes (2 bytes zero-padded)
        conn.execute(
            "INSERT INTO segments VALUES (0, '.text', ?, ?, 8, 5, 2, 'zlib', ?)",
            (0x180001000, 0x180001008, zlib.compress(seg0_bytes)),
        )
        # seg 1: contiguous [0x180001008, 0x18000100C), compression='none'
        conn.execute(
            "INSERT INTO segments VALUES (1, '.rdata', ?, ?, 4, 4, 2, 'none', ?)",
            (0x180001008, 0x18000100C, seg1_bytes),
        )
        # seg 2: mapped empty-blob BSS segment [0x180002000, 0x180002100) with empty blob
        conn.execute(
            "INSERT INTO segments VALUES (2, '.bss', ?, ?, 256, 6, 3, 'zlib', ?)",
            (0x180002000, 0x180002100, b""),
        )
        # seg 3: 2^64-ending kernel segment [0xFFFFFFFFFFFFF000, 2^64)
        conn.execute(
            "INSERT INTO segments VALUES (3, '.top', ?, 0, 4096, 4, 2, 'zlib', ?)",
            (to_sqlite_int64(0xFFFFFFFFFFFFF000), zlib.compress(b"\xaa" * 16)),
        )
        conn.commit()
        conn.close()

        db = open_individual_analysis_db(db_path)
        try:
            segs_meta = db.get_segments(decompress=False)
            assert [s["name"] for s in segs_meta] == [".text", ".rdata", ".bss", ".top"]
            assert "data" not in segs_meta[0]
            assert segs_meta[3]["start_ea"] == 0xFFFFFFFFFFFFF000
            assert segs_meta[3]["end_ea"] == UINT64_MOD

            # size == 0 on mapped EA returns b"" WITHOUT attempting to decompress empty .bss blob
            assert db.read_segment_bytes(0x180002000, 0) == b""
            assert db.read_segment_bytes(0x180001000, 0) == b""
            # size == 0 on unmapped EA returns None
            assert db.read_segment_bytes(0x180005000, 0) is None

            # size < 0 or bool raises ValueError
            with pytest.raises(ValueError):
                db.read_segment_bytes(0x180001000, -1)
            with pytest.raises(ValueError):
                db.read_segment_bytes(0x180001000, True)

            # Cross-segment read spanning .text (with 2-byte zero pad) into contiguous .rdata
            spanned = db.read_segment_bytes(0x180001004, 8)
            assert spanned == b"\x08\xc3\x00\x00\x11\x22\x33\x44"

            # Read at 2^64-ending segment
            assert db.get_segment_at_ea(0xFFFFFFFFFFFFFFFF, decompress=True)["data"] == b"\xaa" * 16
            assert db.read_segment_bytes(0xFFFFFFFFFFFFF000, 4) == b"\xaa" * 4

            # Verify segment caches are populated before close()
            assert db._segments_meta_cache is not None
            assert len(db._segment_data_cache) >= 2
        finally:
            db.close()

        # Verify close() clears both metadata and decompressed byte caches
        assert db._segments_meta_cache is None
        assert db._segment_data_cache == {}

    def test_pre_flush_zip_bomb_rejection_without_blowing_ram(self, tmp_path: Path):
        bomb_blob = _make_50kib_zip_bomb()
        vsize = 4096

        # Track memory during decompression attempt: pre-flush max_length=vsize+1
        # must reject immediately without inflating the multi-megabyte stream.
        tracemalloc.start()
        try:
            before_cur, _ = tracemalloc.get_traced_memory()
            with pytest.raises(RuntimeError, match="exceeds virtual_size"):
                _decompress_segment_blob(".bomb", bomb_blob, vsize, "zlib")
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        # Peak additional memory must remain well under 1 MiB (vs >50 MiB full inflation)
        assert (peak - before_cur) < 1024 * 1024

        # Also verify through IndividualAnalysisDB.read_segment_bytes
        db_path = _create_v4_db(tmp_path / "bomb.db")
        conn = sqlite3.connect(str(db_path))
        conn.execute("INSERT INTO file_info (file_path, file_name) VALUES ('b.dll', 'b.dll')")
        conn.execute(
            "INSERT INTO segments VALUES (0, '.bomb', ?, ?, ?, 4, 2, 'zlib', ?)",
            (0x180001000, 0x180002000, vsize, bomb_blob),
        )
        conn.commit()
        conn.close()

        with open_individual_analysis_db(db_path) as db:
            with pytest.raises(RuntimeError, match="exceeds virtual_size"):
                db.read_segment_bytes(0x180001000, 16)

    def test_truncated_stream_trailing_garbage_unsupported_codec_and_bounds(self):
        valid_payload = b"DeepExtractIDA_SchemaV4_SegmentPayload" * 8
        compressed = zlib.compress(valid_payload)

        # 1. Truncated zlib stream (missing Adler32 trailer -> decomp.eof is False)
        truncated = compressed[:-2]
        with pytest.raises(RuntimeError, match=r"Invalid or truncated zlib stream|Corrupt zlib stream"):
            _decompress_segment_blob(".trunc", truncated, len(valid_payload), "zlib")

        # 2. Trailing garbage after valid zlib stream -> decomp.unused_data non-empty
        trailing = compressed + b"TRAILING_GARBAGE_BYTES"
        with pytest.raises(RuntimeError, match="Invalid or truncated zlib stream"):
            _decompress_segment_blob(".trail", trailing, len(valid_payload), "zlib")

        # 3. Unsupported compression codec
        with pytest.raises(RuntimeError, match="Unsupported compression codec"):
            _decompress_segment_blob(".lz4", compressed, len(valid_payload), "lz4")

        # 4. Out-of-bounds virtual_size
        with pytest.raises(RuntimeError, match="outside allowed bounds"):
            _decompress_segment_blob(".neg", b"", -1, "zlib")
        with pytest.raises(RuntimeError, match="outside allowed bounds"):
            _decompress_segment_blob(".huge", b"", MAX_SEGMENT_DECOMPRESS_BYTES + 1, "zlib")

        # 5. Empty compressed blob with non-zero virtual_size raises RuntimeError, while 0 returns b""
        assert _decompress_segment_blob(".empty_ok", b"", 0, "zlib") == b""
        with pytest.raises(RuntimeError, match="empty blob"):
            _decompress_segment_blob(".empty_bad", b"", 64, "zlib")


# ===========================================================================
# 4. Normalized Function Xrefs Table (get_function_xrefs)
# ===========================================================================


class TestFunctionXrefs:
    def test_filters_unsigned_ea_normalization_and_missing_table(self, tmp_path: Path):
        # Missing function_xrefs table returns []
        no_xref_db = _create_v4_db(tmp_path / "no_xrefs.db", with_xrefs=False)
        conn = sqlite3.connect(str(no_xref_db))
        conn.execute("INSERT INTO file_info (file_path, file_name) VALUES ('nx.dll', 'nx.dll')")
        conn.commit()
        conn.close()
        with open_individual_analysis_db(no_xref_db) as db:
            assert db.get_function_xrefs() == []

        # Populated function_xrefs with kernel-mode signed IDs
        db_path = _create_v4_db(tmp_path / "with_xrefs.db", with_xrefs=True)
        src_kernel = 0xFFFFF80000001000
        dst_kernel = 0xFFFFF80000002000
        conn = sqlite3.connect(str(db_path))
        conn.execute("INSERT INTO file_info (file_path, file_name) VALUES ('wx.sys', 'wx.sys')")
        conn.execute(
            "INSERT INTO function_xrefs (source_id, target_id, target_name, target_module, "
            "function_type, xref_type, direction) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (to_sqlite_int64(src_kernel), to_sqlite_int64(dst_kernel), "ExAllocatePool2", "ntoskrnl.exe", 3, "Call Near", "outbound"),
        )
        conn.execute(
            "INSERT INTO function_xrefs (source_id, target_id, target_name, target_module, "
            "function_type, xref_type, direction) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (to_sqlite_int64(dst_kernel), to_sqlite_int64(src_kernel), "CallerDriver", "internal", 1, "Call Near", "inbound"),
        )
        conn.commit()
        conn.close()

        with open_individual_analysis_db(db_path) as db:
            all_rows = db.get_function_xrefs()
            assert len(all_rows) == 2
            assert all_rows[0]["source_id"] == src_kernel
            assert all_rows[0]["target_id"] == dst_kernel

            out_rows = db.get_function_xrefs(source_id=src_kernel, direction="outbound")
            assert len(out_rows) == 1
            assert out_rows[0]["target_name"] == "ExAllocatePool2"

            by_target = db.get_function_xrefs(target_id=src_kernel, target_name="callerdriver")
            assert len(by_target) == 1
            assert by_target[0]["direction"] == "inbound"

            with pytest.raises(ValueError, match="Invalid direction"):
                db.get_function_xrefs(direction="sideways")


# ===========================================================================
# 5. Decompilation Sentinel Partition & "[]" VTable Exclusion
# ===========================================================================


class TestDecompilationSentinelsAndVtableStats:
    def test_exact_two_valued_sql_and_python_partition_plus_empty_array_exclusion(self, tmp_path: Path):
        db_path = _create_v4_db(tmp_path / "sentinels.db")
        test_cases: list[tuple[str | None, bool, str | None]] = [
            (None, False, "[]"),
            ("", False, "[]"),
            ("   ", False, "[]"),
            *(
                (sentinel, False, "[]")
                for sentinel in sorted(DECOMPILATION_FAILURE_EXACT)
            ),
            (f"{DECOMPILATION_FAILURE_PREFIX} stack frame is too big", False, "null"),
            (f"{DECOMPILATION_FAILURE_PREFIX} microcode error 50817", False, ""),
            (
                "int __fastcall RealFunc1(int a1)\n{\n  return a1 + 42;\n}",
                True,
                json.dumps([{"rtti_vtable": {"class_name": "CRealService"}}]),
            ),
            (
                "// Decompilation note: inlined helper\nvoid __fastcall RealFunc2(void) {}",
                True,
                "[]",
            ),
        ]

        conn = sqlite3.connect(str(db_path))
        conn.execute("INSERT INTO file_info (file_path, file_name) VALUES ('s.dll', 's.dll')")
        for idx, (code, _, vtc) in enumerate(test_cases, start=1):
            conn.execute(
                "INSERT INTO functions (function_id, function_name, decompiled_code, "
                "assembly_code, vtable_contexts) VALUES (?, ?, ?, 'ret', ?)",
                (idx, f"Func_{idx}", code, vtc),
            )
        conn.commit()
        conn.close()

        expected_true_ids = {i for i, (_, ok, _) in enumerate(test_cases, start=1) if ok}
        expected_false_ids = {i for i, (_, ok, _) in enumerate(test_cases, start=1) if not ok}

        for idx, (code, expected_ok, _) in enumerate(test_cases, start=1):
            assert has_real_decompiled(code) is expected_ok, f"case {idx}: {code!r}"
            assert is_decompilation_failure(code) is (not expected_ok), f"case {idx}: {code!r}"

        with open_individual_analysis_db(db_path) as db:
            total = db.count_functions()
            assert total == len(test_cases)

            pos = db.search_functions(has_decompiled_code=True)
            neg = db.search_functions(has_decompiled_code=False)
            pos_ids = {f.function_id for f in pos}
            neg_ids = {f.function_id for f in neg}

            # Exact two-valued partition: disjoint and complete
            assert pos_ids == expected_true_ids
            assert neg_ids == expected_false_ids
            assert pos_ids.isdisjoint(neg_ids)
            assert len(pos) + len(neg) == total

            page_pos = db.get_functions_paginated(has_decompiled_code=True, page_size=100)
            page_neg = db.get_functions_paginated(has_decompiled_code=False, page_size=100)
            assert page_pos.total + page_neg.total == total
            assert {f.function_id for f in page_pos.items} == expected_true_ids

            slim = db.get_decompiled_functions_slim()
            assert {row["function_id"] for row in slim} == expected_true_ids

            stats = db.compute_stats()
            assert stats["total_functions"] == total
            assert stats["decompiled_count"] == len(expected_true_ids)
            # Only 1 row has a non-empty vtable_contexts; all "[]"/"null"/"" rows are excluded!
            assert stats["vtable_function_count"] == 1
            assert db.get_vtable_classes() == {"CRealService": [len(test_cases) - 1]}


# ===========================================================================
# 6. ISO C++ & MSVC ABI parse_vtable_context_classes
# ===========================================================================


class TestParseVtableContextClasses:
    def test_accepts_valid_rtti_and_iso_cpp_msvc_skeletons(self):
        payload = [
            # Tier 1: authoritative rtti_vtable with MSVC vtordisp thunk suffix
            {
                "rtti_vtable": {
                    "class_name": "ATL::CComObject<CMyServer>::`vtordisp{4294967292,0}'",
                    "address": "0x180050000",
                    "slot_count": 4,
                    "source": "msvc_rtti",
                },
                "reconstructed_classes": ["ignored when tier1 succeeds"],
            },
            # Tier 2: leading return-type tokens in producer headers
            {
                "reconstructed_classes": [
                    "class long ATL::CRegObject {\npublic:\n    virtual long Foo();\n};",
                    "class void CSemExclusive {\npublic:\n    virtual void Bar();\n};",
                ]
            },
            # Tier 2: WRL DefaultModule<1> with MSVC scalar deleting destructor backtick slot
            {
                "reconstructed_classes": [
                    "class Microsoft::WRL::Details::DefaultModule<1> : public Microsoft::WRL::Details::ModuleBase {\n"
                    "public:\n"
                    "    virtual void * `scalar deleting destructor'(unsigned int);\n"
                    "};"
                ]
            },
            # Tier 2: operator< with angle bracket and = 0
            {
                "reconstructed_classes": [
                    "struct MyNamespace::Comparable final {\n"
                    "    virtual bool operator<(Foo const &) = 0;\n"
                    "};"
                ]
            },
            # Tier 2: template argument containing `anonymous namespace'
            {
                "reconstructed_classes": [
                    "class Foo<`anonymous namespace'::Bar> {\n"
                    "public:\n"
                    "    virtual int Execute(`anonymous namespace'::Bar *) = 0;\n"
                    "};"
                ]
            },
        ]

        classes = parse_vtable_context_classes(json.dumps(payload))
        assert classes == [
            "ATL::CComObject<CMyServer>",
            "ATL::CRegObject",
            "CSemExclusive",
            "Microsoft::WRL::Details::DefaultModule<1>",
            "MyNamespace::Comparable",
            "Foo<`anonymous namespace'::Bar>",
        ]

    @pytest.mark.parametrize(
        "rejected_skeleton",
        [
            # .CRT$XCU dynamic initializer backtick non-vtable symbol
            "class ATL {\npublic:\n    virtual void `dynamic initializer for 'g_cInit''() = 0;\n};",
            # .CRT$XCU dynamic atexit destructor
            "class ATL {\npublic:\n    virtual void `dynamic atexit destructor for 'g_cInit''() = 0;\n};",
            # .rdata non-callable FactoryCache data object (no top-level parameter parens)
            "class struct Microsoft::WRL::Details {\npublic:\n    virtual FactoryCache __obj = 0;\n};",
            # .rdata$minATLObjMap member function template (ISO C++ [temp.mem]/3)
            "class Microsoft::WRL::Details {\npublic:\n    virtual long CreateActivationFactory<CMyClass>(unsigned int *, CreatorMap const *, _GUID const &, IUnknown * *) = 0;\n};",
            # ISO C++ [class.virtual]: static specifier in header
            "class static wil::details {\npublic:\n    virtual void OnSignaled();\n};",
            # Non-skeleton string without braces/virtual member
            "CMyClass::VtableSlot0",
            # Noise class name
            "class static {\npublic:\n    virtual void Foo();\n};",
        ],
    )
    def test_fail_closed_rejections(self, rejected_skeleton: str):
        payload = [{"reconstructed_classes": [rejected_skeleton]}]
        assert parse_vtable_context_classes(payload) == []
        assert parse_vtable_context_classes(json.dumps(payload)) == []

    def test_rejects_sentinel_dicts_and_noise_tier1(self):
        payload = [
            {"_truncated": True, "class_name": "ShouldSkip"},
            {"rtti_vtable": {"class_name": "static"}},
            {"class_name": "`dynamic initializer for 'x''"},
        ]
        assert parse_vtable_context_classes(payload) == []


# ===========================================================================
# 7. Diagnostic Partitioning & JSON Sentinels
# ===========================================================================


class TestDiagnosticsAndJsonSentinels:
    def test_is_json_sentinel_dict(self):
        assert is_json_sentinel_dict({"_truncated": True, "kept": 10}) is True
        assert is_json_sentinel_dict({"_error": "String decode failed"}) is True
        assert is_json_sentinel_dict({"_serialization_metadata": {"truncated": False}}) is True
        # Dict with real payload keys alongside _serialization_metadata is NOT a bare sentinel
        assert is_json_sentinel_dict({"_serialization_metadata": {}, "loops": []}) is False
        assert is_json_sentinel_dict({}) is False
        assert is_json_sentinel_dict(["_truncated"]) is False

    def test_partition_analysis_diagnostics_separates_hexrays_warnings(self):
        raw = json.dumps([
            {"stage": "hexrays_warning", "message": "401000: variable 'v4' may be undefined"},
            {"warning_id": 12, "message": "stack frame aligned"},
            {"stage": "decompilation", "error": "Decompilation timed out"},
            {"stage": "hexrays_warning", "severity": "error", "message": "escalated fatal"},
            {"_truncated": True, "items_dropped": 5},
            "Minor warning: unreferenced label",
            "Hard failure in microcode",
        ])
        errors, warnings = partition_analysis_diagnostics(raw)
        assert len(warnings) == 3
        assert len(errors) == 3
        assert is_analysis_warning({"stage": "hexrays_warning", "message": "benign"}) is True
        assert is_analysis_warning({"stage": "decompilation", "error": "boom"}) is False

        # Dict-keyed diagnostic container
        dict_errors, dict_warnings = partition_analysis_diagnostics({
            "hexrays_warnings": ["warn A"],
            "xref_errors": ["err B"],
            "_metadata": "ignored",
        })
        assert len(dict_warnings) == 1
        assert dict_warnings[0]["severity"] == "warning"
        assert len(dict_errors) == 1
        assert dict_errors[0]["severity"] == "error"


# ===========================================================================
# 8. AnalyzedFilesDB (run_id, failed_attempts) & ImportExportIndex v3
# ===========================================================================


class TestAnalyzedFilesDBAndImportExportIndex:
    def test_analyzed_files_db_run_id_failed_attempts_and_filters(self, tmp_path: Path):
        tracking_path = tmp_path / "analyzed_files.db"
        conn = sqlite3.connect(str(tracking_path))
        conn.execute(
            """
            CREATE TABLE analyzed_files (
                file_path TEXT PRIMARY KEY,
                base_dir TEXT,
                file_name TEXT,
                file_extension TEXT,
                md5_hash TEXT,
                sha256_hash TEXT,
                analysis_db_path TEXT,
                status TEXT,
                analysis_flags TEXT,
                analysis_start_timestamp TEXT,
                analysis_completion_timestamp TEXT,
                run_id TEXT,
                failed_attempts INTEGER
            )
            """
        )
        conn.execute(
            "INSERT INTO analyzed_files VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "C:\\bin\\ok.dll", "C:\\bin", "ok.dll", ".dll", "m1", "s1",
                "ok_dll_1122334455667788.db", "COMPLETE", "{}", "t0", "t1",
                "run-2026-01", 0,
            ),
        )
        conn.execute(
            "INSERT INTO analyzed_files VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "C:\\bin\\bad.sys", "C:\\bin", "bad.sys", ".sys", "m2", "s2",
                None, "FAILED", None, "t0", None,
                "run-2026-02", 3,
            ),
        )
        conn.commit()
        conn.close()

        with open_analyzed_files_db(tracking_path) as adb:
            failed = adb.get_failed()
            assert len(failed) == 1
            assert isinstance(failed[0], AnalyzedFileRecord)
            assert failed[0].file_name == "bad.sys"
            assert failed[0].run_id == "run-2026-02"
            assert failed[0].failed_attempts == 3

            by_run = adb.get_by_filters(run_id="run-2026-01")
            assert [r.file_name for r in by_run] == ["ok.dll"]

            by_attempts = adb.get_by_filters(failed_attempts=3, status="FAILED")
            assert [r.file_name for r in by_attempts] == ["bad.sys"]

            with pytest.raises(ValueError, match="Invalid filter columns"):
                adb.get_by_filters(nonexistent_col=1)

    def test_import_export_index_iat_ea_didat_dedup_and_cache_v3_roundtrip(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        assert ImportExportIndex._CACHE_VERSION == 3
        monkeypatch.setattr(cache_mod, "_CACHE_ROOT", tmp_path / "cache")

        # 1. Unit test JSON parsing with address/iat_ea and sentinel skipping
        json_imports = _parse_imports_list(
            [
                {"_truncated": True},
                {
                    "module_name": "KERNEL32.dll",
                    "functions": [
                        {"_error": "bad"},
                        {"function_name": "CreateFileW", "address": "0x180049000", "ordinal": 0},
                        {"function_name": "VirtualAlloc", "iat_ea": "0xFFFFF80000050000", "is_delay_loaded": True},
                    ],
                },
            ],
            "consumer.dll",
        )
        assert len(json_imports) == 2
        assert json_imports[0].iat_ea == 0x180049000
        assert json_imports[1].iat_ea == 0xFFFFF80000050000
        assert json_imports[1].is_delay_loaded is True

        json_exports = _parse_exports_list(
            [{"_truncated": True}, {"function_name": "ExportedFn", "ordinal": 5, "is_forwarded": False}],
            "supplier.dll",
            "supplier.db",
        )
        assert len(json_exports) == 1
        assert json_exports[0].name == "ExportedFn"

        # 2. Full DB-backed workspace with BOTH standard IAT and delay-load .didat slots
        ws = tmp_path / "ws"
        dbs_dir = ws / "extracted_dbs"
        dbs_dir.mkdir(parents=True)

        mod_db_path = _create_v4_db(dbs_dir / "consumer_dll_abcdef0123456789.db")
        conn = sqlite3.connect(str(mod_db_path))
        conn.execute(
            "INSERT INTO file_info (file_path, file_name, exports) VALUES (?, ?, ?)",
            (
                "C:\\bin\\consumer.dll",
                "consumer.dll",
                json.dumps([{"function_name": "ConsumerEntry", "ordinal": 1, "is_forwarded": False}]),
            ),
        )
        conn.execute("INSERT INTO functions (function_id, function_name) VALUES (1, 'ConsumerEntry')")
        # Same symbol imported in both standard IAT (0x180040000) and delay-load .didat (0x180090000)
        conn.execute(
            "INSERT INTO imports (module_name, raw_module_name, function_name, mangled_name, "
            "ordinal, iat_ea, is_api_set, is_delay_loaded) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("advapi32.dll", "advapi32.dll", "OpenProcessToken", "OpenProcessToken", 0, 0x180040000, 0, 0),
        )
        conn.execute(
            "INSERT INTO imports (module_name, raw_module_name, function_name, mangled_name, "
            "ordinal, iat_ea, is_api_set, is_delay_loaded) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("advapi32.dll", "advapi32.dll", "OpenProcessToken", "OpenProcessToken", 0, 0x180090000, 0, 1),
        )
        conn.commit()
        conn.close()

        tracking_path = dbs_dir / "analyzed_files.db"
        tconn = sqlite3.connect(str(tracking_path))
        tconn.execute(
            "CREATE TABLE analyzed_files (file_path TEXT PRIMARY KEY, base_dir TEXT, file_name TEXT, "
            "file_extension TEXT, md5_hash TEXT, sha256_hash TEXT, analysis_db_path TEXT, status TEXT, "
            "analysis_flags TEXT, analysis_start_timestamp TEXT, analysis_completion_timestamp TEXT)"
        )
        tconn.execute(
            "INSERT INTO analyzed_files (file_path, file_name, analysis_db_path, status) VALUES (?, ?, ?, 'COMPLETE')",
            ("C:\\bin\\consumer.dll", "consumer.dll", mod_db_path.name),
        )
        tconn.commit()
        tconn.close()

        # First run populates v3 cache
        with ImportExportIndex(str(tracking_path), no_cache=False) as idx1:
            slots = idx1.who_imports("OpenProcessToken")
            assert len(slots) == 2
            assert {s.iat_ea for s in slots} == {0x180040000, 0x180090000}
            assert {s.is_delay_loaded for s in slots} == {False, True}

            # Dependency summaries MUST deduplicate function names per module!
            suppliers = idx1.module_suppliers("consumer.dll")
            assert suppliers == {"advapi32.dll": ["OpenProcessToken"]}
            consumers = idx1.module_consumers("advapi32.dll")
            assert consumers == {"consumer.dll": ["OpenProcessToken"]}

            serialized = idx1._serialize_index()
            assert serialized["version"] == 3

        # Second run loads from persistent v3 cache and preserves iat_ea + deduplication
        with ImportExportIndex(str(tracking_path), no_cache=False) as idx2:
            cached_slots = idx2.who_imports("OpenProcessToken")
            assert len(cached_slots) == 2
            assert {s.iat_ea for s in cached_slots} == {0x180040000, 0x180090000}
            assert idx2.module_suppliers("consumer.dll") == {"advapi32.dll": ["OpenProcessToken"]}
            assert idx2.module_consumers("advapi32.dll") == {"consumer.dll": ["OpenProcessToken"]}

            # Stale version 2 payload must be rejected by _deserialize_index
            stale_v2 = dict(serialized, version=2)
            fresh = ImportExportIndex(str(tracking_path), no_cache=True)
            assert fresh._deserialize_index(stale_v2) is False


# ===========================================================================
# 10. Structural VTable Slot Classification & PE LoadConfig CFG/XFG Targets
# ===========================================================================


def _make_func_rec(
    *,
    fid: int = 1,
    fname: str | None = None,
    mangled: str | None = None,
    sig: str | None = None,
    sig_ext: str | None = None,
    addr: int | None = 0x180001000,
    flags: int | None = 0x5400,
) -> FunctionRecord:
    return FunctionRecord(
        function_id=fid,
        function_signature=sig,
        function_signature_extended=sig_ext,
        mangled_name=mangled,
        function_name=fname,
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
        function_address=addr,
        function_end_address=(addr + 0x20) if addr is not None else None,
        function_size=0x20,
        function_flags=flags,
        function_address_column_present=True,
    )


class TestStructuralVtableSlotAndCfgGuardTargets:
    def test_is_vtable_slot_function_substitution_gate_invariants(self):
        guard_eas = frozenset({0x180001E00, 0x180006C30})

        # 1. Stripped sub_* CFG guard target rejected via PE LoadConfig EA (no name prefix!)
        stripped_cfg = _make_func_rec(
            fname="sub_180001E00",
            mangled="sub_180001E00",
            sig="__int64 __fastcall sub_180001E00()",
            addr=0x180001E00,
            flags=0x5400,
        )
        assert is_vtable_slot_function(stripped_cfg, guard_target_eas=guard_eas) is False

        # 2. Import/PLT thunks (BSTR_UserFree64_0, VARIANT_UserUnmarshal64_0, stripped sub_*)
        # rejected structurally via IDA_FUNC_THUNK (0x80) regardless of symbol prefix
        for thunk_name in ("BSTR_UserFree64_0", "VARIANT_UserUnmarshal64_0", "LPSAFEARRAY_UserSize64_0", "sub_180001E40"):
            imp_thunk = _make_func_rec(
                fname=thunk_name,
                mangled=thunk_name,
                sig=f"void __stdcall {thunk_name}(unsigned int *, void *)",
                addr=0x180001E40,
                flags=0x1400 | IDA_FUNC_THUNK,
            )
            assert is_vtable_slot_function(imp_thunk, guard_target_eas=guard_eas) is False

        # 3. C++ virtual adjustor thunk accepted even when IDA_FUNC_THUNK is set
        adj_thunk = _make_func_rec(
            fname="SecurityMitigationsBrokerStatics::QueryInterface`adjustor{8}'",
            mangled="?QueryInterface@SecurityMitigationsBrokerStatics@@W7EAAJAEBU_GUID@@PEAPEAX@Z",
            sig="[thunk]:public: virtual long SecurityMitigationsBrokerStatics::QueryInterface`adjustor{8}'(struct _GUID const &, void * *)",
            addr=0x180003E60,
            flags=0x5400 | IDA_FUNC_THUNK,
        )
        assert is_vtable_slot_function(adj_thunk, guard_target_eas=guard_eas) is True

        # 4. Free function template ??$ rejected per ISO C++ [temp.mem]/3
        free_tpl = _make_func_rec(
            fname="Microsoft::WRL::Details::CreateActivationFactory<SecurityMitigationsBrokerStatics>",
            mangled="??$CreateActivationFactory@VSecurityMitigationsBrokerStatics@@@Details@WRL@Microsoft@@YAJPEAIPEAX@Z",
            sig="long Microsoft::WRL::Details::CreateActivationFactory<class SecurityMitigationsBrokerStatics>(unsigned int *, void *)",
            addr=0x1800034E0,
            flags=0x5400,
        )
        assert is_vtable_slot_function(free_tpl, guard_target_eas=guard_eas) is False

        # 5. public: static member function rejected via both signature and @@SA encoding
        static_mem = _make_func_rec(
            fname="SecurityMitigationsBrokerStatics::InternalGetRuntimeClassNameStatic",
            mangled="?InternalGetRuntimeClassNameStatic@SecurityMitigationsBrokerStatics@@SAPEBGXZ",
            sig="public: static unsigned short const * SecurityMitigationsBrokerStatics::InternalGetRuntimeClassNameStatic(void)",
            sig_ext="static const unsigned __int16 *__fastcall SecurityMitigationsBrokerStatics::InternalGetRuntimeClassNameStatic()",
            addr=0x180003D40,
            flags=0x5400,
        )
        assert is_vtable_slot_function(static_mem, guard_target_eas=guard_eas) is False

        # 6. Non-virtual member function (@@QEAA) rejected
        non_virt = _make_func_rec(
            fname="CService::Helper",
            mangled="?Helper@CService@@QEAAJXZ",
            sig="public: long CService::Helper(void)",
            addr=0x180004000,
            flags=0x5400,
        )
        assert is_vtable_slot_function(non_virt, guard_target_eas=guard_eas) is False

        # 7. Unmangled non-thunk non-lib sub_* accepted; FLIRT lib sub_* rejected
        real_sub = _make_func_rec(fname="sub_180005000", mangled="sub_180005000", addr=0x180005000, flags=0x5400)
        lib_sub = _make_func_rec(fname="sub_180005100", mangled="sub_180005100", addr=0x180005100, flags=0x5400 | IDA_FUNC_LIB)
        assert is_vtable_slot_function(real_sub, guard_target_eas=guard_eas) is True
        assert is_vtable_slot_function(lib_sub, guard_target_eas=guard_eas) is False

        # 8. Real virtual method and deleting destructor accepted
        virt_m = _make_func_rec(
            fname="SecurityMitigationsBrokerStatics::NotifyDisplayDriverUpdate",
            mangled="?NotifyDisplayDriverUpdate@SecurityMitigationsBrokerStatics@@UEAAJ_K@Z",
            sig="public: virtual long SecurityMitigationsBrokerStatics::NotifyDisplayDriverUpdate(unsigned __int64)",
            addr=0x180002D70,
            flags=0x5410,
        )
        vdel_m = _make_func_rec(
            fname="ATL::CRegObject::`vector deleting destructor'",
            mangled="??_ECRegObject@ATL@@UEAAPEAXI@Z",
            sig="public: virtual void * ATL::CRegObject::`vector deleting destructor'(unsigned int)",
            addr=0x18000B050,
            flags=0x5400,
        )
        assert is_vtable_slot_function(virt_m, guard_target_eas=guard_eas) is True
        assert is_vtable_slot_function(vdel_m, guard_target_eas=guard_eas) is True

    def test_get_cfg_guard_target_eas_v4_segments_and_prev4_xref_fallback(self, tmp_path: Path):
        # 1. Schema v4 DB with 64-bit pointer slots in .rdata segment
        v4_path = _create_v4_db(tmp_path / "cfg_v4.db")
        conn = sqlite3.connect(str(v4_path))
        rdata_raw = bytearray(0x40)
        rdata_raw[0x00:0x08] = (0x180001E00).to_bytes(8, "little")
        rdata_raw[0x08:0x10] = (0x180006C30).to_bytes(8, "little")
        rdata_raw[0x18:0x20] = (0x180006C60).to_bytes(8, "little")
        conn.execute(
            "INSERT INTO file_info (file_path, file_name, load_config, data_directories) VALUES (?, ?, ?, ?)",
            (
                "C:\\bin\\mod.dll",
                "mod.dll",
                json.dumps({
                    "guard_cf_check_function": "0x180009000",
                    "guard_cf_dispatch": "0x180009008",
                    "guard_xfg_check_function": "0x180009010",
                    "guard_xfg_dispatch": "0x180009018",
                }),
                json.dumps({"machine": 0x8664}),
            ),
        )
        conn.execute(
            "INSERT INTO segments (seg_index, name, start_ea, end_ea, virtual_size, perm, seg_type, compression, data_blob) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (0, ".rdata", 0x180009000, 0x180009040, 0x40, 4, 2, "zlib", zlib.compress(bytes(rdata_raw))),
        )
        conn.commit()
        conn.close()

        with open_individual_analysis_db(v4_path) as db:
            assert db.get_cfg_guard_target_eas() == frozenset({0x180001E00, 0x180006C30, 0x180006C60})

        # 2. Pre-v4 DB (no segments table) -> resolves stripped sub_* via inbound_xrefs source_ea
        v3_path = tmp_path / "cfg_v3.db"
        c3 = sqlite3.connect(str(v3_path))
        c3.execute("CREATE TABLE schema_version (version INTEGER)")
        c3.execute("INSERT INTO schema_version VALUES (3)")
        c3.execute("CREATE TABLE file_info (file_path TEXT, file_name TEXT, load_config TEXT)")
        c3.execute(
            "INSERT INTO file_info VALUES (?, ?, ?)",
            ("C:\\bin\\v3.dll", "v3.dll", json.dumps({"guard_cf_check_function": "0x180009A20"})),
        )
        c3.execute(
            "CREATE TABLE functions (function_id INTEGER PRIMARY KEY, function_name TEXT, "
            "mangled_name TEXT, function_signature TEXT, function_signature_extended TEXT, "
            "assembly_code TEXT, decompiled_code TEXT, inbound_xrefs TEXT, outbound_xrefs TEXT, "
            "simple_inbound_xrefs TEXT, simple_outbound_xrefs TEXT, vtable_contexts TEXT, "
            "global_var_accesses TEXT, dangerous_api_calls TEXT, string_literals TEXT, "
            "stack_frame TEXT, loop_analysis TEXT, analysis_errors TEXT, created_at TEXT, "
            "function_address INTEGER, function_end_address INTEGER, function_size INTEGER, function_flags INTEGER)"
        )
        c3.execute(
            "INSERT INTO functions (function_id, function_name, mangled_name, inbound_xrefs, function_address, function_flags) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                1,
                "sub_180001E00",
                "sub_180001E00",
                json.dumps([{"source_ea": "0x180009A20", "is_code": False}]),
                0x180001E00,
                0x5400,
            ),
        )
        c3.commit()
        c3.close()

        with open_individual_analysis_db(v3_path) as db3:
            assert db3.get_cfg_guard_target_eas() == frozenset({0x180001E00})
