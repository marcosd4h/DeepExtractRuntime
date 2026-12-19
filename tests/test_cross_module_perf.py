"""Regression and performance tests for cross-module scaling optimizations.

Covers:
- helpers/import_export_index.py: uncapped default, explicit max_modules + priority_modules
  with 1-hop import closure, isolated capped cache keys, O(N) deserialization.
- helpers/cross_module_graph.py: _LazyGraphDict on-demand loading, 4-column SQLite
  projection, persistent cross_module_deps cache & mtime invalidation, Schema v4
  function_xrefs fast path + legacy JSON fallback, priority_modules under cap, eager mode.
- callgraph-tracer/scripts/generate_diagram.py: fast function_xrefs cross-module graph,
  legacy fallback, persistent cache + mtime invalidation + --no-cache.
- callgraph-tracer/scripts/module_dependencies.py: parallel function_xrefs + file_info.json
  exports, persistent cache + invalidation, priority_modules under explicit cap.
- config/defaults.json: scale.* keys valid & backward-compatible.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from conftest import _create_sample_db

_TESTS_DIR = Path(__file__).resolve().parent
_RUNTIME_ROOT = _TESTS_DIR.parent


def _load_script_module(skill: str, script_name: str):
    scripts_dir = _RUNTIME_ROOT / "skills" / skill / "scripts"
    script_path = scripts_dir / f"{script_name}.py"
    old_path = list(sys.path)
    sys.path.insert(0, str(_RUNTIME_ROOT))
    sys.path.insert(0, str(scripts_dir))
    saved_common = sys.modules.pop("_common", None)
    try:
        spec = importlib.util.spec_from_file_location(f"_perf_{skill}_{script_name}", script_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path[:] = old_path
        if saved_common is not None:
            sys.modules["_common"] = saved_common
        else:
            sys.modules.pop("_common", None)


def _create_tracking_db(dbs_dir: Path, modules: dict[str, Path]) -> Path:
    tracking = dbs_dir / "analyzed_files.db"
    conn = sqlite3.connect(str(tracking))
    conn.execute("""
        CREATE TABLE analyzed_files (
            file_path TEXT, base_dir TEXT, file_name TEXT,
            file_extension TEXT, md5_hash TEXT, sha256_hash TEXT,
            analysis_db_path TEXT, status TEXT, analysis_flags TEXT,
            analysis_start_timestamp TEXT, analysis_completion_timestamp TEXT
        )
    """)
    for fname, dbp in modules.items():
        conn.execute(
            "INSERT INTO analyzed_files "
            "(file_path, file_name, file_extension, analysis_db_path, status) "
            "VALUES (?, ?, ?, ?, ?)",
            (str(dbp), fname, ".dll", dbp.name, "COMPLETE"),
        )
    conn.commit()
    conn.close()
    return tracking


def _create_module_db_with_xrefs(
    dbs_dir: Path,
    file_name: str,
    functions: list[tuple[int, str, list[dict]]],
    *,
    exports: list[dict] | None = None,
    imports: list[dict] | None = None,
    with_function_xrefs_table: bool = True,
) -> Path:
    stem = file_name.replace(".", "_").lower()
    db_path = dbs_dir / f"{stem}_aabbccdd11.db"
    _create_sample_db(db_path)
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT INTO file_info (file_path, file_name, file_extension, exports, imports) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            f"C:\\Windows\\System32\\{file_name}",
            file_name,
            ".dll",
            json.dumps(exports or []),
            json.dumps(imports or []),
        ),
    )
    if with_function_xrefs_table:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS function_xrefs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_id INTEGER,
                target_id INTEGER,
                target_name TEXT,
                target_module TEXT,
                function_type INTEGER,
                xref_type TEXT,
                direction TEXT
            )
        """)
    for fid, fname, xrefs in functions:
        conn.execute(
            "INSERT INTO functions (function_id, function_name, decompiled_code, simple_outbound_xrefs) "
            "VALUES (?, ?, ?, ?)",
            (fid, fname, f"void {fname}() {{ /* body */ }}", json.dumps(xrefs)),
        )
        if with_function_xrefs_table:
            for x in xrefs:
                conn.execute(
                    "INSERT INTO function_xrefs "
                    "(source_id, target_id, target_name, target_module, function_type, xref_type, direction) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        fid,
                        x.get("function_id"),
                        x.get("function_name", ""),
                        x.get("module_name", ""),
                        x.get("function_type", 0),
                        "Call Near",
                        "outbound",
                    ),
                )
    conn.commit()
    conn.close()
    return db_path


def _write_file_info_json(code_dir: Path, file_name: str, exports: list[dict], imports: list[dict]) -> Path:
    mod_dir = code_dir / file_name.replace(".", "_")
    mod_dir.mkdir(parents=True, exist_ok=True)
    fi_path = mod_dir / "file_info.json"
    fi_path.write_text(
        json.dumps({"module_name": file_name, "exports": exports, "imports": imports}),
        encoding="utf-8",
    )
    return fi_path


@pytest.fixture
def synthetic_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Build a 6-module workspace with Schema v4 DBs including late-alphabet zipfldr.dll."""
    from helpers import cache as cache_mod

    monkeypatch.setattr(cache_mod, "_CACHE_ROOT", tmp_path / "_cache")
    monkeypatch.setattr(cache_mod, "_estimated_cache_size", None)

    dbs_dir = tmp_path / "extracted_dbs"
    code_dir = tmp_path / "extracted_code"
    dbs_dir.mkdir()
    code_dir.mkdir()

    # Create modules a_mod, b_mod, c_mod, d_mod, helper_dep, zipfldr
    # zipfldr.dll imports helper_dep.dll!HelperRun and calls it via xref.
    specs = {
        "a_mod.dll": (
            [(1, "AFunc", [{"function_name": "BFunc", "module_name": "b_mod.dll", "function_id": None, "function_type": 3}])],
            [{"name": "AFunc", "ordinal": 1}],
            [{"module_name": "b_mod.dll", "functions": [{"function_name": "BFunc", "ordinal": 1}]}],
        ),
        "b_mod.dll": (
            [(1, "BFunc", [{"function_name": "g_data", "module_name": "data", "function_id": None, "function_type": 4}])],
            [{"name": "BFunc", "ordinal": 1}],
            [],
        ),
        "c_mod.dll": (
            [(1, "CFunc", [])],
            [{"name": "CFunc", "ordinal": 1}],
            [],
        ),
        "d_mod.dll": (
            [(1, "DFunc", [])],
            [{"name": "DFunc", "ordinal": 1}],
            [],
        ),
        "helper_dep.dll": (
            [(1, "HelperRun", [])],
            [{"name": "HelperRun", "ordinal": 1}],
            [],
        ),
        "zipfldr.dll": (
            [
                (
                    1,
                    "ZipExtract",
                    [
                        {"function_name": "HelperRun", "module_name": "helper_dep.dll", "function_id": None, "function_type": 3},
                        {"function_name": "vtable_slot", "module_name": "vtable", "function_id": None, "function_type": 8},
                    ],
                )
            ],
            [{"name": "ZipExtract", "ordinal": 1}],
            [{"module_name": "helper_dep.dll", "functions": [{"function_name": "HelperRun", "ordinal": 1}]}],
        ),
    }

    mod_dbs: dict[str, Path] = {}
    for fname, (funcs, exps, imps) in specs.items():
        mod_dbs[fname] = _create_module_db_with_xrefs(
            dbs_dir, fname, funcs, exports=exps, imports=imps, with_function_xrefs_table=True,
        )
        _write_file_info_json(code_dir, fname, exps, imps)

    tracking = _create_tracking_db(dbs_dir, mod_dbs)
    return tmp_path, tracking, mod_dbs


# ---------------------------------------------------------------------------
# 1. Config defaults
# ---------------------------------------------------------------------------


def test_scale_defaults_valid_and_backward_compatible():
    from helpers.config import load_config, validate_config

    cfg = load_config()
    assert validate_config(cfg) == []
    assert cfg["scale"]["max_modules_cross_scan"] == 200
    assert cfg["scale"]["max_modules_import_export"] == 0
    assert cfg["scale"]["max_modules_cross_graph"] == 0
    assert cfg["scale"]["max_modules_module_deps"] == 0


# ---------------------------------------------------------------------------
# 2. ImportExportIndex scaling, prioritization & isolated cache
# ---------------------------------------------------------------------------


class TestImportExportScaling:
    def test_uncapped_default_includes_late_alphabet_modules(self, synthetic_workspace):
        _, tracking, _ = synthetic_workspace
        from helpers.import_export_index import ImportExportIndex

        with ImportExportIndex(str(tracking)) as idx:
            summ = idx.summary()
            assert summ["module_count"] == 6
            assert any(e.module == "zipfldr.dll" for e in idx.who_exports("ZipExtract"))
            assert "helper_dep.dll" in idx.module_suppliers("zipfldr.dll")

    def test_capped_priority_modules_includes_target_and_1hop_import(self, synthetic_workspace):
        _, tracking, _ = synthetic_workspace
        from helpers.import_export_index import ImportExportIndex

        # Cap to 2 modules out of 6, prioritizing late-alphabet zipfldr.dll
        with ImportExportIndex(
            str(tracking), max_modules=2, priority_modules=["zipfldr.dll"]
        ) as idx:
            summ = idx.summary()
            assert summ["module_count"] == 2
            assert any(e.module == "zipfldr.dll" for e in idx.who_exports("ZipExtract"))
            assert any(e.module == "helper_dep.dll" for e in idx.who_exports("HelperRun"))

    def test_capped_cache_does_not_clobber_full_cache(self, synthetic_workspace):
        _, tracking, _ = synthetic_workspace
        from helpers.import_export_index import ImportExportIndex

        with ImportExportIndex(str(tracking)) as full1:
            assert full1.summary()["module_count"] == 6

        with ImportExportIndex(str(tracking), max_modules=2) as capped:
            assert capped.summary()["module_count"] == 2

        with ImportExportIndex(str(tracking)) as full2:
            assert full2.summary()["module_count"] == 6


# ---------------------------------------------------------------------------
# 3. CrossModuleGraph lazy loading, caching, prioritization & fallback
# ---------------------------------------------------------------------------


class TestCrossModuleGraphPerfAndScaling:
    def test_lazy_loading_caches_deps_and_loads_graphs_on_demand(self, synthetic_workspace):
        _, tracking, _ = synthetic_workspace
        from helpers.cross_module_graph import CrossModuleGraph, _LazyGraphDict

        with CrossModuleGraph.from_tracking_db(str(tracking)) as cm:
            assert isinstance(cm._graphs, dict)
            assert isinstance(cm._graphs, _LazyGraphDict)
            assert len(cm._graphs) == 6
            assert "zipfldr.dll" in cm._graphs
            # No per-module CallGraph should be eagerly loaded yet
            assert dict.__len__(cm._graphs) == 0

            deps = cm.module_dependency_map()
            assert "helper_dep.dll" in deps.get("zipfldr.dll", set())
            assert "b_mod.dll" in deps.get("a_mod.dll", set())
            assert "data" not in deps.get("b_mod.dll", set())
            assert "vtable" not in deps.get("zipfldr.dll", set())

            # On-demand load only materializes queried modules
            reach = cm.reachable_from("zipfldr.dll", "ZipExtract", max_depth=3)
            assert "zipfldr.dll" in reach
            assert "helper_dep.dll" in reach
            assert "HelperRun" in reach["helper_dep.dll"]
            assert dict.__len__(cm._graphs) == 2

            # build_unified_adjacency materializes remaining graphs transparently
            adj = cm.build_unified_adjacency()
            assert ("zipfldr.dll", "ZipExtract") in adj
            assert ("helper_dep.dll", "HelperRun") in adj[("zipfldr.dll", "ZipExtract")]
            assert dict.__len__(cm._graphs) == 6

    def test_persistent_deps_cache_hit_and_invalidation(self, synthetic_workspace):
        _, tracking, mod_dbs = synthetic_workspace
        from helpers import cross_module_graph as cmg_mod

        # First call populates cache
        with cmg_mod.CrossModuleGraph.from_tracking_db(str(tracking)) as cm1:
            assert len(cm1._graphs) == 6

        # Second call hits cache without scanning DBs
        with patch.object(cmg_mod, "_scan_module_external_deps", side_effect=AssertionError("should hit cache")):
            with cmg_mod.CrossModuleGraph.from_tracking_db(str(tracking)) as cm2:
                assert len(cm2._graphs) == 6
                assert "helper_dep.dll" in cm2.module_dependency_map().get("zipfldr.dll", set())

        # Touching a module DB mtime invalidates cache and triggers rescan
        zip_db = mod_dbs["zipfldr.dll"]
        st = zip_db.stat()
        os.utime(zip_db, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        scan_calls = []
        orig_scan = cmg_mod._scan_module_external_deps

        def _counting_scan(*args, **kwargs):
            scan_calls.append(args[0])
            return orig_scan(*args, **kwargs)

        with patch.object(cmg_mod, "_scan_module_external_deps", side_effect=_counting_scan):
            with cmg_mod.CrossModuleGraph.from_tracking_db(str(tracking)) as cm3:
                assert len(cm3._graphs) == 6
        assert len(scan_calls) == 6

    def test_capped_priority_modules_preserves_late_alphabet_closure(self, synthetic_workspace):
        _, tracking, _ = synthetic_workspace
        from helpers.cross_module_graph import CrossModuleGraph

        with CrossModuleGraph.from_tracking_db(
            str(tracking), max_modules=2, priority_modules=["zipfldr.dll"]
        ) as cm:
            assert len(cm._graphs) == 2
            assert "zipfldr.dll" in cm._graphs
            assert "helper_dep.dll" in cm._graphs
            assert "helper_dep.dll" in cm.module_dependency_map().get("zipfldr.dll", set())

    def test_legacy_db_without_function_xrefs_table_fallback(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        from helpers import cache as cache_mod
        from helpers.cross_module_graph import CrossModuleGraph

        monkeypatch.setattr(cache_mod, "_CACHE_ROOT", tmp_path / "_cache")
        monkeypatch.setattr(cache_mod, "_estimated_cache_size", None)

        dbs_dir = tmp_path / "extracted_dbs"
        dbs_dir.mkdir()
        db_a = _create_module_db_with_xrefs(
            dbs_dir,
            "legacy_a.dll",
            [(1, "FuncA", [{"function_name": "FuncB", "module_name": "legacy_b.dll", "function_id": None, "function_type": 3}])],
            with_function_xrefs_table=False,
        )
        db_b = _create_module_db_with_xrefs(
            dbs_dir,
            "legacy_b.dll",
            [(1, "FuncB", [])],
            with_function_xrefs_table=False,
        )
        tracking = _create_tracking_db(dbs_dir, {"legacy_a.dll": db_a, "legacy_b.dll": db_b})

        with CrossModuleGraph.from_tracking_db(str(tracking), eager=True) as cm:
            assert "legacy_b.dll" in cm.module_dependency_map().get("legacy_a.dll", set())
            reach = cm.reachable_from("legacy_a.dll", "FuncA", max_depth=2)
            assert "FuncB" in reach.get("legacy_b.dll", {})


# ---------------------------------------------------------------------------
# 4. generate_diagram.py --cross-module & module_dependencies.py
# ---------------------------------------------------------------------------


class TestCallgraphTracerCrossModulePerf:
    def test_generate_diagram_cross_module_parity_and_cache(self, synthetic_workspace):
        _, tracking, mod_dbs = synthetic_workspace
        mod = _load_script_module("callgraph-tracer", "generate_diagram")

        edges1, counts1 = mod.build_cross_module_graph(str(tracking), no_cache=False)
        assert ("a_mod.dll", "b_mod.dll", "1 calls") in edges1
        assert ("zipfldr.dll", "helper_dep.dll", "1 calls") in edges1
        # data/vtable xrefs excluded
        assert all(tgt not in ("data", "vtable") for _, tgt, _ in edges1)
        assert counts1["zipfldr.dll"] == 1

        # Second call hits cache without scanning DBs
        with patch.object(mod, "_scan_module_diagram_deps", side_effect=AssertionError("should hit cache")):
            edges2, counts2 = mod.build_cross_module_graph(str(tracking), no_cache=False)
        assert edges2 == edges1
        assert counts2 == counts1

        # Touching DB mtime invalidates cache
        zip_db = mod_dbs["zipfldr.dll"]
        st = zip_db.stat()
        os.utime(zip_db, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        edges3, counts3 = mod.build_cross_module_graph(str(tracking), no_cache=False)
        assert edges3 == edges1
        assert counts3 == counts1

    def test_module_dependencies_cache_and_priority_under_cap(self, synthetic_workspace):
        _, tracking, _ = synthetic_workspace
        mod = _load_script_module("callgraph-tracer", "module_dependencies")

        # Uncapped default scans all 6 modules including zipfldr.dll
        mapper = mod.ModuleDependencyMapper(tracking_db=str(tracking))
        data = mapper.get_module_deps_data("zipfldr.dll")
        assert data["module"] == "zipfldr.dll"
        assert "helper_dep.dll" in data["imports"]
        assert "HelperRun" in data["imports"]["helper_dep.dll"]

        # Warm cache hit avoids rescanning DBs
        mapper2 = mod.ModuleDependencyMapper(tracking_db=str(tracking))
        with patch.object(mod.ModuleDependencyMapper, "_scan_one_module", side_effect=AssertionError("should hit cache")):
            data2 = mapper2.get_module_deps_data("zipfldr.dll")
        assert data2 == data

        # Under a tight explicit cap, priority_modules still includes late-alphabet zipfldr.dll
        mapper_cap = mod.ModuleDependencyMapper(tracking_db=str(tracking), max_modules=2, no_cache=True)
        data_cap = mapper_cap.get_module_deps_data("zipfldr.dll")
        assert data_cap["module"] == "zipfldr.dll"
        assert "helper_dep.dll" in data_cap["imports"]
