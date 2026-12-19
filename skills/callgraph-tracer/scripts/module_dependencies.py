#!/usr/bin/env python3
"""Map cross-module dependencies: which modules call into which others.

Builds a dependency graph across all analyzed modules by matching outbound
xrefs (imports) to other analyzed modules' exports/functions.

Usage:
    python module_dependencies.py --overview
    python module_dependencies.py --module <module_name>
    python module_dependencies.py --surface <module_name>
    python module_dependencies.py --shared-functions <module_A> <module_B>

Examples:
    # Show dependency overview for all analyzed modules
    python module_dependencies.py --overview

    # Show what a specific module imports from other analyzed modules
    python module_dependencies.py --module appinfo.dll

    # Show the API surface of a module (exports vs imports)
    python module_dependencies.py --surface appinfo.dll

    # Show functions shared between two modules (A calls into B or vice versa)
    python module_dependencies.py --shared-functions appinfo.dll cmd.exe

Output:
    Module dependency information: what each module imports from and exports to
    other analyzed modules.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional

from _common import (
    emit_error,
    open_analyzed_files_db,
    open_individual_analysis_db,
    parse_json_safe,
    resolve_tracking_db,
)
from helpers.cache import cache_result, get_cached
from helpers.db_paths import workspace_root_from_tracking_db
from helpers.errors import ErrorCode, db_error_handler, log_warning, safe_parse_args
from helpers.module_discovery import dir_name_to_file_name, iter_module_dirs
from helpers.progress import status_message
from helpers.json_output import emit_json


class ModuleDependencyMapper:
    """Build and query the cross-module dependency graph."""

    _CACHE_OP = "module_dependencies_full"
    _CACHE_VER = 1

    def __init__(
        self,
        tracking_db: Optional[str] = None,
        *,
        no_cache: bool = False,
        max_modules: Optional[int] = None,
    ):
        self._tracking_db = tracking_db or resolve_tracking_db()
        self._no_cache = no_cache
        self._max_modules = max_modules
        self._resolved_tracking_db: Optional[str] = None
        self._workspace_root: Optional[Path] = None
        # module_name (lowercase) -> (db_path, file_name)
        self._modules: dict[str, tuple[str, str]] = {}
        # module -> set of (target_module, function_name) -- imports consumed
        self._imports_from: dict[str, set[tuple[str, str]]] = defaultdict(set)
        # module -> set of exported function names
        self._exports: dict[str, set[str]] = defaultdict(set)
        # module -> total function count
        self._func_counts: dict[str, int] = {}
        self._built = False

    def _load_modules(self):
        if self._modules:
            return
        with db_error_handler(self._tracking_db or "", "analyzing module dependencies"):
            with open_analyzed_files_db(self._tracking_db) as db:
                tracking_dir = db.db_path.parent
                self._resolved_tracking_db = str(db.db_path)
                self._workspace_root = workspace_root_from_tracking_db(db.db_path)
                records = db.get_complete()
            for r in records:
                if r.file_name and r.analysis_db_path:
                    key = r.file_name.lower()
                    abs_path = tracking_dir / r.analysis_db_path
                    if abs_path.exists():
                        self._modules[key] = (str(abs_path), r.file_name)

    def _build_file_info_map(self) -> dict[str, Path]:
        result: dict[str, Path] = {}
        if self._workspace_root is None:
            return result
        extracted_dir = self._workspace_root / "extracted_code"
        try:
            for mod in iter_module_dirs(extracted_dir, require_file_info=True):
                fi = mod.path / "file_info.json"
                result[dir_name_to_file_name(mod.name).lower()] = fi
                result[mod.name.lower()] = fi
        except OSError:
            pass
        return result

    @staticmethod
    def _compute_fingerprint(
        targets: dict[str, tuple[str, str]],
        json_map: dict[str, Path],
    ) -> str:
        items = []
        for mod_key in sorted(targets):
            db_path, file_name = targets[mod_key]
            try:
                db_mtime = Path(db_path).stat().st_mtime_ns
            except OSError:
                db_mtime = None
            jp = json_map.get(mod_key)
            json_mtime = None
            if jp is not None and jp.is_file():
                try:
                    json_mtime = jp.stat().st_mtime_ns
                except OSError:
                    json_mtime = None
            items.append([file_name, db_path, db_mtime, json_mtime])
        payload = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @staticmethod
    def _scan_one_module(
        mod_key: str,
        db_path: str,
        file_name: str,
        analyzed_module_names: set[str],
        json_path: Optional[Path],
    ) -> tuple[str, int, set[str], set[tuple[str, str]]]:
        exports_set: set[str] = set()
        imports_set: set[tuple[str, str]] = set()
        exports_loaded_from_json = False

        if json_path is not None and json_path.is_file():
            try:
                with open(json_path, "r", encoding="utf-8") as fh:
                    fi_data = json.load(fh)
                raw_exports = fi_data.get("exports")
                if isinstance(raw_exports, list):
                    for exp in raw_exports:
                        if isinstance(exp, dict):
                            name = exp.get("function_name") or exp.get("name")
                            if name:
                                exports_set.add(name)
                    exports_loaded_from_json = True
            except (OSError, json.JSONDecodeError, TypeError):
                pass

        with db_error_handler(db_path, "analyzing module dependencies"):
            with open_individual_analysis_db(db_path) as db:
                if not exports_loaded_from_json:
                    file_info = db.get_file_info()
                    if file_info and file_info.exports:
                        exports = parse_json_safe(file_info.exports)
                        if exports and isinstance(exports, list):
                            for exp in exports:
                                if isinstance(exp, dict):
                                    name = exp.get("function_name") or exp.get("name")
                                    if name:
                                        exports_set.add(name)

                func_count = db.count_functions()
                db._ensure_open()
                conn = db._conn
                assert conn is not None
                has_fxrefs = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='function_xrefs'"
                ).fetchone() is not None

                if has_fxrefs:
                    rows = conn.execute(
                        "SELECT DISTINCT LOWER(target_module), target_name "
                        "FROM function_xrefs "
                        "WHERE target_id IS NULL "
                        "  AND direction = 'outbound' "
                        "  AND function_type NOT IN (4, 8) "
                        "  AND target_module IS NOT NULL "
                        "  AND target_module != ''"
                    ).fetchall()
                    for target_mod_l, callee in rows:
                        if (
                            target_mod_l
                            and target_mod_l not in ("data", "vtable")
                            and target_mod_l in analyzed_module_names
                        ):
                            imports_set.add((target_mod_l, callee or ""))
                else:
                    xref_rows = db.get_outbound_xrefs_only()
                    for row in xref_rows:
                        outbound = parse_json_safe(row["simple_outbound_xrefs"])
                        if not outbound:
                            continue
                        for xref in outbound:
                            if not isinstance(xref, dict):
                                continue
                            if xref.get("function_id") is not None:
                                continue
                            if xref.get("function_type", 0) in (4, 8):
                                continue
                            callee = xref.get("function_name", "")
                            mod = xref.get("module_name", "")
                            if (
                                mod
                                and mod.lower() not in ("data", "vtable")
                                and mod.lower() in analyzed_module_names
                            ):
                                imports_set.add((mod.lower(), callee))

        return mod_key, func_count, exports_set, imports_set

    def build(
        self,
        *,
        module_filter: set[str] | None = None,
        priority_modules: set[str] | None = None,
    ):
        """Build the dependency graph across modules.

        Parameters
        ----------
        module_filter:
            If given (set of lowercase module keys), only scan these modules.
        priority_modules:
            If a cap is active, prioritize these module keys so target modules
            are never silently dropped by alphabetical truncation.
        """
        if self._built:
            return
        self._load_modules()

        from helpers.config import get_config_value

        if module_filter is not None:
            targets = {
                k: v for k, v in self._modules.items() if k in module_filter
            }
            max_scan = 0
        else:
            if self._max_modules is not None:
                max_scan = self._max_modules
            else:
                max_scan = get_config_value("scale.max_modules_module_deps", 0)
            targets = self._modules
            if max_scan > 0 and len(targets) > max_scan:
                log_warning(
                    f"{len(targets)} modules exceeds scan limit ({max_scan}). "
                    f"Scanning first {max_scan} only. Use --module <name>, "
                    f"--surface <name>, or --shared-functions <mod_a> <mod_b> "
                    f"to focus on specific modules.",
                    ErrorCode.NO_DATA,
                )
                prio = {m.lower() for m in (priority_modules or set())}
                ordered_keys = sorted(targets.keys())
                if prio:
                    first = [k for k in ordered_keys if k in prio]
                    rest = [k for k in ordered_keys if k not in prio]
                    selected_keys = (first + rest)[:max_scan]
                else:
                    selected_keys = ordered_keys[:max_scan]
                targets = {k: targets[k] for k in selected_keys}

        analyzed_module_names = set(self._modules.keys())
        json_map = self._build_file_info_map()
        fingerprint = self._compute_fingerprint(targets, json_map)

        cache_params: Optional[dict] = None
        if module_filter is not None:
            cache_params = {"filter": sorted(module_filter)}
        elif max_scan > 0:
            cache_params = {
                "max_modules": max_scan,
                "priority": sorted(priority_modules or ()),
            }

        if not self._no_cache and self._resolved_tracking_db:
            cached = get_cached(
                self._resolved_tracking_db, self._CACHE_OP, params=cache_params,
            )
            if (
                isinstance(cached, dict)
                and cached.get("version") == self._CACHE_VER
                and cached.get("source_fingerprint") == fingerprint
            ):
                self._func_counts = {
                    str(k): int(v) for k, v in cached.get("func_counts", {}).items()
                }
                for mod_k, exp_list in cached.get("exports", {}).items():
                    self._exports[str(mod_k)] = set(exp_list)
                for mod_k, imp_list in cached.get("imports_from", {}).items():
                    self._imports_from[str(mod_k)] = {
                        (str(pair[0]), str(pair[1]))
                        for pair in imp_list
                        if isinstance(pair, list) and len(pair) == 2
                    }
                self._built = True
                return

        status_message(f"Scanning {len(targets)} modules for cross-module dependencies...")
        max_workers = max(8, int(get_config_value("triage.max_workers", 4)))
        if len(targets) <= 1:
            for mod_key, (db_path, file_name) in targets.items():
                mk, fcnt, exps, imps = self._scan_one_module(
                    mod_key, db_path, file_name, analyzed_module_names, json_map.get(mod_key),
                )
                self._func_counts[mk] = fcnt
                self._exports[mk] = exps
                self._imports_from[mk] = imps
        else:
            with ThreadPoolExecutor(max_workers=min(max_workers, len(targets))) as pool:
                futures = {
                    pool.submit(
                        self._scan_one_module,
                        mod_key,
                        db_path,
                        file_name,
                        analyzed_module_names,
                        json_map.get(mod_key),
                    ): mod_key
                    for mod_key, (db_path, file_name) in targets.items()
                }
                for fut in as_completed(futures):
                    mk, fcnt, exps, imps = fut.result()
                    self._func_counts[mk] = fcnt
                    self._exports[mk] = exps
                    self._imports_from[mk] = imps

        if not self._no_cache and self._resolved_tracking_db:
            try:
                cache_result(
                    self._resolved_tracking_db,
                    self._CACHE_OP,
                    {
                        "version": self._CACHE_VER,
                        "source_fingerprint": fingerprint,
                        "func_counts": self._func_counts,
                        "exports": {k: sorted(v) for k, v in self._exports.items()},
                        "imports_from": {
                            k: sorted([list(pair) for pair in v])
                            for k, v in self._imports_from.items()
                        },
                    },
                    params=cache_params,
                )
            except OSError:
                pass

        self._built = True

    def print_overview(self):
        """Print dependency overview for all modules."""
        self.build()

        print(f"Cross-Module Dependency Overview ({len(self._modules)} modules analyzed)\n")
        print(f"{'Module':<30}  {'Functions':>9}  {'Exports':>7}  {'Imports From':>12}  {'Imported By':>11}")
        print(f"{'-' * 30}  {'-' * 9}  {'-' * 7}  {'-' * 12}  {'-' * 11}")

        # Build reverse map: who imports from this module
        imported_by: dict[str, set[str]] = defaultdict(set)
        for mod_key, deps in self._imports_from.items():
            for target_mod, _ in deps:
                imported_by[target_mod].add(mod_key)

        for mod_key in sorted(self._modules.keys()):
            _, file_name = self._modules[mod_key]
            func_count = self._func_counts.get(mod_key, 0)
            export_count = len(self._exports.get(mod_key, set()))
            # Unique modules this one imports from
            import_sources = set(target for target, _ in self._imports_from.get(mod_key, set()))
            import_from_count = len(import_sources)
            imported_by_count = len(imported_by.get(mod_key, set()))

            print(f"  {file_name:<30}  {func_count:>9}  {export_count:>7}  {import_from_count:>12}  {imported_by_count:>11}")

        # Dependency edges
        print(f"\nDependency Edges (A -> B means A imports from B):\n")
        for mod_key in sorted(self._modules.keys()):
            _, file_name = self._modules[mod_key]
            deps = self._imports_from.get(mod_key, set())
            if not deps:
                continue
            # Group by target module
            by_target: dict[str, list[str]] = defaultdict(list)
            for target_mod, func_name in deps:
                target_name = self._modules[target_mod][1] if target_mod in self._modules else target_mod
                by_target[target_name].append(func_name)

            for target_name, funcs in sorted(by_target.items()):
                print(f"  {file_name} -> {target_name}  ({len(funcs)} functions)")
                for f in sorted(funcs)[:10]:
                    print(f"    - {f}")
                if len(funcs) > 10:
                    print(f"    ... and {len(funcs) - 10} more")

    def print_module_deps(self, module_name: str):
        """Show detailed dependencies for a specific module."""
        self.build(priority_modules={module_name.lower()})

        key = module_name.lower()
        if key not in self._modules:
            # Try partial match
            matches = [k for k in self._modules if module_name.lower() in k]
            if matches:
                key = matches[0]
            else:
                print(f"Module '{module_name}' not found. Available: {', '.join(m[1] for m in self._modules.values())}")
                return

        _, file_name = self._modules[key]
        print(f"Dependencies for {file_name}\n")

        # What this module imports from analyzed modules
        deps = self._imports_from.get(key, set())
        by_target: dict[str, list[str]] = defaultdict(list)
        for target_mod, func_name in deps:
            target_name = self._modules[target_mod][1] if target_mod in self._modules else target_mod
            by_target[target_name].append(func_name)

        if by_target:
            print(f"Imports from analyzed modules:")
            for target_name, funcs in sorted(by_target.items()):
                print(f"\n  From {target_name} ({len(funcs)} functions):")
                for f in sorted(funcs):
                    print(f"    - {f}")
        else:
            print("  No imports from other analyzed modules.")

        # Who imports from this module
        print()
        importers: dict[str, list[str]] = defaultdict(list)
        for other_key, other_deps in self._imports_from.items():
            if other_key == key:
                continue
            for target_mod, func_name in other_deps:
                if target_mod == key:
                    other_name = self._modules[other_key][1]
                    importers[other_name].append(func_name)

        if importers:
            print(f"Imported by other modules:")
            for other_name, funcs in sorted(importers.items()):
                print(f"\n  By {other_name} ({len(funcs)} functions):")
                for f in sorted(funcs):
                    print(f"    - {f}")
        else:
            print("  No other analyzed module imports from this one.")

    def print_api_surface(self, module_name: str):
        """Show the API surface of a module: what it exports vs what it consumes."""
        self.build(priority_modules={module_name.lower()})

        key = module_name.lower()
        if key not in self._modules:
            matches = [k for k in self._modules if module_name.lower() in k]
            if matches:
                key = matches[0]
            else:
                print(f"Module '{module_name}' not found.")
                return

        _, file_name = self._modules[key]
        print(f"API Surface for {file_name}\n")

        # Exports
        exports = self._exports.get(key, set())
        print(f"Exports ({len(exports)} functions):")
        for name in sorted(exports)[:50]:
            print(f"  + {name}")
        if len(exports) > 50:
            print(f"  ... and {len(exports) - 50} more")

        # Unique external functions consumed (from all outbound xrefs)
        deps = self._imports_from.get(key, set())
        consumed: dict[str, set[str]] = defaultdict(set)
        for target_mod, func_name in deps:
            target_name = self._modules[target_mod][1] if target_mod in self._modules else target_mod
            consumed[target_name].add(func_name)

        print(f"\nConsumed APIs (from analyzed modules):")
        if consumed:
            for target_name, funcs in sorted(consumed.items()):
                print(f"\n  From {target_name}:")
                for f in sorted(funcs)[:30]:
                    print(f"    - {f}")
                if len(funcs) > 30:
                    print(f"    ... and {len(funcs) - 30} more")
        else:
            print("  (none from analyzed modules)")

    def print_shared_functions(self, module_a: str, module_b: str):
        """Show functions shared/called between two modules."""
        self.build(priority_modules={module_a.lower(), module_b.lower()})

        key_a = module_a.lower()
        key_b = module_b.lower()
        for key, name in [(key_a, module_a), (key_b, module_b)]:
            if key not in self._modules:
                matches = [k for k in self._modules if name.lower() in k]
                if matches:
                    if key == key_a:
                        key_a = matches[0]
                    else:
                        key_b = matches[0]
                else:
                    print(f"Module '{name}' not found.")
                    return

        name_a = self._modules[key_a][1]
        name_b = self._modules[key_b][1]
        print(f"Cross-module calls between {name_a} and {name_b}\n")

        # A -> B
        a_to_b = set()
        for target_mod, func_name in self._imports_from.get(key_a, set()):
            if target_mod == key_b:
                a_to_b.add(func_name)

        # B -> A
        b_to_a = set()
        for target_mod, func_name in self._imports_from.get(key_b, set()):
            if target_mod == key_a:
                b_to_a.add(func_name)

        if a_to_b:
            print(f"{name_a} -> {name_b} ({len(a_to_b)} functions):")
            for f in sorted(a_to_b):
                print(f"  -> {f}")
        else:
            print(f"{name_a} does not call into {name_b}")

        print()
        if b_to_a:
            print(f"{name_b} -> {name_a} ({len(b_to_a)} functions):")
            for f in sorted(b_to_a):
                print(f"  -> {f}")
        else:
            print(f"{name_b} does not call into {name_a}")

    def get_overview_data(self) -> dict:
        """Return dependency overview as structured data."""
        self.build()
        imported_by: dict[str, set[str]] = defaultdict(set)
        for mod_key, deps in self._imports_from.items():
            for target_mod, _ in deps:
                imported_by[target_mod].add(mod_key)

        modules = []
        for mod_key in sorted(self._modules.keys()):
            _, file_name = self._modules[mod_key]
            func_count = self._func_counts.get(mod_key, 0)
            export_count = len(self._exports.get(mod_key, set()))
            import_sources = set(target for target, _ in self._imports_from.get(mod_key, set()))
            modules.append({
                "name": file_name,
                "functions": func_count,
                "exports": export_count,
                "imports_from_count": len(import_sources),
                "imported_by_count": len(imported_by.get(mod_key, set())),
            })

        edges = []
        for mod_key in sorted(self._modules.keys()):
            _, file_name = self._modules[mod_key]
            deps = self._imports_from.get(mod_key, set())
            if not deps:
                continue
            by_target: dict[str, list[str]] = defaultdict(list)
            for target_mod, func_name in deps:
                target_name = self._modules[target_mod][1] if target_mod in self._modules else target_mod
                by_target[target_name].append(func_name)
            for target_name, funcs in sorted(by_target.items()):
                edges.append({
                    "source": file_name,
                    "target": target_name,
                    "function_count": len(funcs),
                    "functions": sorted(funcs),
                })

        return {"module_count": len(self._modules), "modules": modules, "edges": edges}

    def get_module_deps_data(self, module_name: str) -> dict:
        """Return module dependencies as structured data."""
        self.build(priority_modules={module_name.lower()})
        key = module_name.lower()
        if key not in self._modules:
            matches = [k for k in self._modules if module_name.lower() in k]
            if matches:
                key = matches[0]
            else:
                return {"error": "not_found", "code": "NOT_FOUND", "query": module_name,
                        "available": [m[1] for m in self._modules.values()]}

        _, file_name = self._modules[key]

        deps = self._imports_from.get(key, set())
        by_target: dict[str, list[str]] = defaultdict(list)
        for target_mod, func_name in deps:
            target_name = self._modules[target_mod][1] if target_mod in self._modules else target_mod
            by_target[target_name].append(func_name)
        imports = {name: sorted(funcs) for name, funcs in sorted(by_target.items())}

        importers: dict[str, list[str]] = defaultdict(list)
        for other_key, other_deps in self._imports_from.items():
            if other_key == key:
                continue
            for target_mod, func_name in other_deps:
                if target_mod == key:
                    other_name = self._modules[other_key][1]
                    importers[other_name].append(func_name)
        imported_by = {name: sorted(funcs) for name, funcs in sorted(importers.items())}

        return {"module": file_name, "imports": imports, "imported_by": imported_by}

    def get_api_surface_data(self, module_name: str) -> dict:
        """Return API surface as structured data."""
        self.build(priority_modules={module_name.lower()})
        key = module_name.lower()
        if key not in self._modules:
            matches = [k for k in self._modules if module_name.lower() in k]
            if matches:
                key = matches[0]
            else:
                return {"error": "not_found", "code": "NOT_FOUND", "query": module_name}

        _, file_name = self._modules[key]
        exports = sorted(self._exports.get(key, set()))

        deps = self._imports_from.get(key, set())
        consumed: dict[str, set[str]] = defaultdict(set)
        for target_mod, func_name in deps:
            target_name = self._modules[target_mod][1] if target_mod in self._modules else target_mod
            consumed[target_name].add(func_name)
        consumed_apis = {name: sorted(funcs) for name, funcs in sorted(consumed.items())}

        return {"module": file_name, "exports": exports, "consumed_apis": consumed_apis}

    def get_shared_functions_data(self, module_a: str, module_b: str) -> dict:
        """Return shared functions data as structured data."""
        self.build(priority_modules={module_a.lower(), module_b.lower()})
        key_a = module_a.lower()
        key_b = module_b.lower()
        for key, name in [(key_a, module_a), (key_b, module_b)]:
            if key not in self._modules:
                matches = [k for k in self._modules if name.lower() in k]
                if matches:
                    if key == key_a:
                        key_a = matches[0]
                    else:
                        key_b = matches[0]
                else:
                    return {"error": "not_found", "code": "NOT_FOUND", "query": name}

        name_a = self._modules[key_a][1]
        name_b = self._modules[key_b][1]

        a_to_b = sorted(
            func_name for target_mod, func_name
            in self._imports_from.get(key_a, set()) if target_mod == key_b
        )
        b_to_a = sorted(
            func_name for target_mod, func_name
            in self._imports_from.get(key_b, set()) if target_mod == key_a
        )

        return {"module_a": name_a, "module_b": name_b, "a_to_b": a_to_b, "b_to_a": b_to_a}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Map cross-module dependencies.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--overview", action="store_true", help="Dependency overview for all modules")
    group.add_argument("--module", metavar="NAME", help="Detailed dependencies for a module")
    group.add_argument("--surface", metavar="NAME", help="API surface of a module (exports vs imports)")
    group.add_argument("--shared-functions", nargs=2, metavar=("MOD_A", "MOD_B"),
                       help="Functions called between two modules")
    parser.add_argument("--tracking-db", help="Path to analyzed_files.db (auto-detected)")
    parser.add_argument("--no-cache", action="store_true", help="Bypass cached cross-module dependency index")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = safe_parse_args(parser)

    mapper = ModuleDependencyMapper(tracking_db=args.tracking_db, no_cache=args.no_cache)

    if args.json:
        if args.overview:
            data = mapper.get_overview_data()
        elif args.module:
            data = mapper.get_module_deps_data(args.module)
        elif args.surface:
            data = mapper.get_api_surface_data(args.surface)
        elif args.shared_functions:
            data = mapper.get_shared_functions_data(args.shared_functions[0], args.shared_functions[1])
        else:
            data = {}
        if isinstance(data, dict) and "error" in data:
            emit_error(f"{data.get('query', 'item')} not found", ErrorCode.NOT_FOUND)
        emit_json(data)
    else:
        if args.overview:
            mapper.print_overview()
        elif args.module:
            mapper.print_module_deps(args.module)
        elif args.surface:
            mapper.print_api_surface(args.surface)
        elif args.shared_functions:
            mapper.print_shared_functions(args.shared_functions[0], args.shared_functions[1])


if __name__ == "__main__":
    main()
