#!/usr/bin/env python3
"""Generate Mermaid or DOT diagrams of call graph subgraphs.

Usage:
    python generate_diagram.py <db_path> --function <name> [--depth N] [--format mermaid|dot]
    python generate_diagram.py <db_path> --id <function_id> [--depth N] [--format mermaid|dot]
    python generate_diagram.py <db_path> --path <source> <target> [--format mermaid|dot]
    python generate_diagram.py --cross-module [--format mermaid|dot]

Examples:
    # Mermaid diagram of all calls reachable from a function (2 levels)
    python generate_diagram.py extracted_dbs/cmd_exe_6d109a3a00.db --function eComSrv --depth 2

    # DOT diagram of a call path
    python generate_diagram.py extracted_dbs/cmd_exe_6d109a3a00.db --path eComSrv ExitProcess --format dot

    # Mermaid diagram of cross-module dependencies
    python generate_diagram.py --cross-module

Output:
    Prints Mermaid or DOT source to stdout. Pipe to a file or paste into a
    Mermaid-compatible renderer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional

from _common import (
    SCRIPT_DIR,
    WORKSPACE_ROOT,
    emit_error,
    get_function_id,
    load_function_index_for_db,
    open_analyzed_files_db,
    open_individual_analysis_db,
    parse_json_safe,
    resolve_db_path,
    search_index,
)
from helpers.cache import cache_result, get_cached
from helpers.config import get_config_value
from helpers.errors import ErrorCode, db_error_handler, emit_error, safe_parse_args
from helpers.json_output import emit_json


_MERMAID_RESERVED_IDS = frozenset({
    "end", "subgraph", "graph", "flowchart", "style", "class", "classdef",
    "click", "linkstyle", "direction", "default",
})


def _sanitize_mermaid_id(name: str) -> str:
    """Create a valid Mermaid node ID from a function name."""
    sanitized = (
        name.replace("::", "__")
        .replace("&", "_amp_")
        .replace("?", "_q_")
        .replace("@", "_at_")
        .replace("<", "_lt_")
        .replace(">", "_gt_")
        .replace("*", "_ptr_")
        .replace("(", "")
        .replace(")", "")
    )
    sanitized = re.sub(r"[^A-Za-z0-9_]", "_", sanitized)
    sanitized = re.sub(r"_+", "_", sanitized).strip("_")
    if not sanitized or sanitized[0].isdigit() or sanitized.lower() in _MERMAID_RESERVED_IDS:
        sanitized = f"n_{sanitized}" if sanitized else "n_node"
    return sanitized


def _escape_mermaid_label(text: str) -> str:
    """Escape a Mermaid label for safe use inside double-quoted brackets."""
    return text.replace("\r", " ").replace("\n", " ").replace('"', "#quot;")


def _sanitize_dot_id(name: str) -> str:
    """Create a valid DOT node ID."""
    return '"' + name.replace('"', '\\"') + '"'


def build_subgraph(db_path: str, start_func: str | None = None, max_depth: int = 2,
                   start_func_id: int | None = None) -> tuple[set[tuple[str, str, str]], set[str], set[str]]:
    """Build a subgraph from a starting function. Returns (edges, internal_nodes, external_nodes).
    edges = set of (source, target, edge_label)
    """
    db_path = resolve_db_path(db_path)
    edges: set[tuple[str, str, str]] = set()
    internal_nodes: set[str] = set()
    external_nodes: set[str] = set()
    visited: set[str] = set()

    with db_error_handler(db_path, "generating diagram"):
        with open_individual_analysis_db(db_path) as db:
            file_info = db.get_file_info()
            module_name = file_info.file_name if file_info else ""
            function_index = load_function_index_for_db(db_path)

            queue = deque()
            start = None
            if start_func_id is not None:
                start = db.get_function_by_id(start_func_id)
                if not start:
                    emit_error(f"Function ID {start_func_id} not found.", ErrorCode.NOT_FOUND)
            else:
                if function_index:
                    entry = function_index.get(start_func)
                    if entry:
                        function_id = get_function_id(entry)
                        if function_id is not None:
                            start = db.get_function_by_id(function_id)
                    if start is None:
                        partial = search_index(function_index, start_func)
                        if len(partial) == 1:
                            _, entry = next(iter(partial.items()))
                            function_id = get_function_id(entry)
                            if function_id is not None:
                                start = db.get_function_by_id(function_id)
                if start is None:
                    results = db.get_function_by_name(start_func)
                    if not results:
                        results = db.search_functions(name_contains=start_func)
                    if not results:
                        emit_error(f"Function '{start_func}' not found.", ErrorCode.NOT_FOUND)
                    start = results[0]
            queue.append((start.function_name, start.function_id, 0))
            internal_nodes.add(start.function_name)

            while queue:
                func_name, func_id, depth = queue.popleft()
                if func_name in visited:
                    continue
                visited.add(func_name)

                func = db.get_function_by_id(func_id) if func_id else None
                if not func:
                    if function_index:
                        entry = function_index.get(func_name)
                        if entry:
                            function_id = get_function_id(entry)
                            if function_id is not None:
                                func = db.get_function_by_id(function_id)
                    if not func:
                        results = db.get_function_by_name(func_name)
                        func = results[0] if results else None
                if not func:
                    continue

                outbound = parse_json_safe(func.simple_outbound_xrefs)
                if not outbound:
                    continue

                for xref in outbound:
                    if not isinstance(xref, dict):
                        continue
                    ftype = xref.get("function_type", 0)
                    module = xref.get("module_name", "") or ""
                    if ftype in (4, 8) or module.lower() in ("data", "vtable"):
                        continue
                    callee = xref.get("function_name", "")
                    if not callee:
                        continue
                    callee_id = xref.get("function_id")

                    label = module if module and module.lower() != module_name.lower() else ""
                    edges.add((func_name, callee, label))

                    if callee_id is not None:
                        internal_nodes.add(callee)
                        if depth < max_depth and callee not in visited:
                            queue.append((callee, callee_id, depth + 1))
                    else:
                        external_nodes.add(callee)

    return edges, internal_nodes, external_nodes


def build_path_graph(db_path: str, source: str, target: str) -> tuple[set[tuple[str, str, str]], set[str], set[str], list[str]]:
    """Build a graph showing the shortest path between two functions."""
    db_path = resolve_db_path(db_path)

    from helpers.callgraph import CallGraph

    graph = CallGraph.from_db(db_path)
    src = graph.find_function(source)
    tgt = graph.find_function(target)
    if not src or not tgt:
        emit_error("Cannot find source or target function.", ErrorCode.NOT_FOUND)

    path = graph.bfs_path(src, tgt)
    if not path:
        emit_error(f"No path found from '{src}' to '{tgt}'.", ErrorCode.NO_DATA)

    edges: set[tuple[str, str, str]] = set()
    internal: set[str] = set()
    external: set[str] = set()

    for i in range(len(path) - 1):
        edges.add((path[i], path[i + 1], ""))
        for node in [path[i], path[i + 1]]:
            if node in graph.name_to_id:
                internal.add(node)
            else:
                external.add(node)

    return edges, internal, external, path


_CROSS_DIAGRAM_CACHE_OP = "cross_module_diagram_graph"
_CROSS_DIAGRAM_CACHE_VER = 1


def _scan_module_diagram_deps(
    mod_key: str,
    db_path: str,
    file_name: str,
    known_modules: dict[str, tuple[str, str]],
) -> tuple[str, int, dict[tuple[str, str], int]]:
    """Fast per-module scan for cross-module diagram edges.

    Uses Schema v4 ``function_xrefs`` SQL aggregation when present (no JSON
    parsing, no decompiled code/ASM reads) and falls back to lightweight
    ``get_outbound_xrefs_only()`` on v1-v3 DBs.
    """
    dep_counts: dict[tuple[str, str], int] = defaultdict(int)
    with open_individual_analysis_db(db_path) as db:
        func_count = db.count_functions()
        db._ensure_open()
        conn = db._conn
        assert conn is not None
        has_fxrefs = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='function_xrefs'"
        ).fetchone() is not None

        if has_fxrefs:
            rows = conn.execute(
                "SELECT LOWER(target_module), COUNT(*) "
                "FROM function_xrefs "
                "WHERE target_id IS NULL "
                "  AND direction = 'outbound' "
                "  AND function_type NOT IN (4, 8) "
                "  AND target_module IS NOT NULL "
                "  AND target_module != '' "
                "GROUP BY LOWER(target_module)"
            ).fetchall()
            for target_mod_l, cnt in rows:
                if (
                    target_mod_l
                    and target_mod_l not in ("data", "vtable")
                    and target_mod_l != mod_key
                    and target_mod_l in known_modules
                ):
                    target_name = known_modules[target_mod_l][1]
                    dep_counts[(file_name, target_name)] += int(cnt)
        else:
            for row in db.get_outbound_xrefs_only():
                outbound = parse_json_safe(row["simple_outbound_xrefs"])
                if not outbound:
                    continue
                for xref in outbound:
                    if not isinstance(xref, dict):
                        continue
                    if xref.get("function_id") is not None:
                        continue
                    ftype = xref.get("function_type", 0)
                    mod = xref.get("module_name", "") or ""
                    if ftype in (4, 8) or mod.lower() in ("data", "vtable"):
                        continue
                    mod_l = mod.lower()
                    if mod_l and mod_l in known_modules and mod_l != mod_key:
                        target_name = known_modules[mod_l][1]
                        dep_counts[(file_name, target_name)] += 1

    return file_name, func_count, dep_counts


def _diagram_source_fingerprint(modules: dict[str, tuple[str, str]]) -> str:
    items = []
    for mod_key in sorted(modules):
        db_path, file_name = modules[mod_key]
        try:
            mtime_ns = Path(db_path).stat().st_mtime_ns
        except OSError:
            mtime_ns = None
        items.append([file_name, db_path, mtime_ns])
    payload = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_cross_module_graph(
    tracking_db: Optional[str] = None,
    *,
    no_cache: bool = False,
) -> tuple[set[tuple[str, str, str]], dict[str, int]]:
    """Build a graph of module-to-module dependencies."""
    tracking = tracking_db
    if not tracking:
        candidate = WORKSPACE_ROOT / "extracted_dbs" / "analyzed_files.db"
        tracking = str(candidate) if candidate.exists() else None

    modules: dict[str, tuple[str, str]] = {}
    with db_error_handler(tracking or "", "generating diagram"):
        with open_analyzed_files_db(tracking) as db:
            tracking_dir = db.db_path.parent
            resolved_tracking = str(db.db_path)
            records = db.get_complete()
        for r in records:
            if r.file_name and r.analysis_db_path:
                abs_path = tracking_dir / r.analysis_db_path
                if abs_path.exists():
                    modules[r.file_name.lower()] = (str(abs_path), r.file_name)

        fingerprint = _diagram_source_fingerprint(modules)
        if not no_cache and resolved_tracking:
            cached = get_cached(resolved_tracking, _CROSS_DIAGRAM_CACHE_OP)
            if (
                isinstance(cached, dict)
                and cached.get("version") == _CROSS_DIAGRAM_CACHE_VER
                and cached.get("source_fingerprint") == fingerprint
                and isinstance(cached.get("edges"), list)
                and isinstance(cached.get("func_counts"), dict)
            ):
                edges = {
                    (str(e[0]), str(e[1]), str(e[2]))
                    for e in cached["edges"]
                    if isinstance(e, list) and len(e) == 3
                }
                func_counts = {
                    str(k): int(v) for k, v in cached["func_counts"].items()
                }
                return edges, func_counts

        edges: set[tuple[str, str, str]] = set()
        func_counts: dict[str, int] = {}
        dep_counts: dict[tuple[str, str], int] = defaultdict(int)

        max_workers = max(8, int(get_config_value("triage.max_workers", 4)))
        if len(modules) <= 1:
            for mod_key, (db_path, file_name) in modules.items():
                fn, fcnt, local_deps = _scan_module_diagram_deps(
                    mod_key, db_path, file_name, modules,
                )
                func_counts[fn] = fcnt
                for pair, cnt in local_deps.items():
                    dep_counts[pair] += cnt
        else:
            with ThreadPoolExecutor(max_workers=min(max_workers, len(modules))) as pool:
                futures = {
                    pool.submit(
                        _scan_module_diagram_deps, mod_key, db_path, file_name, modules
                    ): file_name
                    for mod_key, (db_path, file_name) in modules.items()
                }
                for fut in as_completed(futures):
                    fn, fcnt, local_deps = fut.result()
                    func_counts[fn] = fcnt
                    for pair, cnt in local_deps.items():
                        dep_counts[pair] += cnt

        for (src, tgt), count in dep_counts.items():
            edges.add((src, tgt, f"{count} calls"))

        if not no_cache and resolved_tracking:
            try:
                cache_result(
                    resolved_tracking,
                    _CROSS_DIAGRAM_CACHE_OP,
                    {
                        "version": _CROSS_DIAGRAM_CACHE_VER,
                        "source_fingerprint": fingerprint,
                        "edges": [list(e) for e in sorted(edges)],
                        "func_counts": func_counts,
                    },
                )
            except OSError:
                pass

    return edges, func_counts


def emit_mermaid(edges: set[tuple[str, str, str]], internal: set[str], external: set[str],
                 title: str = "", highlight_path: Optional[list[str]] = None) -> str:
    """Generate Mermaid flowchart source."""
    lines = ["graph LR"]
    if title:
        lines[0] = f"---\ntitle: {title}\n---\ngraph LR"

    # Define node styles
    seen_nodes = set()
    path_set = set(highlight_path) if highlight_path else set()

    for src, tgt, label in sorted(edges):
        src_id = _sanitize_mermaid_id(src)
        tgt_id = _sanitize_mermaid_id(tgt)

        # Define nodes with shapes (quoted labels safely handle C++ templates/punctuation)
        if src not in seen_nodes:
            seen_nodes.add(src)
            src_label = _escape_mermaid_label(src)
            if src in external:
                lines.append(f'    {src_id}[/"{src_label}"/]')
            else:
                lines.append(f'    {src_id}["{src_label}"]')
        if tgt not in seen_nodes:
            seen_nodes.add(tgt)
            tgt_label = _escape_mermaid_label(tgt)
            if tgt in external:
                lines.append(f'    {tgt_id}[/"{tgt_label}"/]')
            else:
                lines.append(f'    {tgt_id}["{tgt_label}"]')

        # Edge
        if label:
            edge_label = _escape_mermaid_label(label)
            lines.append(f'    {src_id} -->|"{edge_label}"| {tgt_id}')
        else:
            lines.append(f"    {src_id} --> {tgt_id}")

    # Style statements (one valid Mermaid style directive per node ID)
    for n in sorted(internal):
        if n in seen_nodes:
            lines.append(f"    style {_sanitize_mermaid_id(n)} fill:#d4edda,stroke:#28a745")
    for n in sorted(external):
        if n in seen_nodes:
            lines.append(f"    style {_sanitize_mermaid_id(n)} fill:#fff3cd,stroke:#ffc107")
    if highlight_path:
        styled_path: set[str] = set()
        for n in highlight_path:
            if n in seen_nodes and n not in styled_path:
                styled_path.add(n)
                lines.append(f"    style {_sanitize_mermaid_id(n)} fill:#cce5ff,stroke:#004085,stroke-width:3px")

    return "\n".join(lines)


def emit_dot(edges: set[tuple[str, str, str]], internal: set[str], external: set[str],
             title: str = "") -> str:
    """Generate DOT (Graphviz) source."""
    lines = [f'digraph "{title or "callgraph"}" {{']
    lines.append('    rankdir=LR;')
    lines.append('    node [shape=box, style=filled, fontname="Consolas"];')

    seen_nodes = set()
    for src, tgt, label in sorted(edges):
        for node in [src, tgt]:
            if node not in seen_nodes:
                seen_nodes.add(node)
                color = "#d4edda" if node in internal else "#fff3cd"
                lines.append(f'    {_sanitize_dot_id(node)} [fillcolor="{color}"];')

        edge_label = f' [label="{label}"]' if label else ""
        lines.append(f'    {_sanitize_dot_id(src)} -> {_sanitize_dot_id(tgt)}{edge_label};')

    lines.append("}")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate Mermaid or DOT diagrams of call graph subgraphs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("db_path", nargs="?", help="Path to the analysis DB (not needed for --cross-module)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--function", metavar="NAME", help="Generate subgraph from a function")
    group.add_argument("--id", "--function-id", dest="function_id", type=int,
                       help="Generate subgraph from a function by ID (preferred after initial lookup)")
    group.add_argument("--path", nargs=2, metavar=("SOURCE", "TARGET"), help="Generate path diagram")
    group.add_argument("--cross-module", action="store_true", help="Generate cross-module dependency diagram")
    parser.add_argument("--depth", type=int, default=2, help="Max depth for subgraph (default: 2)")
    parser.add_argument("--format", choices=["mermaid", "dot"], default="mermaid", help="Output format (default: mermaid)")
    parser.add_argument("--tracking-db", help="Path to analyzed_files.db (auto-detected)")
    parser.add_argument("--no-cache", action="store_true", help="Bypass cached cross-module dependency graph")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = safe_parse_args(parser)

    def _output(diagram: str, edges: set, internal: set, external: set, title: str) -> None:
        if args.json:
            emit_json({
                "status": "ok",
                "format": args.format,
                "title": title,
                "diagram": diagram,
                "edge_count": len(edges),
                "node_count": len(internal) + len(external),
                "internal_nodes": sorted(internal),
                "external_nodes": sorted(external),
            })
        else:
            print(diagram)

    if args.function or args.function_id:
        if not args.db_path:
            emit_error("db_path required for --function / --id", ErrorCode.INVALID_ARGS)
        label = args.function or f"ID={args.function_id}"
        edges, internal, external = build_subgraph(
            args.db_path, start_func=args.function,
            max_depth=args.depth, start_func_id=args.function_id,
        )
        title = f"Call graph from {label} (depth={args.depth})"
        diagram = emit_mermaid(edges, internal, external, title) if args.format == "mermaid" else emit_dot(edges, internal, external, title)
        _output(diagram, edges, internal, external, title)

    elif args.path:
        if not args.db_path:
            emit_error("db_path required for --path", ErrorCode.INVALID_ARGS)
        edges, internal, external, path = build_path_graph(args.db_path, args.path[0], args.path[1])
        title = f"Path: {args.path[0]} -> {args.path[1]}"
        diagram = emit_mermaid(edges, internal, external, title, highlight_path=path) if args.format == "mermaid" else emit_dot(edges, internal, external, title)
        _output(diagram, edges, internal, external, title)

    elif args.cross_module:
        edges, func_counts = build_cross_module_graph(args.tracking_db, no_cache=args.no_cache)
        title = "Cross-module dependencies"
        all_nodes = set()
        for s, t, _ in edges:
            all_nodes.add(s)
            all_nodes.add(t)
        diagram = emit_mermaid(edges, all_nodes, set(), title) if args.format == "mermaid" else emit_dot(edges, all_nodes, set(), title)
        _output(diagram, edges, all_nodes, set(), title)


if __name__ == "__main__":
    main()
