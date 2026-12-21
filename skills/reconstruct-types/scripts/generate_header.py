#!/usr/bin/env python3
"""Generate compilable C/C++ header files from type reconstruction data.

Usage:
    python generate_header.py <db_path> --class <ClassName> [--output <path>]
    python generate_header.py <db_path> --all [--output <path>]
    python generate_header.py <db_path> --from-json <scan_output.json> [--output <path>]

Examples:
    python generate_header.py extracted_dbs/appinfo_dll_e98d25a9e8.db --class CSecurityDescriptor
    python generate_header.py extracted_dbs/appinfo_dll_e98d25a9e8.db --all --output types.h
    python generate_header.py --from-json scan_results.json --output reconstructed.h

Output:
    C/C++ header with struct definitions, padding for gaps, and offset comments.
    Includes forward declarations and per-field source annotations.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))
from _common import IDA_TO_C_TYPE, SIZE_TO_C_TYPE, WORKSPACE_ROOT, resolve_db_path
from helpers.db_paths import workspace_root_from_analysis_db
from helpers.errors import ErrorCode, emit_error, safe_parse_args
from helpers.json_output import emit_json
from helpers.progress import status_message

from scan_struct_fields import scan_module
from extract_class_hierarchy import extract_hierarchy


def _strip_c_comments_and_literals(source: str) -> str:
    """Remove C/C++ comments and string/char literals while preserving layout."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            out.append(" ")
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n and source[i] != quote:
                if source[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_baseline_header_types(header_path: Path) -> set[str]:
    """Deterministically extract defined struct/union tags and typedef aliases.

    Handles nested structs/unions via an explicit brace-depth scanner and
    strictly ignores forward declarations (``struct Foo;``).
    """
    raw = header_path.read_text(encoding="utf-8-sig", errors="replace")
    clean = _strip_c_comments_and_literals(raw)
    clean = "\n".join(
        "" if line.lstrip().startswith("#") else line
        for line in clean.splitlines()
    )

    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*|[{}();,*]", clean)
    defined: set[str] = set()
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        is_typedef = False
        if tok == "typedef":
            is_typedef = True
            i += 1
            if i >= n:
                break
            tok = tokens[i]

        if tok in ("struct", "union"):
            i += 1
            tag: str | None = None
            if i < n and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", tokens[i]):
                tag = tokens[i]
                i += 1
            if i < n and tokens[i] == "{":
                if tag:
                    defined.add(tag)
                depth = 1
                i += 1
                while i < n and depth > 0:
                    if tokens[i] == "{":
                        depth += 1
                    elif tokens[i] == "}":
                        depth -= 1
                    i += 1
                if is_typedef:
                    ptr_depth = 0
                    while i < n and tokens[i] != ";":
                        t = tokens[i]
                        if t == "*":
                            ptr_depth += 1
                        elif t == ",":
                            ptr_depth = 0
                        elif ptr_depth == 0 and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", t):
                            defined.add(t)
                        i += 1
                continue
        i += 1
    return defined


def discover_baseline_headers(workspace_root: Path) -> list[Path]:
    """Return sorted regular ``.h`` files under ``<workspace_root>/tools/*/include/``."""
    tools_dir = workspace_root / "tools"
    if not tools_dir.is_dir():
        return []
    found: list[Path] = []
    for cand in sorted(tools_dir.glob("*/include/*.h"), key=lambda p: p.as_posix().lower()):
        if not cand.is_file() or cand.is_symlink():
            continue
        try:
            cand.resolve().relative_to(tools_dir.resolve())
        except (OSError, ValueError):
            continue
        found.append(cand.resolve())
    return found


def _format_include_path(header_path: Path, workspace_root: Path | None) -> str:
    if workspace_root is not None:
        try:
            return header_path.resolve().relative_to(workspace_root.resolve()).as_posix()
        except (OSError, ValueError):
            pass
    return header_path.resolve().as_posix()


def _field_c_type(field: dict) -> str:
    """Determine the best C type for a field."""
    for t in field.get("access_types", []):
        if t in IDA_TO_C_TYPE:
            return IDA_TO_C_TYPE[t]
    return SIZE_TO_C_TYPE.get(field.get("size", 8), f"uint8_t /* {field.get('size', '?')}B */")


def generate_struct(type_name: str, fields: list[dict], source_count: int) -> str:
    """Generate a C struct definition from field data."""
    lines = [
        f"/**",
        f" * {type_name} -- Reconstructed from {source_count} function(s)",
        f" * Field names are auto-generated placeholders based on byte offset.",
        f" */",
        f"struct {type_name} {{",
    ]

    current_offset = 0
    for field in fields:
        offset = field["byte_offset"]
        size = field["size"]
        c_type = _field_c_type(field)
        sources = field.get("source_functions", [])

        # Padding for gaps between known fields
        if offset > current_offset:
            gap = offset - current_offset
            pad_name = f"_unknown_{current_offset:02X}"
            pad_def = f"    uint8_t {pad_name}[0x{gap:X}];"
            pad_cmt = f"// +0x{current_offset:02X} .. +0x{offset - 1:02X}"
            lines.append(f"{pad_def:<44}{pad_cmt}")

        # Field definition
        field_name = f"field_{offset:02X}"
        src_cmt = ", ".join(sources[:3])
        if len(sources) > 3:
            src_cmt += f" (+{len(sources) - 3})"
        field_def = f"    {c_type} {field_name};"
        field_cmt = f"// +0x{offset:02X} ({size}B) [{src_cmt}]"
        lines.append(f"{field_def:<44}{field_cmt}")

        current_offset = offset + size

    lines.append(f"}};  // total known size >= 0x{current_offset:X} ({current_offset} bytes)")
    lines.append("")
    return "\n".join(lines)


def generate_header_file(
    module_name: str,
    merged_types: dict,
    hierarchy: dict | None = None,
    *,
    baseline_headers: list[tuple[str, set[str]]] | None = None,
    emit_overlapping: bool = False,
) -> str:
    """Generate a complete .h header file from merged type data."""
    guard = f"__{module_name.upper().replace('.', '_').replace(' ', '_')}_TYPES_H__"
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    baseline_map: dict[str, str] = {}
    include_paths: list[str] = []
    if baseline_headers:
        for inc_path, type_names in baseline_headers:
            include_paths.append(inc_path)
            for tname in type_names:
                baseline_map.setdefault(tname, inc_path)

    lines = [
        f"#pragma once",
        f"#ifndef {guard}",
        f"#define {guard}",
        f"",
        f"/*",
        f" * Auto-generated type definitions from DeepExtractIDA analysis",
        f" * Module : {module_name}",
        f" * Generated: {ts}",
        f" * Tool   : reconstruct-types skill",
        f" *",
        f" * WARNING: Struct layouts are inferred from decompiled memory access",
        f" * patterns. Field names are placeholders -- review and rename.",
        f" * Padding regions (_unknown_XX) represent gaps between known fields.",
        f" */",
        f"",
        f"#include <stdint.h>",
        f"#include <stdbool.h>",
    ]
    if include_paths:
        lines.append("")
        lines.append("/* Workspace baseline headers */")
        for inc in include_paths:
            lines.append(f'#include "{inc}"')
    lines.append("")

    # Separate named types from anonymous ones
    named = sorted(k for k in merged_types if not k.startswith("_anon_"))
    anon = sorted(k for k in merged_types if k.startswith("_anon_"))

    emitted_named = [
        name for name in named
        if emit_overlapping or name not in baseline_map
    ]

    # Forward declarations (skip baseline-defined types to avoid redefinition)
    if emitted_named:
        lines.append("/* Forward declarations */")
        for name in emitted_named:
            lines.append(f"struct {name};")
        lines.append("")

    # Named struct definitions
    for name in named:
        td = merged_types[name]
        if name in baseline_map and not emit_overlapping:
            lines.append(
                f"/* struct {name}: defined in baseline header \"{baseline_map[name]}\" "
                "(omitted to prevent redefinition; pass --emit-overlapping to include) */"
            )
            lines.append("")
            continue
        lines.append(generate_struct(name, td["fields"], td.get("total_source_functions", 0)))

    # Anonymous / unresolved types
    if anon:
        lines.extend([
            "/* ============================================================",
            " * Unresolved / Anonymous Types",
            " * (base variable type could not be determined)",
            " * ============================================================ */",
            "",
        ])
        for name in anon:
            td = merged_types[name]
            lines.append(generate_struct(name, td["fields"], td.get("total_source_functions", 0)))

    lines.append(f"#endif /* {guard} */")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate C/C++ header files from type reconstruction.",
    )
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--class", dest="class_name", help="Reconstruct a specific class")
    src_group.add_argument("--all", action="store_true", help="Reconstruct all discovered types")
    src_group.add_argument("--from-json", dest="json_path",
                           help="Load scan results from JSON file (output of scan_struct_fields.py --json)")
    parser.add_argument("db_path", nargs="?", help="Path to the individual analysis DB (not needed with --from-json)")
    parser.add_argument("--output", "-o", help="Output file path (default: stdout)")
    parser.add_argument(
        "--baseline-header",
        action="append",
        default=[],
        help="Path to an existing verified C header to include and avoid redefining (repeatable)",
    )
    parser.add_argument(
        "--discover-baseline-headers",
        action="store_true",
        help="Auto-discover verified C headers under <workspace_root>/tools/*/include/*.h",
    )
    parser.add_argument(
        "--workspace-root",
        default=None,
        help="Workspace root for --discover-baseline-headers (defaults to DB workspace or auto-detected root)",
    )
    parser.add_argument(
        "--emit-overlapping",
        action="store_true",
        help="Emit reconstructed struct bodies even when already defined in a baseline header",
    )
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = safe_parse_args(parser)

    if args.json_path:
        json_p = Path(args.json_path)
        if not json_p.exists():
            emit_error(f"JSON input not found: {json_p}", ErrorCode.NOT_FOUND)
        with open(json_p, "r", encoding="utf-8") as f:
            scan_result = json.load(f)
        module_name = scan_result.get("module", "unknown")
        resolved_db_path = None
    else:
        if not args.db_path:
            emit_error("db_path is required unless using --from-json", ErrorCode.INVALID_ARGS)
        resolved_db_path = resolve_db_path(args.db_path)
        status_message("Scanning for memory access patterns...")
        scan_result = scan_module(resolved_db_path, class_filter=args.class_name, all_classes=args.all)
        module_name = scan_result.get("module", "unknown")

    merged = scan_result.get("merged_types", {})
    if not merged:
        emit_error("No struct field accesses found.", ErrorCode.NO_DATA)

    eff_ws_root: Path | None = None
    if args.workspace_root:
        eff_ws_root = Path(args.workspace_root).resolve()
    elif resolved_db_path is not None:
        eff_ws_root = workspace_root_from_analysis_db(resolved_db_path) or WORKSPACE_ROOT.resolve()
    else:
        eff_ws_root = WORKSPACE_ROOT.resolve()

    header_paths: list[Path] = []
    seen_hdrs: set[Path] = set()
    for raw_hdr in args.baseline_header or []:
        hp = Path(raw_hdr)
        if not hp.is_absolute() and eff_ws_root is not None and not hp.exists():
            cand = eff_ws_root / hp
            if cand.exists():
                hp = cand
        if not hp.exists() or not hp.is_file():
            emit_error(f"Baseline header not found: {raw_hdr}", ErrorCode.NOT_FOUND)
        rhp = hp.resolve()
        if rhp not in seen_hdrs:
            seen_hdrs.add(rhp)
            header_paths.append(rhp)

    if args.discover_baseline_headers and eff_ws_root is not None:
        for hp in discover_baseline_headers(eff_ws_root):
            if hp not in seen_hdrs:
                seen_hdrs.add(hp)
                header_paths.append(hp)

    baseline_headers: list[tuple[str, set[str]]] = []
    all_baseline_types: set[str] = set()
    for hp in header_paths:
        inc_str = _format_include_path(hp, eff_ws_root)
        types_in_hdr = parse_baseline_header_types(hp)
        baseline_headers.append((inc_str, types_in_hdr))
        all_baseline_types.update(types_in_hdr)

    status_message(f"Generating header for {len(merged)} type(s)...")

    # Optionally enrich with hierarchy data
    hierarchy = None
    if resolved_db_path is not None and not args.json_path:
        hierarchy = extract_hierarchy(resolved_db_path, args.class_name)

    header = generate_header_file(
        module_name,
        merged,
        hierarchy,
        baseline_headers=baseline_headers or None,
        emit_overlapping=args.emit_overlapping,
    )

    if args.json:
        payload = {
            "status": "ok",
            "header": header,
            "type_count": len(merged),
            "class_name": args.class_name,
        }
        if baseline_headers:
            named_types = sorted(k for k in merged if not k.startswith("_anon_"))
            payload["baseline_headers"] = [inc for inc, _ in baseline_headers]
            payload["baseline_defined_types"] = sorted(
                t for t in named_types if t in all_baseline_types
            )
            payload["reconstructed_only_types"] = sorted(
                t for t in named_types if t not in all_baseline_types
            )
        emit_json(payload)
    elif args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(header, encoding="utf-8")
        status_message(f"Header written to {out}")
    else:
        print(header)


if __name__ == "__main__":
    main()
