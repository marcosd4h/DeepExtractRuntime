#!/usr/bin/env python3
"""Generate a comprehensive reverse engineering report for a binary module.

Main orchestrator: runs all analyses and assembles a synthesized markdown report.

Usage:
    python .claude/skills/generate-re-report/scripts/generate_report.py <db_path>
    python .claude/skills/generate-re-report/scripts/generate_report.py <db_path> --output report.md
    python .claude/skills/generate-re-report/scripts/generate_report.py <db_path> --summary
    python .claude/skills/generate-re-report/scripts/generate_report.py <db_path> --top 20
    python .claude/skills/generate-re-report/scripts/generate_report.py <db_path> --json
"""

from __future__ import annotations

import argparse
import json
import sys
import textwrap
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (
    WORKSPACE_ROOT,
    classify_api,
    decode_rich_tool,
    fmt_count,
    fmt_pct,
    get_complexity_bucket,
    get_size_bucket,
    open_analysis_db,
    parse_json_safe,
    resolve_db_path,
    truncate_string,
)
from helpers.errors import ErrorCode, db_error_handler, emit_error, safe_parse_args
from helpers.function_index.index import is_library_function
from helpers.progress import status_message
from helpers.json_output import emit_json

# Import sub-analyzers
from analyze_imports import analyze_imports, analyze_exports, format_import_report, format_export_report
from analyze_strings import analyze_strings, format_string_report
from analyze_complexity import analyze_complexity, format_complexity_report
from analyze_topology import analyze_topology, format_topology_report


# ---------------------------------------------------------------------------
# Section generators
# ---------------------------------------------------------------------------

def _section_executive_summary(fi, func_count: int, import_result: dict,
                                complexity_result: dict, topology_result: dict) -> str:
    """Section 1: Executive Summary."""
    lines = ["# Reverse Engineering Report\n"]
    lines.append("## 1. Executive Summary\n")

    # Binary identity
    name = fi.file_name or "Unknown"
    desc = fi.file_description or ""
    company = fi.company_name or ""
    version = fi.file_version or fi.product_version or ""
    product = fi.product_name or ""

    identity_parts = [f"**{name}**"]
    if version:
        identity_parts.append(f"v{version}")
    if company:
        identity_parts.append(f"by {company}")
    lines.append(" ".join(identity_parts))
    if desc:
        lines.append(f"  \n_{desc}_\n")
    else:
        lines.append("")

    # Purpose assessment from import categories
    import_summary = import_result.get("summary", {})
    top_capabilities = list(import_summary.keys())[:5]
    if top_capabilities:
        cap_str = ", ".join(c.replace("_", " ") for c in top_capabilities)
        lines.append(f"**Primary capabilities**: {cap_str}")

    # Scale
    type_dist = complexity_result.get("distributions", {}).get("type", {})
    class_count = type_dist.get("class_method", 0)
    standalone_count = type_dist.get("standalone", 0)
    lines.append(
        f"**Scale**: {fmt_count(func_count, 'function')} "
        f"({fmt_count(class_count, 'class method')} + "
        f"{fmt_count(standalone_count, 'standalone function')})"
    )

    # Build info
    rich = parse_json_safe(fi.rich_header)
    if isinstance(rich, dict) and rich.get("present"):
        tools = rich.get("tools", [])
        if tools:
            # Find the main compiler tool
            compiler_info = ""
            for t in tools:
                if isinstance(t, dict):
                    pid = t.get("product_id", 0)
                    if pid in (104, 105, 255, 256, 257, 258, 259, 260):  # Utc C/C++
                        build = t.get("build_number", 0)
                        compiler_info = decode_rich_tool(pid, build)
                        break
            if compiler_info:
                lines.append(f"**Compiler**: {compiler_info}")

    if fi.pdb_path:
        lines.append(f"**PDB**: `{fi.pdb_path}`")

    # Export/entry count
    lines.append(f"**Exports/Entries**: {topology_result.get('export_count', 0)}")

    total_imports = import_result.get("total_imports", 0)
    total_modules = import_result.get("total_modules", 0)
    lines.append(f"**Imports**: {total_imports} functions from {total_modules} modules")
    lines.append("")

    return "\n".join(lines)


def _section_provenance(fi) -> str:
    """Section 2: Provenance & Build Environment."""
    lines = ["## 2. Provenance & Build Environment\n"]

    # Timestamps
    if fi.time_date_stamp_str:
        lines.append(f"**Compilation timestamp**: {fi.time_date_stamp_str}")
    if fi.file_modified_date_str:
        lines.append(f"**File modified date**: {fi.file_modified_date_str}")

    # PDB path analysis
    if fi.pdb_path:
        lines.append(f"**PDB path**: `{fi.pdb_path}`")
        pdb = fi.pdb_path
        # Extract developer machine name and source tree
        if ":\\" in pdb or ":/" in pdb:
            parts = pdb.replace("/", "\\").split("\\")
            if len(parts) > 2:
                drive_tree = "\\".join(parts[:4])
                lines.append(f"  - Source tree root: `{drive_tree}\\...`")
                if "os\\src\\" in pdb.lower() or "minkernel" in pdb.lower():
                    lines.append("  - **Windows OS component** (OS source tree detected)")

    # Rich header decode
    rich = parse_json_safe(fi.rich_header)
    if isinstance(rich, dict) and rich.get("present"):
        lines.append("\n### Rich Header (Build Toolchain)\n")
        tools = rich.get("tools", [])
        total_objects = rich.get("total_objects", 0)
        unique_tools = rich.get("unique_tools", 0)
        lines.append(f"**{unique_tools} unique tools**, **{total_objects} total object files**\n")

        if tools:
            lines.append("| Tool | Build | Objects | Description |")
            lines.append("|---|---|---|---|")
            for t in tools:
                if isinstance(t, dict):
                    pid = t.get("product_id", 0)
                    build = t.get("build_number", 0)
                    count = t.get("object_count", 0)
                    desc = decode_rich_tool(pid, build)
                    tool_name = t.get("tool_name", f"[{pid}]")
                    lines.append(f"| {tool_name} | {build} | {count} | {desc} |")
            lines.append("")
    elif isinstance(rich, dict):
        lines.append("\n**Rich header**: Not present")

    # .NET status
    if fi.is_net_assembly:
        clr = parse_json_safe(fi.clr_metadata)
        lines.append("\n### .NET Assembly")
        if isinstance(clr, dict):
            major = clr.get("major_runtime_version", "?")
            minor = clr.get("minor_runtime_version", "?")
            lines.append(f"- CLR version: {major}.{minor}")
            if clr.get("flags"):
                lines.append(f"- Flags: `{clr['flags']}`")
    else:
        lines.append("\n**Runtime**: Native (not .NET)")

    lines.append("")
    return "\n".join(lines)


def _summarize_segments(segments: list | None) -> dict:
    seg_items = []
    for s in (segments or []):
        if isinstance(s, dict):
            seg_items.append({
                k: v for k, v in s.items()
                if k != "data_blob" and not isinstance(v, (bytes, bytearray))
            })
    return {
        "segment_count": len(seg_items),
        "total_virtual_size": sum(
            (s.get("virtual_size") or 0)
            for s in seg_items
            if isinstance(s.get("virtual_size"), int)
        ),
        "segments": seg_items,
    }


def _summarize_load_config(lc_raw) -> dict:
    if not isinstance(lc_raw, dict):
        return {}
    return {
        "present": bool(lc_raw.get("present")),
        "size": lc_raw.get("size"),
        "security_cookie": lc_raw.get("security_cookie"),
        "guard_cf_check_function": lc_raw.get("guard_cf_check_function"),
        "guard_cf_dispatch": lc_raw.get("guard_cf_dispatch"),
        "guard_flags": lc_raw.get("guard_flags"),
        "guard_xfg_check_function": lc_raw.get("guard_xfg_check_function"),
        "guard_xfg_dispatch": lc_raw.get("guard_xfg_dispatch"),
        "guard_xfg_table_dispatch": lc_raw.get("guard_xfg_table_dispatch"),
        "se_handler_table": lc_raw.get("se_handler_table"),
        "se_handler_count": lc_raw.get("se_handler_count"),
    }


def _section_security(fi, segments: list | None = None) -> str:
    """Section 3: Binary Structure."""
    lines = ["## 3. Binary Structure\n"]

    pe_base = getattr(fi, "pe_image_base", None)
    ida_base = getattr(fi, "ida_image_base", None)
    if pe_base is not None or ida_base is not None:
        lines.append("### Image Bases\n")
        if pe_base is not None:
            lines.append(f"- PE Image Base: `0x{pe_base:X}`")
        if ida_base is not None:
            lines.append(f"- IDA Image Base: `0x{ida_base:X}`")
        lines.append("")

    # DLL Characteristics
    dll_chars = parse_json_safe(fi.dll_characteristics)
    if isinstance(dll_chars, dict):
        lines.append("### DLL Characteristics\n")
        active = [k for k, v in dll_chars.items() if v is True and k != "raw_value"]
        if active:
            lines.append("Active flags: " + ", ".join(f"`{f}`" for f in active))
        raw = dll_chars.get("raw_value")
        if raw:
            lines.append(f"  \nRaw value: `{raw}`")
        lines.append("")

    # Load Config (GS cookie, CFG, XFG)
    lc = _summarize_load_config(parse_json_safe(getattr(fi, "load_config", None)))
    if lc.get("present"):
        lines.append("### Load Configuration (CFG / XFG / Security Cookie)\n")
        if lc.get("security_cookie"):
            lines.append(f"- Security cookie: `{lc['security_cookie']}`")
        if lc.get("guard_cf_check_function") or lc.get("guard_cf_dispatch"):
            lines.append(
                f"- Control Flow Guard: check=`{lc.get('guard_cf_check_function')}`, "
                f"dispatch=`{lc.get('guard_cf_dispatch')}`, flags=`{lc.get('guard_flags')}`"
            )
        if any(lc.get(k) for k in ("guard_xfg_check_function", "guard_xfg_dispatch", "guard_xfg_table_dispatch")):
            lines.append(
                f"- Extended Flow Guard (XFG): check=`{lc.get('guard_xfg_check_function')}`, "
                f"dispatch=`{lc.get('guard_xfg_dispatch')}`, table=`{lc.get('guard_xfg_table_dispatch')}`"
            )
        lines.append("")

    # Data Directories & TLS Directory
    dd = parse_json_safe(getattr(fi, "data_directories", None))
    if isinstance(dd, dict):
        dirs = [
            d for d in (dd.get("directories") or [])
            if isinstance(d, dict) and (d.get("rva") or d.get("size"))
        ]
        if dirs:
            lines.append(f"### Active PE Data Directories ({len(dirs)})\n")
            for d in dirs:
                lines.append(f"- `{d.get('name', '?')}`: RVA=`0x{int(d.get('rva', 0)):X}`, size={d.get('size', 0)}")
            lines.append("")

    tls_dir = parse_json_safe(getattr(fi, "tls_directory", None))
    if isinstance(tls_dir, dict) and tls_dir.get("present"):
        lines.append("### TLS Directory\n")
        lines.append(f"- Callbacks EA: `{tls_dir.get('address_of_callbacks_ea')}`")
        lines.append(f"- Index EA: `{tls_dir.get('address_of_index_ea')}`")
        lines.append("")

    seg_summary = _summarize_segments(segments)
    if seg_summary["segment_count"] > 0:
        lines.append(
            f"### IDA Segments ({seg_summary['segment_count']} segments, "
            f"{seg_summary['total_virtual_size']:,} virtual bytes)\n"
        )
        for s in seg_summary["segments"][:20]:
            sname = s.get("name", "?")
            vsize = s.get("virtual_size", 0)
            lines.append(f"- `{sname}`: {vsize:,} bytes")
        lines.append("")

    # Section permissions
    sections = parse_json_safe(fi.sections) or []
    if sections:
        anomalies = []
        for sec in sections:
            if isinstance(sec, dict):
                name = sec.get("name", "?")
                w = sec.get("writable", False)
                x = sec.get("executable", False)
                if w and x:
                    anomalies.append(f"`{name}` (writable + executable)")
                standard = {".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc",
                            ".idata", ".edata", ".tls", ".bss", ".CRT", ".00cfg",
                            ".gfids", ".giats", ".didat", ".mrdata", ".retplne"}
                if name not in standard and not name.startswith("."):
                    anomalies.append(f"`{name}` (non-standard name)")

        if anomalies:
            lines.append("### Section Anomalies\n")
            for a in anomalies:
                lines.append(f"- {a}")
            lines.append("")

    return "\n".join(lines)


def _section_architecture(db_path: str, func_count: int) -> str:
    """Section 5: Internal Architecture."""
    lines = ["## 5. Internal Architecture\n"]

    with db_error_handler(db_path, "loading functions for architecture analysis"):
        with open_analysis_db(db_path) as db:
            all_funcs = db.get_all_functions()

    # Load function_index to skip library classes from hierarchy
    from _common import load_index_for_db
    function_index = load_index_for_db(db_path)
    library_names: set[str] = set()
    if function_index:
        library_names = {k for k, v in function_index.items() if is_library_function(v)}

    # Class hierarchy from function names (excluding library boilerplate)
    classes: dict[str, list[str]] = defaultdict(list)
    standalone = []
    named_count = 0
    unnamed_count = 0

    for func in all_funcs:
        fname = func.function_name or ""
        if fname.startswith("sub_"):
            unnamed_count += 1
        else:
            named_count += 1

        # Skip library functions from class hierarchy
        if fname in library_names:
            continue

        if "::" in fname:
            parts = fname.split("::")
            class_name = parts[0]
            method_name = "::".join(parts[1:])
            classes[class_name].append(method_name)
        else:
            standalone.append(fname)

    # Symbol quality
    lines.append(f"### Symbol Quality\n")
    lines.append(f"- Named functions: {named_count} ({fmt_pct(named_count, func_count)})")
    lines.append(f"- Unnamed (`sub_XXXX`): {unnamed_count} ({fmt_pct(unnamed_count, func_count)})")
    lines.append("")

    # Class hierarchy
    if classes:
        sorted_classes = sorted(classes.items(), key=lambda x: -len(x[1]))
        lines.append(f"### Class Hierarchy ({len(classes)} classes)\n")
        for cls_name, methods in sorted_classes[:25]:
            lines.append(f"- **{cls_name}** ({len(methods)} methods)")
            for m in sorted(methods)[:8]:
                lines.append(f"  - {m}")
            if len(methods) > 8:
                lines.append(f"  - _... +{len(methods) - 8} more_")
        if len(sorted_classes) > 25:
            lines.append(f"\n_... and {len(sorted_classes) - 25} more classes_")
        lines.append("")

    return "\n".join(lines)


def _section_anomalies(fi, db_path: str, complexity_result: dict) -> str:
    """Section 9: Notable Patterns & Anomalies."""
    lines = ["## 9. Notable Patterns & Anomalies\n"]

    # TLS callbacks
    tls = parse_json_safe(fi.tls_callbacks) or []
    if tls:
        lines.append(f"### TLS Callbacks ({len(tls)})\n")
        for cb in tls[:5]:
            if isinstance(cb, dict):
                name = cb.get("function_name", cb.get("address", "?"))
                threat = cb.get("threat_level", "MINIMAL")
                score = cb.get("threat_score", 0)
                lines.append(f"- `{name}` -- threat: {threat} (score: {score})")
        lines.append("")

    # Decompiler failures (functions with analysis errors)
    with_errors = complexity_result.get("with_errors", [])
    if with_errors:
        lines.append(f"### Analysis Errors ({len(with_errors)} functions)\n")
        for e in with_errors[:10]:
            ename = e.get("function_name", e.get("name", "?"))
            errors_str = "; ".join(str(err)[:60] for err in e["errors"][:2])
            lines.append(f"- `{ename}`: {errors_str}")
        if len(with_errors) > 10:
            lines.append(f"- _... and {len(with_errors) - 10} more_")
        lines.append("")

    # Very large functions
    by_size = complexity_result.get("by_size", [])
    huge_funcs = [f for f in by_size if f["instruction_count"] > 500]
    if huge_funcs:
        lines.append(f"### Unusually Large Functions ({len(huge_funcs)})\n")
        lines.append("Functions with >500 assembly instructions:\n")
        for f in huge_funcs[:10]:
            fname = f.get("function_name", f.get("name", "?"))
            lines.append(f"- `{fname}`: {f['instruction_count']} instructions")
        lines.append("")

    # Functions with many global writers
    by_globals = complexity_result.get("by_global_state", [])
    heavy_writers = [g for g in by_globals if g["writes"] > 5]
    if heavy_writers:
        lines.append(f"### Heavy Global State Writers ({len(heavy_writers)})\n")
        for g in heavy_writers[:10]:
            gname = g.get("function_name", g.get("name", "?"))
            lines.append(f"- `{gname}`: {g['writes']} writes, {g['reads']} reads")
        lines.append("")

    if not (tls or with_errors or huge_funcs or heavy_writers):
        lines.append("No notable anomalies detected.\n")

    return "\n".join(lines)


def _section_recommendations(import_result: dict, complexity_result: dict,
                              topology_result: dict, string_result: dict,
                              func_count: int) -> str:
    """Section 10: Recommended Focus Areas."""
    lines = ["## 10. Recommended Focus Areas\n"]

    # Top functions by combined metrics
    by_loops = complexity_result.get("by_loops", [])
    by_xrefs = complexity_result.get("by_xrefs", [])
    by_size = complexity_result.get("by_size", [])

    # Score each function: complexity + hub score + size
    func_scores: dict[str, float] = defaultdict(float)
    func_reasons: dict[str, list[str]] = defaultdict(list)

    for f in by_loops[:30]:
        func_scores[f["function_name"]] += f["loop_count"] * 2 + f["max_cyclomatic"]
        func_reasons[f["function_name"]].append(f"complex ({f['loop_count']} loops, cyclomatic {f['max_cyclomatic']})")

    for f in by_xrefs[:50]:
        func_scores[f["function_name"]] += f["hub_score"] * 0.5
        if f["hub_score"] > 20:
            func_reasons[f["function_name"]].append(f"hub ({f['inbound']} in, {f['outbound']} out)")

    for f in by_size[:30]:
        if f["instruction_count"] > 200:
            func_scores[f["function_name"]] += f["instruction_count"] * 0.01
            func_reasons[f["function_name"]].append(f"large ({f['instruction_count']} instructions)")

    top_funcs = sorted(func_scores.items(), key=lambda x: -x[1])[:10]

    if top_funcs:
        lines.append("### Priority Functions\n")
        lines.append("Ranked by combined complexity, connectivity, and size:\n")
        for i, (name, score) in enumerate(top_funcs, 1):
            reasons = "; ".join(func_reasons[name][:3])
            lines.append(f"{i}. **`{name}`** -- {reasons}")
        lines.append("")

    # Core classes (most methods)
    # We can approximate from complexity_result type distribution
    lines.append("### Skill Integration Suggestions\n")
    lines.append("Recommended follow-up analysis using additional skills:\n")

    # Check for many class methods
    type_dist = complexity_result.get("distributions", {}).get("type", {})
    if type_dist.get("class_method", 0) > 20:
        lines.append(f"- **batch-lift**: {type_dist['class_method']} class methods -- "
                     "consider batch-lifting entire classes together")

    # Entry point coverage
    entry_reach = topology_result.get("entry_reachability", [])
    if entry_reach:
        top_entry = entry_reach[0]
        lines.append(f"- **callgraph-tracer**: Entry `{top_entry['function_name']}` reaches "
                     f"{top_entry['reachable_count']} functions -- trace its call chain")

    # Dead code
    dead = topology_result.get("dead_code", [])
    if dead:
        lines.append(f"- **classify-functions**: {len(dead)} potential dead code functions -- "
                     "classify to determine analysis priority")

    lines.append("")

    # Entry points that cover most code
    if entry_reach:
        lines.append("### Entry Points by Coverage\n")
        lines.append("These exports/entries reach the most internal functions:\n")
        for e in entry_reach[:5]:
            ename = e.get("function_name", e.get("name", "?"))
            lines.append(f"- `{ename}`: reaches {e['reachable_count']} functions ({e['reachable_pct']})")
        lines.append("")

    # Functions needing assembly verification
    with_errors = complexity_result.get("with_errors", [])
    if with_errors:
        lines.append("### Functions Needing Assembly Verification\n")
        lines.append("These functions have analysis errors; manual assembly review is recommended:\n")
        for e in with_errors[:5]:
            ename = e.get("function_name", e.get("name", "?"))
            lines.append(f"- `{ename}`")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main report assembly
# ---------------------------------------------------------------------------

def generate_report(db_path: str, top_n: int = 10, summary_mode: bool = False,
                    *, no_cache: bool = False) -> str:
    """Generate the full RE report for a module.

    Args:
        db_path: Path to individual analysis DB
        top_n: Number of items in ranked tables
        summary_mode: If True, generate abbreviated report (sections 1, 3, 4, 10 only)
        no_cache: Bypass all sub-analyzer caches

    Returns:
        Complete markdown report string
    """
    resolved = resolve_db_path(db_path)

    # Load file info
    with db_error_handler(db_path, "loading module data for report"):
        with open_analysis_db(db_path) as db:
            fi = db.get_file_info()
            func_count = db.count_functions()
            segments = db.get_segments() if hasattr(db, "get_segments") else []

    if not fi:
        return "# Error\n\nNo file_info found in database."

    # Run all sub-analyses
    import_result = analyze_imports(db_path, no_cache=no_cache)
    export_result = analyze_exports(db_path)
    complexity_result = analyze_complexity(db_path, no_cache=no_cache)
    topology_result = analyze_topology(db_path, no_cache=no_cache)

    sections = []

    # Store db_path on fi for _section_executive_summary workaround
    # (fi is a frozen dataclass, so we pass db_path separately)

    # Section 1: Executive Summary
    sections.append(_section_executive_summary(fi, func_count, import_result,
                                                complexity_result, topology_result))

    if not summary_mode:
        # Section 2: Provenance & Build
        sections.append(_section_provenance(fi))

    # Section 3: Binary Structure
    sections.append(_section_security(fi, segments=segments))

    # Section 4: External Interface
    sections.append("## 4. External Interface (Import/Export Analysis)\n")
    sections.append(format_import_report(import_result, include_delay=True))
    sections.append(format_export_report(export_result))

    if not summary_mode:
        # Section 5: Internal Architecture
        sections.append(_section_architecture(db_path, func_count))

        # Section 6: Complexity Hotspots
        sections.append(format_complexity_report(complexity_result, top_n=top_n))

        # Section 7: String Intelligence
        string_result = analyze_strings(db_path, no_cache=no_cache)
        sections.append(format_string_report(string_result, top_n=top_n))

        # Section 8: Cross-Reference Topology
        sections.append(format_topology_report(topology_result, top_n=top_n))

        # Section 9: Notable Patterns & Anomalies
        sections.append(_section_anomalies(fi, db_path, complexity_result))
    else:
        string_result = {"categories": {}, "summary": {}}

    # Section 10: Recommended Focus Areas
    sections.append(_section_recommendations(import_result, complexity_result,
                                              topology_result, string_result, func_count))

    # Footer
    sections.append("---\n")
    sections.append(f"_Report generated at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} "
                   f"by generate-re-report skill_\n")
    sections.append(f"_Database: `{resolved}`_\n")

    return "\n".join(sections)


def generate_report_json(db_path: str, *, no_cache: bool = False) -> dict:
    """Generate a JSON report with all analysis data."""
    resolved = resolve_db_path(db_path)

    with db_error_handler(db_path, "loading module data for JSON report"):
        with open_analysis_db(db_path) as db:
            fi = db.get_file_info()
            func_count = db.count_functions()
            segments = db.get_segments() if hasattr(db, "get_segments") else []

    if not fi:
        emit_error("No file_info found in database", ErrorCode.NO_DATA)

    import_result = analyze_imports(db_path, no_cache=no_cache)
    export_result = analyze_exports(db_path)
    complexity_result = analyze_complexity(db_path, no_cache=no_cache)
    topology_result = analyze_topology(db_path, no_cache=no_cache)
    string_result = analyze_strings(db_path, no_cache=no_cache)
    lc_parsed = parse_json_safe(getattr(fi, "load_config", None))

    return {
        "module": fi.file_name,
        "db_path": resolved,
        "generated_at": datetime.now().isoformat(),
        "function_count": func_count,
        "pe_image_base": getattr(fi, "pe_image_base", None),
        "ida_image_base": getattr(fi, "ida_image_base", None),
        "data_directories": parse_json_safe(getattr(fi, "data_directories", None)),
        "tls_directory": parse_json_safe(getattr(fi, "tls_directory", None)),
        "load_config": _summarize_load_config(lc_parsed),
        "segments": _summarize_segments(segments),
        "basic_info": {
            "file_name": fi.file_name,
            "file_description": fi.file_description,
            "company_name": fi.company_name,
            "file_version": fi.file_version,
            "product_name": fi.product_name,
            "pdb_path": fi.pdb_path,
            "is_net_assembly": fi.is_net_assembly,
            "compilation_timestamp": fi.time_date_stamp_str,
            "pe_image_base": getattr(fi, "pe_image_base", None),
            "ida_image_base": getattr(fi, "ida_image_base", None),
        },
        "security": {
            "dll_characteristics": parse_json_safe(fi.dll_characteristics),
            "security_features": parse_json_safe(getattr(fi, "security_features", None)),
            "load_config": _summarize_load_config(lc_parsed),
        },
        "imports": import_result,
        "exports": export_result,
        "complexity": complexity_result,
        "topology": topology_result,
        "strings": string_result,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Generate a comprehensive RE report for a binary module"
    )
    parser.add_argument("db_path", help="Path to individual analysis DB")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Write report to file (default: stdout)")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("--summary", action="store_true",
                        help="Brief mode: sections 1, 3, 4, 10 only")
    parser.add_argument("--top", type=int, default=10,
                        help="Show top N in ranked tables (default: 10)")
    parser.add_argument("--no-cache", action="store_true",
                        help="Bypass all sub-analyzer caches")
    args = safe_parse_args(parser)

    if args.json:
        result = generate_report_json(args.db_path, no_cache=args.no_cache)
        if args.output:
            out_path = Path(args.output)
            if not out_path.is_absolute():
                out_path = WORKSPACE_ROOT / args.output
            out_path.parent.mkdir(parents=True, exist_ok=True)
            wrapped = {"status": "ok"}
            wrapped.update(result)
            out_path.write_text(json.dumps(wrapped, indent=2, default=str), encoding="utf-8")
            status_message(f"Report written to {out_path}")
        else:
            emit_json(result, default=str)
    else:
        output = generate_report(args.db_path, top_n=args.top,
                                 summary_mode=args.summary, no_cache=args.no_cache)
        if args.output:
            out_path = Path(args.output)
            if not out_path.is_absolute():
                out_path = WORKSPACE_ROOT / args.output
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(output, encoding="utf-8")
            status_message(f"Report written to {out_path}")
        else:
            print(output)


if __name__ == "__main__":
    main()
