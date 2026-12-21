"""Search and traverse workflow artifacts across a DeepExtract workspace.

Read-only index over the durable outputs of AI scanners, finding ledgers,
and workspace runs. Each source keeps its own schema.
This module projects those schemas onto one compact record so an agent can
search by function, finding id, verdict, or bug class and then open the
source file.

Indexed locations (missing directories are empty, not errors):

- ``reports/**/*.findings.json``
- ``work/findings/*/batch_rounds.json`` and a sibling checkpoint when the
  ledger file is absent
- ``work/failure_mode_database.jsonl``
- ``work/runtime_observations.jsonl``
- ``.claude/workspace/<run>/manifest.json``, scanner leftovers that still
  have ``read_ledger.jsonl``, and the ``hook_runs`` directory

Loose files in ``.claude/workspace/`` are not indexed. Decompiled and assembly
blobs are not copied into records.

CLI::

    python .claude/helpers/workflow_artifacts.py catalog --json
    python .claude/helpers/workflow_artifacts.py search --function UxQuic --json
    python .claude/helpers/workflow_artifacts.py search --verdict TRIGGER_BLOCKED --store finding_ledger --json
    python .claude/helpers/workflow_artifacts.py show --finding-id HTTPSYS-LOGIC-009 --json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from helpers.errors import (  # noqa: E402
    ErrorCode,
    ScriptError,
    emit_error,
    safe_parse_args,
)
from helpers.json_output import emit_json  # noqa: E402
from helpers.module_name import normalize_module_stem  # noqa: E402
from helpers.progress import status_message  # noqa: E402

STORES = (
    "scanner_report",
    "finding_ledger",
    "failure_mode",
    "runtime_observation",
    "workspace_run",
)

_SCANNER_LIST_KEYS = (
    "true_positives",
    "false_positives",
    "false_leads",
    "unverified_findings",
    "overturned_false_leads",
    "unresolved_findings",
    "findings",
)

_KIND_BY_LIST = {
    "true_positives": "true_positive",
    "false_positives": "false_positive",
    "false_leads": "false_lead",
    "unverified_findings": "unverified",
    "overturned_false_leads": "overturned_false_lead",
    "unresolved_findings": "unresolved",
    "findings": "finding",
}

_EXPLICIT_FUNCTION_KEYS = (
    "primary_function",
    "function",
    "function_name",
    "entry_point",
    "producer_function",
)

_MAX_FUNCTIONS = 16
_MAX_ALIASES = 8
_SNIPPET_CHARS = 240
_TITLE_CHARS = 160
_MAX_WARNINGS = 20
_MAX_FILE_BYTES = 32 * 1024 * 1024
_DEFAULT_LIMIT = 40
_SHOW_LIMIT = 200

_SEARCH_FILTERS = (
    "function",
    "finding_id",
    "verdict",
    "bug_class",
    "module",
    "text",
    "kind",
    "store",
)


def default_workspace_root() -> Path:
    """Return the workspace root that contains ``.claude`` and ``reports``."""
    return Path(__file__).resolve().parents[2]


class _Index:
    """Shared warning log for one index pass."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.warning_count = 0
        self.warnings: list[dict[str, str]] = []

    def warn(self, path: Path, reason: str) -> None:
        self.warning_count += 1
        if len(self.warnings) < _MAX_WARNINGS:
            self.warnings.append({"path": rel_path(self.root, path), "reason": reason})


def rel_path(root: Path, path: Path) -> str:
    """Return *path* relative to *root* using forward slashes."""
    try:
        rel = path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        rel = path
    return rel.as_posix()


def _clip(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    text = " ".join(value.split())
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _first_str(obj: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _as_ident(value: str) -> str:
    text = value.strip()
    if not text or " " in text or "->" in text:
        return ""
    return text.rsplit("!", 1)[-1]


def _add_name(names: list[str], seen: set[str], value: Any, *, ident_only: bool) -> None:
    if not isinstance(value, str):
        return
    name = _as_ident(value) if ident_only else value.strip().rsplit("!", 1)[-1]
    if not name or name in seen or len(names) >= _MAX_FUNCTIONS:
        return
    seen.add(name)
    names.append(name)


def _component_field(obj: dict[str, Any], field: str) -> str:
    """Return a non-empty string from ``affected_component`` when that value is a dict."""
    component = obj.get("affected_component")
    if not isinstance(component, dict):
        return ""
    value = component.get(field)
    if isinstance(value, str) and value.strip():
        return value.strip()
    return ""


def collect_functions(obj: dict[str, Any]) -> list[str]:
    """Collect function names from the closed set of scanner and ledger keys."""
    names: list[str] = []
    seen: set[str] = set()
    for key in _EXPLICIT_FUNCTION_KEYS:
        _add_name(names, seen, obj.get(key), ident_only=False)
    _add_name(names, seen, _component_field(obj, "function"), ident_only=False)
    affected = obj.get("affected_functions")
    if isinstance(affected, list):
        for item in affected:
            _add_name(names, seen, item, ident_only=False)
    chain = obj.get("call_chain")
    if isinstance(chain, list):
        for item in chain:
            _add_name(names, seen, item, ident_only=True)
    citation = obj.get("assembly_citation")
    if isinstance(citation, dict):
        _add_name(names, seen, citation.get("function_name"), ident_only=False)
    return names


def primary_function(obj: dict[str, Any], functions: list[str]) -> str:
    """Pick the sink name using the report-comparison field order.

    ``function_name`` is included because freeform findings store the sink
    there. Prose call-chain entries are skipped.
    """
    explicit = _first_str(obj, ("primary_function", "function", "function_name"))
    if explicit:
        return explicit.rsplit("!", 1)[-1]
    nested = _component_field(obj, "function")
    if nested:
        return nested.rsplit("!", 1)[-1]
    chain = obj.get("call_chain")
    if isinstance(chain, list):
        for item in reversed(chain):
            if isinstance(item, str):
                ident = _as_ident(item)
                if ident:
                    return ident
    affected = obj.get("affected_functions")
    if isinstance(affected, list):
        for item in reversed(affected):
            if isinstance(item, str) and item.strip():
                return item.strip().rsplit("!", 1)[-1]
    entry = _first_str(obj, ("entry_point",))
    if entry:
        return entry.rsplit("!", 1)[-1]
    citation = obj.get("assembly_citation")
    if isinstance(citation, dict):
        cited = citation.get("function_name")
        if isinstance(cited, str) and cited.strip():
            return cited.strip().rsplit("!", 1)[-1]
    return functions[0] if functions else ""


def bug_class_of(obj: dict[str, Any]) -> str:
    return _first_str(
        obj,
        ("vulnerability_class", "vulnerability_type", "bug_class", "primary_bug_class"),
    )


def verdict_of(obj: dict[str, Any]) -> str:
    return _first_str(obj, ("skeptic_verdict", "terminal_verdict", "verdict", "last_verdict"))


def status_of(obj: dict[str, Any]) -> str:
    return _first_str(
        obj,
        ("hypothesis_status", "validation_status", "dismissal_verdict", "status"),
    )


def finding_id_of(obj: dict[str, Any]) -> str:
    return _first_str(obj, ("finding_id", "id", "hypothesis_id", "scanner_hypothesis_id"))


def aliases_of(obj: dict[str, Any], primary: str) -> list[str]:
    found: list[str] = []
    seen = {primary} if primary else set()
    for key in ("finding_id", "id", "hypothesis_id", "scanner_hypothesis_id", "source_finding"):
        value = obj.get(key)
        if isinstance(value, str) and value.strip() and value.strip() not in seen:
            if len(found) >= _MAX_ALIASES:
                break
            seen.add(value.strip())
            found.append(value.strip())
    return found


def snippet_of(obj: dict[str, Any]) -> str:
    return _clip(
        _first_str(
            obj,
            (
                "title",
                "description",
                "root_cause_summary",
                "observation",
                "defect_description",
                "why_dismissed",
                "failure_mode",
            ),
        ),
        _SNIPPET_CHARS,
    )


def _blank_record() -> dict[str, Any]:
    return {
        "store": "",
        "record_kind": "",
        "finding_id": "",
        "aliases": [],
        "function": "",
        "functions": [],
        "bug_class": "",
        "verdict": "",
        "status": "",
        "severity": "",
        "module": "",
        "scan_type": "",
        "title": "",
        "snippet": "",
        "path": "",
        "source_list": "",
        "round_verdicts": [],
    }


def _record_from_object(
    obj: dict[str, Any],
    *,
    store: str,
    record_kind: str,
    path: str,
    source_list: str = "",
    module: str = "",
    scan_type: str = "",
) -> dict[str, Any]:
    functions = collect_functions(obj)
    rec = _blank_record()
    rec.update(
        {
            "store": store,
            "record_kind": record_kind,
            "finding_id": finding_id_of(obj),
            "aliases": aliases_of(obj, finding_id_of(obj)),
            "function": primary_function(obj, functions),
            "functions": functions,
            "bug_class": bug_class_of(obj),
            "verdict": verdict_of(obj),
            "status": status_of(obj),
            "severity": _first_str(obj, ("severity", "overall_severity")),
            "module": module or _first_str(obj, ("module", "module_name")) or _component_field(obj, "binary"),
            "scan_type": scan_type,
            "title": _clip(_first_str(obj, ("title", "failure_mode", "goal")), _TITLE_CHARS),
            "snippet": snippet_of(obj),
            "path": path,
            "source_list": source_list,
        }
    )
    return rec


def _load_object(index: _Index, path: Path) -> dict[str, Any] | None:
    try:
        size = path.stat().st_size
    except OSError as exc:
        index.warn(path, type(exc).__name__)
        return None
    if size > _MAX_FILE_BYTES:
        index.warn(path, "too_large")
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        index.warn(path, type(exc).__name__)
        return None
    if not isinstance(data, dict):
        index.warn(path, "not_object")
        return None
    return data


def _item_identity(item: dict[str, Any]) -> tuple[str, str, str, str]:
    functions = collect_functions(item)
    return (
        finding_id_of(item),
        primary_function(item, functions),
        verdict_of(item),
        bug_class_of(item),
    )


def _iter_scanner_reports(index: _Index) -> Iterator[dict[str, Any]]:
    reports = index.root / "reports"
    if not reports.is_dir():
        return
    for path in sorted(reports.rglob("*.findings.json")):
        if not path.is_file():
            continue
        data = _load_object(index, path)
        if data is None:
            continue
        module = _first_str(data, ("module",))
        scan_type = _first_str(data, ("scan_type",))
        rel = rel_path(index.root, path)
        seen: set[tuple[str, str, str, str]] = set()
        for key in _SCANNER_LIST_KEYS:
            items = data.get(key)
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                identity = _item_identity(item)
                if key == "findings" and identity in seen:
                    continue
                seen.add(identity)
                yield _record_from_object(
                    item,
                    store="scanner_report",
                    record_kind=_KIND_BY_LIST[key],
                    path=rel,
                    source_list=key,
                    module=module,
                    scan_type=scan_type,
                )


def _round_verdicts(ledger: dict[str, Any]) -> list[str]:
    rounds = ledger.get("rounds")
    if not isinstance(rounds, list):
        return []
    verdicts: list[str] = []
    for item in rounds:
        if not isinstance(item, dict):
            continue
        verdict = item.get("verdict")
        if isinstance(verdict, str) and verdict.strip() and verdict.strip() not in verdicts:
            verdicts.append(verdict.strip())
    return verdicts


def _apply_checkpoint(rec: dict[str, Any], checkpoint: dict[str, Any]) -> None:
    if not rec["bug_class"]:
        rec["bug_class"] = bug_class_of(checkpoint)
    if not rec["verdict"]:
        rec["verdict"] = verdict_of(checkpoint)
    if not rec["function"]:
        functions = collect_functions(checkpoint)
        rec["function"] = primary_function(checkpoint, functions)
        if not rec["functions"]:
            rec["functions"] = functions
    if not rec["module"]:
        rec["module"] = _first_str(checkpoint, ("module",))
    tier = checkpoint.get("tier")
    if isinstance(tier, int):
        rec["tier"] = tier


def _iter_finding_ledgers(index: _Index) -> Iterator[dict[str, Any]]:
    findings = index.root / "work" / "findings"
    if not findings.is_dir():
        return
    for entry in sorted(findings.iterdir()):
        if not entry.is_dir():
            continue
        ledger_path = entry / "batch_rounds.json"
        checkpoint_path = entry / "cognition_checkpoint.json"
        if ledger_path.is_file():
            data = _load_object(index, ledger_path)
            if data is None:
                continue
            rec = _record_from_object(
                data,
                store="finding_ledger",
                record_kind="ledger",
                path=rel_path(index.root, ledger_path),
                source_list="batch_rounds",
            )
            rec["round_verdicts"] = _round_verdicts(data)
            completed = data.get("rounds_completed")
            rounds_max = data.get("rounds_max")
            if checkpoint_path.is_file():
                checkpoint = _load_object(index, checkpoint_path)
                if checkpoint is not None:
                    _apply_checkpoint(rec, checkpoint)
                    rec["checkpoint_path"] = rel_path(index.root, checkpoint_path)
            if not rec["finding_id"]:
                rec["finding_id"] = entry.name
            rec["snippet"] = _clip(
                f"rounds {completed}/{rounds_max} terminal {rec['verdict'] or 'none'}",
                _SNIPPET_CHARS,
            )
            yield rec
            continue
        if checkpoint_path.is_file():
            checkpoint = _load_object(index, checkpoint_path)
            if checkpoint is None:
                continue
            rec = _record_from_object(
                checkpoint,
                store="finding_ledger",
                record_kind="checkpoint",
                path=rel_path(index.root, checkpoint_path),
                source_list="cognition_checkpoint",
            )
            if not rec["finding_id"]:
                rec["finding_id"] = entry.name
            yield rec


def _iter_jsonl(index: _Index, path: Path, store: str, record_kind: str) -> Iterator[dict[str, Any]]:
    if not path.is_file():
        return
    rel = rel_path(index.root, path)
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeError) as exc:
        index.warn(path, type(exc).__name__)
        return
    for line_no, line in enumerate(lines, start=1):
        text = line.strip()
        if not text:
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            index.warn(path, f"JSONDecodeError:{line_no}")
            continue
        if not isinstance(data, dict):
            index.warn(path, f"not_object:{line_no}")
            continue
        rec = _record_from_object(
            data,
            store=store,
            record_kind=record_kind,
            path=rel,
            source_list=f"line:{line_no}",
        )
        if store == "failure_mode":
            constraint = data.get("constraint_class")
            if isinstance(constraint, str):
                rec["status"] = constraint.strip()
            if not rec["finding_id"]:
                source = data.get("finding_id")
                if isinstance(source, str):
                    rec["finding_id"] = source.strip()
        if store == "runtime_observation":
            source = data.get("source_finding")
            if isinstance(source, str) and source.strip():
                if rec["finding_id"] and rec["finding_id"] != source.strip():
                    if source.strip() not in rec["aliases"]:
                        rec["aliases"] = [source.strip(), *rec["aliases"]][:_MAX_ALIASES]
                else:
                    rec["finding_id"] = source.strip()
        yield rec


def _scanner_name_parts(dirname: str) -> tuple[str, str]:
    for marker in ("_logic_scan_", "_taint_scan_", "_memory_scan_", "_scan_"):
        if marker in dirname:
            module, rest = dirname.split(marker, 1)
            scan_type = marker.strip("_").split("_")[0]
            if scan_type == "scan" and rest:
                scan_type = rest.split("_", 1)[0]
            return module, scan_type
    return "", ""


def _iter_workspace_runs(index: _Index) -> Iterator[dict[str, Any]]:
    workspace = index.root / ".claude" / "workspace"
    if not workspace.is_dir():
        return
    try:
        entries = list(os.scandir(workspace))
    except OSError as exc:
        index.warn(workspace, type(exc).__name__)
        return
    for entry in sorted(entries, key=lambda item: item.name):
        if not entry.is_dir(follow_symlinks=False):
            continue
        run_dir = Path(entry.path)
        manifest = run_dir / "manifest.json"
        if manifest.is_file():
            data = _load_object(index, manifest)
            if data is None:
                continue
            rec = _record_from_object(
                data,
                store="workspace_run",
                record_kind="manifest",
                path=rel_path(index.root, manifest),
                source_list="manifest",
                module=_first_str(data, ("module_name", "module")),
            )
            rec["finding_id"] = _first_str(data, ("run_id",)) or entry.name
            steps = data.get("steps")
            step_names = list(steps)[:12] if isinstance(steps, dict) else []
            rec["snippet"] = _clip("steps: " + ", ".join(step_names), _SNIPPET_CHARS)
            if not rec["title"]:
                rec["title"] = _clip(_first_str(data, ("goal",)) or entry.name, _TITLE_CHARS)
            yield rec
            continue
        if (run_dir / "read_ledger.jsonl").is_file():
            module, scan_type = _scanner_name_parts(entry.name)
            rec = _blank_record()
            rec.update(
                {
                    "store": "workspace_run",
                    "record_kind": "scanner_leftover",
                    "title": entry.name,
                    "module": module,
                    "scan_type": scan_type,
                    "path": rel_path(index.root, run_dir),
                    "source_list": "read_ledger",
                    "snippet": "run directory has read_ledger.jsonl and no manifest.json",
                }
            )
            yield rec
            continue
        if entry.name == "hook_runs":
            rec = _blank_record()
            rec.update(
                {
                    "store": "workspace_run",
                    "record_kind": "hook_telemetry",
                    "title": "hook_runs",
                    "path": rel_path(index.root, run_dir),
                    "source_list": "hook_runs",
                    "snippet": "grind-loop stop hook telemetry",
                }
            )
            yield rec


def iter_records(root: Path, *, stores: set[str] | None = None) -> tuple[_Index, Iterator[dict[str, Any]]]:
    """Yield compact records from the selected stores.

    The iterator must be consumed before ``index.warning_count`` is final,
    because warnings are recorded while records are produced.
    """
    index = _Index(root)
    selected = set(STORES) if stores is None else stores

    def _generate() -> Iterator[dict[str, Any]]:
        if "scanner_report" in selected:
            yield from _iter_scanner_reports(index)
        if "finding_ledger" in selected:
            yield from _iter_finding_ledgers(index)
        if "failure_mode" in selected:
            yield from _iter_jsonl(
                index,
                root / "work" / "failure_mode_database.jsonl",
                "failure_mode",
                "failure_mode",
            )
        if "runtime_observation" in selected:
            yield from _iter_jsonl(
                index,
                root / "work" / "runtime_observations.jsonl",
                "runtime_observation",
                "observation",
            )
        if "workspace_run" in selected:
            yield from _iter_workspace_runs(index)

    return index, _generate()


def _backfill_by_finding_id(records: list[dict[str, Any]]) -> None:
    """Copy function, bug class, and module onto records that share a finding id.

    Finding ledgers often store only the id and the verdict. The scanner report
    for that id carries the function. Search
    still matches the ledger after this fill.
    """
    functions: dict[str, list[str]] = {}
    classes: dict[str, str] = {}
    modules: dict[str, str] = {}
    for rec in records:
        finding_id = rec.get("finding_id") or ""
        if not finding_id:
            continue
        bucket = functions.setdefault(finding_id, [])
        for name in (rec.get("function"), *(rec.get("functions") or [])):
            if isinstance(name, str) and name and name not in bucket and len(bucket) < _MAX_FUNCTIONS:
                bucket.append(name)
        if finding_id not in classes and rec.get("bug_class"):
            classes[finding_id] = rec["bug_class"]
        if finding_id not in modules and rec.get("module"):
            modules[finding_id] = rec["module"]
    for rec in records:
        finding_id = rec.get("finding_id") or ""
        if not finding_id:
            continue
        names = functions.get(finding_id) or []
        if names and not rec.get("function"):
            rec["function"] = names[0]
        merged = list(rec.get("functions") or [])
        for name in names:
            if name not in merged and len(merged) < _MAX_FUNCTIONS:
                merged.append(name)
        rec["functions"] = merged
        if not rec.get("bug_class") and classes.get(finding_id):
            rec["bug_class"] = classes[finding_id]
        if not rec.get("module") and modules.get(finding_id):
            rec["module"] = modules[finding_id]


def _require_root(root: Path) -> None:
    if not root.is_dir():
        raise ScriptError(f"Workspace root not found: {root}", ErrorCode.NOT_FOUND)


def catalog_workflow_artifacts(root: Path | None = None) -> dict[str, Any]:
    """Count files and records in each workflow store."""
    root = (root or default_workspace_root()).resolve()
    _require_root(root)
    counts = {store: {"records": 0} for store in STORES}
    index, records = iter_records(root)
    for rec in records:
        counts[rec["store"]]["records"] += 1
    return {
        "root": str(root),
        "stores": counts,
        "warning_count": index.warning_count,
        "warnings": index.warnings,
    }


def _contains(needle: str, values: list[Any]) -> bool:
    folded = needle.casefold()
    for value in values:
        if isinstance(value, str) and folded in value.casefold():
            return True
    return False


def _matches(rec: dict[str, Any], filters: dict[str, str]) -> bool:
    store = filters.get("store") or ""
    if store and rec["store"] != store:
        return False
    kind = filters.get("kind") or ""
    if kind and rec["record_kind"] != kind:
        return False
    function = filters.get("function") or ""
    if function and not _contains(function, [rec.get("function") or "", *(rec.get("functions") or [])]):
        return False
    finding_id = filters.get("finding_id") or ""
    if finding_id and not _contains(
        finding_id,
        [rec.get("finding_id") or "", *(rec.get("aliases") or [])],
    ):
        return False
    verdict = filters.get("verdict") or ""
    if verdict:
        folded = verdict.casefold()
        candidates = [rec.get("verdict") or "", *(rec.get("round_verdicts") or [])]
        if not any(isinstance(item, str) and item.casefold() == folded for item in candidates):
            return False
    bug_class = filters.get("bug_class") or ""
    if bug_class and bug_class.casefold() not in (rec.get("bug_class") or "").casefold():
        return False
    module = filters.get("module") or ""
    if module:
        rec_mod = rec.get("module") or ""
        if (
            module.casefold() not in rec_mod.casefold()
            and normalize_module_stem(module) not in normalize_module_stem(rec_mod)
        ):
            return False
    text = filters.get("text") or ""
    if text:
        blob = " ".join(
            str(rec.get(key) or "")
            for key in ("title", "snippet", "function", "finding_id", "bug_class", "verdict", "status", "module")
        )
        blob += " " + " ".join(rec.get("functions") or [])
        if text.casefold() not in blob.casefold():
            return False
    return True


def search_workflow_artifacts(
    root: Path | None = None,
    *,
    limit: int = _DEFAULT_LIMIT,
    **filters: str,
) -> dict[str, Any]:
    """Return compact records that match every supplied filter.

    ``verdict`` is an exact, case-insensitive match against the record
    verdict or a ledger round verdict. ``bug_class``, ``function``,
    ``finding_id``, ``module``, and ``text`` are case-insensitive
    substrings. ``text`` searches the compact card, not source-file bodies.
    Records that share a finding id inherit a missing function, bug class, or
    module from another store before filtering.
    """
    root = (root or default_workspace_root()).resolve()
    _require_root(root)
    if limit < 1:
        raise ScriptError("limit must be >= 1", ErrorCode.INVALID_ARGS)
    active = {key: value for key, value in filters.items() if key in _SEARCH_FILTERS and value}
    if not active:
        raise ScriptError(
            "search requires at least one filter: "
            + ", ".join(_SEARCH_FILTERS),
            ErrorCode.INVALID_ARGS,
        )
    index, records = iter_records(root)
    materialized = list(records)
    _backfill_by_finding_id(materialized)
    hits: list[dict[str, Any]] = []
    match_count = 0
    for rec in materialized:
        if not _matches(rec, active):
            continue
        match_count += 1
        if len(hits) < limit:
            hits.append(rec)
    return {
        "root": str(root),
        "filters": active,
        "hit_count": len(hits),
        "match_count": match_count,
        "truncated": match_count > limit,
        "warning_count": index.warning_count,
        "warnings": index.warnings,
        "hits": hits,
    }


def _sibling_dirs(root: Path, hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    listed: list[dict[str, Any]] = []
    for hit in hits:
        if hit["store"] != "finding_ledger":
            continue
        parent = (root / hit["path"]).parent
        key = rel_path(root, parent)
        if key in seen or not parent.is_dir():
            continue
        seen.add(key)
        names = sorted(item.name for item in parent.iterdir() if item.is_file())[:40]
        listed.append({"path": key, "files": names})
    return listed


def _id_equals(rec: dict[str, Any], query: str) -> bool:
    folded = query.casefold()
    names = [rec.get("finding_id") or "", *(rec.get("aliases") or [])]
    return any(isinstance(name, str) and name.casefold() == folded for name in names)


def show_workflow_artifact(
    root: Path | None = None,
    *,
    finding_id: str,
    limit: int = _SHOW_LIMIT,
) -> dict[str, Any]:
    """Collect records whose finding id or alias equals *finding_id*.

    Equality is case-insensitive and is applied to the full backfilled stream
    before ``limit``. Prefix ids that merely contain the query are omitted.
    """
    if not finding_id or not finding_id.strip():
        raise ScriptError("finding_id is required", ErrorCode.INVALID_ARGS)
    if limit < 1:
        raise ScriptError("limit must be >= 1", ErrorCode.INVALID_ARGS)
    root = (root or default_workspace_root()).resolve()
    _require_root(root)
    query = finding_id.strip()
    index, records = iter_records(root)
    materialized = list(records)
    _backfill_by_finding_id(materialized)
    hits: list[dict[str, Any]] = []
    match_count = 0
    for rec in materialized:
        if not _id_equals(rec, query):
            continue
        match_count += 1
        if len(hits) < limit:
            hits.append(rec)
    by_store: dict[str, list[dict[str, Any]]] = {store: [] for store in STORES}
    for hit in hits:
        by_store[hit["store"]].append(hit)
    by_store = {store: rows for store, rows in by_store.items() if rows}
    return {
        "root": str(root),
        "finding_id": query,
        "hit_count": len(hits),
        "match_count": match_count,
        "truncated": match_count > limit,
        "warning_count": index.warning_count,
        "warnings": index.warnings,
        "by_store": by_store,
        "siblings": _sibling_dirs(root, hits),
    }


def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--root",
        default=None,
        help="Workspace root. Defaults to the repo that contains this helper.",
    )
    common.add_argument("--json", action="store_true", help="Emit one JSON document on stdout.")
    parser = argparse.ArgumentParser(
        description="Search workflow artifacts produced by scanners and analysis runs.",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("catalog", parents=[common], help="Count records in each store.")

    search = sub.add_parser("search", parents=[common], help="Filter compact records.")
    search.add_argument("--store", choices=STORES)
    search.add_argument("--kind", help="Record kind, for example true_positive or ledger.")
    search.add_argument("--function")
    search.add_argument("--finding-id")
    search.add_argument("--verdict", help="Exact match against verdict or a ledger round verdict.")
    search.add_argument("--bug-class", help="Case-insensitive substring of the normalized bug class.")
    search.add_argument("--module")
    search.add_argument("--text", help="Substring of the compact card (title, snippet, ids, function).")
    search.add_argument("--limit", type=int, default=_DEFAULT_LIMIT)

    show = sub.add_parser("show", parents=[common], help="Group every store's records for one finding id.")
    show.add_argument("--finding-id", required=True)
    show.add_argument("--limit", type=int, default=_SHOW_LIMIT)
    return parser


def _root_from_args(args: argparse.Namespace) -> Path:
    if args.root:
        return Path(args.root)
    return default_workspace_root()


def _print_table(hits: list[dict[str, Any]]) -> None:
    if not hits:
        print("No matches.")
        return
    print(f"{'store':<22} {'kind':<18} {'id':<28} {'function':<28} {'verdict':<22} path")
    for hit in hits:
        print(
            f"{hit['store']:<22} {hit['record_kind']:<18} "
            f"{(hit['finding_id'] or '-')[:28]:<28} {(hit['function'] or '-')[:28]:<28} "
            f"{(hit['verdict'] or '-')[:22]:<22} {hit['path']}"
        )


def main(argv: list[str] | None = None) -> None:
    """CLI entry. Library callers should use the ``*_workflow_artifact*`` functions."""
    parser = _build_parser()
    args = safe_parse_args(parser, argv)
    root = _root_from_args(args)
    try:
        if args.command == "catalog":
            payload = catalog_workflow_artifacts(root)
        elif args.command == "search":
            payload = search_workflow_artifacts(
                root,
                limit=args.limit,
                store=args.store or "",
                kind=args.kind or "",
                function=args.function or "",
                finding_id=args.finding_id or "",
                verdict=args.verdict or "",
                bug_class=args.bug_class or "",
                module=args.module or "",
                text=args.text or "",
            )
            if payload["match_count"] == 0:
                emit_error(
                    "No workflow artifacts matched the filters",
                    ErrorCode.NO_DATA,
                )
        elif args.command == "show":
            payload = show_workflow_artifact(root, finding_id=args.finding_id, limit=args.limit)
            if payload["match_count"] == 0:
                emit_error(
                    f"No workflow artifacts matched finding id '{args.finding_id}'",
                    ErrorCode.NO_DATA,
                )
        else:
            emit_error(f"Unknown command: {args.command}", ErrorCode.INVALID_ARGS)
    except ScriptError as exc:
        emit_error(str(exc), exc.code)

    status_message(
        f"workflow artifacts {args.command}: "
        f"warnings={payload.get('warning_count', 0)}"
    )
    if args.json:
        emit_json(payload)
        return
    if args.command == "catalog":
        print(f"root: {payload['root']}")
        for store, counts in payload["stores"].items():
            print(f"{store}: {counts['records']}")
        print(f"warnings: {payload['warning_count']}")
        return
    print(
        f"matches: {payload['match_count']} shown: {payload['hit_count']} "
        f"truncated: {payload['truncated']}"
    )
    if args.command == "show":
        for store, hits in payload["by_store"].items():
            print(f"\n{store} ({len(hits)})")
            _print_table(hits)
        if payload["siblings"]:
            print("\nsiblings:")
            for item in payload["siblings"]:
                print(f"  {item['path']}: {', '.join(item['files'])}")
        return
    _print_table(payload["hits"])


if __name__ == "__main__":
    main()
