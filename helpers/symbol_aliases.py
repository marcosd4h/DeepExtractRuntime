"""Generic read-only external symbol alias overlay for stripped binaries.

Discovers workspace-local ``tools/**/symbol_aliases.json`` manifests (schema
version 1) that map logical names (e.g., dispatch-table entries, protocol
handlers, or externally named routines) to virtual addresses for binaries
lacking public PDB symbols.

The helper is 100% workspace-agnostic: zero domain-specific keys or module
names are hardcoded here. Workspaces with no ``symbol_aliases.json`` files
fail open cleanly with zero overhead.

Expected manifest schema (``schema_version: 1``)::

    {
      "schema_version": 1,
      "build": "optional-build-string",
      "modules": {
        "module.exe": {
          "sha256": "optional-lowercase-64-hex",
          "image_base": "0x140000000",
          "aliases": [
            {
              "name": "LogicalHandlerName",
              "va": "0x1402178E0",
              "kind": "optional-category",
              "code": "optional-hex-code",
              "source": "optional-provenance"
            }
          ]
        }
      }
    }
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

_log = logging.getLogger(__name__)


@dataclass(frozen=True)
class SymbolAlias:
    """Single read-only external symbol alias entry."""

    name: str
    va: int
    kind: str = ""
    code: str = ""
    source: str = ""
    manifest_path: str = ""

    def to_dict(self, *, adjusted_va: int | None = None) -> dict[str, Any]:
        ea = self.va if adjusted_va is None else adjusted_va
        out: dict[str, Any] = {
            "name": self.name,
            "va": f"0x{ea:X}",
        }
        if self.kind:
            out["kind"] = self.kind
        if self.code:
            out["code"] = self.code
        if self.source:
            out["source"] = self.source
        if self.manifest_path:
            out["manifest"] = self.manifest_path
        return out


@dataclass
class ModuleAliasTable:
    """Indexed external symbol aliases for one module from one or more manifests."""

    module_key: str
    sha256: Optional[str] = None
    image_base: Optional[int] = None
    aliases: list[SymbolAlias] = field(default_factory=list)
    by_name: dict[str, list[SymbolAlias]] = field(default_factory=dict)
    by_va: dict[int, list[SymbolAlias]] = field(default_factory=dict)


# Process-level cache: resolved workspace_root -> (mtime_fingerprint, {mod_key: list[ModuleAliasTable]})
_ALIAS_CACHE: dict[str, tuple[tuple[tuple[str, float], ...], dict[str, list[ModuleAliasTable]]]] = {}


def invalidate_symbol_alias_cache() -> None:
    """Clear the in-process symbol alias cache (useful for tests)."""
    _ALIAS_CACHE.clear()


def _parse_int_ea(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        if value < 0:
            # Handle signed 64-bit SQLite INTEGER representation of high-half kernel EAs
            if value < -(1 << 63):
                return None
            return value & 0xFFFFFFFFFFFFFFFF
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            v = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
            if v < 0:
                if v < -(1 << 63):
                    return None
                return v & 0xFFFFFFFFFFFFFFFF
            return v
        except ValueError:
            return None
    return None


def _normalize_module_keys(module_name: str) -> set[str]:
    """Return normalized match keys for *module_name* (e.g., ``hvix64.exe`` and ``hvix64_exe``)."""
    raw = (module_name or "").strip().lower()
    if not raw:
        return set()
    keys = {raw}
    # Support stem-with-underscore DB naming ("hvix64_exe" <-> "hvix64.exe")
    for ext in (".exe", ".dll", ".sys", ".drv", ".ocx", ".cpl", ".efi"):
        us = "_" + ext[1:]
        if raw.endswith(ext):
            keys.add(raw[: -len(ext)] + us)
        elif raw.endswith(us):
            keys.add(raw[: -len(us)] + ext)
    return keys


def _is_contained(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _discover_manifests(workspace_root: Path) -> list[Path]:
    tools_dir = workspace_root / "tools"
    if not tools_dir.is_dir():
        return []
    manifests: list[Path] = []
    for cand in sorted(tools_dir.rglob("symbol_aliases.json"), key=lambda p: p.as_posix().lower()):
        if not cand.is_file() or cand.is_symlink():
            continue
        if not _is_contained(cand, tools_dir):
            continue
        manifests.append(cand.resolve())
    return manifests


def _load_workspace_manifests(workspace_root: Path) -> dict[str, list[ModuleAliasTable]]:
    resolved_ws = workspace_root.resolve()
    ws_key = str(resolved_ws)
    manifests = _discover_manifests(resolved_ws)
    fp_items: list[tuple[str, float]] = []
    for m in manifests:
        try:
            fp_items.append((str(m), m.stat().st_mtime))
        except OSError:
            continue
    fingerprint = tuple(fp_items)

    cached = _ALIAS_CACHE.get(ws_key)
    if cached is not None and cached[0] == fingerprint:
        return cached[1]

    by_module: dict[str, list[ModuleAliasTable]] = {}
    for mpath in manifests:
        try:
            with open(mpath, "r", encoding="utf-8-sig") as fh:
                doc = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            _log.warning("Skipping unreadable symbol alias manifest %s: %s", mpath, exc)
            continue

        if not isinstance(doc, dict) or doc.get("schema_version") != 1:
            continue
        modules_obj = doc.get("modules")
        if not isinstance(modules_obj, dict):
            continue

        try:
            rel_manifest = mpath.relative_to(resolved_ws).as_posix()
        except ValueError:
            rel_manifest = mpath.as_posix()

        for mod_name, mod_entry in modules_obj.items():
            if not isinstance(mod_name, str) or not isinstance(mod_entry, dict):
                continue
            raw_aliases = mod_entry.get("aliases")
            if not isinstance(raw_aliases, list):
                continue
            sha = mod_entry.get("sha256")
            sha_norm = sha.strip().lower() if isinstance(sha, str) and sha.strip() else None
            img_base = _parse_int_ea(mod_entry.get("image_base"))

            table = ModuleAliasTable(
                module_key=mod_name.strip().lower(),
                sha256=sha_norm,
                image_base=img_base,
            )
            for item in raw_aliases:
                if not isinstance(item, dict):
                    continue
                aname = item.get("name")
                ava = _parse_int_ea(item.get("va"))
                if not isinstance(aname, str) or not aname.strip() or ava is None:
                    continue
                alias = SymbolAlias(
                    name=aname.strip(),
                    va=ava,
                    kind=str(item.get("kind", "") or "").strip(),
                    code=str(item.get("code", "") or "").strip(),
                    source=str(item.get("source", "") or "").strip(),
                    manifest_path=rel_manifest,
                )
                table.aliases.append(alias)
                table.by_name.setdefault(alias.name.casefold(), []).append(alias)
                table.by_va.setdefault(alias.va, []).append(alias)

            if table.aliases:
                for key in _normalize_module_keys(mod_name):
                    by_module.setdefault(key, []).append(table)

    _ALIAS_CACHE[ws_key] = (fingerprint, by_module)
    return by_module


def load_module_symbol_aliases(
    module_name: str,
    workspace_root: Path | None,
    *,
    module_sha256: Optional[str] = None,
) -> list[ModuleAliasTable]:
    """Return matching ``ModuleAliasTable`` entries for *module_name*.

    Fail-closed SHA-256 policy: when a manifest module pins ``sha256``,
    *module_sha256* must be provided and match case-insensitively; otherwise
    that manifest table is skipped with a warning.
    """
    if not module_name or workspace_root is None:
        return []
    by_module = _load_workspace_manifests(workspace_root)
    if not by_module:
        return []

    seen_ids: set[int] = set()
    matched: list[ModuleAliasTable] = []
    norm_db_sha = (module_sha256 or "").strip().lower() or None

    for key in _normalize_module_keys(module_name):
        for table in by_module.get(key, ()):
            if id(table) in seen_ids:
                continue
            seen_ids.add(id(table))
            if table.sha256 is not None:
                if norm_db_sha is None or norm_db_sha != table.sha256:
                    _log.warning(
                        "Skipping symbol aliases for %s due to SHA-256 mismatch "
                        "(manifest=%s, db=%s)",
                        module_name,
                        table.sha256,
                        norm_db_sha or "<missing>",
                    )
                    continue
            matched.append(table)
    return matched


def _compute_rebase_delta(
    manifest_base: Optional[int],
    db_image_base: Optional[int],
) -> int:
    if manifest_base is None or db_image_base is None:
        return 0
    return db_image_base - manifest_base


def resolve_alias_to_vas(
    name: str,
    module_name: str,
    workspace_root: Path | None,
    *,
    module_sha256: Optional[str] = None,
    db_image_base: Optional[int] = None,
) -> list[int]:
    """Resolve an exact logical alias *name* to sorted unique DB-rebased VAs."""
    if not name or not module_name or workspace_root is None:
        return []
    tables = load_module_symbol_aliases(
        module_name,
        workspace_root,
        module_sha256=module_sha256,
    )
    if not tables:
        return []

    wanted = name.strip().casefold()
    vas: set[int] = set()
    for table in tables:
        delta = _compute_rebase_delta(table.image_base, db_image_base)
        for alias in table.by_name.get(wanted, ()):
            adjusted = alias.va + delta
            if adjusted >= 0:
                vas.add(adjusted)
    return sorted(vas)


def get_aliases_for_va(
    va: int | str | None,
    module_name: str,
    workspace_root: Path | None,
    *,
    module_sha256: Optional[str] = None,
    db_image_base: Optional[int] = None,
) -> list[dict[str, Any]]:
    """Return external alias dicts matching DB virtual address *va*.

    Applies the exact inverse rebase delta ``manifest_va = db_va - (db_base - manifest_base)``
    symmetrically with :func:`resolve_alias_to_vas`.
    """
    db_va = _parse_int_ea(va)
    if db_va is None or not module_name or workspace_root is None:
        return []
    tables = load_module_symbol_aliases(
        module_name,
        workspace_root,
        module_sha256=module_sha256,
    )
    if not tables:
        return []

    seen: set[tuple[str, int, str, str]] = set()
    results: list[dict[str, Any]] = []
    for table in tables:
        delta = _compute_rebase_delta(table.image_base, db_image_base)
        manifest_va = db_va - delta
        if manifest_va < 0:
            continue
        for alias in table.by_va.get(manifest_va, ()):
            dedup_key = (alias.name, db_va, alias.kind, alias.code)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            results.append(alias.to_dict(adjusted_va=db_va))
    return results


__all__ = [
    "ModuleAliasTable",
    "SymbolAlias",
    "get_aliases_for_va",
    "invalidate_symbol_alias_cache",
    "load_module_symbol_aliases",
    "resolve_alias_to_vas",
]
