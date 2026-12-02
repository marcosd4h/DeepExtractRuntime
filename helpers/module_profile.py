"""Load and query pre-computed module profiles (module_profile.json).

Module profiles are generated unconditionally during extraction and
contain pre-computed fingerprints: library composition, API surface,
complexity metrics, and security posture.  Skills and agents can use
this helper instead of recomputing the same metrics from the DB.

Typical usage::

    from helpers.module_profile import load_module_profile, load_all_profiles

    profile = load_module_profile(Path("extracted_code/appinfo_dll"))
    all_profiles = load_all_profiles(Path("extracted_code"))
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .config import get_config_value
from .db_paths import DB_HASH_SUFFIX_RE as _DB_HASH_SUFFIX_RE
from .errors import log_warning
from .progress import status_message

PROFILE_FILENAME = "module_profile.json"


def load_module_profile(module_dir: Path) -> dict[str, Any] | None:
    """Load module_profile.json from a module's extracted_code directory.

    Args:
        module_dir: Path to the module directory (e.g. ``extracted_code/appinfo_dll``).

    Returns:
        Parsed profile dict, or ``None`` if the file is missing or unparseable.
    """
    profile_path = module_dir / PROFILE_FILENAME
    if not profile_path.exists():
        log_warning(
            f"Module profile not found: {profile_path}", "NOT_FOUND",
        )
        return None
    try:
        with open(profile_path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        log_warning(
            f"Invalid JSON in module profile {profile_path}: {exc}",
            "PARSE_ERROR",
        )
        return None
    except OSError as exc:
        log_warning(
            f"Cannot read module profile {profile_path}: {exc}",
            "DB_ERROR",
        )
        return None


def load_all_profiles(
    extracted_code_dir: Path,
    *,
    max_modules: int | None = None,
) -> dict[str, dict[str, Any]]:
    """Load module profiles keyed by directory name.

    Args:
        extracted_code_dir: Path to the ``extracted_code/`` directory.
        max_modules: Maximum number of profiles to load.  Defaults to
            ``scale.max_modules_cross_scan`` from config.

    Returns:
        Dict mapping module directory name to its parsed profile.
        Modules without a profile are silently skipped.
    """
    if max_modules is None:
        max_modules = get_config_value("scale.max_modules_cross_scan", 0)
    profiles: dict[str, dict[str, Any]] = {}
    if not extracted_code_dir.is_dir():
        return profiles
    dirs = sorted(d for d in extracted_code_dir.iterdir() if d.is_dir())
    total = len(dirs)
    loaded = 0
    for i, module_dir in enumerate(dirs, 1):
        if max_modules and max_modules > 0 and loaded >= max_modules:
            break
        if total >= 500 and i % 500 == 0:
            status_message(f"load_all_profiles: {i}/{total} modules...")
        profile = load_module_profile(module_dir)
        if profile is not None:
            profiles[module_dir.name] = profile
            loaded += 1
    return profiles


def _profile_matches_db(
    profile: dict[str, Any],
    derived_name: str,
    db_path: Path,
) -> bool:
    """Verify that a sibling ``module_profile.json`` belongs to *db_path*'s module."""
    from .db_paths import normalize_module_name

    ident = profile.get("identity")
    if not isinstance(ident, dict):
        return False

    profile_keys = {
        normalize_module_name(v)
        for v in (ident.get("module_name"), ident.get("file_name"))
        if isinstance(v, str) and v.strip()
    }
    profile_keys.discard("")
    if not profile_keys:
        return False

    if (
        normalize_module_name(derived_name) in profile_keys
        or normalize_module_name(db_path.stem) in profile_keys
    ):
        return True

    try:
        if db_path.is_file() and db_path.stat().st_size > 0:
            from .individual_analysis_db import open_individual_analysis_db

            with open_individual_analysis_db(db_path) as db:
                fi = db.get_file_info()
                if fi and fi.file_name and normalize_module_name(fi.file_name) in profile_keys:
                    return True
    except Exception:
        pass

    return False


def load_profile_for_db(db_path: Path) -> dict[str, Any] | None:
    """Resolve a module profile from an analysis DB path.

    Derives the module directory name from the DB filename by stripping
    the hash suffix (e.g. ``appinfo_dll_f2bbf324a1.db`` -> ``appinfo_dll``),
    then looks under ``extracted_code/``.

    When *db_path* lives in an ``extracted_dbs/`` folder, the sibling
    ``extracted_code/`` of that workspace is searched first so a detached
    extraction (not next to the runtime checkout) still resolves.  Falls
    back to the auto-detected workspace root, and finally to an
    identity-verified ``Path(db_path).parent / "module_profile.json"``
    (written by DeepExtractIDA when ``--generate-cpp`` is disabled).

    Args:
        db_path: Path to an analysis ``.db`` file in ``extracted_dbs/``.

    Returns:
        Parsed profile dict, or ``None`` if not found.
    """
    from .db_paths import _auto_workspace_root, workspace_root_from_analysis_db
    from .module_discovery import find_module_dir

    db_path = Path(db_path)
    try:
        db_path = db_path.resolve()
    except OSError:
        pass

    db_stem = db_path.stem
    m = _DB_HASH_SUFFIX_RE.search(db_stem)
    derived_name = db_stem[:m.start()] if m else db_stem

    code_dirs: list[Path] = []
    inferred = workspace_root_from_analysis_db(db_path)
    if inferred is not None:
        code_dirs.append(inferred / "extracted_code")
    auto_code = _auto_workspace_root() / "extracted_code"
    if auto_code not in code_dirs:
        code_dirs.append(auto_code)

    last_missing: Path | None = None
    for extracted_code_dir in code_dirs:
        if not extracted_code_dir.is_dir():
            last_missing = extracted_code_dir
            continue
        candidate = find_module_dir(extracted_code_dir, derived_name)
        if candidate is not None:
            profile = load_module_profile(candidate)
            if profile is not None:
                return profile

    sibling_profile = db_path.parent / PROFILE_FILENAME
    if sibling_profile.is_file():
        profile = load_module_profile(db_path.parent)
        if profile is not None and _profile_matches_db(profile, derived_name, db_path):
            return profile

    if last_missing is not None and not any(p.is_dir() for p in code_dirs):
        log_warning(
            f"extracted_code directory not found: {last_missing}",
            "NOT_FOUND",
        )
        return None

    log_warning(
        f"No module directory matching DB stem '{db_stem}' in "
        f"{code_dirs[0] if code_dirs else 'extracted_code'}",
        "NOT_FOUND",
    )
    return None


def get_noise_ratio(profile: dict[str, Any]) -> float:
    """Return the library noise ratio (0.0 to 1.0) from a profile."""
    return profile.get("library_profile", {}).get("noise_ratio", 0.0)


def get_flirt_lib_count(profile: dict[str, Any]) -> int:
    """Return the IDA FLIRT/FUNC_LIB function count from ``library_profile``."""
    val = profile.get("library_profile", {}).get("flirt_lib_count", 0)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 0
    return int(val)


def get_flirt_lib_ratio(profile: dict[str, Any]) -> float:
    """Return the IDA FLIRT/FUNC_LIB function ratio (0.0 to 1.0) from ``library_profile``."""
    val = profile.get("library_profile", {}).get("flirt_lib_ratio", 0.0)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 0.0
    return float(val)


def get_gs_cookie_coverage(profile: dict[str, Any]) -> float | None:
    """Return structural GS cookie coverage percentage (0.0-100.0), or None if absent."""
    val = profile.get("security_posture", {}).get("gs_cookie_coverage_pct")
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def get_technology_flags(profile: dict[str, Any]) -> dict[str, bool]:
    """Return technology presence flags from the import surface."""
    surface = (
        profile.get("api_profile", {}).get("import_surface", {})
    )
    return {
        "com": surface.get("com_present", False),
        "rpc": surface.get("rpc_present", False),
        "winrt": surface.get("winrt_present", False),
        "named_pipes": surface.get("named_pipes_present", False),
    }


