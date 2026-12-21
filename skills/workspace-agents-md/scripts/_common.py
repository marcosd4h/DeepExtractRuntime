"""Shared bootstrap for the workspace-agents-md skill scripts."""

from __future__ import annotations

import sys
from pathlib import Path

_AGENT_DIR = str(Path(__file__).resolve().parents[3])
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)

from skills._shared import bootstrap  # noqa: E402

WORKSPACE_ROOT = bootstrap(__file__)

from helpers.errors import ErrorCode, emit_error, safe_parse_args  # noqa: E402
from helpers.json_output import emit_json  # noqa: E402
from helpers.module_discovery import iter_module_dbs, iter_module_dirs  # noqa: E402
from helpers.progress import status_message  # noqa: E402

__all__ = [
    "ErrorCode",
    "WORKSPACE_ROOT",
    "emit_error",
    "emit_json",
    "iter_module_dbs",
    "iter_module_dirs",
    "safe_parse_args",
    "status_message",
]
