"""Shared imports for the workflow-artifacts skill."""

from __future__ import annotations

import sys
from pathlib import Path

_AGENT_DIR = str(Path(__file__).resolve().parents[3])
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)

from skills._shared import bootstrap  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = bootstrap(__file__)

from helpers.workflow_artifacts import (  # noqa: E402
    catalog_workflow_artifacts,
    main,
    search_workflow_artifacts,
    show_workflow_artifact,
)

__all__ = [
    "SCRIPT_DIR",
    "WORKSPACE_ROOT",
    "catalog_workflow_artifacts",
    "main",
    "search_workflow_artifacts",
    "show_workflow_artifact",
]
