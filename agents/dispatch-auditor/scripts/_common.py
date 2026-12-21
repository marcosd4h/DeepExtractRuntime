"""Shared utilities for the dispatch-auditor agent.

This agent is LLM-only (no entry scripts) -- the AI reads the agent
definition from dispatch-auditor.md and drives its own analysis.  This
_common.py exists for infrastructure consistency and provides the
standard workspace bootstrap for any future helper scripts.
"""

from __future__ import annotations

import sys
from pathlib import Path

_AGENT_DIR = str(Path(__file__).resolve().parents[3])
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)

from skills._shared import bootstrap

WORKSPACE_ROOT = bootstrap(__file__)
sys.path.insert(0, str(WORKSPACE_ROOT / ".claude"))

SKILLS_DIR = WORKSPACE_ROOT / ".claude" / "skills"
EXTRACTED_DBS_DIR = WORKSPACE_ROOT / "extracted_dbs"
EXTRACTED_CODE_DIR = WORKSPACE_ROOT / "extracted_code"

from helpers import emit_error, parse_json_safe  # noqa: E402
from helpers.errors import ErrorCode  # noqa: E402
from helpers.script_runner import run_skill_script  # noqa: E402
from helpers.json_output import emit_json  # noqa: E402
