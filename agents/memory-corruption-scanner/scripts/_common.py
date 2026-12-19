"""Shared utilities for memory-corruption-scanner agent.

This agent is an LLM-only agent — all analysis is performed by the language
model using the threat model and callgraph context prepared by ai-memory-corruption-scanner
skill scripts. This _common.py exists for infrastructure consistency.
"""
from __future__ import annotations

import sys
from pathlib import Path

_AGENT_DIR = str(Path(__file__).resolve().parents[3])
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)

from skills._shared import bootstrap, make_db_resolvers

WORKSPACE_ROOT = bootstrap(__file__)
resolve_db_path, resolve_tracking_db = make_db_resolvers(WORKSPACE_ROOT)

__all__ = ["WORKSPACE_ROOT", "resolve_db_path", "resolve_tracking_db"]
