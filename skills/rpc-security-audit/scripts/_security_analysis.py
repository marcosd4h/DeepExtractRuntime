"""Shared security pattern analysis for RPC method access control.

Thin re-export layer over ``helpers.security_patterns`` for backward
compatibility.  RPC-specific scripts import from this module; the actual
analysis logic lives in the shared helper.

Used by both build_rpc_threat_model.py and prepare_rpc_audit_context.py
to avoid circular imports and ensure consistent classification.
"""

from helpers.security_patterns import (  # noqa: F401 -- re-exports
    ACCESS_CHECK_APIS,
    ALL_SECURITY_APIS,
    DANGEROUS_SYSTEM_OPS,
    DANGEROUS_OP_SUBCATEGORIES,
    IMPERSONATION_REVERT_APIS,
    IMPERSONATION_START_APIS,
    PRIVILEGE_APIS,
    analyze_method_security_deep,
    analyze_method_security_shallow,
    build_indirect_call_map,
    extract_callee_names,
    infer_auth_level,
)

__all__ = [
    "ACCESS_CHECK_APIS",
    "ALL_SECURITY_APIS",
    "DANGEROUS_SYSTEM_OPS",
    "DANGEROUS_OP_SUBCATEGORIES",
    "IMPERSONATION_REVERT_APIS",
    "IMPERSONATION_START_APIS",
    "PRIVILEGE_APIS",
    "analyze_method_security_deep",
    "analyze_method_security_shallow",
    "build_indirect_call_map",
    "extract_callee_names",
    "infer_auth_level",
]
