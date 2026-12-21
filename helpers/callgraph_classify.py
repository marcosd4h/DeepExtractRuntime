"""Callgraph node classification for IPC audit workflows.

Provides constants and a classify function for categorizing callgraph nodes
into MUST_READ, KNOWN_API, TELEMETRY, or LIBRARY.  Used by IPC audit
skills (rpc-security-audit, com-security-audit) to build per-group
callgraphs with traversal plans.

NOTE: The 3 AI scanners (ai-memory-corruption-scanner, ai-logic-scanner,
ai-taint-scanner) have their own _classify_node with a different signature
and behavior.  This module is NOT used by those scanners.
"""

from __future__ import annotations

import re

from helpers.function_index import is_library_function

SYSTEM_DLLS = frozenset({
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "rpcrt4.dll",
    "oleaut32.dll", "combase.dll", "ucrtbase.dll", "ws2_32.dll",
    "sspicli.dll", "advapi32.dll", "sechost.dll", "msvcrt.dll",
    "netutils.dll", "user32.dll", "gdi32.dll", "shell32.dll",
    "shlwapi.dll", "mswsock.dll", "crypt32.dll", "bcrypt.dll",
    "ncrypt.dll", "secur32.dll", "iphlpapi.dll", "dnsapi.dll",
    "netapi32.dll", "samlib.dll", "wldap32.dll",
})

TELEMETRY_PREFIXES = (
    "WPP_SF_", "WPP_", "McTemplate", "EventWrite", "EtwTrace",
    "EtwEvent", "TraceLogging",
    "FastWpp", "UxGenEvent", "UxPktMon", "UxPod",
    "MicrosoftTelemetry", "_tlgWrite",
)

THUNK_PATTERNS = re.compile(
    r"^(?:_?_?guard_dispatch_icall|_?_?guard_dispatch_icall_nop|_?_?tailMerge_|_?_?delayLoadHelper|"
    r"load_[A-Z]|_?memcpy_\d|_?memset_\d|_?memcmp_\d|_?memmove_\d|"
    r"_?_?security_check_cookie|_?_?GSHandlerCheck|_?_?C_specific_handler|"
    r"_?_?report_rangecheckfailure|_?_?report_gsfailure|_?_?chkstk|"
    r"_?_?memset_repmovs|_?_?memset_query|_?_?cpu_features_init|"
    r"_o__wcs|_o_wcs|_o__mbsc)",
    re.IGNORECASE,
)


def classify_callgraph_node(
    module: str,
    function: str,
    func_index: dict | None,
    target_module: str,
    workspace_modules: frozenset[str] | None = None,
    cross_module_func_indexes: dict[str, dict] | None = None,
) -> str:
    """Classify a callgraph node for IPC audit traversal plans.

    Returns one of: ``MUST_READ``, ``KNOWN_API``, ``TELEMETRY``, ``LIBRARY``.

    Parameters
    ----------
    workspace_modules:
        Lowercase module filenames that have analysis DBs in the workspace.
        When a node's module is in this set AND in ``SYSTEM_DLLS``, the
        ``SYSTEM_DLLS`` early return is skipped so the function can be
        classified via the cross-module func_index.
    cross_module_func_indexes:
        Mapping of ``lowercase_module -> func_index_dict`` for workspace
        modules other than the target.  Used to correctly classify
        cross-module workspace functions as ``MUST_READ`` or ``LIBRARY``.
    """
    if any(function.startswith(p) for p in TELEMETRY_PREFIXES):
        return "TELEMETRY"
    if THUNK_PATTERNS.match(function):
        return "LIBRARY"
    mod_lower = module.lower()

    if (
        workspace_modules
        and mod_lower in workspace_modules
        and mod_lower != target_module.lower()
    ):
        if cross_module_func_indexes and mod_lower in cross_module_func_indexes:
            cm_index = cross_module_func_indexes[mod_lower]
            if function in cm_index:
                if is_library_function(cm_index[function]):
                    return "LIBRARY"
                return "MUST_READ"
        return "MUST_READ"

    if mod_lower in SYSTEM_DLLS and mod_lower != target_module.lower():
        return "KNOWN_API"
    if func_index and function in func_index:
        entry = func_index[function]
        if is_library_function(entry):
            return "LIBRARY"
        return "MUST_READ"
    if mod_lower == target_module.lower():
        return "MUST_READ"
    return "KNOWN_API"
