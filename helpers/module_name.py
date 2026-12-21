"""Module-name normalization for cross-finding store matching.

Windows PE modules are stored under varying forms in cross-finding stores
(``workflow_artifacts``, ``runtime_observations``, ``failure_mode_database``):
some entries use the full filename (``dhcpssvc.dll``), others the stem
(``dhcpssvc``). This makes by-module query matching miss entries across the
two forms -- a ``search --module dhcpssvc.dll`` would not match ``dhcpssvc``
entries recorded without an extension.

``normalize_module_stem`` strips a single trailing PE extension
(``.dll``, ``.exe``, ``.sys``, ``.ocx``, ``.drv``, ``.cpl``) and
lowercases + collapses whitespace, so ``dhcpssvc`` and ``dhcpssvc.dll``
normalize to the same canonical key ``dhcpssvc``. Intermediate dots are
preserved (``my.module.dll`` -> ``my.module``), and a name with no
recognized PE suffix is returned lowercased as-is.
"""
from __future__ import annotations

# Known Windows PE extensions stripped to derive the module stem. Keep this
# set conservative to avoid over-stripping non-extension trailing dots.
_PE_SUFFIXES = (".dll", ".exe", ".sys", ".ocx", ".drv", ".cpl")


def normalize_module_stem(name: str) -> str:
    """Return the canonical module key for MATCHING.

    Lowercases + collapses whitespace, then strips a single trailing PE
    extension if present. Preserves intermediate dots
    (``my.module.dll`` -> ``my.module``). Returns the lowercased name
    unchanged if no recognized PE suffix is present.

    Examples:
      ``normalize_module_stem("dhcpssvc.dll")`` -> ``"dhcpssvc"``
      ``normalize_module_stem("dhcpssvc")``     -> ``"dhcpssvc"``
      ``normalize_module_stem("Dhcpssvc.DLL")`` -> ``"dhcpssvc"``
      ``normalize_module_stem("my.module.dll")``-> ``"my.module"``
      ``normalize_module_stem("  Foo.exe  ")``  -> ``"foo"``
    """
    s = " ".join((name or "").strip().lower().split())
    for suf in _PE_SUFFIXES:
        if s.endswith(suf):
            return s[: -len(suf)]
    return s
