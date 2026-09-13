#!/usr/bin/env python3
"""Assembly EA-prefix normalizer.

The DeepExtractIDA producer (schema v3) prefixes every ``assembly_code``
line on freshly-extracted DBs with ``0x<EA>  <disasm>`` (hex EA,
whitespace, then the mnemonic and operands). Helpers that parse assembly
with regexes anchored at line start or that take ``split()[0]`` as the
mnemonic silently drop every instruction on those DBs because the first
token is the EA hex.

This module provides a single shared normalizer. Old/migrated DBs with
raw disasm are unaffected: the regex does not match and the line passes
through unchanged.

The ``0[xX]<hex>`` prefix is a deterministic producer format, not a
content guess.
"""

from __future__ import annotations

import re

# Leading EA hex token the producer prepends on v3-fresh DBs:
# ``0x<hex>`` (or ``0X<hex>``) followed by one-or-more whitespace.
# A line that is ONLY an EA hex with no trailing whitespace is left
# unchanged.
_EA_PREFIX_RE = re.compile(r"^0[xX][0-9A-Fa-f]+\s+")


def strip_ea_prefix(line: str) -> str:
    """Return *line* with any leading ``0x<hex>\\s+`` EA prefix removed."""
    match = _EA_PREFIX_RE.match(line)
    return line[match.end():] if match else line


def has_ea_prefix(line: str) -> bool:
    """Return True if *line* starts with an ``0x<hex>\\s+`` EA prefix."""
    return _EA_PREFIX_RE.match(line) is not None


def strip_ea_prefix_multiline(assembly_code: str) -> str:
    """Return *assembly_code* with EA prefixes stripped from every line.

    For whole-string ``regex.finditer`` sites that use ``re.MULTILINE``
    anchors. Uses module-level ``re.sub`` with ``flags=re.MULTILINE`` so
    ``^`` matches at the start of every line. The compiled
    ``_EA_PREFIX_RE`` has no ``MULTILINE`` flag, so ``Pattern.sub``
    would only strip the first line.
    """
    return re.sub(_EA_PREFIX_RE.pattern, "", assembly_code, flags=re.MULTILINE)
