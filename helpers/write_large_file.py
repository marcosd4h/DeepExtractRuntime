#!/usr/bin/env python3
"""Large-file write helper: base64 part files + finalize (plan Item 1).

PRIMARY protocol: agent Writes small ``part_NNN.b64`` files under a staging
directory (each <= MAX_PART_CHARS), then this helper finalizes via
``load_b64_parts`` + atomic write. Avoids Cursor Write JSON envelope
truncation (~13-15k) and Windows argv ceilings for large payloads.

"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
_AGENT_DIR = _SCRIPT_DIR.parent
sys.path.insert(0, str(_AGENT_DIR))

from helpers.errors import (  # noqa: E402
    ErrorCode,
    ScriptError,
    emit_error,
    safe_parse_args,
)
from helpers.json_output import emit_json  # noqa: E402
import os  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402

from helpers.workspace import (  # noqa: E402
    _default_workspace_root,
    atomic_write_text,
)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write *data* bytes to *path* using temp-file + os.replace."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        for attempt in range(6):
            try:
                os.replace(str(tmp_path), str(path))
                return
            except PermissionError:
                if attempt == 5:
                    raise
                time.sleep(0.02 * (attempt + 1))
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

# Protocol constants.
MAX_PART_CHARS = 6000
MAX_DECODED_PER_PART = 4500  # floor(6000 * 3 / 4)
MAX_ARGV_B64_CHARS = 4000
MAX_ARGV_DECODED = 3000  # floor(4000 * 3 / 4)

_PART_NAME_RE = re.compile(r"^part_(\d{3})\.b64$")
_STAGING_ROOT_NAME = "_large_write_staging"


def workspace_root() -> Path:
    return _default_workspace_root().resolve()


def staging_root() -> Path:
    return workspace_root() / ".claude" / "workspace" / _STAGING_ROOT_NAME


def normalize_path_key(path: Path, *, root: Path | None = None) -> str:
    """Return slash-normalized absolute path string under workspace root."""
    root = (root or workspace_root()).resolve()
    resolved = confine_path(path, root=root)
    return resolved.as_posix()


def path_hash(path: Path, *, root: Path | None = None) -> str:
    key = normalize_path_key(path, root=root)
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def staging_dir_for(path: Path, *, root: Path | None = None) -> Path:
    return staging_root() / path_hash(path, root=root)


def confine_path(path: Path, *, root: Path | None = None) -> Path:
    """Resolve ``path`` and require it to stay under workspace root."""
    root = (root or workspace_root()).resolve()
    raw = Path(path)
    if not raw.is_absolute():
        candidate = (root / raw).resolve()
    else:
        candidate = raw.resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ScriptError(
            f"path escapes workspace root: {path} (root={root})",
            ErrorCode.INVALID_ARGS,
        ) from exc
    return candidate


def load_b64_parts(parts_dir: Path, total: int) -> bytes:
    """Load and concatenate ``part_000.b64`` .. ``part_{total-1}.b64``.

    Validates contiguous indices, max part UTF-8 size, and base64 decode.
    """
    if total < 1:
        raise ScriptError(
            f"total must be >= 1, got {total}",
            ErrorCode.INVALID_ARGS,
        )
    parts_dir = Path(parts_dir)
    if not parts_dir.is_dir():
        raise ScriptError(
            f"parts-dir is not a directory: {parts_dir}",
            ErrorCode.INVALID_ARGS,
        )

    found: dict[int, Path] = {}
    for child in parts_dir.iterdir():
        if not child.is_file():
            continue
        m = _PART_NAME_RE.match(child.name)
        if not m:
            continue
        idx = int(m.group(1))
        if idx in found:
            raise ScriptError(
                f"duplicate part index {idx:03d} in {parts_dir}",
                ErrorCode.INVALID_ARGS,
            )
        found[idx] = child

    missing = [i for i in range(total) if i not in found]
    if missing:
        raise ScriptError(
            f"missing part indices {missing} (need 0..{total - 1}) in {parts_dir}",
            ErrorCode.INVALID_ARGS,
        )
    extras = sorted(i for i in found if i < 0 or i >= total)
    if extras:
        raise ScriptError(
            f"unexpected part indices {extras} for total={total} in {parts_dir}",
            ErrorCode.INVALID_ARGS,
        )

    chunks: list[bytes] = []
    for i in range(total):
        part_path = found[i]
        text = part_path.read_text(encoding="utf-8")
        if len(text) > MAX_PART_CHARS:
            raise ScriptError(
                f"{part_path.name} has {len(text)} chars > MAX_PART_CHARS={MAX_PART_CHARS}",
                ErrorCode.INVALID_ARGS,
            )
        try:
            decoded = base64.b64decode(text.encode("ascii"), validate=True)
        except Exception as exc:
            raise ScriptError(
                f"invalid base64 in {part_path.name}: {exc}",
                ErrorCode.PARSE_ERROR,
            ) from exc
        if len(decoded) > MAX_DECODED_PER_PART:
            raise ScriptError(
                f"{part_path.name} decoded {len(decoded)} bytes > "
                f"MAX_DECODED_PER_PART={MAX_DECODED_PER_PART}",
                ErrorCode.INVALID_ARGS,
            )
        chunks.append(decoded)
    return b"".join(chunks)


def _decode_argv_b64(label: str, value: str) -> bytes:
    if len(value) > MAX_ARGV_B64_CHARS:
        raise ScriptError(
            f"{label} length {len(value)} > MAX_ARGV_B64_CHARS={MAX_ARGV_B64_CHARS}",
            ErrorCode.INVALID_ARGS,
        )
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise ScriptError(f"invalid base64 in {label}: {exc}", ErrorCode.PARSE_ERROR) from exc
    if len(decoded) > MAX_ARGV_DECODED:
        raise ScriptError(
            f"{label} decoded {len(decoded)} bytes > MAX_ARGV_DECODED={MAX_ARGV_DECODED}",
            ErrorCode.INVALID_ARGS,
        )
    return decoded


def finalize_parts(
    out_path: Path,
    parts_dir: Path,
    total: int,
    *,
    mode: str,
    sha256_hex: str | None = None,
) -> Path:
    out_path = confine_path(out_path)
    if mode not in ("text", "bytes"):
        raise ScriptError(f"mode must be text|bytes, got {mode!r}", ErrorCode.INVALID_ARGS)
    data = load_b64_parts(parts_dir, total)
    if sha256_hex:
        actual = hashlib.sha256(data).hexdigest()
        if actual.lower() != sha256_hex.lower():
            raise ScriptError(
                f"sha256 mismatch: expected {sha256_hex}, got {actual}",
                ErrorCode.PARSE_ERROR,
            )
    try:
        if mode == "text":
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ScriptError(
                    f"utf-8 decode failed for mode=text: {exc}",
                    ErrorCode.PARSE_ERROR,
                ) from exc
            atomic_write_text(out_path, text)
        else:
            atomic_write_bytes(out_path, data)
    except ScriptError:
        raise
    except OSError as exc:
        # Retain staging for retry.
        raise ScriptError(f"finalize write failed (staging retained): {exc}", ErrorCode.DB_ERROR) from exc

    # Success: remove staging dir.
    try:
        shutil.rmtree(parts_dir)
    except OSError:
        pass
    return out_path


def abort_staging(parts_dir: Path) -> None:
    parts_dir = Path(parts_dir)
    if parts_dir.exists():
        shutil.rmtree(parts_dir)


def _emit_script_error(exc: ScriptError) -> None:
    emit_error(str(exc), exc.code)


def exec_and_write_json(
    script_path: Path, output_path: Path, variable_name: str = "DATA"
) -> dict:
    """Execute a Python script that defines a data variable, then write it as JSON.

    This bypasses the Write tool content size limit (~10-12KB) by letting
    a subagent write a Python script that constructs the data structure
    programmatically, then this helper executes it and writes the JSON.

    The script must define a variable named ``variable_name`` (default
    ``DATA``). The variable can be any JSON-serializable Python object
    (list, dict, string, number, etc.).

    The output path's parent directory is created if it does not exist.
    """
    try:
        source = script_path.read_text(encoding="utf-8")
    except OSError as exc:
        emit_error(f"Failed to read script {script_path}: {exc}", ErrorCode.NOT_FOUND)

    namespace: dict = {"__file__": str(script_path)}
    try:
        exec(compile(source, str(script_path), "exec"), namespace)
    except Exception as exc:
        emit_error(f"Script execution failed: {exc}", ErrorCode.PARSE_ERROR)

    if variable_name not in namespace:
        emit_error(
            f"Script must define a variable named {variable_name!r}",
            ErrorCode.INVALID_ARGS,
        )

    data = namespace[variable_name]

    try:
        encoded = json.dumps(data, indent=2, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        emit_error(f"JSON serialization failed: {exc}", ErrorCode.PARSE_ERROR)

    out = confine_path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(out, encoded)
    return {
        "status": "ok",
        "written": str(out),
        "bytes": len(encoded),
        "variable": variable_name,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Write large files via base64 part staging + finalize"
    )
    parser.add_argument("--path", help="Destination file path (under workspace)")
    parser.add_argument("--parts-dir", help="Directory containing part_NNN.b64 files")
    parser.add_argument("--total", type=int, help="Expected part count (0..total-1)")
    parser.add_argument("--mode", choices=("text", "bytes"), default="text")
    parser.add_argument("--finalize", action="store_true")
    parser.add_argument("--abort", action="store_true")
    parser.add_argument("--sha256", dest="sha256_hex", default=None)
    parser.add_argument("--print-staging-dir", action="store_true")
    parser.add_argument("--content-b64", default=None, help="Secondary single-shot argv b64")
    parser.add_argument("--chunk-b64", default=None, help="Alias of --content-b64 (secondary)")
    parser.add_argument("--exec-script", action="store_true", help="Execute a Python script and write its variable as JSON")
    parser.add_argument("--script", default=None, help="Path to a Python script for --exec-script mode")
    parser.add_argument("--variable", default="DATA", help="Variable name to extract from the script (default: DATA)")
    parser.add_argument("--json", action="store_true")
    args = safe_parse_args(parser)

    try:
        if args.print_staging_dir:
            if not args.path:
                emit_error("--print-staging-dir requires --path", ErrorCode.INVALID_ARGS)
            sd = staging_dir_for(Path(args.path))
            result = {"status": "ok", "staging_dir": str(sd), "path_hash": path_hash(Path(args.path))}
            if args.json:
                emit_json(result)
            else:
                print(sd)
            return

        if args.abort:
            if not args.parts_dir:
                emit_error("--abort requires --parts-dir", ErrorCode.INVALID_ARGS)
            abort_staging(Path(args.parts_dir))
            result = {"status": "ok", "aborted": True, "parts_dir": args.parts_dir}
            if args.json:
                emit_json(result)
            else:
                print(f"aborted {args.parts_dir}")
            return

        if args.exec_script:
            if not args.script:
                emit_error("--exec-script requires --script <path>", ErrorCode.INVALID_ARGS)
            if not args.path:
                emit_error("--exec-script requires --path <output>", ErrorCode.INVALID_ARGS)
            result = exec_and_write_json(
                Path(args.script), Path(args.path), variable_name=args.variable
            )
            if args.json:
                emit_json(result)
            else:
                print(f"wrote {result['written']} ({result['bytes']} bytes)")
            return

        single = args.content_b64 or args.chunk_b64
        if single is not None:
            if not args.path:
                emit_error("--content-b64/--chunk-b64 requires --path", ErrorCode.INVALID_ARGS)
            if args.finalize or args.parts_dir:
                emit_error(
                    "cannot combine --content-b64/--chunk-b64 with --finalize/--parts-dir",
                    ErrorCode.INVALID_ARGS,
                )
            out_path = confine_path(Path(args.path))
            data = _decode_argv_b64("--content-b64/--chunk-b64", single)
            if args.mode == "text":
                atomic_write_text(out_path, data.decode("utf-8"))
            else:
                atomic_write_bytes(out_path, data)
            result = {"status": "ok", "written": str(out_path), "bytes": len(data)}
            if args.json:
                emit_json(result)
            else:
                print(f"wrote {out_path} ({len(data)} bytes)")
            return

        if args.finalize:
            if not args.path or not args.parts_dir or args.total is None:
                emit_error(
                    "--finalize requires --path, --parts-dir, and --total",
                    ErrorCode.INVALID_ARGS,
                )
            out = finalize_parts(
                Path(args.path),
                Path(args.parts_dir),
                args.total,
                mode=args.mode,
                sha256_hex=args.sha256_hex,
            )
            size = out.stat().st_size
            result = {"status": "ok", "written": str(out), "bytes": size}
            if args.json:
                emit_json(result)
            else:
                print(f"wrote {out} ({size} bytes)")
            return

        emit_error(
            "specify --print-staging-dir, --finalize, --abort, or --content-b64/--chunk-b64",
            ErrorCode.INVALID_ARGS,
        )
    except ScriptError as exc:
        _emit_script_error(exc)


if __name__ == "__main__":
    main()
