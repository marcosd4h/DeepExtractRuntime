#!/usr/bin/env python3
"""Launch oh-my-pi (omp) against a DeepExtract project.

The wrapper sets the project cwd, optionally validates and stages an
OpenAI-compatible ``models.yml`` provider file, gap-fills allowlisted provider
API keys from ``config/secrets.env`` in memory, points omp at a durable session
directory under ``work/omp/transcripts/``, enables thinking, writes
``<project>/.omp/.deepextract_runtime.json``, and links DeepExtract ``rules``,
``agents``, ``commands``, ``skills``, and ``extensions/claude-hooks-bridge.ts``
into ``<project>/.omp/``.

``--no-session`` is not forwarded by default. omp's flag skips the session
JSONL, which drops the orchestrator transcript (messages, tool calls, and
thinking blocks). The wrapper records that the flag was requested and still
passes ``--session-dir`` so the JSONL is written. ``--allow-ephemeral-session``
is the only switch that forwards ``--no-session``.

No secrets are written to disk or echoed. Provider API keys remain in
environment variables named by ``models.yml`` or built-in omp providers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover - optional when using built-in omp providers
    yaml = None  # type: ignore[assignment]

_AGENT_DIR = Path(__file__).resolve().parents[1]
_EXTENSION_REL = Path("omp") / "extensions" / "claude-hooks-bridge.ts"
_EXAMPLE_MODELS = _AGENT_DIR / "config" / "omp" / "models.yml.example"
RUNTIME_MANIFEST_NAME = ".deepextract_runtime.json"
RUNTIME_MANIFEST_REL = Path(".omp") / RUNTIME_MANIFEST_NAME
TRANSCRIPTS_REL = Path("work") / "omp" / "transcripts"
MODELS_STAGE_REL = Path("work") / "omp" / "agent" / "models.yml"

DEFAULT_SECRET_KEYS = (
    "OPENROUTER_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "DEEPSEEK_API_KEY",
    "FIREWORKS_API_KEY",
)
DEFAULT_SECRETS_FILE = _AGENT_DIR / "config" / "secrets.env"

_SECRET_KEYS = frozenset({
    "apikey",
    "api_key",
    "token",
    "secret",
    "password",
    "authorization",
})

_BUILTIN_OMP_PROVIDERS = frozenset({
    "openrouter",
    "anthropic",
    "openai",
    "google",
    "gemini",
    "deepseek",
    "fireworks",
    "groq",
    "cerebras",
    "xai",
    "mistral",
    "zai",
    "minimax",
    "bedrock",
    "vertex",
    "azure-openai",
    "github-copilot",
    "ollama",
    "kilo",
    "opencode",
    "cursor",
})

_DISCOVERY_KINDS = ("rules", "agents", "commands", "skills")

_HELP = """\
deepextract-omp - run DeepExtract slash workflows under oh-my-pi

usage:
  deepextract-omp [wrapper flags] [--] [omp flags and prompt]

wrapper flags:
  --project DIR              DeepExtract output root (extraction workspace).
                             Default: workspace containing .omp/.deepextract_runtime.json
                             or .claude/hooks.json, otherwise parent of this runtime.
  --models-file PATH         OpenAI-compatible models.yml. apiKey values must
                             be environment-variable names, not secrets.
                             Default file: <project>/.omp/models.yml when present.
                             Omit when using built-in omp providers (openrouter/*, etc.).
  --secrets-file PATH        Local secrets.env file used to gap-fill allowlisted
                             provider keys absent from the environment
                             (default: <agent_dir>/config/secrets.env).
  --no-secrets               Do not load provider keys from secrets.env.
  --secrets-keys KEYS        Comma-separated provider key names to gap-fill from
                             secrets.env (default: OPENROUTER_API_KEY,
                             ANTHROPIC_API_KEY,OPENAI_API_KEY,GEMINI_API_KEY,
                             DEEPSEEK_API_KEY,FIREWORKS_API_KEY).
  --omp PATH                 omp binary (default: PATH lookup).
  --thinking LEVEL           Default thinking level when omp argv has none
                             (default: high, or DEEPEXTRACT_OMP_THINKING).
  --no-auto-approve          Do not pass --auto-approve / --approval-mode yolo.
  --allow-ephemeral-session  Forward --no-session. The session JSONL is not
                             written. Omit this flag to keep the transcript.
  --prepare-only             Create .omp links, runtime manifest, and transcript
                             directory, print the launch plan as JSON, do not exec omp.
  --dry-run                  Print the launch plan as JSON. No files are written
                             and omp is not executed.
  -h, --help                 Show this text.

omp flags after the wrapper flags are forwarded. A prompt is a positional
argument. Example:

  export OPENROUTER_API_KEY=...   # or place in config/secrets.env (gitignored)
  deepextract-omp --project /path/to/output_root -- \\
      --model openrouter/z-ai/glm-5.3-flash -p "Run /triage on the loaded module"

Transcripts (session JSONL, including tool calls and thinking blocks when the
provider emits them) default to <project>/work/omp/transcripts/.
"""


class PlanError(Exception):
    """Invalid wrapper arguments or a provider file that failed validation."""


_LOADER_FLAGS = ("--extension", "-e", "--hook")


def load_secret_keys(
    path: Path | str | None = None,
    *,
    keys: Sequence[str] = DEFAULT_SECRET_KEYS,
    environ: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], tuple[str, ...]]:
    """Read allowlisted provider keys from secrets.env without echoing values.

    Only keys absent from ``environ`` are loaded (environment variables take
    precedence). Returns ``(values_dict, sorted_key_names_tuple)``. Missing or
    unreadable files yield ``({}, ())``.
    """
    env_map = environ if environ is not None else os.environ
    wanted = {k for k in (keys or ()) if k and k not in env_map}
    if not wanted:
        return {}, ()
    secrets_path = Path(path) if path is not None else DEFAULT_SECRETS_FILE
    try:
        text = secrets_path.read_text(encoding="utf-8")
    except OSError:
        return {}, ()
    found: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, _, value = stripped.partition("=")
        name = name.strip()
        if name.startswith("export "):
            name = name[len("export "):].strip()
        if name not in wanted or name in found:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if not value:
            continue
        found[name] = value
    return found, tuple(sorted(found))


def _has_flag(args: list[str], name: str) -> bool:
    if name in args:
        return True
    prefix = name + "="
    return any(a.startswith(prefix) for a in args)


def _flag_value(args: list[str], name: str) -> str | None:
    prefix = name + "="
    for i, token in enumerate(args):
        if token == name and i + 1 < len(args):
            return args[i + 1]
        if token.startswith(prefix):
            return token[len(prefix):]
    return None


def _strip_valueless(args: list[str], name: str) -> list[str]:
    return [a for a in args if a != name and not a.startswith(name + "=")]


def _loader_flag_spans(args: list[str]) -> list[tuple[int, int, str | None]]:
    """Locate ``--extension``, ``-e``, and ``--hook`` (omp's extension alias)."""
    spans: list[tuple[int, int, str | None]] = []
    flags = set(_LOADER_FLAGS)
    i = 0
    while i < len(args):
        token = args[i]
        if token in flags:
            if i + 1 < len(args) and not args[i + 1].startswith("-"):
                spans.append((i, i + 2, args[i + 1]))
                i += 2
            else:
                spans.append((i, i + 1, None))
                i += 1
            continue
        for name in _LOADER_FLAGS:
            prefix = name + "="
            if token.startswith(prefix):
                spans.append((i, i + 1, token[len(prefix):]))
                break
        i += 1
    return spans


def _same_path(raw: str, target: Path) -> bool:
    try:
        return Path(raw).expanduser().resolve() == target.expanduser().resolve()
    except OSError:
        return False


def classify_extension_loaders(
    args: list[str],
    extension_src: Path,
    autoload_link: Path,
) -> tuple[list[str], bool]:
    """Return argv and whether a foreign extension loader remains.

    ``--hook`` is an omp alias of ``--extension``. A loader that points at the
    runtime bridge, or at the autoload link, is removed from argv so the
    autoload link stays the only copy. Any other loader drops the autoload plan
    so the two do not both run.
    """
    spans = _loader_flag_spans(args)
    if not spans:
        return list(args), False
    drop: set[int] = set()
    foreign = False
    for start, end, value in spans:
        if value is None:
            foreign = True
            continue
        if _same_path(value, extension_src) or _same_path(value, autoload_link):
            drop.update(range(start, end))
        else:
            foreign = True
    kept = [token for index, token in enumerate(args) if index not in drop]
    return kept, foreign


def validate_models_document(data: Any, *, where: str = "models") -> list[str]:
    """Return error strings for literal secrets in a models document.

    An empty list means the document is acceptable to place on disk. ``apiKey``
    and the other secret-shaped keys must be a plain environment-variable name
    (e.g. ``OPENROUTER_API_KEY``) or an omp ``!command`` indirection.
    """
    errors: list[str] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                child = f"{path}.{key}" if path else str(key)
                if str(key).lower() in _SECRET_KEYS and isinstance(value, str):
                    if not _is_secret_reference(value):
                        errors.append(
                            f"{where}: {child} is a literal value; use an environment-variable name"
                        )
                else:
                    walk(value, child)
        elif isinstance(node, list):
            for i, item in enumerate(node):
                walk(item, f"{path}[{i}]")

    if data is None:
        errors.append(f"{where}: empty document")
        return errors
    if not isinstance(data, dict):
        errors.append(f"{where}: top-level value must be a mapping")
        return errors
    walk(data, "")
    return errors


def _is_secret_reference(value: str) -> bool:
    text = value.strip()
    if not text:
        return False
    if text.startswith("!"):
        return True
    # Brace interpolation (${NAME}) is NOT accepted: the request path
    # sends it verbatim instead of resolving it.
    return text.isidentifier() and text.upper() == text and not text.isdigit()


def redact_omp_argv(argv: list[str]) -> list[str]:
    """Return argv with explicit API-key values replaced by [REDACTED].

    Handles ``--api-key VALUE``, ``--api-key=VALUE``, and repeats. A trailing
    ``--api-key`` with no value is left as is. The input list is not mutated.
    """
    out: list[str] = []
    skip_next = False
    for token in argv:
        if skip_next:
            out.append("[REDACTED]")
            skip_next = False
        elif token == "--api-key":
            out.append(token)
            skip_next = True
        elif token.startswith("--api-key="):
            out.append("--api-key=[REDACTED]")
        else:
            out.append(token)
    return out


def load_models_file(path: Path) -> dict[str, Any]:
    """Parse a models YAML file and reject literal secrets (fail-closed)."""
    if yaml is None:
        raise PlanError("PyYAML is required to load models.yml (pip install pyyaml)")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PlanError(f"cannot read models file {path}: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PlanError(f"invalid YAML in {path}: {exc}") from exc
    errors = validate_models_document(data, where=str(path))
    if errors:
        raise PlanError("; ".join(errors))
    if not isinstance(data, dict):
        raise PlanError(f"{path}: top-level value must be a mapping")
    return data


def _read_manifest_file(manifest_path: Path) -> dict[str, Any]:
    if not manifest_path.is_file():
        return {}
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def load_runtime_manifest(project: Path) -> dict[str, Any]:
    """Load ``<project>/.omp/.deepextract_runtime.json`` if present."""
    return _read_manifest_file(project / RUNTIME_MANIFEST_REL)


def write_runtime_manifest(
    project: Path,
    agent_dir: Path,
    managed_links: set[str],
    *,
    python_executable: str | None = None,
) -> Path:
    """Atomically write ``<project>/.omp/.deepextract_runtime.json``."""
    manifest_path = project / RUNTIME_MANIFEST_REL
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "agent_dir": str(agent_dir.resolve()),
        "project_root": str(project.resolve()),
        "python": python_executable or sys.executable,
        "managed_links": sorted({os.path.abspath(p) for p in managed_links}),
    }
    tmp = manifest_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, manifest_path)
    return manifest_path


def default_project(cwd: Path | None = None) -> Path:
    """Return the DeepExtract output root for an unscoped launch."""
    here = (cwd or Path.cwd()).resolve()
    if (here / "hooks.json").is_file() and (here / "helpers").is_dir():
        return here.parent
    cur = here
    while True:
        manifest = _read_manifest_file(cur / RUNTIME_MANIFEST_REL)
        if isinstance(manifest.get("project_root"), str) and manifest["project_root"].strip():
            return Path(manifest["project_root"]).expanduser().resolve()
        if (cur / ".claude" / "hooks.json").is_file():
            return cur
        if cur == cur.parent:
            break
        cur = cur.parent
    if _AGENT_DIR.name == ".claude" and _AGENT_DIR != _AGENT_DIR.parent:
        return _AGENT_DIR.parent
    if (here / "hooks.json").is_file():
        return here
    return here


def resolve_agent_dir(project: Path, environ: Mapping[str, str] | None = None) -> Path:
    """Return the runtime directory for *project*."""
    env = environ if environ is not None else os.environ
    installed = project / ".claude"
    if (installed / "hooks.json").is_file() and (installed / "helpers").is_dir():
        return installed
    env_rt = (env.get("DEEPEXTRACT_RUNTIME_DIR") or "").strip()
    if env_rt:
        rt_path = Path(env_rt).expanduser().resolve()
        if (rt_path / "hooks.json").is_file():
            return rt_path
    if (project / "hooks.json").is_file() and (project / "helpers").is_dir():
        return project
    if (_AGENT_DIR / "hooks.json").is_file():
        return _AGENT_DIR
    return installed


def extension_path(agent_dir: Path) -> Path:
    return agent_dir / _EXTENSION_REL


def discover_models_file(project: Path, explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit
    for candidate in (
        project / ".omp" / "models.yml",
        project / ".omp" / "models.yaml",
    ):
        if candidate.is_file():
            return candidate
    return None


def discover_secrets_file(agent_dir: Path, explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit
    candidate = agent_dir / "config" / "secrets.env"
    if candidate.is_file():
        return candidate
    return DEFAULT_SECRETS_FILE


def _is_junction(path: Path) -> bool:
    """Return True if *path* is a Windows NTFS directory junction."""
    checker = getattr(path, "is_junction", lambda: False)
    try:
        return bool(checker())
    except OSError:
        return False


def _sha256_file(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _same_file_bytes(a: Path, b: Path) -> bool:
    if not a.is_file() or not b.is_file():
        return False
    ha = _sha256_file(a)
    hb = _sha256_file(b)
    return ha is not None and ha == hb


def _norm_key(path: Path | str) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _managed_has(managed_links: set[str] | None, path: Path | str) -> bool:
    if not managed_links:
        return False
    target = _norm_key(path)
    return any(_norm_key(item) == target for item in managed_links)


def _managed_add(managed_links: set[str] | None, path: Path | str) -> None:
    if managed_links is None:
        return
    target = _norm_key(path)
    for item in [x for x in managed_links if _norm_key(x) == target]:
        managed_links.discard(item)
    managed_links.add(os.path.abspath(str(path)))


def _managed_remove(managed_links: set[str] | None, path: Path | str) -> None:
    if not managed_links:
        return
    target = _norm_key(path)
    for item in [x for x in managed_links if _norm_key(x) == target]:
        managed_links.discard(item)


def _link(
    src: Path,
    dst: Path,
    managed_links: set[str] | None = None,
) -> str:
    """Link *dst* at *src* safely across POSIX and unprivileged Windows.

    - Handles NTFS junctions via ``dst.is_junction()`` + ``os.rmdir(dst)``
      (never ``dst.unlink()`` on junctions).
    - Checks ``managed_links`` ownership (or exact SHA-256 match for
      ``claude-hooks-bridge.ts``) before replacing non-symlink/non-junction
      files — never clobbers pre-existing user files or directories.
    - Always calls ``dst.unlink()`` BEFORE ``os.link`` or ``shutil.copy2`` so
      hardlinked sibling files/worktrees are never truncated.
    - Fallback chain: ``symlink_to(..., target_is_directory=src.is_dir())`` ->
      on Windows ``OSError``: ``_winapi.CreateJunction`` for dirs, and
      ``os.link`` -> ``shutil.copy2`` for files.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_resolved = src.resolve()
    is_owned = _managed_has(managed_links, dst)

    if dst.is_symlink():
        try:
            if dst.resolve() == src_resolved and dst.exists():
                _managed_add(managed_links, dst)
                return "unchanged"
        except OSError:
            pass
        dst.unlink()
    elif _is_junction(dst):
        try:
            if dst.resolve() == src_resolved and dst.exists():
                _managed_add(managed_links, dst)
                return "unchanged"
        except OSError:
            pass
        os.rmdir(dst)
    elif dst.exists():
        if dst.is_dir():
            return "skipped_existing"
        try:
            if os.path.samefile(dst, src_resolved):
                _managed_add(managed_links, dst)
                return "unchanged"
        except OSError:
            pass
        sha_match = (
            dst.name == _EXTENSION_REL.name
            and _same_file_bytes(dst, src_resolved)
        )
        if not is_owned and not sha_match:
            return "skipped_existing"
        if is_owned and _same_file_bytes(dst, src_resolved):
            _managed_add(managed_links, dst)
            return "unchanged"
        # Mandatory unlink BEFORE os.link / shutil.copy2 to prevent truncating
        # hardlinked sibling files!
        dst.unlink()

    is_dir = src_resolved.is_dir()
    try:
        rel = os.path.relpath(src_resolved, dst.parent)
        dst.symlink_to(rel, target_is_directory=is_dir)
        _managed_add(managed_links, dst)
        return "linked"
    except OSError:
        if os.name != "nt":
            raise

    if is_dir:
        import _winapi

        _winapi.CreateJunction(str(src_resolved), str(dst))
        _managed_add(managed_links, dst)
        return "linked"

    if dst.exists() or dst.is_symlink():
        dst.unlink()
    try:
        os.link(str(src_resolved), str(dst))
    except OSError:
        shutil.copy2(str(src_resolved), str(dst))
    _managed_add(managed_links, dst)
    return "linked"


def discovery_link_plan(project: Path, agent_dir: Path) -> list[dict[str, str]]:
    """Describe ``.omp`` discovery links. Does not touch the filesystem.

    Links ``rules``, ``agents``, ``commands``, and ``skills`` into
    ``<project>/.omp/<kind>`` whenever ``<project>/.claude/<kind>`` does not
    already exist, plus ``extensions/claude-hooks-bridge.ts``.
    """
    items: list[dict[str, str]] = []
    for kind in _DISCOVERY_KINDS:
        src_dir = agent_dir / kind
        claude_dir = project / ".claude" / kind
        if src_dir.is_dir() and not claude_dir.exists():
            items.append({
                "kind": kind,
                "src": str(src_dir),
                "dst": str(project / ".omp" / kind),
            })
    ext = extension_path(agent_dir)
    items.append({
        "kind": "extension",
        "src": str(ext),
        "dst": str(project / ".omp" / "extensions" / ext.name),
    })
    return items


def retire_extension_autoload(
    link: Path,
    expected_src: Path,
    managed_links: set[str] | None = None,
) -> str:
    """Remove a wrapper-owned autoload extension link so ``--extension`` is the only loader.

    Removes ``link`` when it is a symlink to ``expected_src``, recorded in
    ``managed_links``, hardlinked to ``expected_src``, or byte-identical
    (SHA-256) to ``expected_src``. Unrelated user files are left alone.
    """
    if _is_junction(link):
        return "left_unrelated"
    if link.is_symlink():
        try:
            same = link.resolve() == expected_src.resolve()
        except OSError:
            same = False
        if not same and not _managed_has(managed_links, link):
            return "left_unrelated"
        link.unlink()
        _managed_remove(managed_links, link)
        return "removed"
    if not link.exists():
        _managed_remove(managed_links, link)
        return "absent"
    if link.is_dir():
        return "left_unrelated"

    owned = _managed_has(managed_links, link)
    if not owned:
        try:
            owned = os.path.samefile(link, expected_src)
        except OSError:
            owned = False
    if not owned:
        owned = _same_file_bytes(link, expected_src)
    if not owned:
        return "left_unrelated"
    link.unlink()
    _managed_remove(managed_links, link)
    return "removed"


def apply_discovery_links(
    items: list[dict[str, str]],
    managed_links: set[str] | None = None,
) -> list[dict[str, str]]:
    applied: list[dict[str, str]] = []
    for item in items:
        src = Path(item["src"])
        dst = Path(item["dst"])
        if not src.exists():
            applied.append({**item, "status": "missing_src"})
            continue
        status = _link(src, dst, managed_links=managed_links)
        applied.append({**item, "status": status})
    return applied


def install_models_file(
    project: Path,
    models_file: Path,
    managed_links: set[str] | None = None,
) -> Path:
    """Stage *models_file* into ``<project>/work/omp/agent/models.yml``.

    Refreshes the staged ``models.yml`` safely when ``--models-file`` switches
    (unlinking prior symlinks/hardlinks/copies before linking the new file).
    """
    dest = project / MODELS_STAGE_REL
    dest.parent.mkdir(parents=True, exist_ok=True)
    eff_managed = managed_links
    if eff_managed is None:
        manifest = load_runtime_manifest(project)
        raw = manifest.get("managed_links")
        eff_managed = {str(p) for p in raw if isinstance(p, str)} if isinstance(raw, list) else set()
        # work/omp/agent/models.yml is exclusively wrapper-staged.
        if dest.is_file() and not dest.is_symlink():
            _managed_add(eff_managed, dest)
    _link(models_file.resolve(), dest, managed_links=eff_managed)
    return dest.parent


def _retire_staged_models_file(project: Path, managed_links: set[str]) -> None:
    """Remove a previously wrapper-staged ``work/omp/agent/models.yml`` when no longer active."""
    dest = project / MODELS_STAGE_REL
    if dest.is_symlink():
        dest.unlink()
        _managed_remove(managed_links, dest)
    elif _is_junction(dest):
        os.rmdir(dest)
        _managed_remove(managed_links, dest)
    elif dest.is_file() and _managed_has(managed_links, dest):
        dest.unlink()
        _managed_remove(managed_links, dest)


def _is_builtin_provider_model(omp_args: list[str]) -> bool:
    model_val = _flag_value(omp_args, "--model")
    if not model_val or "/" not in model_val:
        return False
    provider = model_val.split("/", 1)[0].strip().lower()
    return provider in _BUILTIN_OMP_PROVIDERS


def parse_wrapper_args(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    """Split wrapper flags from the omp argv. ``--`` ends wrapper parsing."""
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--project", default=None)
    parser.add_argument("--models-file", default=None)
    parser.add_argument("--secrets-file", default=None)
    parser.add_argument("--no-secrets", action="store_true")
    parser.add_argument("--secrets-keys", default=None)
    parser.add_argument("--omp", default=None)
    parser.add_argument("--thinking", default=None)
    parser.add_argument("--no-auto-approve", action="store_true")
    parser.add_argument("--allow-ephemeral-session", action="store_true")
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("-h", "--help", action="store_true")
    if "--" in argv:
        idx = argv.index("--")
        wrapper_part, after_sep = argv[:idx], argv[idx + 1:]
        ns, unknown = parser.parse_known_args(wrapper_part)
        rest = list(unknown) + list(after_sep)
    else:
        ns, rest = parser.parse_known_args(argv)
    if rest and rest[0] == "--":
        rest = rest[1:]
    return ns, rest


def build_launch_plan(
    argv: list[str] | None = None,
    *,
    cwd: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return a JSON-serializable launch plan. Does not execute omp or write files."""
    ns, omp_args = parse_wrapper_args(list(argv or []))
    env = dict(environ if environ is not None else os.environ)
    if ns.help:
        return {"status": "help", "help": _HELP}

    project = Path(ns.project).expanduser().resolve() if ns.project else default_project(cwd)
    if project == project.parent:
        raise PlanError(
            "refusing to use the filesystem root as the project; pass --project <output_root>"
        )
    agent = resolve_agent_dir(project, env)
    session_dir = project / TRANSCRIPTS_REL
    explicit_models = Path(ns.models_file).expanduser().resolve() if ns.models_file else None
    models_file = discover_models_file(project, explicit_models)
    if (
        models_file is not None
        and explicit_models is None
        and yaml is None
        and _is_builtin_provider_model(omp_args)
    ):
        # Built-in omp providers (openrouter/*, anthropic/*, etc.) work without
        # models.yml or PyYAML; only explicit --models-file or custom providers
        # require loading models.yml (which fails closed when PyYAML is absent).
        models_file = None

    models_summary: dict[str, Any] | None = None
    if models_file is not None:
        data = load_models_file(models_file)
        providers = data.get("providers") if isinstance(data.get("providers"), dict) else {}
        models_summary = {
            "path": str(models_file),
            "providers": sorted(str(k) for k in providers.keys()),
        }

    secrets_enabled = not bool(ns.no_secrets)
    secrets_keys = (
        tuple(k.strip() for k in ns.secrets_keys.split(",") if k.strip())
        if ns.secrets_keys is not None
        else DEFAULT_SECRET_KEYS
    )
    explicit_secrets = Path(ns.secrets_file).expanduser().resolve() if ns.secrets_file else None
    secrets_path = discover_secrets_file(agent, explicit_secrets) if secrets_enabled else None
    _, secrets_sourced = (
        load_secret_keys(secrets_path, keys=secrets_keys, environ=env)
        if secrets_enabled and secrets_path is not None
        else ({}, ())
    )

    no_session_requested = _has_flag(omp_args, "--no-session")
    forward_no_session = bool(ns.allow_ephemeral_session and no_session_requested)
    forwarded = list(omp_args)
    if no_session_requested and not forward_no_session:
        forwarded = _strip_valueless(forwarded, "--no-session")

    thinking_default = ns.thinking or env.get("DEEPEXTRACT_OMP_THINKING") or "high"
    ext = extension_path(agent)
    ext_link = project / ".omp" / "extensions" / ext.name
    # The project link is what omp auto-loads. Passing --extension as well
    # runs every hook twice, so the argv omits --extension when the link is
    # part of the plan.
    links = discovery_link_plan(project, agent)
    forwarded, user_named_extension = classify_extension_loaders(forwarded, ext, ext_link)
    if user_named_extension:
        links = [item for item in links if item["kind"] != "extension"]
    omp_argv: list[str] = []
    if not _has_flag(forwarded, "--cwd"):
        omp_argv.extend(["--cwd", str(project)])
    if not forward_no_session and not _has_flag(forwarded, "--session-dir"):
        omp_argv.extend(["--session-dir", str(session_dir)])
    if not _has_flag(forwarded, "--thinking") and not _has_flag(forwarded, "--hide-thinking"):
        omp_argv.extend(["--thinking", thinking_default])
    print_mode = _has_flag(forwarded, "--print") or _has_flag(forwarded, "-p")
    if (
        print_mode
        and not _has_flag(forwarded, "--print-thoughts")
        and not _has_flag(forwarded, "--hide-thinking")
    ):
        omp_argv.append("--print-thoughts")
    user_set_approve = _has_flag(forwarded, "--auto-approve") or _has_flag(forwarded, "--yolo")
    if not ns.no_auto_approve and not user_set_approve:
        if not _has_flag(forwarded, "--approval-mode"):
            omp_argv.extend(["--auto-approve", "--approval-mode", "yolo"])
    if forward_no_session and not _has_flag(forwarded, "--no-session"):
        omp_argv.append("--no-session")
    omp_argv.extend(forwarded)

    omp_bin = ns.omp or shutil.which("omp", path=env.get("PATH")) or "omp"
    return {
        "status": "dry_run" if ns.dry_run else ("prepare" if ns.prepare_only else "launch"),
        "dry_run": bool(ns.dry_run),
        "prepare_only": bool(ns.prepare_only),
        "project_root": str(project),
        "agent_dir": str(agent),
        "runtime_manifest": str(project / RUNTIME_MANIFEST_REL),
        "session_dir": str(session_dir),
        "extension": str(ext),
        "extension_autoload": str(ext_link),
        "extension_passed_on_argv": user_named_extension,
        "retire_extension_autoload": user_named_extension,
        "models": models_summary,
        "pi_coding_agent_dir": (
            str(project / "work" / "omp" / "agent") if models_file is not None else None
        ),
        "secrets_enabled": secrets_enabled,
        "secrets_file": (
            str(secrets_path)
            if (secrets_path is not None and (secrets_path.is_file() or explicit_secrets is not None))
            else None
        ),
        "secrets_keys": list(secrets_keys),
        "secrets_sourced": list(secrets_sourced),
        "no_session_requested": no_session_requested,
        "no_session_forwarded": forward_no_session,
        "thinking": thinking_default if not _has_flag(forwarded, "--thinking") else None,
        "auto_approve": not ns.no_auto_approve,
        "discovery_links": links,
        "omp_bin": omp_bin,
        "omp_argv": omp_argv,
        "help": None,
    }


def _redact_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """Return a copy safe to print. The plan never stores secret values."""
    out = dict(plan)
    out.pop("help", None)
    if isinstance(out.get("omp_argv"), list):
        out["omp_argv"] = redact_omp_argv(out["omp_argv"])
    return out


def apply_plan(plan: dict[str, Any]) -> int:
    """Create discovery links, runtime manifest, transcript dir, and models staging; then run omp."""
    project = Path(plan["project_root"])
    agent = Path(plan["agent_dir"])
    session_dir = Path(plan["session_dir"])
    session_dir.mkdir(parents=True, exist_ok=True)

    prev_manifest = load_runtime_manifest(project)
    raw_managed = prev_manifest.get("managed_links")
    managed_links: set[str] = set()
    if isinstance(raw_managed, list):
        for entry in raw_managed:
            if isinstance(entry, str):
                p = Path(entry)
                if p.exists() or p.is_symlink() or _is_junction(p):
                    managed_links.add(os.path.abspath(entry))

    links = apply_discovery_links(
        list(plan.get("discovery_links") or []),
        managed_links=managed_links,
    )
    autoload_retired = None
    if plan.get("retire_extension_autoload"):
        autoload_retired = retire_extension_autoload(
            Path(plan["extension_autoload"]),
            Path(plan["extension"]),
            managed_links=managed_links,
        )

    env = os.environ.copy()
    env.setdefault("DEEPEXTRACT_RUNTIME_DIR", str(agent.resolve()))
    if plan.get("secrets_enabled", True):
        sec_file = plan.get("secrets_file")
        sec_path = Path(sec_file) if sec_file else discover_secrets_file(agent, None)
        sec_keys = tuple(plan.get("secrets_keys") or DEFAULT_SECRET_KEYS)
        secrets_dict, _ = load_secret_keys(sec_path, keys=sec_keys, environ=env)
        env.update(secrets_dict)

    if plan.get("pi_coding_agent_dir") and plan.get("models"):
        models_path = Path(plan["models"]["path"])
        staged_agent_dir = install_models_file(
            project,
            models_path,
            managed_links=managed_links,
        )
        if "PI_CODING_AGENT_DIR" not in env:
            env["PI_CODING_AGENT_DIR"] = str(staged_agent_dir)
    else:
        _retire_staged_models_file(project, managed_links)

    manifest_path = write_runtime_manifest(project, agent, managed_links)

    if plan.get("prepare_only"):
        payload = _redact_plan(plan)
        payload["status"] = "prepared"
        payload["runtime_manifest"] = str(manifest_path)
        payload["links_applied"] = links
        if autoload_retired is not None:
            payload["extension_autoload_retired"] = autoload_retired
        print(json.dumps(payload, indent=2))
        return 0

    omp_bin = str(plan["omp_bin"])
    if not os.path.isabs(omp_bin):
        resolved_bin = shutil.which(omp_bin, path=env.get("PATH"))
        if resolved_bin:
            omp_bin = resolved_bin
    cmd = [omp_bin, *plan["omp_argv"]]
    launch_record: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "session_dir": str(session_dir),
        "no_session_requested": plan["no_session_requested"],
        "no_session_forwarded": plan["no_session_forwarded"],
        "models_path": (plan.get("models") or {}).get("path") if plan.get("models") else None,
        "secrets_sourced": list(plan.get("secrets_sourced") or []),
        "argv": redact_omp_argv(cmd[1:]),
    }
    record_path = session_dir / "launches.jsonl"
    try:
        completed = subprocess.run(cmd, cwd=str(project), env=env, check=False)
        code = int(completed.returncode)
    except FileNotFoundError:
        code = 127
        launch_record["error"] = f"omp binary not found: {omp_bin}"
        sys.stderr.write(launch_record["error"] + "\n")
    launch_record["exit_code"] = code
    with record_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(launch_record) + "\n")
    return code


def main(argv: list[str] | None = None) -> int:
    try:
        plan = build_launch_plan(argv if argv is not None else sys.argv[1:])
    except PlanError as exc:
        sys.stderr.write(f"deepextract-omp: {exc}\n")
        return 2
    if plan.get("status") == "help":
        sys.stdout.write(plan["help"])
        return 0
    if plan.get("dry_run"):
        print(json.dumps(_redact_plan(plan), indent=2))
        return 0
    return apply_plan(plan)


if __name__ == "__main__":
    raise SystemExit(main())
