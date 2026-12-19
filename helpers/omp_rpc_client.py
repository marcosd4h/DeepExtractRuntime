"""omp JSON-RPC client wrapper for external agents.

Owns the transport and lifecycle layer of ``omp --mode rpc`` sessions:
process spawn, ``ready`` validation and protocol negotiation, id-correlated
request dispatch, v2 ``rpc_chunk`` reassembly with limit enforcement,
read-only DeepExtract ``host_tool_call`` serving, and the ``prompt`` to
``prompt_result`` to ``session_settled`` sequencing. Workflow logic (which
slash command to send, how to score findings) stays with the calling agent.

Wire dialect follows the authoritative TypeScript source
(``packages/coding-agent/src/modes/rpc/rpc-types.ts``,
``rpc-frame.ts``, ``rpc-client.ts``, ``rpc-mode.ts``):

- Commands are flat frames: ``{"id": ..., "type": <method>, ...params}``.
- Replies are ``{"type": "response", "command": <method>, "success": bool,
  "data": ..., "error": ..., "code": ...}``.
- Negotiation is ``{"type": "negotiate_protocol", "protocolVersion": 2}``.
- v2 chunks are ``{"chunkId", "index", "count", "byteLength",
  "data": <base64>}`` delivered strictly ordered on a single sequence.

Standard library only. Usable as a module or as a CLI::

    PYTHONPATH=.claude python .claude/helpers/omp_rpc_client.py \\
        --workspace-root <project_root> \\
        --host-tools \\
        prompt --message "/triage <module>" -- \\
        omp --mode rpc --cwd <project_root> \\
        --session-dir <project_root>/work/omp/transcripts \\
        --config .claude/config/omp/profiles/general.yml \\
        --model openrouter/z-ai/glm-5.3-flash \\
        --approval-mode yolo

Provider keys (``OPENROUTER_API_KEY``, ``ANTHROPIC_API_KEY``, etc.) are loaded
from ``config/secrets.env`` for keys absent from the environment. Only
allowlisted provider keys are injected; unrelated entries in the credential
file are never passed to the child. ``--secrets-file`` overrides the path and
``--no-secrets`` disables loading.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import inspect
import json
import math
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from pathlib import Path

try:  # Running with PYTHONPATH=.claude inside the runtime.
    from helpers.errors import ErrorCode, ScriptError, emit_error, safe_parse_args
except ImportError:  # Standalone use by external agents.

    class ErrorCode:  # Minimal fallback mirroring helpers.errors.
        INVALID_ARGS = "INVALID_ARGS"
        UNKNOWN = "UNKNOWN"

    class ScriptError(Exception):
        def __init__(self, message, code=ErrorCode.UNKNOWN):
            super().__init__(message)
            self.code = code

    def emit_error(message, code=ErrorCode.UNKNOWN):
        sys.stderr.write(json.dumps({"error": message, "code": str(code)}) + "\n")
        raise SystemExit(1)

    def safe_parse_args(parser, args=None):
        return parser.parse_args(args)


PROTOCOL_VERSION = 2
# Authoritative transport limits from rpc-frame.ts.
MAX_FRAME_BYTES = 1024 * 1024
MAX_REASSEMBLED_BYTES = 64 * 1024 * 1024
CHUNK_PAYLOAD_BYTES = 256 * 1024
READY_TIMEOUT = 30.0
DEFAULT_COMMAND_TIMEOUT = 120.0
DEFAULT_SETTLE_TIMEOUT = 3600.0
_EVENT_POLL_INTERVAL = 0.2

_RUNTIME_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SECRETS_FILE = _RUNTIME_DIR / "config" / "secrets.env"
# Only allowlisted provider API keys are injected into the child environment.
DEFAULT_SECRET_KEYS = (
    "OPENROUTER_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "DEEPSEEK_API_KEY",
    "FIREWORKS_API_KEY",
)


def load_secret_keys(path=None, *, keys=DEFAULT_SECRET_KEYS,
                     environ=None):
    """Read provider keys from secrets.env without overwriting the environment.

    Returns a dict of key names to values for keys present in the file and
    absent from ``environ``. Names actually sourced from the file are
    returned as the second tuple element so callers can log names, never
    values. ``path=None`` auto-discovers the runtime ``config/secrets.env``.
    A missing file yields empty results; the process environment is the
    fallback source of keys.
    """
    environ = environ if environ is not None else os.environ
    wanted = {k for k in (keys or ()) if k and k not in environ}
    if not wanted:
        return {}, ()
    secrets_path = Path(path) if path else DEFAULT_SECRETS_FILE
    try:
        text = secrets_path.read_text(encoding="utf-8")
    except OSError:
        return {}, ()
    found = {}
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
            continue  # KEY= must not shadow real credentials with ""
        found[name] = value
    return found, tuple(sorted(found))


class RpcError(ScriptError):
    """Transport or protocol failure talking to the omp RPC server."""


class PromptAborted(RpcError):
    """A prompt turn ended with status 'aborted' (a terminal outcome)."""


class PromptFailed(RpcError):
    """A prompt turn ended with status 'error' (with protocol error detail)."""


class _Shutdown:
    """Sentinel re-queued through _events so every waiter sees shutdown."""

    def __init__(self, exc):
        self.exc = exc


_EOF = object()


def decode_line(raw):
    """Classify one raw stdout line.

    Returns ``("ok", obj)`` for a JSON object line, ``("skip", None)`` for
    blank lines, and ``("bad", reason)`` for undecodable or non-object
    lines. Non-object JSON (arrays, scalars) is "bad": the protocol carries
    frames as objects only (rpc-frame.ts: "rpc frame must be an object").
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return "bad", f"non-UTF-8 bytes: {exc}"
    if not text.strip():
        return "skip", None
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        return "bad", f"not JSON: {exc}"
    if not isinstance(obj, dict):
        return "bad", "rpc frame must be an object"
    return "ok", obj


def validate_negotiate_response(frame):
    """Require the official negotiate reply shape; raise RpcError otherwise."""
    if not isinstance(frame, dict) or frame.get("type") != "response":
        raise RpcError(f"Bad negotiate reply envelope: {frame!r}")
    if frame.get("command") != "negotiate_protocol" or not frame.get("success"):
        raise RpcError(f"Negotiation rejected: {frame!r}")
    data = frame.get("data") or {}
    if data.get("protocolVersion") != PROTOCOL_VERSION:
        raise RpcError(f"Negotiation version mismatch: {frame!r}")
    return True


class OmpRpcClient:
    """Blocking JSON-RPC client for one ``omp --mode rpc`` child process."""

    max_stash_frames = 4096
    stash_dropped = 0
    _PRIORITY_STASH_TYPES = frozenset({
        "prompt_result",
        "session_settled",
        "host_tool_call",
        "host_tool_cancel",
        "host_uri_request",
        "extension_ui_request",
    })

    def __init__(self, argv, *, max_reassembled=MAX_REASSEMBLED_BYTES,
                 event_log_path=None, secrets_file=None, secrets_keys=None,
                 extra_env=None, base_env=None, unset_env=(),
                 materialize_auth=False, models_file=None, cwd=None):
        if materialize_auth or models_file is not None:
            raise RpcError(
                "materialize_auth/models_file are retired: omp resolves "
                "plain environment-name apiKey references once the child "
                "receives its environment (see docs). Use default reference "
                "files with --secrets-file or inherited variables.")
        self.argv = list(argv)
        self.max_reassembled = max_reassembled
        self.event_log_path = event_log_path
        self.protocol_version = 1  # Upgraded to 2 only after negotiation.
        self.parse_errors = 0
        self.stash_dropped = 0
        self._pending = {}   # id -> queue.Queue receiving the response frame
        self._events = queue.Queue()  # demuxed inbound frames
        self._stash = []     # non-matching frames preserved for later waiters
        self._pending_chunks = None  # single strict-order chunk sequence
        self._lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._line_queue = queue.Queue()
        self._stderr_tail = deque(maxlen=50)
        self._closed = False
        self._shutdown_exc = None
        self.exit_code = None
        env = dict(base_env) if base_env is not None else dict(os.environ)
        if extra_env:
            env.update(extra_env)
        unset_set = {str(k) for k in (unset_env or ()) if k}
        if secrets_file is not False:
            eff_keys = DEFAULT_SECRET_KEYS if secrets_keys is None else secrets_keys
            filtered_keys = tuple(k for k in eff_keys if k not in unset_set)
            secrets, sourced = load_secret_keys(
                secrets_file, keys=filtered_keys, environ=env)
            env.update(secrets)
            self.secrets_sourced = sourced
        else:
            self.secrets_sourced = ()
        for k_rm in unset_set:
            env.pop(k_rm, None)
        spawn_argv = list(self.argv)
        if spawn_argv:
            resolved_bin = shutil.which(spawn_argv[0], path=env.get("PATH"))
            if resolved_bin:
                spawn_argv[0] = resolved_bin
        try:
            child_cwd = None
            if cwd is not None:
                child_cwd = str(cwd)
                if not os.path.isdir(child_cwd):
                    raise RpcError(f"Child cwd is not a directory: {cwd!r}")
                child_cwd = os.path.abspath(child_cwd)
            self.proc = subprocess.Popen(
                spawn_argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                cwd=child_cwd,
            )
        except OSError as exc:
            raise RpcError(f"Cannot spawn omp RPC server: {exc}")
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()
        try:
            # Ready is read synchronously; the streaming reader starts
            # after the handshake so no frame is consumed twice or lost.
            self.ready = self._await_ready()
            self._reader = threading.Thread(target=self._read_loop, daemon=True)
            self._reader.start()
            self._negotiate()
        except Exception:
            self._reap_failed_start()
            raise

    # -- startup ---------------------------------------------------------
    def _stderr_text(self):
        with self._lock:
            return "".join(self._stderr_tail)[-4000:]

    def _drain_stderr(self):
        try:
            for raw in iter(self.proc.stderr.readline, b""):
                with self._lock:
                    self._stderr_tail.append(
                        raw.decode("utf-8", errors="replace"))
        except (OSError, ValueError):
            pass

    def _sync_read_line(self, timeout):
        """One blocking readline with an exit race (startup only)."""
        box = queue.Queue()
        waiter = threading.Thread(
            target=lambda: box.put(self.proc.stdout.readline()), daemon=True)
        waiter.start()
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RpcError(
                    f"No ready frame within {READY_TIMEOUT}s. "
                    f"stderr: {self._stderr_text()}")
            if self.proc.poll() is not None:
                raise RpcError(
                    f"omp server exited with code {self.proc.returncode} "
                    f"before ready. stderr: {self._stderr_text()}")
            try:
                return box.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                continue

    def _await_ready(self):
        # Synchronous pre-read: the streaming reader starts only after the
        # ready handshake, so no frame is ever consumed twice or lost.
        while True:
            raw = self._sync_read_line(READY_TIMEOUT)
            if raw == b"":
                raise RpcError(
                    f"omp server closed stdout before ready "
                    f"(exit={self.proc.poll()}). stderr: {self._stderr_text()}")
            if len(raw) > MAX_FRAME_BYTES + 1:
                raise RpcError("Ready frame exceeded the transport limit")
            kind, payload = decode_line(raw)
            if kind != "ok":
                raise RpcError(f"Bad ready line ({payload})")
            if not isinstance(payload, dict) or payload.get("type") != "ready":
                raise RpcError(f"Expected ready frame, got: {payload!r}")
            return payload

    def _supports_v2(self, ready):
        # Mirrors official supportsRpcProtocolV2: version advertised AND
        # exact transport ceilings. A mismatched server stays v1.
        supported = ready.get("supportedProtocolVersions") or []
        return (PROTOCOL_VERSION in supported
                and ready.get("maxFrameBytes") == MAX_FRAME_BYTES
                and ready.get("maxReassembledFrameBytes") == MAX_REASSEMBLED_BYTES)

    def _negotiate(self):
        if not self._supports_v2(self.ready):
            sys.stderr.write("[status] RPC server is v1-only; v2 chunks disabled\n")
            return
        response = self._send_and_wait(
            {"type": "negotiate_protocol", "protocolVersion": PROTOCOL_VERSION},
            timeout=READY_TIMEOUT)
        validate_negotiate_response(response)
        self.protocol_version = PROTOCOL_VERSION

    def _reap_failed_start(self):
        try:
            self.proc.kill()
        except OSError:
            pass
        self._wake_all(RpcError("Client failed to start"))

    def _log_event(self, frame):
        if not self.event_log_path:
            return
        try:
            with self._log_lock:
                with open(self.event_log_path, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(frame) + "\n")
        except OSError as exc:
            raise RpcError(f"Cannot write event log: {exc}")

    def _read_loop(self):
        """Single reader: decode lines, reassemble, demux. Never leaks threads."""
        try:
            for raw in iter(self.proc.stdout.readline, b""):
                if self._closed:
                    break
                if len(raw) > MAX_FRAME_BYTES + 1:
                    self.parse_errors += 1
                    sys.stderr.write(
                        "[status] RPC frame exceeded 1 MiB; skipped\n")
                    continue
                kind, payload = decode_line(raw)
                if kind == "skip":
                    continue
                if kind == "bad":
                    # Report-and-continue (official issue #5194): one bad
                    # line is advisory, never fatal to the session.
                    self.parse_errors += 1
                    sys.stderr.write(f"[status] RPC parse error: {payload}\n")
                    continue
                try:
                    frame = self._reassemble(payload)
                except RpcError as exc:
                    self._wake_all(exc)
                    break
                if frame is None:  # More chunks pending.
                    continue
                try:
                    self._ingest(frame)
                except RpcError as exc:
                    self._wake_all(exc)
                    break
        except Exception as exc:  # Never let the reader die silently.
            self._wake_all(RpcError(f"RPC reader failed: {exc}"))
        finally:
            self._line_queue.put(_EOF)
            if not self._closed:
                self._wake_all(RpcError(
                    f"omp server closed stdout (exit={self.proc.poll()}). "
                    f"stderr: {self._stderr_text()}"))

    def _wake_all(self, exc):
        """Fail fast: wake call() boxes and every event waiter.

        The first exception sticks. The sentinel is only a wake-up; waiters
        decide shutdown from ``_shutdown_exc``, not from queue order.
        """
        with self._lock:
            if self._shutdown_exc is None:
                self._shutdown_exc = exc
            pending = list(self._pending.values())
            self._pending.clear()
        for box in pending:
            box.put(exc)
        self._events.put(_Shutdown(exc))

    _wake_pending = _wake_all  # Back-compat alias for earlier callers.

    def _ingest(self, frame):
        self._log_event(frame)
        # Route by frame type FIRST: a prompt_result shares its prompt's id,
        # and must never land in a command-response queue even if that id is
        # still registered when it arrives.
        target = None
        if isinstance(frame, dict) and frame.get("type") == "response":
            frame_id = frame.get("id")
            with self._lock:
                target = self._pending.get(frame_id) if frame_id else None
        if target is not None:
            target.put(frame)
        else:
            self._events.put(frame)

    def _reassemble(self, frame):
        """Strict ordered single-sequence v2 decoder (rpc-frame.ts parity)."""
        if not isinstance(frame, dict) or frame.get("type") != "rpc_chunk":
            return frame
        if self.protocol_version < PROTOCOL_VERSION:
            raise RpcError("RPC chunk received before protocol negotiation")
        try:
            chunk_id = frame["chunkId"]
            index = frame["index"]
            count = frame["count"]
            byte_length = frame["byteLength"]
            data = frame["data"]
        except KeyError as exc:
            raise RpcError(f"Malformed rpc_chunk frame: missing {exc}")
        if (not isinstance(chunk_id, str) or not chunk_id
                or len(chunk_id) > 128):
            raise RpcError("Invalid rpc_chunk chunkId")
        max_count = math.ceil(MAX_REASSEMBLED_BYTES / CHUNK_PAYLOAD_BYTES)
        ceiling = min(self.max_reassembled, MAX_REASSEMBLED_BYTES)
        if (not isinstance(index, int) or isinstance(index, bool)
                or not isinstance(count, int) or isinstance(count, bool)
                or not isinstance(byte_length, int)
                or isinstance(byte_length, bool)):
            raise RpcError("Invalid rpc_chunk metadata types")
        if (index < 0 or count < 2 or count > max_count
                or index >= count or byte_length < MAX_FRAME_BYTES
                or byte_length > ceiling):
            raise RpcError("Invalid rpc_chunk metadata ranges")
        if not isinstance(data, str):
            raise RpcError("Invalid rpc_chunk data")
        try:
            raw = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise RpcError(f"Invalid rpc_chunk base64: {exc}")
        if len(raw) > CHUNK_PAYLOAD_BYTES:
            raise RpcError("rpc_chunk payload exceeds the transport limit")
        pending = self._pending_chunks
        if pending is None:
            if index != 0:
                raise RpcError("rpc chunk sequence must start at index 0")
            pending = {"chunkId": chunk_id, "count": count,
                       "byteLength": byte_length, "next": 0,
                       "parts": [], "received": 0}
            self._pending_chunks = pending
        if (pending["chunkId"] != chunk_id or pending["count"] != count
                or pending["byteLength"] != byte_length
                or pending["next"] != index):
            raise RpcError("rpc chunk sequence mismatch")
        pending["parts"].append(raw)
        pending["received"] += len(raw)
        pending["next"] += 1
        if pending["received"] > pending["byteLength"]:
            raise RpcError("rpc chunk sequence exceeds declared length")
        if pending["next"] < pending["count"]:
            return None
        if pending["received"] != pending["byteLength"]:
            raise RpcError("rpc chunk sequence length mismatch")
        self._pending_chunks = None
        try:
            text = b"".join(pending["parts"]).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RpcError(f"Reassembled frame is not UTF-8: {exc}")
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise RpcError(f"Reassembled frame is not JSON: {exc}")
        if not isinstance(obj, dict):
            raise RpcError("rpc frame must be an object")
        return obj

    # -- request API -----------------------------------------------------
    def _send_frame(self, payload):
        line = (json.dumps(payload) + "\n").encode("utf-8")
        if len(line) > MAX_FRAME_BYTES:
            raise RpcError("Outbound frame exceeds the 1 MiB transport limit")
        with self._write_lock:
            try:
                self.proc.stdin.write(line)
                self.proc.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                raise RpcError(f"Cannot write to omp server stdin: {exc}")

    def _send_and_wait(self, payload, *, timeout, cmd_id=None):
        """Send a flat command frame and wait for its correlated response."""
        cmd_id = cmd_id or f"cmd-{uuid.uuid4().hex[:12]}"
        payload = {"id": cmd_id, **payload}
        box = queue.Queue()
        with self._lock:
            if self._closed:
                raise RpcError("Client is closed")
            self._pending[cmd_id] = box
        try:
            self._send_frame(payload)
        except RpcError:
            with self._lock:
                self._pending.pop(cmd_id, None)
            raise
        try:
            frame = box.get(timeout=timeout)
        except queue.Empty:
            with self._lock:
                self._pending.pop(cmd_id, None)
            raise RpcError(f"No response for '{payload.get('type')}' "
                           f"within {timeout}s. stderr: {self._stderr_text()}")
        finally:
            with self._lock:
                self._pending.pop(cmd_id, None)
        if isinstance(frame, RpcError):  # Reader died; fail fast, not on timeout.
            raise frame
        return frame

    def call(self, method, params=None, *, timeout=DEFAULT_COMMAND_TIMEOUT,
             cmd_id=None):
        """Send one command and return its validated response frame.

        Raises RpcError when the server replies ``success: false`` (with the
        server's error text and code), matching the official failure shape.
        """
        payload = {"type": method}
        if params:
            payload.update(params)
        frame = self._send_and_wait(payload, timeout=timeout, cmd_id=cmd_id)
        if not isinstance(frame, dict) or frame.get("type") != "response":
            raise RpcError(f"Unexpected reply to '{method}': {frame!r}")
        if frame.get("command", method) != method:
            raise RpcError(f"Reply command mismatch for '{method}': {frame!r}")
        if not frame.get("success"):
            raise RpcError(
                f"Command '{method}' failed: {frame.get('error')} "
                f"(code={frame.get('code')})")
        return frame

    # -- event waiter core (non-destructive) -------------------------------
    def _stash_append_locked(self, frame):
        """Append to ``_stash`` under ``_lock``, evicting oldest non-priority frame on overflow."""
        self._stash.append(frame)
        cap = max(1, int(getattr(self, "max_stash_frames", 4096)))
        while len(self._stash) > cap:
            evict_idx = None
            for idx, item in enumerate(self._stash):
                ftype = item.get("type") if isinstance(item, dict) else None
                if ftype not in self._PRIORITY_STASH_TYPES:
                    evict_idx = idx
                    break
            if evict_idx is None:
                evict_idx = 0
            self._stash.pop(evict_idx)
            self.stash_dropped = int(getattr(self, "stash_dropped", 0)) + 1

    def clear_stash(self, keep_types=None):
        """Clear stashed frames, optionally preserving specific frame types."""
        keep_set = None if keep_types is None else set(keep_types)
        with self._lock:
            if keep_set is None:
                self._stash.clear()
            else:
                self._stash = [
                    f for f in self._stash
                    if isinstance(f, dict) and f.get("type") in keep_set
                ]

    def _take(self, predicate, timeout, what):
        """Return the first frame matching predicate; stash the rest."""
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                if self._shutdown_exc is not None:
                    raise self._shutdown_exc
                for i, frame in enumerate(self._stash):
                    if predicate(frame):
                        if self._shutdown_exc is not None:
                            raise self._shutdown_exc
                        return self._stash.pop(i)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RpcError(f"Timed out waiting for {what}")
            try:
                frame = self._events.get(timeout=min(remaining,
                                                     _EVENT_POLL_INTERVAL))
            except queue.Empty:
                continue
            if isinstance(frame, _Shutdown):
                with self._lock:
                    if self._shutdown_exc is None:
                        self._shutdown_exc = frame.exc
                self._events.put(frame)
                raise frame.exc
            with self._lock:
                if self._shutdown_exc is not None:
                    raise self._shutdown_exc
                if predicate(frame):
                    return frame
                self._stash_append_locked(frame)

    host_request_types = ("host_tool_call", "host_uri_request",
                          "extension_ui_request")

    def drain_requests(self, kinds=None):
        """Collect inbound host requests (tool/URI/UI) without blocking.

        Drains already-arrived frames into the stash, then returns stashed
        frames of the requested kinds. Callers answer them with the
        ``reply_*`` methods so the server never deadlocks on a request the
        waiters would otherwise ignore.
        """
        kinds = tuple(kinds or self.host_request_types)
        while True:
            try:
                frame = self._events.get_nowait()
            except queue.Empty:
                break
            if isinstance(frame, _Shutdown):
                with self._lock:
                    if self._shutdown_exc is None:
                        self._shutdown_exc = frame.exc
                self._events.put(frame)
                raise frame.exc
            with self._lock:
                if self._shutdown_exc is not None:
                    raise self._shutdown_exc
                self._stash_append_locked(frame)
        with self._lock:
            if self._shutdown_exc is not None:
                raise self._shutdown_exc
            found = [f for f in self._stash
                     if isinstance(f, dict) and f.get("type") in kinds]
            found_ids = {id(f) for f in found}
            self._stash = [f for f in self._stash if id(f) not in found_ids]
        return found

    # -- prompting ---------------------------------------------------------
    def prompt(self, message, *, streaming_behavior=None, images=None,
               timeout=DEFAULT_COMMAND_TIMEOUT):
        params = {"message": message}
        if streaming_behavior:
            if streaming_behavior not in ("steer", "followUp"):
                raise RpcError(
                    f"Bad streamingBehavior: {streaming_behavior!r}")
            params["streamingBehavior"] = streaming_behavior
        if images:
            params["images"] = images
        response = self.call("prompt", params, timeout=timeout)
        data = response.get("data") or {}
        return response.get("id"), bool(data.get("agentInvoked", True))

    def steer(self, message, *, images=None,
              timeout=DEFAULT_COMMAND_TIMEOUT):
        return self.call("steer", {"message": message,
                                   **({"images": images} if images else {})},
                         timeout=timeout)

    def follow_up(self, message, *, images=None,
                  timeout=DEFAULT_COMMAND_TIMEOUT):
        return self.call("follow_up", {"message": message,
                                       **({"images": images} if images else {})},
                         timeout=timeout)

    def abort_and_prompt(self, message, *, timeout=DEFAULT_COMMAND_TIMEOUT):
        return self.call("abort_and_prompt", {"message": message},
                         timeout=timeout)

    @staticmethod
    def _check_prompt_result(frame):
        # Official guard demands a boolean agentInvoked (rpc-client.ts).
        if "agentInvoked" in frame and not isinstance(
                frame["agentInvoked"], bool):
            raise RpcError(f"Bad prompt_result shape: {frame!r}")

    def wait_prompt_result(self, cmd_id, timeout=DEFAULT_SETTLE_TIMEOUT):
        """Wait for the prompt_result correlated to one prompt id."""
        def match(frame):
            return (isinstance(frame, dict)
                    and frame.get("type") == "prompt_result"
                    and frame.get("id") in (cmd_id, None))
        frame = self._take(match, timeout, "prompt_result")
        self._check_prompt_result(frame)
        self._raise_if_failed(frame)
        return frame

    def wait_settled(self, timeout=DEFAULT_SETTLE_TIMEOUT):
        # Race-safe: subscribe-before-check ordering means consulting
        # get_state first; an already-settled session returns at once.
        try:
            state = self.get_state(timeout=min(timeout, 30.0))
            if state.get("isSettled"):
                return {"type": "session_settled", "via": "get_state"}
        except RpcError:
            pass  # Fall through to event wait on state-query failure.
        return self._take(
            lambda f: isinstance(f, dict) and f.get("type") == "session_settled",
            timeout, "session_settled")

    def prompt_and_wait(self, message, *, streaming_behavior=None,
                        wait_settled=True, timeout=DEFAULT_COMMAND_TIMEOUT,
                        settle_timeout=DEFAULT_SETTLE_TIMEOUT):
        """Wait for prompt_result, then session_settled when background work remains.

        ``wait_settled`` defaults to True so a yield with pending bash/task jobs
        is not treated as completion. Pass ``wait_settled=False`` to return at
        yield (``sessionSettled`` may still be false); callers that then
        ``close()`` will terminate those jobs.
        """
        cmd_id, agent_invoked = self.prompt(
            message, streaming_behavior=streaming_behavior, timeout=timeout)
        if not agent_invoked:
            # Local-only completion: the server emits no prompt_result.
            return {"id": cmd_id, "agentInvoked": False,
                    "status": "completed", "local": True}, None
        result = self.wait_prompt_result(cmd_id, timeout=settle_timeout)
        settled = None
        if wait_settled and not result.get("sessionSettled"):
            settled = self.wait_settled(timeout=settle_timeout)
        return result, settled

    def get_state(self, timeout=DEFAULT_COMMAND_TIMEOUT):
        response = self.call("get_state", timeout=timeout)
        data = response.get("data") or {}
        for key in ("fastModeEnabled", "fastModeActive"):
            if key in data:
                data[key] = bool(data[key])
        tps = data.get("tokensPerSecond")
        if isinstance(tps, bool) or not isinstance(tps, (int, float)) or (
                isinstance(tps, float) and not math.isfinite(tps)):
            if "tokensPerSecond" in data:
                data["tokensPerSecond"] = None
        return data

    def set_event_filter(self, events=None, timeout=DEFAULT_COMMAND_TIMEOUT):
        params = {"events": None if events is None else list(events)}
        return self.call("set_event_filter", params, timeout=timeout)

    def set_model(self, provider, model_id, timeout=DEFAULT_COMMAND_TIMEOUT):
        return self.call(
            "set_model",
            {"provider": str(provider), "modelId": str(model_id)},
            timeout=timeout,
        )

    def set_thinking_level(self, level, timeout=DEFAULT_COMMAND_TIMEOUT):
        return self.call(
            "set_thinking_level",
            {"level": str(level)},
            timeout=timeout,
        )

    def new_session(self, timeout=DEFAULT_COMMAND_TIMEOUT):
        return self.call("new_session", timeout=timeout)

    def get_session_stats(self, timeout=DEFAULT_COMMAND_TIMEOUT):
        response = self.call("get_session_stats", timeout=timeout)
        return response.get("data") or {}

    def set_subagent_subscription(self, level="progress",
                                  timeout=DEFAULT_COMMAND_TIMEOUT):
        if level not in ("off", "progress", "events"):
            raise RpcError(f"Bad subscription level: {level!r}")
        return self.call("set_subagent_subscription",
                         {"level": level}, timeout=timeout)

    def get_subagents(self, timeout=DEFAULT_COMMAND_TIMEOUT):
        return self.call("get_subagents", timeout=timeout)

    def get_subagent_messages(self, *, subagent_id=None, session_file=None,
                              from_byte=None, timeout=DEFAULT_COMMAND_TIMEOUT):
        """Pull one child session. Observation only; does not run hooks."""
        params = {}
        if subagent_id:
            params["subagentId"] = subagent_id
        if session_file:
            params["sessionFile"] = session_file
        if from_byte is not None:
            params["fromByte"] = from_byte
        return self.call("get_subagent_messages", params, timeout=timeout)

    def drain_subagent_frames(self):
        """Return queued subagent_lifecycle, subagent_progress, and subagent_event frames."""
        return self.drain_requests(
            kinds=("subagent_lifecycle", "subagent_progress", "subagent_event"))

    def abort(self, timeout=DEFAULT_COMMAND_TIMEOUT):
        return self.call("abort", timeout=timeout)

    # -- host-side replies (answer server requests drained via drain_requests)
    def reply_host_tool_result(self, request_id, result, *, is_error=False):
        self._send_frame({"type": "host_tool_result", "id": request_id,
                          "result": result, **({"isError": True} if is_error
                                               else {})})

    def reply_host_tool_update(self, request_id, partial_result):
        self._send_frame({"type": "host_tool_update", "id": request_id,
                          "partialResult": partial_result})

    def reply_host_uri_result(self, request_id, *, content=None,
                              content_type=None, notes=None,
                              is_error=False, error=None):
        payload = {"type": "host_uri_result", "id": request_id}
        if is_error:
            payload.update({"isError": True, "error": error or "unknown error"})
        else:
            if content is not None:
                payload["content"] = content
            if content_type is not None:
                payload["contentType"] = content_type
            if notes is not None:
                payload["notes"] = notes
        self._send_frame(payload)

    def reply_ui_response(self, request_id, value):
        self._send_frame({"type": "extension_ui_response",
                          "id": request_id, "value": value})

    def cancel_ui_dialog(self, target_id):
        self._send_frame({"type": "extension_ui_request", "id": self._new_id(),
                          "method": "cancel", "targetId": target_id})

    @staticmethod
    def _new_id():
        return f"cmd-{uuid.uuid4().hex[:12]}"

    def close(self, *, timeout=10.0, grace=5.0):
        with self._lock:
            self._closed = True
        self._wake_all(RpcError("Client is closed"))
        try:
            self.proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        # Wait for EOF-driven exit before signaling. Immediate terminate()
        # races a clean shutdown and records TerminateProcess status (1 on
        # Windows) instead of the child's natural exit code.
        try:
            self.exit_code = self.proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            try:
                self.proc.terminate()
            except OSError:
                pass
            try:
                self.exit_code = self.proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                try:
                    self.proc.kill()
                except OSError:
                    pass
                self.exit_code = self.proc.wait(timeout=timeout)
        return self.exit_code

    # -- error mapping ---------------------------------------------------
    @staticmethod
    def _raise_if_failed(result):
        status = result.get("status")
        if status == "aborted":
            raise PromptAborted(f"Prompt turn aborted: {result}")
        if status == "error":
            detail = result.get("error") or {}
            raise PromptFailed(
                f"Prompt turn failed: {detail.get('message', result)} "
                f"(retryable={detail.get('retryable')}, "
                f"provider={detail.get('provider')}, "
                f"model={detail.get('model')}, "
                f"httpStatus={detail.get('httpStatus')})")


# -- host tool bridge ------------------------------------------------------
# Thirteen read-only DeepExtract query tools served over host_tool_call.
# Full contract: docs/omp_host_tools.md.

_HOST_TOOL_DEFS = [
    {"name": "function-record",
     "description": "Decompiled code, assembly, xrefs, strings, and vtable "
                    "contexts for one function in a module.",
     "parameters": {"type": "object",
                    "properties": {
                        "module": {"type": "string"},
                        "function": {"type": "string"},
                        "sections": {"type": "array", "items": {"type": "string"},
                                     "default": ["decompiled", "xrefs",
                                                 "strings", "vtable"]},
                        "slice": {"type": "string"}},
                    "required": ["module", "function"]},
     "script": "decompiled-code-extractor/scripts/extract_function_data.py",
     "needs_db": True, "timeout": 120.0, "cap": 192 * 1024},
    {"name": "call-edges",
     "description": "Callers and callees of one function with confidence "
                    "annotations.",
     "parameters": {"type": "object",
                    "properties": {
                        "module": {"type": "string"},
                        "function": {"type": "string"},
                        "direction": {"type": "string",
                                      "enum": ["callers", "callees", "both"],
                                      "default": "both"},
                        "depth": {"type": "integer", "default": 1,
                                  "minimum": 1, "maximum": 3}},
                    "required": ["module", "function"]},
     "script": "callgraph-tracer/scripts/analyze_detailed_xrefs.py",
     "needs_db": True, "timeout": 120.0, "cap": 96 * 1024},
    {"name": "function-locate",
     "description": "Map a function name to its .cpp file and boilerplate tags.",
     "parameters": {"type": "object",
                    "properties": {
                        "module": {"type": "string"},
                        "name": {"type": "string"},
                        "search": {"type": "string"},
                        "app_only": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 20,
                                  "minimum": 1, "maximum": 100}},
                    "required": []},
     "script": "function-index/scripts/lookup_function.py",
     "needs_db": False, "timeout": 60.0, "cap": 32 * 1024},
    {"name": "import-export",
     "description": "Which modules export or import a function, following "
                    "forwarder chains.",
     "parameters": {"type": "object",
                    "properties": {
                        "function": {"type": "string"},
                        "direction": {"type": "string",
                                      "enum": ["export", "import", "both"],
                                      "default": "both"}},
                    "required": ["function"]},
     "script": "import-export-resolver/scripts/query_function.py",
     "needs_db": False, "timeout": 60.0, "cap": 32 * 1024},
    {"name": "security-dossier",
     "description": "Pre-audit bundle for one function: identity, "
                    "reachability, dangerous operations, complexity.",
     "parameters": {"type": "object",
                    "properties": {
                        "module": {"type": "string"},
                        "function": {"type": "string"},
                        "callee_depth": {"type": "integer", "default": 1,
                                         "minimum": 0, "maximum": 2}},
                    "required": ["module", "function"]},
     "script": "security-dossier/scripts/build_dossier.py",
     "needs_db": True, "timeout": 180.0, "cap": 192 * 1024},
    {"name": "com-server",
     "description": "Resolve a COM server by CLSID or name.",
     "parameters": {"type": "object",
                    "properties": {
                        "server": {"type": "string"},
                        "context": {"type": "string"}},
                    "required": ["server"]},
     "script": "com-interface-analysis/scripts/resolve_com_server.py",
     "needs_db": False, "timeout": 60.0, "cap": 64 * 1024},
    {"name": "rpc-interface",
     "description": "List RPC interfaces for a module, with stub signatures "
                    "on request.",
     "parameters": {"type": "object",
                    "properties": {
                        "module": {"type": "string"},
                        "with_stubs": {"type": "boolean", "default": False}},
                    "required": ["module"]},
     "script": "rpc-interface-analysis/scripts/resolve_rpc_interface.py",
     "needs_db": False, "timeout": 60.0, "cap": 64 * 1024},
    {"name": "winrt-class",
     "description": "List WinRT servers for a module.",
     "parameters": {"type": "object",
                    "properties": {
                        "module": {"type": "string"},
                        "context": {"type": "string"}},
                    "required": ["module"]},
     "script": "winrt-interface-analysis/scripts/resolve_winrt_server.py",
     "needs_db": False, "timeout": 60.0, "cap": 64 * 1024},
    {"name": "unified-search",
     "description": "Search API, string, name, and dangerous-API dimensions "
                    "of a module DB for one term.",
     "parameters": {"type": "object",
                    "properties": {
                        "module": {"type": "string"},
                        "query": {"type": "string"},
                        "dimensions": {"type": "string",
                                       "default": "string,api,dangerous"},
                        "limit": {"type": "integer", "default": 25,
                                  "minimum": 1, "maximum": 100},
                        "mode": {"type": "string",
                                 "enum": ["substring", "regex", "fuzzy"],
                                 "default": "substring"}},
                    "required": ["module", "query"]},
     "script": "helpers/unified_search.py",
     "needs_db": True, "timeout": 120.0, "cap": 96 * 1024},
    {"name": "entrypoint-rank",
     "description": "Rank entry points by attack value, or score one function.",
     "parameters": {"type": "object",
                    "properties": {
                        "module": {"type": "string"},
                        "function": {"type": "string"},
                        "top": {"type": "integer", "default": 20,
                                "minimum": 1, "maximum": 100},
                        "min_score": {"type": "number"},
                        "depth": {"type": "integer", "default": 10,
                                  "minimum": 1, "maximum": 15}},
                    "required": ["module"]},
     "script": "map-attack-surface/scripts/rank_entrypoints.py",
     "needs_db": True, "timeout": 180.0, "cap": 96 * 1024},
    {"name": "function-classify",
     "description": "Purpose category, interest score, and signals for one "
                    "function (cheaper than a dossier).",
     "parameters": {"type": "object",
                    "properties": {
                        "module": {"type": "string"},
                        "function": {"type": "string"}},
                    "required": ["module", "function"]},
     "script": "classify-functions/scripts/classify_function.py",
     "needs_db": True, "timeout": 120.0, "cap": 32 * 1024},
    {"name": "com-methods",
     "description": "Enumerate COM methods for a module or CLSID, optionally "
                    "filtered to one interface.",
     "parameters": {"type": "object",
                    "properties": {
                        "server": {"type": "string"},
                        "interface": {"type": "string"},
                        "pseudo_idl": {"type": "boolean", "default": False}},
                    "required": ["server"]},
     "script": "com-interface-analysis/scripts/enumerate_com_methods.py",
     "needs_db": False, "timeout": 120.0, "cap": 96 * 1024},
    {"name": "winrt-methods",
     "description": "Enumerate WinRT methods for a module or class, "
                    "optionally filtered to one interface.",
     "parameters": {"type": "object",
                    "properties": {
                        "server": {"type": "string"},
                        "interface": {"type": "string"},
                        "pseudo_idl": {"type": "boolean", "default": False}},
                    "required": ["server"]},
     "script": "winrt-interface-analysis/scripts/enumerate_winrt_methods.py",
     "needs_db": False, "timeout": 120.0, "cap": 96 * 1024},
]

_HOST_TOOL_INDEX = {t["name"]: t for t in _HOST_TOOL_DEFS}
_GLOBAL_TOOL_RESULT_CAP = 256 * 1024


_DB_HASH_SUFFIX_RE = re.compile(r"_[0-9a-fA-F]{10,16}$")


def _normalize_module_stem(name):
    """Normalize a module filename or directory stem (e.g. 'avrt.dll' / 'avrt_dll' -> 'avrt_dll')."""
    return name.strip().lower().replace(".", "_")


def _db_filename_to_stem(filename):
    """Strip .db and trailing extraction hash suffix from an analysis DB filename."""
    stem = Path(filename).stem
    return _DB_HASH_SUFFIX_RE.sub("", stem).lower()


def _dir_stem_to_filename(name):
    """Convert an extracted dir stem like 'avrt_dll' to 'avrt.dll' when unambiguous."""
    if "." not in name and "_" in name:
        idx = name.rfind("_")
        if idx > 0:
            return f"{name[:idx]}.{name[idx + 1:]}"
    return None


def _query_find_module_db(script, query_name, workspace_root=None):
    """Invoke find_module_db.py for *query_name* and return parsed JSON dict."""
    cmd = [sys.executable, str(script), "--module", query_name, "--json"]
    if workspace_root:
        cmd.extend(["--workspace-root", str(workspace_root)])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60.0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RpcError(f"Module DB resolution failed for {query_name!r}: {exc}")
    if proc.returncode != 0:
        raise RpcError(f"Module DB resolution failed for {query_name!r}: "
                       f"{proc.stderr.strip()[-500:]}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RpcError(f"Module DB resolution unparsable for {query_name!r}: {exc}")


def resolve_module_db(runtime_dir, module, workspace_root=None):
    """Map a logical module name (e.g. 'avrt.dll' or 'avrt_dll') to its analysis DB path."""
    script = (Path(runtime_dir) / "skills" / "decompiled-code-extractor"
              / "scripts" / "find_module_db.py")
    data = _query_find_module_db(script, module, workspace_root=workspace_root)
    mod_lower = module.lower()
    mod_norm = _normalize_module_stem(module)

    def _extract_candidates(payload, query_lower, query_norm):
        cands = []
        fuzzy = []
        if isinstance(payload, dict):
            if payload.get("status") not in (None, "ok"):
                raise RpcError(f"Module DB lookup failed for {module!r}: "
                               f"status={payload.get('status')}")
            modules = payload.get("modules")
            exact = None
            if isinstance(modules, list):
                for entry in modules:
                    if not isinstance(entry, dict):
                        continue
                    name = str(entry.get("file_name") or "")
                    rel = str(entry.get("analysis_db_path") or "")
                    if not rel:
                        continue
                    if (
                        name.lower() == query_lower
                        or _normalize_module_stem(name) == query_norm
                    ):
                        exact = rel
                        break
                    if query_lower in name.lower():
                        fuzzy.append(name)
                if exact:
                    cands.append(exact)
                elif fuzzy:
                    # Never silently resolve a fuzzy hit to the wrong binary.
                    raise RpcError(
                        f"No exact DB match for module {module!r}; closest: "
                        f"{fuzzy[:5]}")
            if not cands:
                for key in ("db_path", "path", "db"):
                    if payload.get(key):
                        cands.append(str(payload[key]))
                for value in payload.values():
                    if isinstance(value, str) and value.endswith(".db"):
                        cands.append(value)
        return cands

    candidates = _extract_candidates(data, mod_lower, mod_norm)

    # Support extracted directory stems (e.g. 'avrt_dll' -> 'avrt.dll') when
    # find_module_db.py returned no hits for the raw stem.
    if not candidates:
        alt_name = _dir_stem_to_filename(module)
        if alt_name and alt_name.lower() != mod_lower:
            alt_data = _query_find_module_db(script, alt_name, workspace_root=workspace_root)
            candidates = _extract_candidates(alt_data, alt_name.lower(), mod_norm)

    ws_root = Path(workspace_root) if workspace_root else Path(runtime_dir).parent
    dbs_dir = ws_root / "extracted_dbs"

    # Final exact-stem fallback directly against extracted_dbs/ (covers multi-dot
    # module stems such as 'windows_ui_fileexplorer_dll' -> Windows.UI.FileExplorer.dll).
    if not candidates and dbs_dir.is_dir():
        for entry in sorted(dbs_dir.glob("*.db")):
            if not entry.is_file() or entry.name.lower() == "analyzed_files.db":
                continue
            if _db_filename_to_stem(entry.name) == mod_norm:
                candidates.append(str(entry))
                break

    for candidate in candidates:
        path = Path(candidate)
        if path.is_absolute():
            if path.is_file():
                return str(path)
            continue
        rel_ws = ws_root / path
        if rel_ws.is_file():
            return str(rel_ws)
        under_dbs = dbs_dir / path.name
        if under_dbs.is_file():
            return str(under_dbs)
    raise RpcError(f"No analysis DB file found for module {module!r}")


def _invoke_db_resolver(db_resolver, runtime_dir, module, workspace_root=None):
    """Call *db_resolver* forwarding workspace_root while keeping 2-arg callables compatible."""
    if db_resolver is resolve_module_db:
        return resolve_module_db(runtime_dir, module, workspace_root=workspace_root)
    if workspace_root is None:
        return db_resolver(runtime_dir, module)
    try:
        sig = inspect.signature(db_resolver)
        params = sig.parameters
        if "workspace_root" in params or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
        ):
            return db_resolver(runtime_dir, module, workspace_root=workspace_root)
        pos_params = [
            p for p in params.values()
            if p.kind in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            )
        ]
        if len(pos_params) >= 3 or any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values()
        ):
            return db_resolver(runtime_dir, module, workspace_root)
    except (TypeError, ValueError):
        pass
    return db_resolver(runtime_dir, module)


def _tool_script(runtime_dir, rel):
    # Scripts live under skills/, except shared helpers/ utilities.
    base = Path(runtime_dir)
    if rel.startswith("helpers/"):
        return str(base / rel)
    return str(base / "skills" / rel)


def _to_int(value, default, lo, hi, field):
    if value is None:
        return default
    if isinstance(value, bool):
        raise RpcError(f"Bad {field}: {value!r}")
    if isinstance(value, float) and (
            not math.isfinite(value) or not value.is_integer()):
        raise RpcError(f"Bad {field}: {value!r}")
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        raise RpcError(f"Bad {field}: {value!r}")
    if not lo <= number <= hi:
        raise RpcError(f"Bad {field}: {value!r}")
    return number


def build_tool_argv(tool_name, args, *, runtime_dir,
                    db_resolver=resolve_module_db, workspace_root=None):
    """Build the backing-script argv for a host tool call (pure; testable).

    Only allowlisted script paths are produced; no caller input can add a
    write flag because flags are fixed per tool.
    """
    tool = _HOST_TOOL_INDEX.get(tool_name)
    if tool is None:
        raise RpcError(f"Unknown host tool: {tool_name!r}")
    args = dict(args or {})
    missing = [k for k in tool["parameters"].get("required", []) if not args.get(k)]
    if missing:
        raise RpcError(f"Host tool {tool_name!r} missing: {missing}")
    script = _tool_script(runtime_dir, tool["script"])
    argv = [sys.executable, script]
    if tool_name == "function-record":
        argv.append(_invoke_db_resolver(db_resolver, runtime_dir, args["module"],
                                        workspace_root=workspace_root))
        argv += ["--function", args["function"], "--json"]
        if args.get("slice"):
            argv += ["--slice", args["slice"]]
    elif tool_name == "call-edges":
        direction = args.get("direction", "both")
        if direction == "both":
            raise RpcError("call-edges direction=both needs "
                           "build_tool_argv_list (two backing scripts)")
        if direction not in ("callers", "callees"):
            raise RpcError(f"Bad direction: {direction!r}")
        depth = _to_int(args.get("depth", 1), 1, 1, 3, "depth")
        db_path = _invoke_db_resolver(db_resolver, runtime_dir, args["module"],
                                      workspace_root=workspace_root)
        if direction == "callees":
            argv.append(db_path)
            argv += ["--function", args["function"],
                     "--depth", str(depth), "--json"]
        else:
            argv = [
                sys.executable,
                _tool_script(runtime_dir, "callgraph-tracer/scripts/build_call_graph.py"),
                db_path,
                f"--callers={args['function']}",
                "--max-depth", str(depth),
                "--json",
            ]
    elif tool_name == "unified-search":
        mode = args.get("mode", "substring")
        if mode not in ("substring", "regex", "fuzzy"):
            raise RpcError(f"Bad mode: {mode!r}")
        limit = _to_int(args.get("limit", 25), 25, 1, 100, "limit")
        argv.append(_invoke_db_resolver(db_resolver, runtime_dir, args["module"],
                                        workspace_root=workspace_root))
        argv += ["--query", args["query"], "--dimensions",
                 args.get("dimensions", "string,api,dangerous"),
                 "--limit", str(limit), "--mode", mode, "--json"]
    elif tool_name == "entrypoint-rank":
        top = _to_int(args.get("top", 20), 20, 1, 100, "top")
        depth = _to_int(args.get("depth", 10), 10, 1, 15, "depth")
        argv.append(_invoke_db_resolver(db_resolver, runtime_dir, args["module"],
                                        workspace_root=workspace_root))
        argv += ["--top", str(top), "--depth", str(depth)]
        if args.get("function"):
            argv += ["--function", args["function"]]
        if args.get("min_score") is not None:
            try:
                argv += ["--min-score", str(float(args["min_score"]))]
            except (TypeError, ValueError):
                raise RpcError(f"Bad min_score: {args['min_score']!r}")
        argv.append("--json")
    elif tool_name == "function-classify":
        argv.append(_invoke_db_resolver(db_resolver, runtime_dir, args["module"],
                                        workspace_root=workspace_root))
        argv += ["--function", args["function"], "--json"]
    elif tool_name == "com-methods":
        argv.append(args["server"])
        if args.get("interface"):
            argv += ["--interface", args["interface"]]
        if args.get("pseudo_idl"):
            argv.append("--show-pseudo-idl")
        argv.append("--json")
    elif tool_name == "winrt-methods":
        argv.append(args["server"])
        if args.get("interface"):
            argv += ["--interface", args["interface"]]
        if args.get("pseudo_idl"):
            argv.append("--show-pseudo-idl")
        argv.append("--json")
    elif tool_name == "function-locate":
        if args.get("name"):
            argv += ["--function", args["name"]]
        elif args.get("search"):
            argv += ["--search", args["search"]]
        else:
            raise RpcError("function-locate needs 'name' or 'search'")
        if args.get("module"):
            argv += ["--module", args["module"]]
        if args.get("app_only", True):
            argv.append("--app-only")
        if workspace_root:
            argv += ["--workspace-root", str(workspace_root)]
        argv += ["--limit", str(_to_int(args.get("limit", 20), 20, 1, 100,
                                        "limit")), "--json"]
    elif tool_name == "import-export":
        direction = args.get("direction", "both")
        if direction not in ("export", "import", "both"):
            raise RpcError(f"Bad direction: {direction!r}")
        if workspace_root:
            argv += ["--workspace-root", str(workspace_root)]
        argv += ["--function", args["function"], "--direction", direction,
                 "--json"]
    elif tool_name == "security-dossier":
        depth = _to_int(args.get("callee_depth", 1), 1, 0, 2, "callee_depth")
        argv.append(_invoke_db_resolver(db_resolver, runtime_dir, args["module"],
                                        workspace_root=workspace_root))
        argv += ["--function", args["function"], "--callee-depth", str(depth),
                 "--json"]
    elif tool_name == "com-server":
        argv.append(args["server"])
        if args.get("context"):
            argv += ["--context", args["context"]]
        argv.append("--json")
    elif tool_name == "rpc-interface":
        argv.append(args["module"])
        if args.get("with_stubs"):
            argv.append("--with-stubs")
        argv.append("--json")
    elif tool_name == "winrt-class":
        argv.append(args["module"])
        if args.get("context"):
            argv += ["--context", args["context"]]
        argv.append("--json")
    return argv


def build_tool_argv_list(tool_name, args, *, runtime_dir,
                         db_resolver=resolve_module_db, workspace_root=None):
    """Return ``[(part_key, argv)]`` — one entry per backing script run.

    ``call-edges`` with ``direction="both"`` fans out to ``build_call_graph``
    (inbound callers) plus ``analyze_detailed_xrefs`` (outbound callees); every
    other tool yields one part with key ``None``.
    """
    tool = _HOST_TOOL_INDEX.get(tool_name)
    if tool is None:
        raise RpcError(f"Unknown host tool: {tool_name!r}")
    args = dict(args or {})
    if tool_name == "call-edges" and args.get("direction", "both") == "both":
        for key in ("module", "function"):
            if not args.get(key):
                raise RpcError(f"Host tool 'call-edges' missing: {[key]}")
        depth = _to_int(args.get("depth", 1), 1, 1, 3, "depth")
        db = _invoke_db_resolver(db_resolver, runtime_dir, args["module"],
                                 workspace_root=workspace_root)
        callers = [
            sys.executable,
            _tool_script(runtime_dir, "callgraph-tracer/scripts/build_call_graph.py"),
            db,
            f"--callers={args['function']}",
            "--max-depth", str(depth),
            "--json",
        ]
        callees = [
            sys.executable,
            _tool_script(runtime_dir, tool["script"]),
            db,
            "--function", args["function"],
            "--depth", str(depth),
            "--json",
        ]
        return [("callers", callers), ("callees", callees)]
    return [(None, build_tool_argv(tool_name, args, runtime_dir=runtime_dir,
                                   db_resolver=db_resolver,
                                   workspace_root=workspace_root))]


def truncate_tool_text(text, cap):
    if len(text.encode("utf-8")) <= cap:
        return text, False
    encoded = text.encode("utf-8")[:cap].decode("utf-8", errors="ignore")
    return (encoded + f"\n[truncated at {cap} bytes; refine the query]"), True


def _tool_error(code, message):
    return f"{code}: {message}"


def run_host_tool(tool_name, args, *, runtime_dir,
                  db_resolver=resolve_module_db, runner=None,
                  workspace_root=None):
    """Execute one host tool call; returns ``(ok, text)``.

    Multi-part tools (``call-edges``/``both``) run each backing script and merge
    outputs under part keys. Failures carry machine-readable codes:
    ``UNKNOWN_TOOL``, ``INVALID_ARGS``, ``TIMEOUT``, ``SPAWN_FAILED``,
    ``SCRIPT_ERROR``, ``PART_FAILED``. ``runner`` injects
    ``fn(argv, timeout) -> (rc, stdout, stderr)`` for tests; the default spawns
    the backing script with UTF-8 pipes.
    """
    tool = _HOST_TOOL_INDEX.get(tool_name)
    if tool is None:
        return False, _tool_error("UNKNOWN_TOOL",
                                  f"Unknown host tool: {tool_name!r}")
    try:
        parts = build_tool_argv_list(tool_name, args, runtime_dir=runtime_dir,
                                     db_resolver=db_resolver,
                                     workspace_root=workspace_root)
    except RpcError as exc:
        return False, _tool_error("INVALID_ARGS", str(exc))
    if runner is None:
        run_cwd = (
            str(workspace_root)
            if (workspace_root and os.path.isdir(str(workspace_root)))
            else None
        )

        def runner(argv, timeout):
            try:
                proc = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    cwd=run_cwd,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                return 124, "", "host tool timed out"
            except OSError as exc:
                return 127, "", f"host tool spawn failed: {exc}"
            return proc.returncode, proc.stdout, proc.stderr

    merged = {}
    for key, argv in parts:
        try:
            rc, out, err = runner(argv, tool["timeout"])
        except Exception as exc:
            return False, _tool_error("SPAWN_FAILED", f"{tool_name!r}: {exc}")
        if rc == 124:
            return False, _tool_error("TIMEOUT",
                                      f"{tool_name!r} exceeded "
                                      f"{tool['timeout']}s")
        if rc != 0:
            detail = (err or out).strip()[-2000:]
            code = "SPAWN_FAILED" if rc == 127 else "SCRIPT_ERROR"
            if key:
                code = "PART_FAILED"
                detail = f"part {key!r}: {detail}"
            return False, _tool_error(code, f"{tool_name!r} exited {rc}: "
                                            f"{detail}")
        try:
            merged[key or "result"] = json.loads(out)
        except json.JSONDecodeError:
            code = "PART_FAILED" if key else "SCRIPT_ERROR"
            detail = (out or "").strip()[:500] or "empty stdout"
            if key:
                detail = f"part {key!r}: non-JSON stdout: {detail}"
            else:
                detail = f"non-JSON stdout: {detail}"
            return False, _tool_error(code, f"{tool_name!r}: {detail}")
    text = json.dumps(merged if len(parts) > 1 else merged.get("result", {}))
    text, _ = truncate_tool_text(text, min(tool["cap"], _GLOBAL_TOOL_RESULT_CAP))
    return True, text


class HostToolDispatcher:
    """Serve inbound ``host_tool_call`` frames with worker threads.

    Workers run backing scripts as subprocesses so ``host_tool_cancel`` can
    terminate them. Replies flow through the client's ``reply_*`` emitters.
    """

    def __init__(self, client, runtime_dir=None, db_resolver=None,
                 workspace_root=None):
        self.client = client
        self.runtime_dir = str(runtime_dir or _RUNTIME_DIR)
        self.db_resolver = db_resolver or resolve_module_db
        self.workspace_root = str(workspace_root) if workspace_root else None
        self._procs = {}
        self._lock = threading.Lock()
        self._sema = threading.BoundedSemaphore(4)
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        with self._lock:
            procs = list(self._procs.values())
            self._procs.clear()
        for proc in procs:
            try:
                proc.terminate()
            except OSError:
                pass

    def definitions(self):
        return [{"name": t["name"], "description": t["description"],
                 "parameters": t["parameters"],
                 "readsSkillUris": False} for t in _HOST_TOOL_DEFS]

    def register(self, timeout=DEFAULT_COMMAND_TIMEOUT):
        response = self.client.call("set_host_tools",
                                    {"tools": self.definitions()},
                                    timeout=timeout)
        names = (response.get("data") or {}).get("toolNames", [])
        missing = [t["name"] for t in _HOST_TOOL_DEFS if t["name"] not in names]
        if missing:
            raise RpcError(f"Server did not accept tools: {missing}")
        return names

    def _loop(self):
        while not self._stop.is_set():
            try:
                requests = self.client.drain_requests(
                    kinds=("host_tool_call", "host_tool_cancel"))
            except RpcError:
                return
            for frame in requests:
                if not isinstance(frame, dict):
                    continue
                if frame.get("type") == "host_tool_cancel":
                    self._cancel(frame.get("targetId"))
                elif frame.get("type") == "host_tool_call":
                    worker = threading.Thread(
                        target=self._serve, args=(frame,), daemon=True)
                    worker.start()
            self._stop.wait(0.1)

    def _cancel(self, target_id):
        with self._lock:
            proc = self._procs.pop(target_id, None)
        if proc is not None:
            try:
                proc.terminate()
            except OSError:
                pass

    def _serve(self, frame):
        request_id = frame.get("id")
        tool_name = frame.get("toolName")
        args = frame.get("arguments") or {}
        if tool_name not in _HOST_TOOL_INDEX:
            if request_id:  # Never hang the caller on an unknown tool.
                self._fail(request_id, "UNKNOWN_TOOL",
                           f"Unknown host tool: {tool_name!r}")
            return
        if not request_id:
            return
        tool = _HOST_TOOL_INDEX[tool_name]
        queue_wait = max(1.0, float(tool.get("timeout", 30.0)))
        if not self._sema.acquire(timeout=queue_wait):
            self._fail(request_id, "BUSY", "All tool workers busy; retry")
            return
        try:
            try:
                parts = build_tool_argv_list(tool_name, args,
                                             runtime_dir=self.runtime_dir,
                                             db_resolver=self.db_resolver,
                                             workspace_root=self.workspace_root)
            except RpcError as exc:
                self._fail(request_id, "INVALID_ARGS", str(exc))
                return
            merged = {}
            for key, argv in parts:
                code, text = self._run_part(request_id, key, argv, tool)
                if code is not None:
                    self._fail(request_id, code, text)
                    return
                try:
                    merged[key or "result"] = json.loads(text)
                except json.JSONDecodeError:
                    code = "PART_FAILED" if key else "SCRIPT_ERROR"
                    detail = (text or "").strip()[:500] or "empty stdout"
                    if key:
                        detail = f"part {key!r}: non-JSON stdout: {detail}"
                    else:
                        detail = f"non-JSON stdout: {detail}"
                    self._fail(request_id, code, f"{tool_name!r}: {detail}")
                    return
            body = merged if len(parts) > 1 else merged.get("result", {})
            text, _ = truncate_tool_text(
                json.dumps(body), min(tool["cap"], _GLOBAL_TOOL_RESULT_CAP))
            self.client.reply_host_tool_result(
                request_id, {"content": [{"type": "text", "text": text}]})
        finally:
            self._sema.release()

    def _fail(self, request_id, code, message):
        err_text = json.dumps({"status": "error", "code": code, "message": message})
        self.client.reply_host_tool_result(
            request_id,
            {
                "code": code,
                "message": message,
                "content": [{"type": "text", "text": err_text}],
            },
            is_error=True,
        )

    def _run_part(self, request_id, part_key, argv, tool):
        """Run one backing script; returns ``(None, stdout)`` or ``(code, message)``."""
        run_cwd = (
            self.workspace_root
            if (self.workspace_root and os.path.isdir(self.workspace_root))
            else None
        )
        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=run_cwd,
            )
        except OSError as exc:
            return "SPAWN_FAILED", f"spawn failed: {exc}"
        with self._lock:
            self._procs[request_id] = proc
        done = threading.Event()
        ticker = threading.Thread(target=self._tick, args=(
            request_id, tool, done), daemon=True)
        ticker.start()
        try:
            out, err = proc.communicate(timeout=tool["timeout"])
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            return "TIMEOUT", (f"exceeded {tool['timeout']}s: "
                               f"{(err or out).strip()[-500:]}")
        finally:
            done.set()
            with self._lock:
                self._procs.pop(request_id, None)
        if rc != 0:
            detail = (err or out).strip()[-2000:]
            if part_key:
                return "PART_FAILED", f"part {part_key!r}: {detail}"
            code = "SPAWN_FAILED" if rc == -9 else "SCRIPT_ERROR"
            return code, detail
        return None, out

    def _tick(self, request_id, tool, done):
        start = time.monotonic()
        while not done.wait(5.0):
            self.client.reply_host_tool_update(
                request_id, {"status": "running",
                             "elapsed_s": round(time.monotonic() - start, 1),
                             "budget_s": tool["timeout"]})


# -- fake server (official dialect) for --self-test -------------------------

def _chunk_frames(obj, chunk_id="c1"):
    import base64 as _b64

    blob = json.dumps(obj).encode("utf-8")
    parts = [blob[i:i + CHUNK_PAYLOAD_BYTES]
             for i in range(0, len(blob), CHUNK_PAYLOAD_BYTES)]
    count = max(len(parts), 2)
    while len(parts) < count:  # count >= 2 per protocol; pad deterministically.
        parts.append(b"")
    frames = []
    for index, part in enumerate(parts):
        frames.append({"type": "rpc_chunk", "chunkId": chunk_id,
                       "index": index, "count": count,
                       "byteLength": len(blob),
                       "data": _b64.b64encode(part).decode("ascii")})
    return frames


_FAKE_SERVER = (
    "import sys, json, base64\n"
    "def emit(o):\n"
    "    sys.stdout.write(json.dumps(o) + chr(10))\n"
    "    sys.stdout.flush()\n"
    "emit({'type': 'ready', 'protocolVersion': 1,\n"
    "      'supportedProtocolVersions': [1, 2],\n"
    "      'maxFrameBytes': 1048576, 'maxReassembledFrameBytes': 67108864})\n"
    "for line in sys.stdin:\n"
    "    try:\n"
    "        cmd = json.loads(line)\n"
    "    except ValueError:\n"
    "        continue\n"
    "    typ, cid = cmd.get('type'), cmd.get('id')\n"
    "    if typ == 'negotiate_protocol':\n"
    "        emit({'type': 'response', 'id': cid, 'command': 'negotiate_protocol',\n"
    "              'success': True, 'data': {'protocolVersion': 2}})\n"
    "    elif typ == 'set_host_tools':\n"
    "        names = [t.get('name') for t in (cmd.get('tools') or [])]\n"
    "        emit({'type': 'response', 'id': cid, 'command': 'set_host_tools',\n"
    "              'success': True, 'data': {'toolNames': names}})\n"
    "    elif typ == 'prompt':\n"
    "        local = cmd.get('message') == '/local-only'\n"
    "        emit({'type': 'response', 'id': cid, 'command': 'prompt',\n"
    "              'success': True,\n"
    "              'data': {'agentInvoked': not local}})\n"
    "        if local:\n"
    "            continue\n"
    "        emit({'type': 'agent_start', 'id': 'evt-1'})\n"
    "        bg = cmd.get('message') == '/bg-work'\n"
    "        result = {'type': 'prompt_result', 'id': cid, 'agentInvoked': True,\n"
    "                  'status': 'completed', 'sessionSettled': not bg,\n"
    "                  'pad': 'x' * 1100000}\n"
    "        blob = json.dumps(result).encode('utf-8')\n"
    "        n = (len(blob) + 262143) // 262144\n"
    "        for i in range(n):\n"
    "            part = blob[i*262144:(i+1)*262144]\n"
    "            emit({'type': 'rpc_chunk', 'chunkId': 'c1', 'index': i,\n"
    "                  'count': n, 'byteLength': len(blob),\n"
    "                  'data': base64.b64encode(part).decode('ascii')})\n"
    "        emit({'type': 'session_settled'})\n"
    "    elif typ == 'get_state':\n"
    "        emit({'type': 'response', 'id': cid, 'command': 'get_state',\n"
    "              'success': True, 'data': {'isStreaming': False,\n"
    "               'isSettled': True, 'tokensPerSecond': float('nan')}})\n"
    "    else:\n"
    "        emit({'type': 'response', 'id': cid, 'command': typ,\n"
    "              'success': False, 'error': 'unknown command',\n"
    "              'code': 'unknown_command'})\n"
)


def run_self_test():
    parts = build_tool_argv_list(
        "call-edges",
        {"module": "demo.dll", "function": "DllMain", "direction": "both", "depth": 2},
        runtime_dir=str(_RUNTIME_DIR),
        db_resolver=lambda _rt, mod: f"/db/{mod}.db",
        workspace_root="/detached/ws",
    )
    assert [k for k, _ in parts] == ["callers", "callees"], parts
    assert parts[0][1][1].endswith("build_call_graph.py"), parts[0][1]
    assert "--callers=DllMain" in parts[0][1] and "--max-depth" in parts[0][1], parts[0][1]
    assert parts[1][1][1].endswith("analyze_detailed_xrefs.py"), parts[1][1]
    assert "--depth" in parts[1][1] and "2" in parts[1][1], parts[1][1]

    client = OmpRpcClient([sys.executable, "-c", _FAKE_SERVER], secrets_file=False)
    assert client.ready.get("type") == "ready", client.ready
    assert client.protocol_version == 2, client.protocol_version
    dispatcher = HostToolDispatcher(client, runtime_dir=_RUNTIME_DIR)
    registered = dispatcher.register(timeout=10.0)
    assert len(registered) == 13, registered
    dispatcher.start()
    try:
        state = client.get_state()
        assert state.get("isSettled") is True, state
        assert state.get("tokensPerSecond") is None, state  # NaN normalized
        result, settled = client.prompt_and_wait("/triage demo", wait_settled=True,
                                                 settle_timeout=30.0)
        assert result.get("status") == "completed", result
        assert result.get("agentInvoked") is True, result
        assert len(result.get("pad", "")) > 1000000, result  # chunk path proven
        assert result.get("sessionSettled") is True, result
        assert settled is None, settled  # short-circuit: no pointless settle wait
        bg_result, bg_settled = client.prompt_and_wait(
            "/bg-work", wait_settled=True, settle_timeout=30.0)
        assert bg_result.get("sessionSettled") is False, bg_result
        assert bg_settled.get("type") == "session_settled", bg_settled
        local_result, local_settled = client.prompt_and_wait("/local-only",
                                                             settle_timeout=5.0)
        assert local_result.get("local") is True, local_result
        assert local_settled is None, local_settled
        try:
            client.call("bogus_command_xyz", timeout=10.0)
        except RpcError as exc:
            assert "unknown_command" in str(exc), exc
        else:
            raise AssertionError("success:false reply did not raise")
    finally:
        dispatcher.stop()
        client.close()
    print(json.dumps({"status": "ok", "self_test": "passed"}))


# -- CLI -------------------------------------------------------------------

_CLI_ACTIONS = ("prompt", "get-state", "call", "steer", "follow-up", "abort")
_CLI_VALUE_FLAGS = (
    "--event-log", "--secrets-file", "--secrets-keys",
    "--settle-timeout", "--command-timeout", "--message",
    "--method", "--params-json", "--process-cwd",
    "--models-file", "--workspace-root",
)


def split_cli(raw):
    """Split argv into ``(own_opts, server_argv)`` and carve out the action.

    ``server`` (nargs=*) greedily swallows the action positional, so the
    action token is extracted before argparse sees the option list. Only a
    bare token in action position counts: option values (``--message
    get-state``) and ``--flag=value`` forms are never carved.
    Returns ``(own, server, action)``.
    """
    raw = list(raw)
    if "--" in raw:
        split = raw.index("--")
        own, server = raw[:split], raw[split + 1:]
    else:
        own, server = raw, []
    action = None
    rest = []
    skip_next = False
    for token in own:
        if skip_next:
            rest.append(token)
            skip_next = False
        elif token in _CLI_VALUE_FLAGS:
            rest.append(token)
            skip_next = True
        elif action is None and token in _CLI_ACTIONS:
            action = token
        else:
            rest.append(token)
    return rest, server, action


def _infer_server_cwd(server_argv):
    for i, token in enumerate(server_argv or ()):
        if token == "--cwd" and i + 1 < len(server_argv):
            return server_argv[i + 1]
        if token.startswith("--cwd="):
            return token[len("--cwd="):]
    return None


def build_parser():
    parser = argparse.ArgumentParser(
        description="Send commands to an omp --mode rpc server.")
    parser.add_argument("--self-test", action="store_true",
                        help="Verify framing and host-tool routing against a fake RPC server.")
    parser.add_argument("--event-log", default=None,
                        help="Append every inbound frame as JSONL.")
    parser.add_argument("--secrets-file", default=None,
                        help="secrets.env path for provider keys "
                             "(default: runtime config/secrets.env).")
    parser.add_argument("--no-secrets", action="store_true",
                        help="Do not load provider keys from secrets.env.")
    parser.add_argument("--secrets-keys", default=",".join(DEFAULT_SECRET_KEYS),
                        help="Comma-separated key names to load from secrets.env.")
    parser.add_argument("--materialize-auth", action="store_true",
                        help="Retired: returns a migration error. Use plain "
                             "environment-name apiKey references.")
    parser.add_argument("--models-file", default=None,
                        help="Retired: returns a migration error. The server "
                             "reads providers from PI_CODING_AGENT_DIR.")
    parser.add_argument("--process-cwd", default=None,
                        help="Process working directory for the omp child "
                             "(explicit; inherits caller cwd when omitted).")
    parser.add_argument("--workspace-root", default=None,
                        help="Extraction workspace root containing extracted_dbs/ "
                             "and extracted_code/ for host tools.")
    parser.add_argument("--host-tools", action="store_true",
                        help="Register and serve the 13 read-only DeepExtract "
                             "host tools over host_tool_call.")
    parser.add_argument("--settle-timeout", type=float,
                        default=DEFAULT_SETTLE_TIMEOUT)
    parser.add_argument("--command-timeout", type=float,
                        default=DEFAULT_COMMAND_TIMEOUT)
    parser.add_argument("server", nargs="*", help="omp argv after '--'.")
    # Note: the action (prompt, get-state, ...) is carved out by split_cli()
    # before argparse runs; no action positional lives here.
    parser.add_argument("--message", default=None, help="prompt text.")
    parser.add_argument("--method", default=None,
                        help="Raw command type for the 'call' action.")
    parser.add_argument("--params-json", default="{}",
                        help="JSON params for the 'call' action.")
    parser.add_argument(
        "--wait-settled", action=argparse.BooleanOptionalAction, default=True,
        help="After prompt_result, wait for session_settled when "
             "sessionSettled is false (default: wait). Pass "
             "--no-wait-settled to return at yield.")
    return parser


def main(argv=None):
    parser = build_parser()
    # Split "wrapper opts -- omp argv..." manually so argparse never
    # interprets server flags as its own.
    raw = list(sys.argv[1:] if argv is None else argv)
    own, server, action = split_cli(raw)
    args = safe_parse_args(parser, own)
    args.action = action
    args.server = server or args.server

    if args.self_test:
        run_self_test()
        return 0
    if not args.server:
        emit_error("No omp server argv. Use '-- omp --mode rpc ...'",
                   ErrorCode.INVALID_ARGS)
    if args.action == "prompt" and not args.message:
        emit_error("prompt action requires --message", ErrorCode.INVALID_ARGS)
    if args.action == "call" and not args.method:
        emit_error("call action requires --method", ErrorCode.INVALID_ARGS)
    if args.materialize_auth or args.models_file is not None:
        emit_error("materialize-auth/models-file are retired: use plain "
                   "environment-name apiKey references with --secrets-file "
                   "or inherited variables", ErrorCode.INVALID_ARGS)

    eff_workspace_root = args.workspace_root
    if eff_workspace_root is None:
        for cand in (args.process_cwd, _infer_server_cwd(args.server)):
            if cand and (Path(cand) / "extracted_dbs").is_dir():
                eff_workspace_root = cand
                break

    client = OmpRpcClient(args.server, event_log_path=args.event_log,
                          secrets_file=(False if args.no_secrets
                                        else args.secrets_file),
                          secrets_keys=[k.strip() for k in
                                        args.secrets_keys.split(",") if k.strip()],
                          cwd=args.process_cwd)
    if client.secrets_sourced:
        sys.stderr.write("[status] provider keys from secrets.env: "
                         + ", ".join(client.secrets_sourced) + "\n")
    dispatcher = None
    try:
        if args.host_tools:
            dispatcher = HostToolDispatcher(
                client,
                runtime_dir=_RUNTIME_DIR,
                workspace_root=eff_workspace_root,
            )
            registered = dispatcher.register(timeout=args.command_timeout)
            dispatcher.start()
            sys.stderr.write(
                f"[status] registered {len(registered)} host tools\n"
            )
        if args.action == "get-state":
            print(json.dumps(client.get_state(timeout=args.command_timeout)))
        elif args.action == "prompt":
            result, settled = client.prompt_and_wait(
                args.message, wait_settled=args.wait_settled,
                timeout=args.command_timeout, settle_timeout=args.settle_timeout)
            print(json.dumps({"prompt_result": result,
                              "session_settled": settled}))
        elif args.action == "steer":
            print(json.dumps(client.steer(
                args.message, timeout=args.command_timeout)))
        elif args.action == "follow-up":
            print(json.dumps(client.follow_up(
                args.message, timeout=args.command_timeout)))
        elif args.action == "abort":
            print(json.dumps(client.abort(timeout=args.command_timeout)))
        elif args.action == "call":
            try:
                params = json.loads(args.params_json)
            except json.JSONDecodeError as exc:
                emit_error(f"Bad --params-json: {exc}", ErrorCode.INVALID_ARGS)
            print(json.dumps(client.call(
                args.method, params, timeout=args.command_timeout)))
        else:
            emit_error("No action given (prompt, get-state, call, steer, "
                       "follow-up, abort)", ErrorCode.INVALID_ARGS)
    except (RpcError, ScriptError) as exc:
        emit_error(str(exc), getattr(exc, "code", "UNKNOWN"))
    finally:
        if dispatcher is not None:
            dispatcher.stop()
        client.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
