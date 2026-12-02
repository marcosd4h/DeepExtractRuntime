"""Unit tests for helpers/omp_rpc_client.py and Repo-Wide Public OSS Hygiene.

Covers:
- load_secret_keys (OPENROUTER_API_KEY allowlist and non-allowlisted key exclusion).
- decode_line, validate_negotiate_response, strict v2 rpc_chunk reassembly & error bounds.
- OmpRpcClient --self-test against _FAKE_SERVER, stash priority eviction, and split_cli
  (including --workspace-root and --host-tools).
- All 13 _HOST_TOOL_DEFS via build_tool_argv and build_tool_argv_list, including true
  inbound callers (build_call_graph.py --callers=<fn> --max-depth <depth> --json),
  outbound callees (analyze_detailed_xrefs.py --function <fn> --depth <depth> --json),
  and direction="both" fan-out.
- workspace_root threading across resolve_module_db, build_tool_argv, build_tool_argv_list,
  run_host_tool, and HostToolDispatcher, backward compatibility with 2-arg custom
  db_resolver, case-insensitive resolve_module_db, and cp1252-safe UTF-8 stdout handling.
- Repo-Wide Public OSS Hygiene Test across helpers/, omp/, bin/, config/omp/,
  docs/omp*.md, AGENTS.md, CLAUDE.md, and bootstrap/.
"""

from __future__ import annotations

import base64
import json
import math
import queue as queue_mod
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from helpers.omp_rpc_client import (
    CHUNK_PAYLOAD_BYTES,
    DEFAULT_SECRET_KEYS,
    MAX_FRAME_BYTES,
    MAX_REASSEMBLED_BYTES,
    HostToolDispatcher,
    OmpRpcClient,
    PromptAborted,
    PromptFailed,
    RpcError,
    _FAKE_SERVER,
    _HOST_TOOL_DEFS,
    _Shutdown,
    _chunk_frames,
    _tool_script,
    build_parser,
    build_tool_argv,
    build_tool_argv_list,
    decode_line,
    load_secret_keys,
    main,
    resolve_module_db,
    run_host_tool,
    run_self_test,
    split_cli,
    validate_negotiate_response,
)

_RUNTIME_ROOT = Path(__file__).resolve().parents[1]


def _client_without_spawn() -> OmpRpcClient:
    client = OmpRpcClient.__new__(OmpRpcClient)
    client._lock = threading.Lock()
    client._log_lock = threading.Lock()
    client._write_lock = threading.Lock()
    client._pending = {}
    client._events = queue_mod.Queue()
    client._stash = []
    client._pending_chunks = None
    client._closed = False
    client._shutdown_exc = None
    client._line_queue = queue_mod.Queue()
    client._stderr_tail = []
    client.event_log_path = None
    client.exit_code = None
    client.parse_errors = 0
    client.stash_dropped = 0
    client.protocol_version = 2
    client.max_reassembled = MAX_REASSEMBLED_BYTES
    client.secrets_sourced = ()
    return client


def _make_chunk(
    chunk_id: str,
    index: int,
    count: int,
    payload: bytes,
    byte_length: int | None = None,
) -> dict:
    return {
        "type": "rpc_chunk",
        "chunkId": chunk_id,
        "index": index,
        "count": count,
        "byteLength": byte_length if byte_length is not None else len(payload),
        "data": base64.b64encode(payload).decode("ascii"),
    }


def _two_arg_db_resolver(runtime_dir: str, module: str) -> str:
    """2-arg custom db_resolver used to verify backward compatibility."""
    return f"/legacy_db/{module}.db"


# ---------------------------------------------------------------------------
# 1. Secrets loader, framing, strict v2 chunk reassembly, stash & CLI parsing
# ---------------------------------------------------------------------------


def test_load_secret_keys_openrouter_allowlist_and_private_exclusion(tmp_path: Path):
    assert DEFAULT_SECRET_KEYS == (
        "OPENROUTER_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "DEEPSEEK_API_KEY",
        "FIREWORKS_API_KEY",
    )

    unlisted_vendor = "UNLISTED_VENDOR_API_KEY"
    unused_secret = "EXAMPLE_UNUSED_SECRET"
    secrets_path = tmp_path / "secrets.env"
    secrets_path.write_text(
        "# comment line\n"
        'OPENROUTER_API_KEY="or-secret-val"\n'
        "export DEEPSEEK_API_KEY='ds-secret-val'\n"
        "FIREWORKS_API_KEY=fw-file-val\n"
        "OPENAI_API_KEY=\n"
        "ANTHROPIC_API_KEY=''\n"
        f"{unlisted_vendor}=must-not-leak-vendor\n"
        f"{unused_secret}=must-not-leak-unused\n"
        "EXAMPLE_HOST_PASS=must-not-leak-host\n"
        "MALFORMED\n"
        "=nokey\n",
        encoding="utf-8",
    )

    found, sourced = load_secret_keys(
        str(secrets_path),
        environ={"FIREWORKS_API_KEY": "fw-env-wins"},
    )
    assert found == {
        "OPENROUTER_API_KEY": "or-secret-val",
        "DEEPSEEK_API_KEY": "ds-secret-val",
    }
    assert sourced == ("DEEPSEEK_API_KEY", "OPENROUTER_API_KEY")
    assert unlisted_vendor not in found
    assert unused_secret not in found
    assert "EXAMPLE_HOST_PASS" not in found

    assert load_secret_keys(str(tmp_path / "absent.env"), environ={}) == ({}, ())


def test_decode_line_and_validate_negotiate_response():
    assert decode_line(b'{"type": "ready"}\n') == ("ok", {"type": "ready"})
    assert decode_line(b"  \t \r\n") == ("skip", None)
    assert decode_line(b"{bad-json\n")[0] == "bad"
    assert decode_line(b"[1, 2, 3]\n") == ("bad", "rpc frame must be an object")
    assert decode_line(b'"scalar"\n') == ("bad", "rpc frame must be an object")
    assert decode_line(b"\xff\xfe\xfd\n")[0] == "bad"

    good = {
        "type": "response",
        "command": "negotiate_protocol",
        "success": True,
        "data": {"protocolVersion": 2},
    }
    assert validate_negotiate_response(good) is True

    for bad in (
        None,
        {"type": "event"},
        {"type": "response", "command": "other", "success": True, "data": {"protocolVersion": 2}},
        {"type": "response", "command": "negotiate_protocol", "success": False, "error": "nope"},
        {"type": "response", "command": "negotiate_protocol", "success": True, "data": {"protocolVersion": 1}},
    ):
        with pytest.raises(RpcError):
            validate_negotiate_response(bad)


def test_v2_chunk_reassembly_roundtrip_and_strict_error_bounds():
    client = _client_without_spawn()
    large_obj = {"type": "prompt_result", "id": "p1", "payload": "A" * (MAX_FRAME_BYTES + 200_000)}
    frames = _chunk_frames(large_obj, chunk_id="seq-1")
    assert len(frames) >= 5

    out = None
    for idx, ch in enumerate(frames):
        res = client._reassemble(ch)
        if idx < len(frames) - 1:
            assert res is None
        else:
            out = res
    assert out == large_obj
    assert client._pending_chunks is None

    # Non-chunk frames pass straight through.
    passthrough = {"type": "response", "id": "1"}
    assert client._reassemble(passthrough) is passthrough

    # Error 1: chunk before protocol v2 negotiation.
    c_v1 = _client_without_spawn()
    c_v1.protocol_version = 1
    with pytest.raises(RpcError, match="negotiation"):
        c_v1._reassemble(_make_chunk("c", 0, 2, b"x" * 100, MAX_FRAME_BYTES + 10))

    # Error 2: count < 2 or count > max_count, index != 0 at start, byteLength < 1 MiB or > ceiling.
    max_count = math.ceil(MAX_REASSEMBLED_BYTES / CHUNK_PAYLOAD_BYTES)
    for bad_frame in (
        _make_chunk("c", 0, 1, b"x" * 10, MAX_FRAME_BYTES + 10),
        _make_chunk("c", 0, max_count + 1, b"x" * 10, MAX_FRAME_BYTES + 10),
        _make_chunk("c", 1, 2, b"x" * 10, MAX_FRAME_BYTES + 10),
        _make_chunk("c", 0, 2, b"x" * 10, MAX_FRAME_BYTES - 1),
        _make_chunk("c", 0, 2, b"x" * 10, MAX_REASSEMBLED_BYTES + 1),
        _make_chunk("", 0, 2, b"x" * 10, MAX_FRAME_BYTES + 10),
        {"type": "rpc_chunk", "chunkId": "c", "index": True, "count": 2, "byteLength": MAX_FRAME_BYTES + 10, "data": "eA=="},
        {"type": "rpc_chunk", "chunkId": "c", "index": 0, "count": 2, "byteLength": MAX_FRAME_BYTES + 10, "data": "!!!not-b64!!!"},
        _make_chunk("c", 0, 2, b"x" * (CHUNK_PAYLOAD_BYTES + 1), MAX_FRAME_BYTES + 10),
        {"type": "rpc_chunk", "chunkId": "c"},
    ):
        fresh = _client_without_spawn()
        with pytest.raises(RpcError):
            fresh._reassemble(bad_frame)

    # Error 3: duplicate index / interleaved chunkId / length mismatch.
    c_dup = _client_without_spawn()
    assert c_dup._reassemble(_make_chunk("c", 0, 2, b"x" * 100, MAX_FRAME_BYTES + 10)) is None
    with pytest.raises(RpcError, match="mismatch"):
        c_dup._reassemble(_make_chunk("c", 0, 2, b"x" * 100, MAX_FRAME_BYTES + 10))

    c_interleave = _client_without_spawn()
    assert c_interleave._reassemble(_make_chunk("a", 0, 2, b"x" * 100, MAX_FRAME_BYTES + 10)) is None
    with pytest.raises(RpcError, match="mismatch"):
        c_interleave._reassemble(_make_chunk("b", 1, 2, b"x" * 100, MAX_FRAME_BYTES + 10))

    c_short = _client_without_spawn()
    assert c_short._reassemble(_make_chunk("c", 0, 2, b"x" * 100, MAX_FRAME_BYTES + 10)) is None
    with pytest.raises(RpcError, match="length mismatch"):
        c_short._reassemble(_make_chunk("c", 1, 2, b"x" * 100, MAX_FRAME_BYTES + 10))

    # Error 4: reassembled payload is non-object JSON.
    arr_blob = (b"[" + b"1," * (MAX_FRAME_BYTES // 2) + b"1]")
    c_arr = _client_without_spawn()
    p0, p1 = arr_blob[:CHUNK_PAYLOAD_BYTES], arr_blob[CHUNK_PAYLOAD_BYTES:]
    # Use enough chunks to stay within CHUNK_PAYLOAD_BYTES per part.
    parts = [arr_blob[i : i + CHUNK_PAYLOAD_BYTES] for i in range(0, len(arr_blob), CHUNK_PAYLOAD_BYTES)]
    for idx, part in enumerate(parts[:-1]):
        assert c_arr._reassemble(_make_chunk("arr", idx, len(parts), part, len(arr_blob))) is None
    with pytest.raises(RpcError, match="must be an object"):
        c_arr._reassemble(_make_chunk("arr", len(parts) - 1, len(parts), parts[-1], len(arr_blob)))


def test_stash_priority_eviction_and_waiter_demux():
    client = _client_without_spawn()
    client.max_stash_frames = 3

    with client._lock:
        client._stash_append_locked({"type": "prompt_result", "id": "p1"})
        client._stash_append_locked({"type": "message_delta", "seq": 1})
        client._stash_append_locked({"type": "host_tool_call", "id": "t1"})
        # 4th frame overflows cap=3 -> must evict non-priority "message_delta" (idx 1),
        # preserving both priority frames ("prompt_result" and "host_tool_call")!
        client._stash_append_locked({"type": "session_settled"})

    assert client.stash_dropped == 1
    assert [f["type"] for f in client._stash] == [
        "prompt_result",
        "host_tool_call",
        "session_settled",
    ]

    # When stash contains ONLY priority frames and overflows, index 0 is evicted safely.
    with client._lock:
        client._stash_append_locked({"type": "extension_ui_request", "id": "u1"})
    assert client.stash_dropped == 2
    assert [f["type"] for f in client._stash] == [
        "host_tool_call",
        "session_settled",
        "extension_ui_request",
    ]

    client.clear_stash(keep_types=("host_tool_call",))
    assert [f["type"] for f in client._stash] == ["host_tool_call"]
    client.clear_stash()
    assert client._stash == []

    # Verify _ingest never routes prompt_result into a pending command-response queue.
    box = queue_mod.Queue()
    client._pending["same-id"] = box
    client._ingest({"type": "prompt_result", "id": "same-id", "status": "completed"})
    assert box.empty()
    assert client._events.get_nowait()["type"] == "prompt_result"
    client._ingest({"type": "response", "id": "same-id", "command": "prompt", "success": True})
    assert box.get_nowait()["type"] == "response"

    # Verify _Shutdown wakes _take and remains visible for subsequent waiters.
    shut_client = _client_without_spawn()
    shut_client._events.put(_Shutdown(RpcError("boom")))
    with pytest.raises(RpcError, match="boom"):
        shut_client._take(lambda _f: False, timeout=1.0, what="x")
    assert isinstance(shut_client._events.get_nowait(), _Shutdown)

    # Verify terminal prompt failure mapping.
    with pytest.raises(PromptAborted):
        OmpRpcClient._raise_if_failed({"status": "aborted"})
    with pytest.raises(PromptFailed, match="httpStatus=429"):
        OmpRpcClient._raise_if_failed(
            {"status": "error", "error": {"message": "rate limit", "httpStatus": 429}}
        )


def test_self_test_and_cli_host_tools_against_fake_server(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
):
    run_self_test()
    self_out = json.loads(capsys.readouterr().out)
    assert self_out == {"status": "ok", "self_test": "passed"}

    # Exercise main() with --workspace-root and --host-tools against _FAKE_SERVER.
    ws = tmp_path / "ws_rpc"
    (ws / "extracted_dbs").mkdir(parents=True)
    rc = main(
        [
            "--no-secrets",
            "--workspace-root",
            str(ws),
            "--host-tools",
            "prompt",
            "--message",
            "/triage demo",
            "--",
            sys.executable,
            "-c",
            _FAKE_SERVER,
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert "registered 13 host tools" in captured.err
    body = json.loads(captured.out)
    assert body["prompt_result"]["status"] == "completed"
    assert len(body["prompt_result"]["pad"]) > 1_000_000

    # Retired materialize_auth / models_file rejected cleanly.
    with pytest.raises(RpcError, match="retired"):
        OmpRpcClient(["unused"], materialize_auth=True)


def test_split_cli_workspace_root_and_host_tools():
    own, server, action = split_cli(
        [
            "--workspace-root",
            "C:/extractions/v4_live_test",
            "--host-tools",
            "prompt",
            "--message",
            "/triage adhsvc.dll",
            "--",
            "omp",
            "--mode",
            "rpc",
        ]
    )
    assert action == "prompt"
    assert own == [
        "--workspace-root",
        "C:/extractions/v4_live_test",
        "--host-tools",
        "--message",
        "/triage adhsvc.dll",
    ]
    assert server == ["omp", "--mode", "rpc"]

    # Value of --workspace-root colliding with an action name ("prompt") must NOT be carved!
    own2, server2, action2 = split_cli(
        ["--workspace-root", "prompt", "--host-tools", "get-state", "--", "omp", "--mode", "rpc"]
    )
    assert action2 == "get-state"
    assert own2 == ["--workspace-root", "prompt", "--host-tools"]
    assert server2 == ["omp", "--mode", "rpc"]

    parsed = build_parser().parse_args(own)
    assert parsed.workspace_root == "C:/extractions/v4_live_test"
    assert parsed.host_tools is True
    assert parsed.message == "/triage adhsvc.dll"


# ---------------------------------------------------------------------------
# 2. All 13 _HOST_TOOL_DEFS via build_tool_argv and build_tool_argv_list
# ---------------------------------------------------------------------------


def test_all_13_host_tool_definitions_and_backing_scripts_exist():
    expected_names = {
        "function-record",
        "call-edges",
        "function-locate",
        "import-export",
        "security-dossier",
        "com-server",
        "rpc-interface",
        "winrt-class",
        "unified-search",
        "entrypoint-rank",
        "function-classify",
        "com-methods",
        "winrt-methods",
    }
    actual_names = [t["name"] for t in _HOST_TOOL_DEFS]
    assert len(actual_names) == 13
    assert set(actual_names) == expected_names

    for tool in _HOST_TOOL_DEFS:
        script_path = Path(_tool_script(_RUNTIME_ROOT, tool["script"]))
        assert script_path.is_file(), f"Missing backing script for {tool['name']}: {script_path}"
        assert tool["timeout"] > 0 and tool["cap"] > 0


def test_build_tool_argv_and_argv_list_all_13_tools():
    rt = str(_RUNTIME_ROOT)
    ws = "C:/detached/ws"

    # 1. function-record
    argv = build_tool_argv(
        "function-record",
        {"module": "adhsvc.dll", "function": "DllMain", "slice": "10:40"},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert argv[1].endswith("extract_function_data.py")
    assert argv[2:] == ["/legacy_db/adhsvc.dll.db", "--function", "DllMain", "--json", "--slice", "10:40"]

    # 2. call-edges: callers -> build_call_graph.py --callers=<fn> --max-depth <depth> --json
    callers_argv = build_tool_argv(
        "call-edges",
        {"module": "adhsvc.dll", "function": "DllMain", "direction": "callers", "depth": 2},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert callers_argv[1].endswith("build_call_graph.py")
    assert callers_argv[2:] == [
        "/legacy_db/adhsvc.dll.db",
        "--callers=DllMain",
        "--max-depth",
        "2",
        "--json",
    ]

    # 2b. call-edges: callees -> analyze_detailed_xrefs.py --function <fn> --depth <depth> --json
    callees_argv = build_tool_argv(
        "call-edges",
        {"module": "adhsvc.dll", "function": "DllMain", "direction": "callees", "depth": 2},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert callees_argv[1].endswith("analyze_detailed_xrefs.py")
    assert callees_argv[2:] == [
        "/legacy_db/adhsvc.dll.db",
        "--function",
        "DllMain",
        "--depth",
        "2",
        "--json",
    ]

    # 2c. call-edges: both -> rejected by single-script build_tool_argv, fanned out by build_tool_argv_list
    with pytest.raises(RpcError, match="build_tool_argv_list"):
        build_tool_argv(
            "call-edges",
            {"module": "adhsvc.dll", "function": "DllMain", "direction": "both", "depth": 3},
            runtime_dir=rt,
            db_resolver=_two_arg_db_resolver,
        )
    both_parts = build_tool_argv_list(
        "call-edges",
        {"module": "adhsvc.dll", "function": "DllMain", "direction": "both", "depth": 3},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert [k for k, _ in both_parts] == ["callers", "callees"]
    assert both_parts[0][1][1].endswith("build_call_graph.py")
    assert both_parts[0][1][2:] == [
        "/legacy_db/adhsvc.dll.db",
        "--callers=DllMain",
        "--max-depth",
        "3",
        "--json",
    ]
    assert both_parts[1][1][1].endswith("analyze_detailed_xrefs.py")
    assert both_parts[1][1][2:] == [
        "/legacy_db/adhsvc.dll.db",
        "--function",
        "DllMain",
        "--depth",
        "3",
        "--json",
    ]

    # 3. function-locate (threads --workspace-root)
    argv = build_tool_argv(
        "function-locate",
        {"module": "adhsvc.dll", "name": "DllMain", "app_only": True, "limit": 15},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert argv[1].endswith("lookup_function.py")
    assert argv[2:] == [
        "--function",
        "DllMain",
        "--module",
        "adhsvc.dll",
        "--app-only",
        "--workspace-root",
        ws,
        "--limit",
        "15",
        "--json",
    ]

    # 4. import-export (threads --workspace-root)
    argv = build_tool_argv(
        "import-export",
        {"function": "CreateProcessW", "direction": "import"},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert argv[1].endswith("query_function.py")
    assert argv[2:] == [
        "--workspace-root",
        ws,
        "--function",
        "CreateProcessW",
        "--direction",
        "import",
        "--json",
    ]

    # 5. security-dossier
    argv = build_tool_argv(
        "security-dossier",
        {"module": "adhsvc.dll", "function": "DllMain", "callee_depth": 2},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert argv[1].endswith("build_dossier.py")
    assert argv[2:] == ["/legacy_db/adhsvc.dll.db", "--function", "DllMain", "--callee-depth", "2", "--json"]

    # 6. com-server
    argv = build_tool_argv(
        "com-server",
        {"server": "adhsvc.dll", "context": "inproc"},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
    )
    assert argv[1].endswith("resolve_com_server.py")
    assert argv[2:] == ["adhsvc.dll", "--context", "inproc", "--json"]

    # 7. rpc-interface
    argv = build_tool_argv(
        "rpc-interface",
        {"module": "adhsvc.dll", "with_stubs": True},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
    )
    assert argv[1].endswith("resolve_rpc_interface.py")
    assert argv[2:] == ["adhsvc.dll", "--with-stubs", "--json"]

    # 8. winrt-class
    argv = build_tool_argv(
        "winrt-class",
        {"module": "broker.dll", "context": "outofproc"},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
    )
    assert argv[1].endswith("resolve_winrt_server.py")
    assert argv[2:] == ["broker.dll", "--context", "outofproc", "--json"]

    # 9. unified-search
    argv = build_tool_argv(
        "unified-search",
        {"module": "adhsvc.dll", "query": "RpcServer", "dimensions": "api,string", "limit": 10, "mode": "regex"},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert argv[1].endswith("unified_search.py")
    assert argv[2:] == [
        "/legacy_db/adhsvc.dll.db",
        "--query",
        "RpcServer",
        "--dimensions",
        "api,string",
        "--limit",
        "10",
        "--mode",
        "regex",
        "--json",
    ]

    # 10. entrypoint-rank
    argv = build_tool_argv(
        "entrypoint-rank",
        {"module": "adhsvc.dll", "function": "DllMain", "top": 12, "min_score": 0.5, "depth": 8},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert argv[1].endswith("rank_entrypoints.py")
    assert argv[2:] == [
        "/legacy_db/adhsvc.dll.db",
        "--top",
        "12",
        "--depth",
        "8",
        "--function",
        "DllMain",
        "--min-score",
        "0.5",
        "--json",
    ]

    # 11. function-classify
    argv = build_tool_argv(
        "function-classify",
        {"module": "adhsvc.dll", "function": "DllMain"},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert argv[1].endswith("classify_function.py")
    assert argv[2:] == ["/legacy_db/adhsvc.dll.db", "--function", "DllMain", "--json"]

    # 12. com-methods
    argv = build_tool_argv(
        "com-methods",
        {"server": "adhsvc.dll", "interface": "IFoo", "pseudo_idl": True},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
    )
    assert argv[1].endswith("enumerate_com_methods.py")
    assert argv[2:] == ["adhsvc.dll", "--interface", "IFoo", "--show-pseudo-idl", "--json"]

    # 13. winrt-methods
    argv = build_tool_argv(
        "winrt-methods",
        {"server": "broker.dll", "interface": "IBar", "pseudo_idl": True},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
    )
    assert argv[1].endswith("enumerate_winrt_methods.py")
    assert argv[2:] == ["broker.dll", "--interface", "IBar", "--show-pseudo-idl", "--json"]

    # Verify non-call-edges tools return [(None, argv)] from build_tool_argv_list.
    single_list = build_tool_argv_list(
        "function-classify",
        {"module": "adhsvc.dll", "function": "DllMain"},
        runtime_dir=rt,
        db_resolver=_two_arg_db_resolver,
        workspace_root=ws,
    )
    assert len(single_list) == 1 and single_list[0][0] is None


# ---------------------------------------------------------------------------
# 3. workspace_root threading, case-insensitive resolve_module_db, 2-arg/3-arg
#    db_resolver compatibility, and Windows cp1252-safe UTF-8 stdout handling
# ---------------------------------------------------------------------------


def test_resolve_module_db_workspace_root_and_case_insensitive_match(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    detached_ws = tmp_path / "detached_ws"
    dbs_dir = detached_ws / "extracted_dbs"
    dbs_dir.mkdir(parents=True)
    db_file = dbs_dir / "adhsvc_dll_0123456789abcdef.db"
    db_file.write_bytes(b"")

    captured_cmds: list[list[str]] = []

    class FakeCompleted:
        def __init__(self, stdout: str, returncode: int = 0, stderr: str = ""):
            self.stdout = stdout
            self.returncode = returncode
            self.stderr = stderr

    def _fake_run(cmd, **kwargs):
        captured_cmds.append(list(cmd))
        assert kwargs.get("encoding") == "utf-8"
        return FakeCompleted(
            json.dumps(
                {
                    "status": "ok",
                    "modules": [
                        {
                            "file_name": "adhsvc.dll",
                            "status": "COMPLETE",
                            "analysis_db_path": "extracted_dbs/adhsvc_dll_0123456789abcdef.db",
                        }
                    ],
                }
            )
        )

    monkeypatch.setattr(subprocess, "run", _fake_run)

    # Case-insensitive exact match ("ADHSVC.DLL" == "adhsvc.dll") + --workspace-root forwarded.
    resolved = resolve_module_db(
        str(_RUNTIME_ROOT),
        "ADHSVC.DLL",
        workspace_root=str(detached_ws),
    )
    assert Path(resolved) == db_file
    assert "--workspace-root" in captured_cmds[0]
    assert str(detached_ws) in captured_cmds[0]

    # Fuzzy substring ("adhsvc.dll" vs "adhsvc.dll.bak") must still fail closed.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: FakeCompleted(
            json.dumps(
                {
                    "status": "ok",
                    "modules": [
                        {
                            "file_name": "adhsvc.dll.bak",
                            "analysis_db_path": "extracted_dbs/adhsvc_dll_0123456789abcdef.db",
                        }
                    ],
                }
            )
        ),
    )
    with pytest.raises(RpcError, match="closest"):
        resolve_module_db(str(_RUNTIME_ROOT), "adhsvc.dll", workspace_root=str(detached_ws))


def test_workspace_root_threading_and_utf8_stdout_across_runner_and_dispatcher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Verify workspace_root threading + non-ASCII UTF-8 stdout (cp1252-safe on Windows)."""
    fake_rt = tmp_path / "fake_rt"
    locate_script = fake_rt / "skills" / "function-index" / "scripts" / "lookup_function.py"
    classify_script = fake_rt / "skills" / "classify-functions" / "scripts" / "classify_function.py"
    locate_script.parent.mkdir(parents=True)
    classify_script.parent.mkdir(parents=True)

    # Emit raw UTF-8 bytes with characters unrepresentable in Windows cp1252 (CJK, emoji, box drawing)
    # and echo cwd + argv so we prove workspace_root threading into both argv and subprocess cwd.
    utf8_emitter_code = (
        "import json, os, sys\n"
        "payload = {\n"
        "    'status': 'ok',\n"
        "    'unicode_text': '函数 ─ 🔍 Ł ∑ © — €',\n"
        "    'cwd': os.getcwd(),\n"
        "    'argv': sys.argv[1:],\n"
        "}\n"
        "sys.stdout.buffer.write((json.dumps(payload, ensure_ascii=False) + '\\n').encode('utf-8'))\n"
        "sys.stdout.buffer.flush()\n"
    )
    locate_script.write_text(utf8_emitter_code, encoding="utf-8")
    classify_script.write_text(utf8_emitter_code, encoding="utf-8")

    ws_dir = tmp_path / "detached_ws_utf8"
    ws_dir.mkdir()
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)

    # Track 3-arg db_resolver calls receiving workspace_root.
    seen_ws: list[str | None] = []

    def _three_arg_resolver(runtime_dir: str, module: str, workspace_root: str | None = None) -> str:
        seen_ws.append(workspace_root)
        return f"{workspace_root}/extracted_dbs/{module}.db"

    # 1. run_host_tool (default subprocess runner) with non-DB tool ("function-locate")
    ok1, text1 = run_host_tool(
        "function-locate",
        {"search": "DllMain"},
        runtime_dir=str(fake_rt),
        workspace_root=str(ws_dir),
    )
    assert ok1 is True, text1
    parsed1 = json.loads(text1)
    assert parsed1["unicode_text"] == "函数 ─ 🔍 Ł ∑ © — €"
    assert Path(parsed1["cwd"]).resolve() == ws_dir.resolve()
    assert "--workspace-root" in parsed1["argv"]
    assert str(ws_dir) in parsed1["argv"]

    # 2. run_host_tool with 3-arg db_resolver + DB-backed tool ("function-classify")
    ok2, text2 = run_host_tool(
        "function-classify",
        {"module": "adhsvc.dll", "function": "DllMain"},
        runtime_dir=str(fake_rt),
        db_resolver=_three_arg_resolver,
        workspace_root=str(ws_dir),
    )
    assert ok2 is True, text2
    assert seen_ws == [str(ws_dir)]
    parsed2 = json.loads(text2)
    assert parsed2["unicode_text"] == "函数 ─ 🔍 Ł ∑ © — €"
    assert parsed2["argv"][0] == f"{ws_dir}/extracted_dbs/adhsvc.dll.db"

    # 3. HostToolDispatcher._serve with 2-arg legacy db_resolver AND workspace_root + UTF-8 stdout
    replies: list[tuple[str, dict, bool]] = []

    class FakeClient:
        def reply_host_tool_result(self, request_id: str, result: dict, *, is_error: bool = False):
            replies.append((request_id, result, is_error))

        def reply_host_tool_update(self, request_id: str, partial_result: dict):
            pass

    dispatcher = HostToolDispatcher(
        FakeClient(),
        runtime_dir=str(fake_rt),
        db_resolver=_two_arg_db_resolver,
        workspace_root=str(ws_dir),
    )
    dispatcher._serve(
        {
            "id": "req-utf8-1",
            "toolName": "function-classify",
            "arguments": {"module": "adhsvc.dll", "function": "DllMain"},
        }
    )
    assert len(replies) == 1
    req_id, body, is_err = replies[0]
    assert req_id == "req-utf8-1" and is_err is False
    served_json = json.loads(body["content"][0]["text"])
    assert served_json["unicode_text"] == "函数 ─ 🔍 Ł ∑ © — €"
    assert Path(served_json["cwd"]).resolve() == ws_dir.resolve()
    assert served_json["argv"][0] == "/legacy_db/adhsvc.dll.db"

    # 4. Error frames (_fail) include omp-required content array alongside code/message,
    #    and parallel bursts >4 queue cleanly instead of failing immediately with BUSY.
    dispatcher._serve({"id": "req-err-1", "toolName": "nonexistent-tool", "arguments": {}})
    err_id, err_body, err_flag = replies[-1]
    assert err_id == "req-err-1" and err_flag is True
    assert err_body["code"] == "UNKNOWN_TOOL"
    assert json.loads(err_body["content"][0]["text"])["code"] == "UNKNOWN_TOOL"

    replies.clear()
    threads = [
        threading.Thread(
            target=dispatcher._serve,
            args=({
                "id": f"burst-{idx}",
                "toolName": "function-classify",
                "arguments": {"module": "adhsvc.dll", "function": "DllMain"},
            },),
        )
        for idx in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)
    assert len(replies) == 8
    assert all(not is_err for _, _, is_err in replies)


# ---------------------------------------------------------------------------
# 4. Repo-Wide Public OSS Hygiene Test
# ---------------------------------------------------------------------------


def test_repo_wide_public_oss_hygiene():
    """Scan public runtime surfaces via SHA-256 token digests so zero private tokens exist in source."""
    import hashlib
    import re

    # Lowercase UTF-8 SHA-256 digests of retired/private identifiers, domains, and profile filenames.
    forbidden_sha256 = frozenset({
        "febb335ee8bb9cc45eba156de9d7dd6eb6c619979fefa028bc8cda4bcbfa60e5",
        "6d5004b5ebbdbbc6dd97f727f50f3240662cc1bbe48345dea2ad52673b84017b",
        "af586be20380ff98a284a547884f442330c918b58041e8e18e00e39f8edf7b7a",
        "79c7b738f3cee19aa1578a5d9b5ac4a76e11e324a46ddef5ae1def9e1586ef05",
        "a398e9fa1965defa0877606751c191a10cfd3f52c99e0416f204e6e93209f58a",
        "506913bf96f92261e096a6f08f4b7f4d3ba6016884b42bd9d220357173862839",
    })
    token_re = re.compile(r"[A-Za-z0-9_.-]+/?")

    candidate_files: list[Path] = []
    for rel_dir in ("helpers", "omp", "bin", "config/omp", "bootstrap", "rules", ".cursor/rules"):
        folder = _RUNTIME_ROOT / rel_dir
        if not folder.is_dir():
            continue
        for p in folder.rglob("*"):
            if not p.is_file():
                continue
            if "__pycache__" in p.parts or "node_modules" in p.parts:
                continue
            if p.suffix in {".pyc", ".pyo", ".pyd", ".dll", ".exe"}:
                continue
            candidate_files.append(p)

    docs_dir = _RUNTIME_ROOT / "docs"
    if docs_dir.is_dir():
        candidate_files.extend(sorted(docs_dir.glob("omp*.md")))

    for root_doc in ("README.md", "AGENTS.md", "CLAUDE.md"):
        doc_path = _RUNTIME_ROOT / root_doc
        if doc_path.is_file():
            candidate_files.append(doc_path)

    tests_dir = _RUNTIME_ROOT / "tests"
    for test_file in (
        "test_deepextract_omp.py",
        "test_omp_claude_hooks_bridge.py",
        "test_omp_rpc_client.py",
    ):
        tp = tests_dir / test_file
        if tp.is_file():
            candidate_files.append(tp)

    assert len(candidate_files) >= 18, "Expected OMP helpers, rules, configs, docs, and bootstrap files to exist"

    violations: list[str] = []
    for file_path in sorted(set(candidate_files)):
        text = file_path.read_text(encoding="utf-8", errors="replace")
        for match in token_re.finditer(text):
            raw_tok = match.group(0).lower()
            candidates = {raw_tok, raw_tok.rstrip("/")}
            for cand in candidates:
                if not cand:
                    continue
                digest = hashlib.sha256(cand.encode("utf-8")).hexdigest()
                if digest in forbidden_sha256:
                    rel = file_path.relative_to(_RUNTIME_ROOT)
                    violations.append(f"{rel}: matched forbidden token sha256={digest[:12]}")
                    break

    assert violations == [], "Public OSS hygiene violation(s):\n" + "\n".join(violations)
