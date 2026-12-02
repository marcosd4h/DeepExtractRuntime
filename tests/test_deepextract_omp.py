"""Unit tests for helpers/deepextract_omp.py, bin/deepextract-omp, and config/omp/**.

Covers:
- Built-in provider launch planning without models.yml / PyYAML (runs on bare Python).
- YAML provider template & profile validation (guarded by pytest.importorskip("yaml")).
- Isolated discovery_link_plan & --prepare-only against fake agent_dir under tmp_path.
- NTFS junction refresh (os.rmdir, zero WinError 5) and symlink fallback behavior.
- Hardlink sibling truncation prevention when switching --models-file / extensions.
- Preservation of pre-existing unmanaged user files/directories in .omp/.
- retire_extension_autoload on symlinked, hardlinked, copied, and unrelated files.
- Strict LF line endings on bin/deepextract-omp.
- load_secret_keys allowlist gap-fill, quote stripping, and private key exclusion.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from helpers import deepextract_omp
from helpers.deepextract_omp import (
    DEFAULT_SECRET_KEYS,
    MODELS_STAGE_REL,
    RUNTIME_MANIFEST_REL,
    PlanError,
    _is_junction,
    _is_secret_reference,
    apply_discovery_links,
    build_launch_plan,
    classify_extension_loaders,
    default_project,
    discovery_link_plan,
    install_models_file,
    load_models_file,
    load_runtime_manifest,
    load_secret_keys,
    main,
    redact_omp_argv,
    resolve_agent_dir,
    retire_extension_autoload,
    validate_models_document,
    write_runtime_manifest,
)

_REAL_AGENT = Path(__file__).resolve().parents[1]
_EXAMPLE_MODELS = _REAL_AGENT / "config" / "omp" / "models.yml.example"
_PROFILES_DIR = _REAL_AGENT / "config" / "omp" / "profiles"
_WRAPPER_BIN = _REAL_AGENT / "bin" / "deepextract-omp"

_EXPECTED_PROFILES = (
    "general.yml",
    "vr-flow.yml",
    "openrouter-ds41-flash.yml",
    "openrouter-glm53-flash.yml",
)


def _make_fake_agent_dir(base: Path, name: str = "fake_agent", *, marker: str = "v1") -> Path:
    """Create a self-contained fake runtime directory under *base* (never links live repo)."""
    agent = base / name
    (agent / "helpers").mkdir(parents=True, exist_ok=True)
    (agent / "hooks.json").write_text('{"version": 1, "hooks": {}}\n', encoding="utf-8")

    for kind, rel_file in (
        ("rules", "workspace-layout.md"),
        ("agents", "triage-coordinator.md"),
        ("commands", "triage.md"),
        ("skills", "decompiled-code-extractor/SKILL.md"),
    ):
        target = agent / kind / rel_file
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"# {kind} ({marker})\n", encoding="utf-8")

    ext_dst = agent / "omp" / "extensions" / "claude-hooks-bridge.ts"
    ext_dst.parent.mkdir(parents=True, exist_ok=True)
    ext_dst.write_text(
        f"// fake claude-hooks-bridge ({marker})\nexport default function () {{}}\n",
        encoding="utf-8",
    )
    return agent


# ---------------------------------------------------------------------------
# Pure-Python validation, redaction, and secret loading (runs without PyYAML)
# ---------------------------------------------------------------------------


def test_secret_reference_and_argv_redaction():
    assert _is_secret_reference("OPENROUTER_API_KEY")
    assert _is_secret_reference("!op read op://vault/openrouter/key")
    assert not _is_secret_reference("")
    assert not _is_secret_reference("   ")
    assert not _is_secret_reference("12345")
    assert not _is_secret_reference("${OPENROUTER_API_KEY}")
    assert not _is_secret_reference("sk-or-v1-live-secret")
    assert not _is_secret_reference("openrouter_api_key")

    assert validate_models_document(None) != []
    assert validate_models_document(["not", "a", "dict"]) != []
    assert validate_models_document(
        {
            "providers": {
                "openrouter": {
                    "baseUrl": "https://openrouter.ai/api/v1",
                    "apiKey": "OPENROUTER_API_KEY",
                },
                "local": {"baseUrl": "http://127.0.0.1:8000/v1", "auth": "none"},
            }
        }
    ) == []
    errs = validate_models_document(
        {
            "providers": {
                "bad": {
                    "apiKey": "sk-or-v1-secret-literal",
                    "nested": [{"authorization": "Bearer secret"}],
                }
            }
        }
    )
    assert len(errs) == 2
    assert all("literal value" in e for e in errs)

    src = ["--model", "openrouter/z-ai/glm-5.3-flash", "--api-key", "SECRET", "--cwd", "x"]
    assert redact_omp_argv(src) == [
        "--model",
        "openrouter/z-ai/glm-5.3-flash",
        "--api-key",
        "[REDACTED]",
        "--cwd",
        "x",
    ]
    assert src == [
        "--model",
        "openrouter/z-ai/glm-5.3-flash",
        "--api-key",
        "SECRET",
        "--cwd",
        "x",
    ]
    assert redact_omp_argv(["--api-key=S1", "--api-key", "S2", "--api-key"]) == [
        "--api-key=[REDACTED]",
        "--api-key",
        "[REDACTED]",
        "--api-key",
    ]


def test_load_secret_keys_gap_fill_quotes_and_allowlist(tmp_path: Path):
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
    secrets_file = tmp_path / "secrets.env"
    secrets_file.write_text(
        "# Provider credentials\n"
        'OPENROUTER_API_KEY="or-from-file"\n'
        "export ANTHROPIC_API_KEY='anth-from-file'\n"
        "FIREWORKS_API_KEY=fw-from-file\n"
        "OPENAI_API_KEY=\n"
        'GEMINI_API_KEY=""\n'
        f"{unlisted_vendor}=must-not-load-vendor\n"
        f"{unused_secret}=must-not-load-unused\n"
        "EXAMPLE_HOST_PASS=must-not-load-host\n"
        "MALFORMED_LINE_WITHOUT_EQUALS\n"
        "=empty_name\n",
        encoding="utf-8",
    )

    found, sourced = load_secret_keys(
        secrets_file,
        environ={"FIREWORKS_API_KEY": "fw-from-env"},
    )
    assert found == {
        "OPENROUTER_API_KEY": "or-from-file",
        "ANTHROPIC_API_KEY": "anth-from-file",
    }
    assert sourced == ("ANTHROPIC_API_KEY", "OPENROUTER_API_KEY")
    assert unlisted_vendor not in found
    assert unused_secret not in found
    assert "EXAMPLE_HOST_PASS" not in found
    assert "OPENAI_API_KEY" not in found
    assert "GEMINI_API_KEY" not in found

    # Missing secrets file degrades cleanly to empty result.
    assert load_secret_keys(tmp_path / "missing.env", environ={}) == ({}, ())


def test_builtin_provider_works_without_pyyaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    fake_agent = _make_fake_agent_dir(tmp_path)
    project = tmp_path / "detached_proj"
    (project / ".omp").mkdir(parents=True)
    # Place an implicit .omp/models.yml; built-in openrouter/* must bypass it when yaml is None.
    (project / ".omp" / "models.yml").write_text("providers: {}\n", encoding="utf-8")

    monkeypatch.setattr(deepextract_omp, "yaml", None)
    monkeypatch.setenv("DEEPEXTRACT_RUNTIME_DIR", str(fake_agent))

    plan = build_launch_plan(
        [
            "--project",
            str(project),
            "--no-secrets",
            "--dry-run",
            "--",
            "--no-session",
            "-p",
            "--model",
            "openrouter/deepseek/deepseek-v4.1-flash",
            "Run /triage demo.dll",
        ],
        cwd=project,
    )
    assert plan["status"] == "dry_run"
    assert plan["models"] is None
    assert plan["pi_coding_agent_dir"] is None
    assert "--no-session" not in plan["omp_argv"]
    assert plan["no_session_requested"] is True
    assert plan["no_session_forwarded"] is False
    assert "--print-thoughts" in plan["omp_argv"]
    assert "--thinking" in plan["omp_argv"]
    assert "--auto-approve" in plan["omp_argv"]

    # Explicit --models-file MUST fail closed when PyYAML is unavailable.
    with pytest.raises(PlanError, match="PyYAML is required"):
        build_launch_plan(
            [
                "--project",
                str(project),
                "--models-file",
                str(project / ".omp" / "models.yml"),
                "--dry-run",
            ],
            cwd=project,
        )


def test_allow_ephemeral_session_and_cli_help(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    fake_agent = _make_fake_agent_dir(tmp_path)
    project = tmp_path / "proj"
    project.mkdir()
    monkeypatch.setenv("DEEPEXTRACT_RUNTIME_DIR", str(fake_agent))

    plan = build_launch_plan(
        [
            "--project",
            str(project),
            "--no-secrets",
            "--allow-ephemeral-session",
            "--dry-run",
            "--",
            "--no-session",
            "-p",
            "ping",
        ],
        cwd=project,
    )
    assert "--no-session" in plan["omp_argv"]
    assert plan["no_session_forwarded"] is True
    assert "--session-dir" not in plan["omp_argv"]

    help_proc = subprocess.run(
        [sys.executable, str(_WRAPPER_BIN), "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert help_proc.returncode == 0
    assert "work/omp/transcripts" in help_proc.stdout
    assert "OPENROUTER_API_KEY" in help_proc.stdout


def test_bin_deepextract_omp_has_strict_lf():
    raw = _WRAPPER_BIN.read_bytes()
    assert b"\r" not in raw, "bin/deepextract-omp must use strict LF line endings (no CR)"
    assert raw.startswith(b"#!/usr/bin/env python3\n")
    gitattributes = (_REAL_AGENT / ".gitattributes").read_text(encoding="utf-8")
    assert "eol=lf" in gitattributes


# ---------------------------------------------------------------------------
# YAML provider template & profile tests (guarded by importorskip("yaml"))
# ---------------------------------------------------------------------------


def test_example_models_yaml_template():
    pytest.importorskip("yaml")
    data = load_models_file(_EXAMPLE_MODELS)
    assert validate_models_document(data) == []
    providers = data["providers"]
    assert set(providers.keys()) == {"openrouter", "local"}

    openrouter = providers["openrouter"]
    assert openrouter["baseUrl"] == "https://openrouter.ai/api/v1"
    assert openrouter["apiKey"] == "OPENROUTER_API_KEY"
    assert openrouter["auth"] == "apiKey"
    model_ids = {m["id"] for m in openrouter["models"]}
    assert {"deepseek/deepseek-v4.1-flash", "z-ai/glm-5.3-flash"} <= model_ids

    local = providers["local"]
    assert local["baseUrl"] == "http://127.0.0.1:8000/v1"
    assert local["auth"] == "none"

    raw_text = _EXAMPLE_MODELS.read_text(encoding="utf-8")
    assert "sk-" not in raw_text


def test_literal_api_key_in_models_yaml_is_rejected(tmp_path: Path):
    pytest.importorskip("yaml")
    bad_models = tmp_path / "models.yml"
    bad_models.write_text(
        "providers:\n"
        "  openrouter:\n"
        "    baseUrl: https://openrouter.ai/api/v1\n"
        "    api: openai-completions\n"
        "    apiKey: sk-live-secret-token\n",
        encoding="utf-8",
    )
    with pytest.raises(PlanError, match="literal"):
        load_models_file(bad_models)


def test_all_four_omp_profiles_valid_and_public_clean():
    yaml = pytest.importorskip("yaml")
    actual_files = sorted(p.name for p in _PROFILES_DIR.glob("*.yml"))
    assert actual_files == sorted(_EXPECTED_PROFILES)

    expected_default_models = {
        "general.yml": "openrouter/z-ai/glm-5.3-flash",
        "vr-flow.yml": "openrouter/deepseek/deepseek-v4.1-flash",
        "openrouter-ds41-flash.yml": "openrouter/deepseek/deepseek-v4.1-flash",
        "openrouter-glm53-flash.yml": "openrouter/z-ai/glm-5.3-flash",
    }

    for name in _EXPECTED_PROFILES:
        profile_path = _PROFILES_DIR / name
        text = profile_path.read_text(encoding="utf-8")
        assert "sk-" not in text
        doc = yaml.safe_load(text)
        assert isinstance(doc, dict)
        assert validate_models_document(doc, where=name) == []
        assert doc["modelRoles"]["default"] == expected_default_models[name]
        assert doc["modelRoles"]["smol"] == expected_default_models[name]
        assert doc["defaultThinkingLevel"] == "high"
        assert doc["tools"]["approvalMode"] == "yolo"
        assert doc["async"]["enabled"] is True
        assert doc["bash"]["autoBackground"]["enabled"] is True
        assert doc["retry"]["enabled"] is True

    general_doc = yaml.safe_load((_PROFILES_DIR / "general.yml").read_text(encoding="utf-8"))
    assert general_doc["retry"]["fallbackChains"]["default"] == [
        "openrouter/z-ai/glm-5.3-flash",
        "openrouter/deepseek/deepseek-v4.1-flash",
    ]
    vr_doc = yaml.safe_load((_PROFILES_DIR / "vr-flow.yml").read_text(encoding="utf-8"))
    assert vr_doc["retry"]["fallbackChains"]["default"] == [
        "openrouter/deepseek/deepseek-v4.1-flash",
        "openrouter/z-ai/glm-5.3-flash",
    ]


# ---------------------------------------------------------------------------
# Discovery links, NTFS junctions, hardlinks, manifest & --prepare-only
# (All use isolated fake agent_dir under tmp_path; runs on bare Python too)
# ---------------------------------------------------------------------------


def test_discovery_link_plan_detached_vs_claude_overlay(tmp_path: Path):
    fake_agent = _make_fake_agent_dir(tmp_path)
    detached = tmp_path / "detached"
    detached.mkdir()

    plan_detached = discovery_link_plan(detached, fake_agent)
    assert [item["kind"] for item in plan_detached] == [
        "rules",
        "agents",
        "commands",
        "skills",
        "extension",
    ]

    # When .claude/<kind> already exists, that kind is omitted so omp does not double-load.
    (detached / ".claude" / "rules").mkdir(parents=True)
    (detached / ".claude" / "commands").mkdir(parents=True)
    plan_partial = discovery_link_plan(detached, fake_agent)
    assert [item["kind"] for item in plan_partial] == ["agents", "skills", "extension"]


def test_prepare_only_creates_links_manifest_and_refreshes_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    fake_agent_v1 = _make_fake_agent_dir(tmp_path, "fake_agent_v1", marker="v1")
    fake_agent_v2 = _make_fake_agent_dir(tmp_path, "fake_agent_v2", marker="v2")
    project = tmp_path / "detached_ws"
    project.mkdir()

    monkeypatch.setenv("DEEPEXTRACT_RUNTIME_DIR", str(fake_agent_v1))
    rc1 = main(
        [
            "--project",
            str(project),
            "--no-secrets",
            "--prepare-only",
            "--",
            "--model",
            "openrouter/z-ai/glm-5.3-flash",
            "-p",
            "ping",
        ]
    )
    assert rc1 == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["status"] == "prepared"
    assert not (project / ".claude").exists()

    # Verify all 4 discovery directories and the bridge extension exist and resolve to v1.
    assert (project / ".omp" / "rules" / "workspace-layout.md").read_text(encoding="utf-8") == "# rules (v1)\n"
    assert (project / ".omp" / "agents" / "triage-coordinator.md").read_text(encoding="utf-8") == "# agents (v1)\n"
    assert (project / ".omp" / "commands" / "triage.md").read_text(encoding="utf-8") == "# commands (v1)\n"
    assert (
        project / ".omp" / "skills" / "decompiled-code-extractor" / "SKILL.md"
    ).read_text(encoding="utf-8") == "# skills (v1)\n"
    ext_link = project / ".omp" / "extensions" / "claude-hooks-bridge.ts"
    assert "v1" in ext_link.read_text(encoding="utf-8")

    # Verify runtime manifest records agent_dir, project_root, python, and managed_links.
    manifest = load_runtime_manifest(project)
    assert manifest["version"] == 1
    assert Path(manifest["agent_dir"]) == fake_agent_v1.resolve()
    assert Path(manifest["project_root"]) == project.resolve()
    assert manifest["python"] == sys.executable
    expected_managed = {
        os.path.normcase(os.path.abspath(str(project / ".omp" / k)))
        for k in ("rules", "agents", "commands", "skills")
    } | {os.path.normcase(os.path.abspath(str(ext_link)))}
    actual_managed = {os.path.normcase(p) for p in manifest["managed_links"]}
    assert expected_managed == actual_managed

    # Re-running against the same fake_agent_v1 reports "unchanged" with zero errors.
    rc_same = main(
        [
            "--project",
            str(project),
            "--no-secrets",
            "--prepare-only",
            "--",
            "--model",
            "openrouter/z-ai/glm-5.3-flash",
            "-p",
            "ping",
        ]
    )
    assert rc_same == 0
    out_same = json.loads(capsys.readouterr().out)
    assert all(item["status"] == "unchanged" for item in out_same["links_applied"])

    # Switching runtime to fake_agent_v2 refreshes junctions/links cleanly (zero WinError 5).
    monkeypatch.setenv("DEEPEXTRACT_RUNTIME_DIR", str(fake_agent_v2))
    rc2 = main(
        [
            "--project",
            str(project),
            "--no-secrets",
            "--prepare-only",
            "--",
            "--model",
            "openrouter/z-ai/glm-5.3-flash",
            "-p",
            "ping",
        ]
    )
    assert rc2 == 0
    _ = capsys.readouterr()
    assert (project / ".omp" / "rules" / "workspace-layout.md").read_text(encoding="utf-8") == "# rules (v2)\n"
    assert (project / ".omp" / "commands" / "triage.md").read_text(encoding="utf-8") == "# commands (v2)\n"
    assert "v2" in ext_link.read_text(encoding="utf-8")
    manifest2 = load_runtime_manifest(project)
    assert Path(manifest2["agent_dir"]) == fake_agent_v2.resolve()

    # Verify default_project and resolve_agent_dir honor the written manifest.
    assert default_project(project) == project.resolve()
    assert resolve_agent_dir(project, environ={"DEEPEXTRACT_RUNTIME_DIR": str(fake_agent_v2)}) == fake_agent_v2.resolve()


@pytest.mark.skipif(os.name != "nt", reason="NTFS junction fallback is Windows-specific")
def test_ntfs_junction_forced_fallback_and_refresh_without_winerror5(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Force symlink_to failure on Windows to guarantee _winapi.CreateJunction + os.rmdir path."""
    fake_v1 = _make_fake_agent_dir(tmp_path, "junc_v1", marker="j1")
    fake_v2 = _make_fake_agent_dir(tmp_path, "junc_v2", marker="j2")
    project = tmp_path / "junc_proj"
    project.mkdir()

    def _deny_symlink(self: Path, target: str | Path, target_is_directory: bool = False) -> None:
        raise OSError(1314, "A required privilege is not held by the client")

    monkeypatch.setattr(Path, "symlink_to", _deny_symlink)

    managed: set[str] = set()
    applied1 = apply_discovery_links(discovery_link_plan(project, fake_v1), managed_links=managed)
    assert all(item["status"] == "linked" for item in applied1)

    rules_dir = project / ".omp" / "rules"
    assert _is_junction(rules_dir) is True
    assert (rules_dir / "workspace-layout.md").read_text(encoding="utf-8") == "# rules (j1)\n"

    # Re-applying same target keeps junction unchanged.
    applied_same = apply_discovery_links(discovery_link_plan(project, fake_v1), managed_links=managed)
    assert all(item["status"] == "unchanged" for item in applied_same)

    # Re-pointing junction to fake_v2 uses os.rmdir(dst) cleanly (never dst.unlink() WinError 5).
    applied2 = apply_discovery_links(discovery_link_plan(project, fake_v2), managed_links=managed)
    assert all(item["status"] == "linked" for item in applied2)
    assert _is_junction(rules_dir) is True
    assert (rules_dir / "workspace-layout.md").read_text(encoding="utf-8") == "# rules (j2)\n"

    # Cleanly remove junctions via os.rmdir as additional check.
    for kind in ("rules", "agents", "commands", "skills"):
        jpath = project / ".omp" / kind
        if _is_junction(jpath):
            os.rmdir(jpath)
        assert not jpath.exists()


def test_switching_models_file_does_not_truncate_hardlinked_siblings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Switching staged models.yml must unlink prior hardlink before os.link / shutil.copy2."""
    project = tmp_path / "proj_hardlink"
    project.mkdir()

    models_a = tmp_path / "models_a.yml"
    original_a_text = (
        "providers:\n"
        "  openrouter:\n"
        "    baseUrl: https://openrouter.ai/api/v1\n"
        "    api: openai-completions\n"
        "    apiKey: OPENROUTER_API_KEY\n"
    )
    models_a.write_text(original_a_text, encoding="utf-8")
    models_a_sibling = tmp_path / "models_a_sibling.yml"
    os.link(models_a, models_a_sibling)

    models_b = tmp_path / "models_b.yml"
    models_b_text = (
        "providers:\n"
        "  local:\n"
        "    baseUrl: http://127.0.0.1:8000/v1\n"
        "    api: openai-completions\n"
        "    auth: none\n"
    )
    models_b.write_text(models_b_text, encoding="utf-8")

    # Step 1: Force symlink_to failure so install_models_file creates an os.link hardlink to models_a.
    def _no_symlink(self: Path, target: str | Path, target_is_directory: bool = False) -> None:
        raise OSError("no symlink privilege")

    monkeypatch.setattr(Path, "symlink_to", _no_symlink)
    managed: set[str] = set()
    install_models_file(project, models_a, managed_links=managed)
    staged = project / MODELS_STAGE_REL
    assert staged.is_file()
    assert os.path.samefile(staged, models_a)

    # Step 2: Force os.link to ALSO fail so _link falls back to shutil.copy2.
    # Without dst.unlink() prior to copy2, copy2 opens dst O_WRONLY|O_TRUNC and
    # clobbers models_a and models_a_sibling!
    def _no_hardlink(src: str | Path, dst: str | Path) -> None:
        raise OSError("cross-device link")

    monkeypatch.setattr(os, "link", _no_hardlink)
    install_models_file(project, models_b, managed_links=managed)

    assert staged.read_text(encoding="utf-8") == models_b_text
    assert models_a.read_text(encoding="utf-8") == original_a_text
    assert models_a_sibling.read_text(encoding="utf-8") == original_a_text
    assert not os.path.samefile(staged, models_a)


def test_prepare_only_models_switch_and_retirement_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    pytest.importorskip("yaml")
    fake_agent = _make_fake_agent_dir(tmp_path)
    project = tmp_path / "proj_models_cli"
    project.mkdir()
    monkeypatch.setenv("DEEPEXTRACT_RUNTIME_DIR", str(fake_agent))

    models_a = tmp_path / "a.yml"
    a_text = _EXAMPLE_MODELS.read_text(encoding="utf-8")
    models_a.write_text(a_text, encoding="utf-8")
    sibling_a = tmp_path / "a_sibling.yml"
    os.link(models_a, sibling_a)

    models_b = tmp_path / "b.yml"
    b_text = (
        "providers:\n"
        "  local:\n"
        "    baseUrl: http://127.0.0.1:9000/v1\n"
        "    api: openai-completions\n"
        "    auth: none\n"
    )
    models_b.write_text(b_text, encoding="utf-8")

    assert (
        main(
            [
                "--project",
                str(project),
                "--models-file",
                str(models_a),
                "--no-secrets",
                "--prepare-only",
            ]
        )
        == 0
    )
    _ = capsys.readouterr()
    staged = project / MODELS_STAGE_REL
    assert staged.is_file()

    assert (
        main(
            [
                "--project",
                str(project),
                "--models-file",
                str(models_b),
                "--no-secrets",
                "--prepare-only",
            ]
        )
        == 0
    )
    _ = capsys.readouterr()
    assert staged.read_text(encoding="utf-8") == b_text
    assert models_a.read_text(encoding="utf-8") == a_text
    assert sibling_a.read_text(encoding="utf-8") == a_text

    # Re-running without --models-file retires the previously wrapper-staged models.yml.
    assert (
        main(
            [
                "--project",
                str(project),
                "--no-secrets",
                "--prepare-only",
                "--",
                "--model",
                "openrouter/z-ai/glm-5.3-flash",
            ]
        )
        == 0
    )
    _ = capsys.readouterr()
    assert not staged.exists()


def test_preexisting_unmanaged_user_files_in_omp_are_never_clobbered(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    fake_agent = _make_fake_agent_dir(tmp_path)
    project = tmp_path / "proj_unmanaged"

    user_rules = project / ".omp" / "rules"
    user_rules.mkdir(parents=True)
    user_rule_file = user_rules / "my-custom-rule.md"
    user_rule_file.write_text("# User custom rule\n", encoding="utf-8")

    user_ext = project / ".omp" / "extensions" / "claude-hooks-bridge.ts"
    user_ext.parent.mkdir(parents=True)
    user_ext.write_text("// User custom bridge - do not overwrite!\n", encoding="utf-8")

    monkeypatch.setenv("DEEPEXTRACT_RUNTIME_DIR", str(fake_agent))
    rc = main(
        [
            "--project",
            str(project),
            "--no-secrets",
            "--prepare-only",
            "--",
            "--model",
            "openrouter/z-ai/glm-5.3-flash",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    by_kind = {item["kind"]: item["status"] for item in payload["links_applied"]}

    assert by_kind["rules"] == "skipped_existing"
    assert by_kind["extension"] == "skipped_existing"
    assert by_kind["agents"] == "linked"
    assert by_kind["commands"] == "linked"
    assert by_kind["skills"] == "linked"

    # Unmanaged user files remain 100% intact and are NOT claimed in managed_links.
    assert user_rule_file.read_text(encoding="utf-8") == "# User custom rule\n"
    assert not (user_rules / "workspace-layout.md").exists()
    assert user_ext.read_text(encoding="utf-8") == "// User custom bridge - do not overwrite!\n"

    manifest = load_runtime_manifest(project)
    managed_norm = {os.path.normcase(p) for p in manifest["managed_links"]}
    assert os.path.normcase(os.path.abspath(str(user_rules))) not in managed_norm
    assert os.path.normcase(os.path.abspath(str(user_ext))) not in managed_norm


def test_retire_extension_autoload_copied_hardlinked_and_unmanaged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    fake_agent = _make_fake_agent_dir(tmp_path)
    project = tmp_path / "proj_retire"
    project.mkdir()
    monkeypatch.setenv("DEEPEXTRACT_RUNTIME_DIR", str(fake_agent))

    # Force copy2 mode (neither symlink nor hardlink) so retire_extension_autoload
    # must rely on managed_links / SHA-256 ownership.
    monkeypatch.setattr(
        Path,
        "symlink_to",
        lambda self, target, target_is_directory=False: (_ for _ in ()).throw(OSError("no symlink")),
    )
    monkeypatch.setattr(
        os,
        "link",
        lambda src, dst: (_ for _ in ()).throw(OSError("no hardlink")),
    )

    assert main(["--project", str(project), "--no-secrets", "--prepare-only"]) == 0
    _ = capsys.readouterr()
    ext_autoload = project / ".omp" / "extensions" / "claude-hooks-bridge.ts"
    assert ext_autoload.is_file()
    assert not ext_autoload.is_symlink()

    # Passing a foreign --extension retires the wrapper-managed copied autoload file.
    foreign_ext = tmp_path / "foreign-ext.ts"
    foreign_ext.write_text("// foreign\n", encoding="utf-8")
    assert (
        main(
            [
                "--project",
                str(project),
                "--no-secrets",
                "--prepare-only",
                "--",
                "--extension",
                str(foreign_ext),
                "-p",
                "ping",
            ]
        )
        == 0
    )
    out = json.loads(capsys.readouterr().out)
    assert out["extension_autoload_retired"] == "removed"
    assert not ext_autoload.exists()
    manifest = load_runtime_manifest(project)
    assert os.path.normcase(os.path.abspath(str(ext_autoload))) not in {
        os.path.normcase(p) for p in manifest["managed_links"]
    }

    # Unmanaged user file with different bytes is NEVER removed by retire_extension_autoload.
    ext_autoload.write_text("// custom unrelated user extension\n", encoding="utf-8")
    status = retire_extension_autoload(
        ext_autoload,
        fake_agent / "omp" / "extensions" / "claude-hooks-bridge.ts",
        managed_links=set(),
    )
    assert status == "left_unrelated"
    assert ext_autoload.is_file()

    # Deduplication when caller passes --extension pointing at the runtime bridge itself.
    kept, foreign = classify_extension_loaders(
        ["--extension", str(fake_agent / "omp" / "extensions" / "claude-hooks-bridge.ts"), "-p", "hi"],
        fake_agent / "omp" / "extensions" / "claude-hooks-bridge.ts",
        ext_autoload,
    )
    assert kept == ["-p", "hi"]
    assert foreign is False


def test_write_runtime_manifest_roundtrip(tmp_path: Path):
    fake_agent = _make_fake_agent_dir(tmp_path)
    project = tmp_path / "manifest_proj"
    project.mkdir()
    link_a = project / ".omp" / "rules"
    path = write_runtime_manifest(
        project,
        fake_agent,
        {str(link_a)},
        python_executable=sys.executable,
    )
    assert path == project / RUNTIME_MANIFEST_REL
    loaded = load_runtime_manifest(project)
    assert loaded["version"] == 1
    assert Path(loaded["agent_dir"]) == fake_agent.resolve()
    assert Path(loaded["project_root"]) == project.resolve()
    assert loaded["python"] == sys.executable
    assert loaded["managed_links"] == [os.path.abspath(str(link_a))]
