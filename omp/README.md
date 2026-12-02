# oh-my-pi (`omp`) Extension for DeepExtractRuntime

## Contents

- `extensions/claude-hooks-bridge.ts` — TypeScript `omp` extension that bridges `.claude/hooks.json` (and standalone `hooks.json`) lifecycle events (`session_start`, `tool_call`, `tool_result`, `session_stop`, `session_shutdown`) through `helpers/omp_claude_hooks_bridge.py`.

## Discovery & Loading

`bin/deepextract-omp` (on Windows, `bin\deepextract-omp.cmd` or the `deepextract-omp` console script) prepares `<project>/.omp/`:

1. Links `rules`, `agents`, `commands`, and `skills` into `<project>/.omp/` whenever `<project>/.claude/<kind>` is not already present (using symlinks where available or NTFS junctions on unprivileged Windows).
2. Links `extensions/claude-hooks-bridge.ts` into `<project>/.omp/extensions/claude-hooks-bridge.ts` so `omp` auto-loads it from the project working directory.
3. Writes `<project>/.omp/.deepextract_runtime.json` recording the resolved `agent_dir`, `project_root`, `python` interpreter, and wrapper-managed link paths so detached workspaces and unprivileged Windows setups locate the runtime deterministically.

Do not pass `--extension` to the same bridge file while the `.omp/extensions/claude-hooks-bridge.ts` autoload link is active — loading both would execute each hook twice. When a foreign `--extension`, `-e`, or `--hook` flag is passed, the wrapper omits and retires the managed autoload link automatically.

See `docs/omp.md` for full usage and configuration details.
