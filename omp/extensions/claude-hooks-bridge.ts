/**
 * DeepExtract Claude/Cursor hooks.json bridge for oh-my-pi (omp).
 *
 * omp does not execute `.claude/hooks.json`. This extension listens to omp
 * ExtensionAPI events, runs `helpers/omp_claude_hooks_bridge.py` (the same
 * stdin/stdout JSON contract the Python hooks already implement), and
 * translates allow/deny plus additionalContext into omp results.
 *
 * Load path: omp auto-loads `<project>/.omp/extensions/claude-hooks-bridge.ts`
 * created by `deepextract-omp`, or the file can be passed via `--extension`.
 * Do not enable both at once.
 *
 * Runtime layout resolution (`ensureLayout`):
 *   1. `<cur>/.omp/.deepextract_runtime.json` (`project_root`, `agent_dir`, `python`)
 *   2. `DEEPEXTRACT_RUNTIME_DIR` environment variable
 *   3. `<cur>/.claude/hooks.json` or `<cur>/hooks.json`
 *   4. Sibling path via `fs.realpathSync(fileURLToPath(import.meta.url))`
 *
 * Event mapping:
 *   session_start     -> sessionStart
 *   tool_call         -> preToolUse (+ beforeShellExecution for bash)
 *   tool_result       -> postToolUse (+ subagentStop when toolName === "task")
 *   session_stop      -> stop
 *     return shape: { continue?: true, decision?: "block",
 *       additionalContext?: string, reason?: string }
 *   session_shutdown  -> sessionEnd
 *     If session_stop did not fire for the current agent turn, the extension
 *     runs the stop/grind bridge once before sessionEnd.
 */
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";

interface BridgeDict {
	event?: string;
	claude_event?: string;
	blocked?: boolean;
	reason?: string;
	additional_context?: string;
	continue_session?: boolean;
	env?: Record<string, string>;
	matched?: number;
	status_path?: string;
	error?: string;
	bridge_error?: boolean;
}

interface ResolveDict {
	matched?: number;
	any_fail_closed?: boolean;
	error?: string;
}

interface RuntimeManifest {
	version?: number;
	agent_dir?: string;
	project_root?: string;
	python?: string;
}

interface LayoutState {
	cwdKey: string;
	workspace: string;
	agentDir: string;
	script: string;
	python: string;
}

function toolText(content: unknown): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content
		.map(item => (item && typeof item === "object" && "text" in item && typeof item.text === "string" ? item.text : ""))
		.filter(Boolean)
		.join("\n");
}

function appendBridgeText(content: unknown, extra: string): unknown[] {
	const block = { type: "text", text: extra };
	if (Array.isArray(content)) {
		return [...content, block];
	}
	if (typeof content === "string") {
		return [{ type: "text", text: content }, block];
	}
	if (content !== undefined && content !== null) {
		return [content, block];
	}
	return [block];
}

function probePython(cand: string): boolean {
	try {
		const probe = spawnSync(cand, ["-c", "import sys; sys.exit(0)"], {
			encoding: "utf-8",
			timeout: 5_000,
			windowsHide: true,
		});
		return !probe.error && probe.status === 0;
	} catch {
		return false;
	}
}

export function resolvePython(manifestPython?: string): string {
	const fromEnv = process.env.DEEPEXTRACT_PYTHON || process.env.PYTHON;
	if (fromEnv && fromEnv.trim()) return fromEnv.trim();
	if (manifestPython && manifestPython.trim()) {
		const candidate = manifestPython.trim();
		if (fs.existsSync(candidate) && probePython(candidate)) {
			return candidate;
		}
	}
	const candidates = process.platform === "win32" ? ["python", "python3"] : ["python3", "python"];
	for (const cand of candidates) {
		if (probePython(cand)) return cand;
	}
	return process.platform === "win32" ? "python" : "python3";
}

function readManifestAt(dir: string): RuntimeManifest | null {
	const manifestPath = path.join(dir, ".omp", ".deepextract_runtime.json");
	if (!fs.existsSync(manifestPath)) return null;
	try {
		const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf-8"));
		if (parsed && typeof parsed === "object") {
			return parsed as RuntimeManifest;
		}
	} catch {
		// ignore malformed manifest and fall through
	}
	return null;
}

function fallbackBridgeScript(workspace: string, agentDir?: string): string {
	if (agentDir) {
		const fromAgent = path.join(agentDir, "helpers", "omp_claude_hooks_bridge.py");
		if (fs.existsSync(fromAgent)) return fromAgent;
	}
	try {
		const selfFile = fs.realpathSync(fileURLToPath(import.meta.url));
		const sibling = path.resolve(path.dirname(selfFile), "..", "..", "helpers", "omp_claude_hooks_bridge.py");
		if (fs.existsSync(sibling)) return sibling;
	} catch {
		// import.meta or realpathSync unavailable; fall through
	}
	const candidates = [
		path.join(workspace, ".claude", "helpers", "omp_claude_hooks_bridge.py"),
		path.join(workspace, "helpers", "omp_claude_hooks_bridge.py"),
	];
	for (const cand of candidates) {
		if (fs.existsSync(cand)) return cand;
	}
	return candidates[0];
}

function samePath(a: string, b: string): boolean {
	const na = path.resolve(a);
	const nb = path.resolve(b);
	return process.platform === "win32" ? na.toLowerCase() === nb.toLowerCase() : na === nb;
}

export function ensureLayout(cwd: string): LayoutState {
	const resolvedCwd = path.resolve(cwd);

	// 1. Check <cur>/.omp/.deepextract_runtime.json FIRST walking upward to root.
	let cur = resolvedCwd;
	while (true) {
		const manifest = readManifestAt(cur);
		if (manifest && typeof manifest.agent_dir === "string" && manifest.agent_dir.trim()) {
			const workspace =
				typeof manifest.project_root === "string" && manifest.project_root.trim()
					? path.resolve(manifest.project_root)
					: cur;
			const agentDir = path.resolve(manifest.agent_dir);
			const script = path.join(agentDir, "helpers", "omp_claude_hooks_bridge.py");
			const resolvedScript = fs.existsSync(script) ? script : fallbackBridgeScript(workspace, agentDir);
			const python = resolvePython(typeof manifest.python === "string" ? manifest.python : undefined);
			return {
				cwdKey: resolvedCwd,
				workspace,
				agentDir,
				script: resolvedScript,
				python,
			};
		}
		const parent = path.dirname(cur);
		if (parent === cur) break;
		cur = parent;
	}

	// 2. Check DEEPEXTRACT_RUNTIME_DIR environment variable.
	const envRuntime = (process.env.DEEPEXTRACT_RUNTIME_DIR || "").trim();
	if (envRuntime) {
		const agentDir = path.resolve(envRuntime);
		const workspace = samePath(resolvedCwd, agentDir) ? path.dirname(agentDir) : resolvedCwd;
		return {
			cwdKey: resolvedCwd,
			workspace,
			agentDir,
			script: fallbackBridgeScript(workspace, agentDir),
			python: resolvePython(),
		};
	}

	// 3. Walk upward looking for <cur>/.claude/hooks.json or <cur>/hooks.json.
	cur = resolvedCwd;
	while (true) {
		if (fs.existsSync(path.join(cur, ".claude", "hooks.json"))) {
			const agentDir = path.join(cur, ".claude");
			return {
				cwdKey: resolvedCwd,
				workspace: cur,
				agentDir,
				script: fallbackBridgeScript(cur, agentDir),
				python: resolvePython(),
			};
		}
		const hooksHere = path.join(cur, "hooks.json");
		const helpersHere = path.join(cur, "helpers");
		if (fs.existsSync(hooksHere) && fs.existsSync(helpersHere)) {
			const parent = path.dirname(cur);
			const workspace = parent !== cur ? parent : cur;
			return {
				cwdKey: resolvedCwd,
				workspace,
				agentDir: cur,
				script: fallbackBridgeScript(workspace, cur),
				python: resolvePython(),
			};
		}
		const parent = path.dirname(cur);
		if (parent === cur) break;
		cur = parent;
	}

	// 4. Fallback to sibling/installed script discovery.
	const script = fallbackBridgeScript(resolvedCwd);
	const agentDir = path.dirname(path.dirname(script));
	return {
		cwdKey: resolvedCwd,
		workspace: resolvedCwd,
		agentDir,
		script,
		python: resolvePython(),
	};
}

function writeBridgeHealth(workspace: string, payload: Record<string, unknown>): void {
	let tmp = "";
	try {
		const dir = path.join(workspace, "work", ".session_state");
		fs.mkdirSync(dir, { recursive: true });
		const file = path.join(dir, "omp_hooks_bridge_health.json");
		tmp = `${file}.${process.pid}.tmp`;
		fs.writeFileSync(
			tmp,
			JSON.stringify({ ...payload, ts: new Date().toISOString() }, null, 2) + "\n",
			"utf-8",
		);
		fs.renameSync(tmp, file);
	} catch {
		if (tmp) {
			try {
				fs.unlinkSync(tmp);
			} catch {
				// ignore cleanup failure
			}
		}
		// best-effort
	}
}

function runPython(
	layout: LayoutState,
	args: string[],
	input?: string,
	timeoutMs = 60_000,
): { ok: boolean; stdout: string; stderr: string; status: number | null; error?: string } {
	if (!fs.existsSync(layout.script)) {
		return { ok: false, stdout: "", stderr: "", status: null, error: `bridge script missing: ${layout.script}` };
	}
	const childEnv: NodeJS.ProcessEnv = { ...process.env };
	if (!childEnv.DEEPEXTRACT_RUNTIME_DIR && layout.agentDir) {
		childEnv.DEEPEXTRACT_RUNTIME_DIR = layout.agentDir;
	}
	const proc = spawnSync(layout.python, [layout.script, ...args], {
		input,
		encoding: "utf-8",
		cwd: layout.workspace,
		env: childEnv,
		timeout: timeoutMs,
		windowsHide: true,
	});
	if (proc.error) {
		return {
			ok: false,
			stdout: "",
			stderr: String(proc.stderr || ""),
			status: proc.status,
			error: String(proc.error),
		};
	}
	return {
		ok: true,
		stdout: (proc.stdout || "").trim(),
		stderr: (proc.stderr || "").trim(),
		status: proc.status,
	};
}

function resolveFailClosed(
	layout: LayoutState,
	ompEvent: string,
	tool: string,
	commandText: string,
): boolean {
	const args = ["resolve", "--event", ompEvent, "--workspace", layout.workspace];
	if (process.env.DEEPEXTRACT_OMP_INCLUDE_CURSOR !== "1") args.push("--no-cursor");
	if (tool) args.push("--tool", tool);
	if (commandText) args.push("--command", commandText);
	const res = runPython(layout, args, undefined, 15_000);
	if (!res.ok || !res.stdout) return true;
	try {
		const parsed = JSON.parse(res.stdout) as ResolveDict;
		return Boolean(parsed.any_fail_closed);
	} catch {
		return true;
	}
}

function runBridge(
	layout: LayoutState,
	ompEvent: string,
	body: Record<string, unknown>,
	sessionId?: string,
): BridgeDict {
	const args = ["run", "--event", ompEvent, "--workspace", layout.workspace];
	if (process.env.DEEPEXTRACT_OMP_INCLUDE_CURSOR !== "1") args.push("--no-cursor");
	if (sessionId) args.push("--session-id", sessionId);
	const tool = typeof body.toolName === "string" ? body.toolName : typeof body.tool === "string" ? body.tool : "";
	if (tool) args.push("--tool", tool);
	const toolCallId =
		typeof body.toolCallId === "string"
			? body.toolCallId
			: typeof body.tool_call_id === "string"
				? body.tool_call_id
				: "";
	if (toolCallId) args.push("--tool-call-id", toolCallId);

	const input = JSON.stringify(body);
	const res = runPython(layout, args, input, 60_000);
	if (!res.ok) {
		return { error: res.error || "bridge spawn failed", bridge_error: true, matched: 0 };
	}
	if (!res.stdout) {
		return {
			error: `bridge empty stdout (exit ${res.status}): ${res.stderr.slice(0, 400)}`,
			bridge_error: true,
			matched: 0,
		};
	}
	try {
		return JSON.parse(res.stdout) as BridgeDict;
	} catch {
		return { error: `bridge non-JSON stdout: ${res.stdout.slice(0, 400)}`, bridge_error: true, matched: 0 };
	}
}

function applyEnv(env: Record<string, string> | undefined): void {
	if (!env) return;
	for (const [k, v] of Object.entries(env)) {
		if (typeof k === "string" && typeof v === "string") {
			process.env[k] = v;
		}
	}
}

function toolCallBlockFromBridge(
	layout: LayoutState,
	ompEvent: string,
	tool: string,
	commandText: string,
	result: BridgeDict,
): { block: true; reason: string } | undefined {
	if (result.blocked) {
		return { block: true, reason: result.reason || "blocked by DeepExtract hook" };
	}
	if (result.bridge_error || result.error) {
		const failClosed = resolveFailClosed(layout, ompEvent, tool, commandText);
		if (failClosed || ompEvent === "tool_call") {
			return {
				block: true,
				reason:
					`DeepExtract omp hooks bridge unavailable (fail-closed): ${result.error || "unknown"}. ` +
					`Fix python/bridge health (see work/.session_state/omp_hooks_bridge_health.json).`,
			};
		}
	}
	return undefined;
}

export default function claudeHooksBridge(pi: ExtensionAPI) {
	let cachedLayout: LayoutState | null = null;
	let sessionId = process.env.AGENT_SESSION_ID || "";
	let pendingSessionContext = "";
	/** True after session_stop ran for the current agent turn (reset on before_agent_start). */
	let sessionStopFiredThisTurn = false;

	function getLayout(cwd?: string): LayoutState {
		const target = path.resolve(cwd || process.cwd());
		if (!cachedLayout || !samePath(cachedLayout.cwdKey, target)) {
			cachedLayout = ensureLayout(target);
		}
		return cachedLayout;
	}

	pi.on("session_start", async (_event, ctx) => {
		cachedLayout = ensureLayout(ctx.cwd || process.cwd());
		const layout = cachedLayout;
		sessionId = ctx.sessionManager?.getSessionId?.() || sessionId || `omp-${Date.now()}`;
		process.env.AGENT_SESSION_ID = sessionId;

		const healthProbe = runPython(layout, ["map-event", "session_start"], undefined, 10_000);
		writeBridgeHealth(layout.workspace, {
			python: layout.python,
			workspace: layout.workspace,
			agent_dir: layout.agentDir,
			session_id: sessionId,
			bridge_script: layout.script,
			bridge_script_exists: fs.existsSync(layout.script),
			probe_ok: healthProbe.ok && Boolean(healthProbe.stdout),
			probe_stdout: (healthProbe.stdout || "").slice(0, 200),
			probe_error: healthProbe.error || null,
		});

		const result = runBridge(layout, "session_start", { session_id: sessionId }, sessionId);
		applyEnv(result.env);
		if (result.env?.AGENT_SESSION_ID) {
			sessionId = result.env.AGENT_SESSION_ID;
			process.env.AGENT_SESSION_ID = sessionId;
		}
		if (result.additional_context) {
			pendingSessionContext = result.additional_context;
		}
		if (result.bridge_error || result.error) {
			try {
				ctx.ui?.notify?.(`DeepExtract hooks bridge failed at session_start: ${result.error}`, "warning");
			} catch {
				// headless / no UI
			}
		}
	});

	function refreshSessionId(ctx: { sessionManager?: { getSessionId?: () => string | undefined } } | undefined): void {
		const fresh = ctx?.sessionManager?.getSessionId?.();
		if (typeof fresh === "string" && fresh) {
			sessionId = fresh;
			process.env.AGENT_SESSION_ID = sessionId;
		}
	}

	pi.on("before_agent_start", async (_event, ctx) => {
		refreshSessionId(ctx);
		sessionStopFiredThisTurn = false;
		if (!pendingSessionContext) return undefined;
		const message = pendingSessionContext;
		pendingSessionContext = "";
		return { message };
	});

	pi.on("tool_call", async (event, ctx) => {
		const layout = getLayout(ctx.cwd);
		refreshSessionId(ctx);
		const commandText =
			event.toolName === "bash" && event.input && typeof (event.input as { command?: string }).command === "string"
				? String((event.input as { command?: string }).command)
				: "";
		const result = runBridge(
			layout,
			"tool_call",
			{
				toolName: event.toolName,
				toolCallId: event.toolCallId,
				tool_input: event.input as Record<string, unknown>,
				input: event.input as Record<string, unknown>,
				session_id: sessionId,
			},
			sessionId,
		);
		applyEnv(result.env);
		const blocked = toolCallBlockFromBridge(
			layout,
			"tool_call",
			event.toolName,
			commandText,
			result,
		);
		if (blocked) return blocked;
		if (result.additional_context) {
			return { additionalContext: result.additional_context };
		}
		return undefined;
	});

	pi.on("tool_result", async (event, ctx) => {
		const layout = getLayout(ctx.cwd);
		refreshSessionId(ctx);
		const result = runBridge(
			layout,
			"tool_result",
			{
				toolName: event.toolName,
				toolCallId: event.toolCallId,
				tool_input: event.input as Record<string, unknown>,
				input: event.input as Record<string, unknown>,
				tool_result: event.content,
				is_error: Boolean(event.isError),
				session_id: sessionId,
			},
			sessionId,
		);
		applyEnv(result.env);
		let content = result.additional_context
			? appendBridgeText(event.content, result.additional_context)
			: event.content;
		if (event.toolName === "task") {
			const input = (event.input || {}) as Record<string, unknown>;
			const agent = typeof input.agent === "string" && input.agent.trim()
				? input.agent.trim()
				: "task";
			const details = event.details as { sessionFile?: unknown } | undefined;
			const sessionFile = typeof details?.sessionFile === "string" ? details.sessionFile : undefined;
			const taskText = typeof input.task === "string" ? input.task : undefined;
			const summary = toolText(event.content);
			const stop = runBridge(
				layout,
				"subagent_stop",
				{
					subagent_type: agent,
					agent_id: event.toolCallId,
					status: event.isError ? "error" : "completed",
					summary,
					task: taskText,
					agent_transcript_path: sessionFile,
					tool_input: { command: agent },
					session_id: sessionId,
				},
				sessionId,
			);
			applyEnv(stop.env);
			if (stop.additional_context) {
				content = appendBridgeText(content, stop.additional_context);
			}
		}
		if (content !== event.content) {
			return { content };
		}
		return undefined;
	});

	pi.on("session_stop", async (event, ctx) => {
		const layout = getLayout(ctx.cwd);
		refreshSessionId(ctx);
		sessionStopFiredThisTurn = true;
		const stopHookActive = Boolean((event as { stop_hook_active?: boolean })?.stop_hook_active);
		const result = runBridge(
			layout,
			"session_stop",
			{ session_id: sessionId, stop_hook_active: stopHookActive },
			sessionId,
		);
		applyEnv(result.env);
		if (result.continue_session || result.blocked) {
			return {
				continue: true,
				additionalContext: result.additional_context || result.reason || undefined,
				decision: "block" as const,
				reason: result.reason || result.additional_context || undefined,
			};
		}
		return undefined;
	});

	pi.on("session_shutdown", async (_event, ctx) => {
		const layout = getLayout(ctx.cwd);
		refreshSessionId(ctx);
		if (!sessionStopFiredThisTurn) {
			try {
				runBridge(
					layout,
					"session_stop",
					{ session_id: sessionId, stop_hook_active: false, shutdown_mitigation: true },
					sessionId,
				);
				sessionStopFiredThisTurn = true;
			} catch {
				// best-effort; still run sessionEnd cleanup below
			}
		}
		runBridge(layout, "session_shutdown", { session_id: sessionId }, sessionId);
	});

	pi.registerCommand("deepextract-hooks-status", {
		description: "Show DeepExtract omp hooks bridge status (last run artifact)",
		handler: async (_args, ctx) => {
			const layout = getLayout(ctx.cwd);
			const statusPath = path.join(layout.workspace, "work", ".session_state", "omp_hooks_bridge_status.json");
			const healthPath = path.join(layout.workspace, "work", ".session_state", "omp_hooks_bridge_health.json");
			const chunks: string[] = [];
			if (fs.existsSync(healthPath)) {
				chunks.push("health:\n" + fs.readFileSync(healthPath, "utf-8"));
			}
			if (fs.existsSync(statusPath)) {
				chunks.push("status:\n" + fs.readFileSync(statusPath, "utf-8"));
			}
			if (chunks.length === 0) {
				ctx.ui.notify("No bridge status yet under work/.session_state/", "warning");
				return;
			}
			ctx.ui.notify(`DeepExtract hooks bridge:\n${chunks.join("\n")}`, "info");
		},
	});
}
