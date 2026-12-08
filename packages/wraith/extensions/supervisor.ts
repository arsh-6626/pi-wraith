/**
 * Loop — replan after every exhaustion until told to stop.
 *
 * Why agents stop early: a protocol that ends with "print RESULT" reads as task
 * completion, and a terminal answer is what a helpful assistant is trained to
 * produce. Prompt-level nudges lose to that. So continuation is enforced here:
 * the supervisor itself runs the engine's replan round, then opens another turn.
 *
 * Stop conditions, in order: target reached (P4), user says stop, `touch
 * ~/.wraith/loop.stop`, or the iteration cap.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { appendFileSync, existsSync, mkdirSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { renderTodos, seedTodo } from "./todo.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ENGINE = resolve(HERE, "..", "engine");
const STOP_FILE = join(homedir(), ".wraith", "loop.stop");
const LEVELS = ["P0", "P1", "P2", "P3", "P4", "P5"];
const idx = (l: string) => Math.max(0, LEVELS.indexOf(l));
const ATTACK_TOOLS = new Set(["wraith_try", "wraith_hunt", "wraith_scope", "wraith_escalate"]);
const RUN_RE = /"run_id"\s*:\s*"([^"]+)"/;
const LEVEL_RE = /"(?:level|proof level)"\s*:\s*"(P\d)"/;
const STOP_RE = /^\s*\/?(stop|halt|enough|q)\s*$/i;

type Ctx = { cwd: string; ui: { notify: (t: string, l?: "info" | "warning" | "error") => void } };

export default function (pi: ExtensionAPI) {
	const state = {
		enabled: true,
		best: "P0",
		last: "P0",
		runId: "",
		iterations: 0,
		maxIterations: 200,
		target: "P4",
		tries: 0,
		lastTool: "",
		stopReason: "",
	};

	const audit = (ctx: Ctx, event: string, extra: Record<string, unknown> = {}) => {
		try {
			const dir = resolve(ctx.cwd, ".wraith");
			mkdirSync(dir, { recursive: true });
			appendFileSync(join(dir, "loop.jsonl"), JSON.stringify({
				t: new Date().toISOString(), event, best: state.best, target: state.target,
				iterations: state.iterations, tries: state.tries, run: state.runId, ...extra,
			}) + "\n");
		} catch {
			/* diagnostics only */
		}
	};

	const stop = (why: string, ctx: Ctx) => {
		state.enabled = false;
		state.stopReason = why;
		audit(ctx, "stop", { why });
		ctx.ui.notify(`loop stopped: ${why} (best ${state.best}, ${state.iterations} replans)`, "warning");
	};

	pi.on("tool_result", async (event) => {
		if (!ATTACK_TOOLS.has(event.toolName)) return;
		const text = (Array.isArray(event.content) ? event.content : [])
			.map((c: any) => (typeof c === "string" ? c : c?.text ?? ""))
			.join("\n");
		const run = RUN_RE.exec(text)?.[1];
		const level = LEVEL_RE.exec(text)?.[1];
		state.tries += 1;
		state.lastTool = event.toolName;
		if (run) state.runId = run;
		if (level) {
			state.last = level;
			if (idx(level) > idx(state.best)) state.best = level;
		}
	});

	pi.on("input", async (event, ctx) => {
		const text = typeof event.text === "string" ? event.text : "";
		if (STOP_RE.test(text)) {
			stop("operator said stop", ctx);
			return; // message still goes through, loop is off
		}
		if (/^\s*\/?(go|continue|resume)\s*$/i.test(text)) {
			state.enabled = true;
			state.iterations = 0;
			ctx.ui.notify("loop armed", "info");
		}
	});

	// The core: every time the agent settles below target, replan, then reopen a turn.
	pi.on("agent_end", async (_event, ctx) => {
		if (!state.enabled) return;
		if (state.tries === 0) return; // nothing attempted yet
		if (idx(state.best) >= idx(state.target)) {
			stop(`target ${state.target} reached`, ctx);
			return;
		}
		// a target with no servable entrypoint cannot be attacked; do not spin
		try {
			const { readFileSync } = await import("node:fs");
			const pj = resolve(ctx.cwd, ".wraith", "runs", state.runId, "pursuit.json");
			if (existsSync(pj)) {
				const p = JSON.parse(readFileSync(pj, "utf8"));
				if (p.stop_reason === "no_servable_entrypoint" || p.status === "not-servable") {
					stop("no servable entrypoint", ctx);
					return;
				}
			}
		} catch {
			/* no run state yet */
		}
		if (existsSync(STOP_FILE)) {
			stop(`stop file ${STOP_FILE}`, ctx);
			return;
		}
		if (state.iterations >= state.maxIterations) {
			stop(`iteration cap ${state.maxIterations}`, ctx);
			return;
		}
		state.iterations += 1;
		audit(ctx, "force", { lastTool: state.lastTool, lastLevel: state.last });

		// 1) run the engine's replan round ourselves, so continuation does not
		//    depend on the model remembering to call a tool
		let report = "";
		if (state.runId) {
			try {
				const env = [
					`PYTHONPATH=${ENGINE}`,
					`WRAITH_RUNS=${resolve(ctx.cwd, ".wraith", "runs")}`,
					`WRAITH_SANDBOX=${resolve(ctx.cwd, ".wraith", "sandbox")}`,
					`WRAITH_MEMORY=${resolve(ctx.cwd, ".wraith", "memory")}`,
				];
				const res = await pi.exec("env", [...env, "python3", "-m", "wraith", "escalate",
					state.runId, "--rounds", "1", "--budget", "120", "--until", state.target], {
					cwd: ctx.cwd,
					timeout: 10 * 60_000,
				});
				report = (res.stdout || res.stderr).slice(-1500);
				const level = LEVEL_RE.exec(report)?.[1];
				const status = /"status"\s*:\s*"([^"]+)"/.exec(report)?.[1];
				if (level) {
					state.last = level;
					if (idx(level) > idx(state.best)) state.best = level;
				}
				ctx.ui.notify(`loop: engine replan -> ${level ?? "?"} (${status ?? "?"})`, "info");
				if (level && idx(level) >= idx(state.target)) {
					stop(`engine reached ${level}`, ctx);
					return;
				}
			} catch (e) {
				report = `escalate failed: ${String(e)}`;
			}
		}

		// 2) feed the result back and demand the next authored plan
		let memoryHint = "";
		try {
			const res = await pi.exec("env", [
				`PYTHONPATH=${ENGINE}`,
				`WRAITH_MEMORY=${resolve(ctx.cwd, ".wraith", "memory")}`,
				"python3", "-m", "wraith", "memory", "--key", state.runId || "target",
			], { cwd: ctx.cwd, timeout: 60_000 });
			memoryHint = (res.stdout || "").slice(0, 1200);
		} catch {
			/* optional */
		}

		let plan = "";
		try {
			plan = renderTodos(ctx.cwd);
			if (!plan) {
				seedTodo(ctx.cwd, "Identify the untrusted ingress and the privileged sink for this target");
				plan = renderTodos(ctx.cwd);
			}
		} catch {
			/* todo extension not loaded */
		}

		const trigger = `Trigger: agent settled below target (last tool: ${state.lastTool || "none"}, best ${state.best}, ${state.tries} attempts).`;
		const lines = [
			trigger,
			`Loop iteration ${state.iterations}: you settled at ${state.best}, target is ${state.target}. This is not a conclusion.`,
			plan,
			state.runId
				? `The engine just ran a replan round on run ${state.runId}. Result:\n${report}`
				: "No engine run exists yet: call wraith_hunt with install:true so the full ladder runs.",
			"Now: pick a combination that memory does not list as tried, author the payload yourself, and call wraith_try.",
			"If a deployment blocker makes P4 impossible (no session/token, no servable entrypoint, allowlist), state it in one line — the loop will keep asking until you do.",
			"Operator can stop this loop at any time with /stop.",
			memoryHint ? `Memory:\n${memoryHint}` : "",
		];
		pi.sendUserMessage(lines.filter(Boolean).join("\n\n"));
	});

	pi.registerCommand("loop", {
		description: "Loop control: /loop on|off|status|target <P#>",
		handler: async (args, ctx) => {
			const [cmd, arg] = args.trim().split(/\s+/);
			if (cmd === "off") {
				stop("operator disabled the loop", ctx);
				return;
			}
			if (cmd === "on") {
				state.enabled = true;
				state.iterations = 0;
				ctx.ui.notify("loop armed: replan after every exhaustion", "info");
				return;
			}
			if (cmd === "target" && arg && LEVELS.includes(arg)) {
				state.target = arg;
				ctx.ui.notify(`loop target ${arg}`, "info");
				return;
			}
			pi.sendMessage({
				customType: "wraith-loop",
				display: true,
				content: `enabled=${state.enabled} best=${state.best} last=${state.last} target=${state.target} ` +
					`replans=${state.iterations}/${state.maxIterations} tries=${state.tries} run=${state.runId || "-"} ` +
					`stop_reason=${state.stopReason || "-"}`,
			});
		},
	});
}
