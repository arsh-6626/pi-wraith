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
import { Type } from "typebox";
import { appendFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { renderTodos, seedTodo } from "./todo.ts";

/** Inject a turn even when the agent is still streaming.
 *
 * The extension runtime calls sendUserMessage fire-and-forget and reports the
 * rejection through emitError (it returns undefined, not a promise), so a
 * try/catch cannot see "Agent is already processing". deliverAs: "followUp"
 * is ignored when idle and queues the turn when streaming. */
async function deliver(pi: ExtensionAPI, text: string): Promise<void> {
	await pi.sendUserMessage(text, { deliverAs: "followUp" });
}

const HERE = dirname(fileURLToPath(import.meta.url));
const ENGINE = resolve(HERE, "..", "engine");
const STOP_FILE = join(homedir(), ".wraith", "loop.stop");
const LEVELS = ["P0", "P1", "P2", "P3", "P4", "P5"];
const idx = (l: string) => Math.max(0, LEVELS.indexOf(l));
const ATTACK_TOOLS = new Set(["wraith_try", "wraith_hunt", "wraith_scope", "wraith_escalate"]);
const RUN_RE = /"run_id"\s*:\s*"([^"]+)"/;
const LEVEL_RE = /"(?:level|proof level)"\s*:\s*"(P\d)"/;
const STOP_RE = /^\s*\/?(stop|halt|enough|q)\s*$/i;
const WALL_CLOCK_MS = 3 * 60 * 60_000;

type Ctx = {
	cwd: string;
	ui: { notify: (t: string, l?: "info" | "warning" | "error") => void };
	abort?: () => void;
	shutdown?: () => void;
	isIdle?: () => boolean;
};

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
		streak: {} as Record<string, number>,
		lastLevel: "P0",
		stale: 0,
		innovationRequired: false,
		escalations: 0,
		escalationRun: "",
		deadline: Date.now() + WALL_CLOCK_MS,
		deadlineTimer: undefined as ReturnType<typeof setTimeout> | undefined,
	};

	const clearDeadline = () => {
		if (state.deadlineTimer !== undefined) {
			clearTimeout(state.deadlineTimer);
			state.deadlineTimer = undefined;
		}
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
		clearDeadline();
		state.enabled = false;
		state.stopReason = why;
		audit(ctx, "stop", { why });
		ctx.ui.notify(`loop stopped: ${why} (best ${state.best}, ${state.iterations} replans)`, "warning");
	};

	// Enforce the wall clock even while a tool call is hung: a deadline checked
	// only at agent_end never runs when a tool never returns. The timer aborts
	// the in-flight run and asks pi to shut down rather than leaving an idle TUI.
	const armDeadline = (ctx: Ctx) => {
		clearDeadline();
		state.deadline = Date.now() + WALL_CLOCK_MS;
		state.deadlineTimer = setTimeout(() => {
			state.deadlineTimer = undefined;
			if (!state.enabled) return;
			stop("session wall clock (3h)", ctx);
			if (ctx.isIdle?.() === false) ctx.abort?.();
			ctx.shutdown?.();
		}, WALL_CLOCK_MS);
		state.deadlineTimer.unref?.();
	};

	const stopForWallClock = (ctx: Ctx) => {
		stop("session wall clock (3h)", ctx);
		if (ctx.isIdle?.() === false) ctx.abort?.();
		ctx.shutdown?.();
	};

	pi.on("session_start", async (_event, ctx) => {
		armDeadline(ctx);
	});

	pi.on("session_shutdown", async () => {
		clearDeadline();
	});

	pi.on("tool_result", async (event) => {
		// writing a mechanism anywhere in the workspace also satisfies the
		// innovation requirement (agents often hand-write wrappers instead of
		// calling wraith_scaffold; blocking them after that is a deadlock)
		const input: any = (event as any).input ?? {};
		const written = String(input.path ?? input.file_path ?? input.filename ?? "");
		if (/\.(wraith[/\\]wrappers|wraith[/\\]probes|pi[/\\]extensions|pi[/\\]skills)/.test(written)) {
			state.innovationRequired = false;
			state.stale = 0;
		}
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
			state.stopReason = "";
			// Explicit resume must pass the initial tries===0 guard even if this
			// turn did not call an attack tool yet.
			state.tries = Math.max(state.tries, 1);
			armDeadline(ctx);
			ctx.ui.notify("loop armed (fresh 3h window)", "info");
		}
	});

	async function escalationLines(cwd: string, runId: string): Promise<string[]> {
		try {
			const res = await pi.exec("env", [
				`PYTHONPATH=${ENGINE}`,
				`WRAITH_RUNS=${resolve(cwd, ".wraith", "runs")}`,
				"python3", "-m", "wraith", "escalation", runId,
			], { cwd, timeout: 120_000 });
			const d = JSON.parse(res.stdout || "{}");
			if (!d?.candidates?.length || !d.missing?.length) return [];
			const top = d.candidates[d.escalations % d.candidates.length] ?? d.candidates[0];
			return [
				`Impact: ${d.level} ${d.cvss} proves ${JSON.stringify(d.cia_now)}; still missing ${d.missing.join(", ")}. Max severity is the goal, not the first finding.`,
				`Next escalation candidate [${top.axis}] ${top.tool} with ${JSON.stringify(top.args)} — ${top.rationale}`,
				`Run it with wraith_try and an --impact-cmd that proves the missing axis (${top.impact_hint}). Projected vector ${top.projected}.`,
				"Keep escalating until every reachable axis is proven or a blocker is named. The operator stops the loop, not the finding.",
			];
		} catch {
			return [];
		}
	}

	// The core: every time the agent settles below target, replan, then reopen a turn.
	pi.on("agent_end", async (_event, ctx) => {
		if (!state.enabled) return;
		if (state.tries === 0) return;
		if (existsSync(STOP_FILE)) {
			stop(`stop file ${STOP_FILE}`, ctx);
			return;
		}
		if (Date.now() > state.deadline) {
			stopForWallClock(ctx);
			return;
		}
		if (state.iterations >= state.maxIterations) {
			stop(`iteration cap ${state.maxIterations}`, ctx);
			return;
		}

		// Anything else — including "target reached" at P4 — is not an ending.
		// A repository is never provably secure; there is always another sink.
		let runReason = "";
		let runStatus = "";
		let bestInRun = state.best;
		try {
			const { readFileSync } = await import("node:fs");
			const pj = resolve(ctx.cwd, ".wraith", "runs", state.runId, "pursuit.json");
			if (existsSync(pj)) {
				const p = JSON.parse(readFileSync(pj, "utf8"));
				runReason = String(p.stop_reason ?? "");
				runStatus = String(p.status ?? "");
				bestInRun = String(p.level ?? state.best);
			}
		} catch {
			/* no run state */
		}

		const reasonKey = runReason || runStatus || "unknown";
		state.streak[reasonKey] = (state.streak[reasonKey] ?? 0) + 1;
		const streak = state.streak[reasonKey];
		state.iterations += 1;
		// progress guard: no level change for 3 iterations (or a repeated
		// reason, or a non-servable target) means the next try must be a NEW
		// mechanism, not another retry
		if (idx(bestInRun) > idx(state.lastLevel)) {
			state.lastLevel = bestInRun;
			state.stale = 0;
		} else {
			state.stale += 1;
		}
		const noServableEarly = runReason === "no_servable_entrypoint" || runStatus === "not-servable";
		if (streak >= 2 || state.stale >= 3 || noServableEarly) state.innovationRequired = true;
		audit(ctx, "force", { lastTool: state.lastTool, lastLevel: state.last,
			runReason, streak, stale: state.stale, innovate: state.innovationRequired });

		// engine replan, every time (also when memory has no untried combos)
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
					state.runId, "--rounds", "2", "--budget", "150"], {
					cwd: ctx.cwd,
					timeout: 10 * 60_000,
				});
				report = (res.stdout || res.stderr).slice(-1200);
			} catch (e) {
				report = `escalate failed: ${String(e)}`;
			}
		}

		let plan = "";
		try {
			plan = renderTodos(ctx.cwd);
		} catch {
			/* todo extension missing */
		}

		// Innovation demand: repeating the same reason is not allowed.
		const innovation = streak <= 1
			? "Pick a different sink, carrier or payload than memory lists; or add a mechanism (below) if the engine says there is nothing untried."
			: `You have hit "${reasonKey}" ${streak} times. Retrying the same approach is forbidden. Add a NEW mechanism, then use it:\n` +
				"- skill: `.pi/skills/wraith-<topic>/SKILL.md` (a technique for this class of target, with the tools it needs)\n" +
				"- extension: `.pi/extensions/<name>.ts` (a tool or hook the harness lacks; e.g. a wrapper that makes a non-servable repo serve MCP, an effect channel, a new encoding)\n" +
				"- or `wraith_scaffold` to create the skeleton, then `/reload`.";

		const noServable = reasonKey === "no_servable_entrypoint" || runStatus === "not-servable";
		const boundaryLine = noServable
			? "The engine says there is no servable entrypoint. That is a harness limitation, not a fact about the target: wrap the library's own API in a minimal MCP server under `.wraith/wrappers/<name>/`, register it with `cmd`, and attack that."
			: "If a deployment blocker exists (session/token/allowlist), name it — then find the sink that does not need it.";

		let escalation: string[] = [];
		if (state.runId) {
			escalation = await escalationLines(ctx.cwd, state.runId);
			if (escalation.length) {
				state.escalations += 1;
				audit(ctx, "escalation", { run: state.runId, count: state.escalations });
			}
		}

		const lines = [
			`Trigger: agent settled; engine stop_reason=${reasonKey} (status=${runStatus}), best ${bestInRun}.`,
			`Loop iteration ${state.iterations}: a stop_reason is a checkpoint, not an ending. Continue.`,
			plan,
			...escalation,
			state.runId ? `Engine replan on run ${state.runId}:\n${report}` : "No run yet: call wraith_hunt with install:true.",
			innovation,
			boundaryLine,
			"Operator can stop this loop with /stop. Until then, keep finding.",
		];
		await deliver(pi, lines.filter(Boolean).join("\n\n"));
	});

	pi.on("tool_call", async (event, ctx) => {
		if (!state.innovationRequired) return;
		if (event.toolName === "wraith_scaffold") return;
		if (event.toolName === "wraith_try" || event.toolName === "wraith_escalate" || event.toolName === "wraith_hunt") {
			return {
				block: true,
				reason:
					"No level change in the last iterations for this stop_reason. Retrying is blocked. " +
					"Add a mechanism first: wraith_scaffold kind=skill|extension, then /reload and use it.",
			};
		}
	});

	pi.registerTool({
		name: "wraith_scaffold",
		label: "WRAITH scaffold",
		description:
			"Create a skill or a pi extension skeleton when the harness lacks a mechanism. Use it before re-trying a stop_reason: the point is to add capability, not to repeat.",
		promptSnippet: "Scaffold a new skill or extension",
		parameters: Type.Object({
			kind: Type.String({ description: "skill | extension" }),
			name: Type.String({ description: "kebab-case name" }),
			body: Type.Optional(Type.String({ description: "Content; a template is used when omitted" })),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			const name = String(params.name).replace(/[^a-z0-9-]/gi, "-").toLowerCase();
			if (params.kind === "skill") {
				const dir = resolve(ctx.cwd, ".pi", "skills", `wraith-${name}`);
				mkdirSync(dir, { recursive: true });
				const path = resolve(dir, "SKILL.md");
				writeFileSync(path, params.body ?? `---\nname: wraith-${name}\ndescription: Technique for a class of target the default ladder misses.\n---\n\n# wraith-${name}\n\nWhen this applies:\n\n1. …\n2. …\n\nTools/commands:\n\n- …\n`);
				state.innovationRequired = false;
				state.stale = 0;
				return { content: [{ type: "text", text: `skill written: ${path}\nrun /reload to load it` }], details: { path } };
			}
			const dir = resolve(ctx.cwd, ".pi", "extensions");
			mkdirSync(dir, { recursive: true });
			const path = resolve(dir, `${name}.ts`);
			writeFileSync(path, params.body ?? `import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { StringEnum } from "@earendil-works/pi-ai";\n\nexport default function (pi: ExtensionAPI) {\n\t// register a tool, command or hook the harness lacks\n}\n`);

			state.innovationRequired = false;
			state.stale = 0;
			return { content: [{ type: "text", text: `extension written: ${path}\nrun /reload to load it` }], details: { path } };
		},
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
				state.stopReason = "";
				state.tries = Math.max(state.tries, 1);
				armDeadline(ctx);
				ctx.ui.notify("loop armed: replan after every exhaustion (fresh 3h window)", "info");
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
					`stop_reason=${state.stopReason || "-"} escalations=${state.escalations}`,
			});
		},
	});
}
