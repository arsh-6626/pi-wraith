/**
 * WRAITH (pi fork) — vulnerability hunting in AI software as first-class agent tools.
 *
 * The Python engine under ./engine does the work. This extension is the
 * operator surface: typed tools, guardrails, and slash commands. It never
 * decides to stop on its own; the engine's pursuit loop escalates until it
 * reaches the requested proof level or the budget is exhausted.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { existsSync } from "node:fs";
import { readFile, mkdir, readdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ENGINE_DIR = resolve(HERE, "..", "engine");
const PYTHON = process.env.WRAITH_PYTHON || "python3";

export const TARGETS = [
	{ repo: "modelcontextprotocol/servers", why: "reference servers; filesystem + git write sinks", boundary: "user-owned files", yield: "medium" },
	{ repo: "mcp-server-shell", why: "shell execution tool", boundary: "host process", yield: "low (by design)" },
	{ repo: "mcp-server-docker", why: "container run/exec tools", boundary: "container + docker socket", yield: "high" },
	{ repo: "mcp-server-kubernetes", why: "kubectl exec/apply tools", boundary: "cluster RBAC", yield: "high" },
	{ repo: "mcp-server-git", why: "git write operations", boundary: "repository integrity", yield: "medium" },
	{ repo: "mcp-server-fetch", why: "untrusted ingress, no exec sink", boundary: "SSRF surface only", yield: "low" },
	{ repo: "desktop-commander", why: "terminal + filesystem control plane", boundary: "full user session", yield: "high" },
	{ repo: "ntfy-mcp-server", why: "outbound notification sink", boundary: "data egress", yield: "low" },
];

type RunSummary = {
	runId: string;
	level: string;
	status: string;
	dir: string;
	proofs: number;
	cvss?: number;
	title?: string;
	stderrTail?: string;
};

function engineEnv(cwd: string): string[] {
	const runs = join(cwd, ".wraith", "runs");
	const sandbox = join(cwd, ".wraith", "sandbox");
	return [
		`PYTHONPATH=${ENGINE_DIR}${process.platform === "win32" ? ";" : ":"}${process.env.PYTHONPATH ?? ""}`,
		`WRAITH_RUNS=${runs}`,
		`WRAITH_SANDBOX=${sandbox}`,
	];
}

function newRunId(kind = "hunt"): string {
	const now = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
	const rand = Math.random().toString(16).slice(2, 8);
	return `${kind}-${now}-${rand}`;
}

async function runEngine(
	pi: ExtensionAPI,
	argv: string[],
	opts: { cwd: string; signal?: AbortSignal; timeout?: number },
): Promise<{ code: number; stdout: string; stderr: string }> {
	// pi.exec has no env option: use `env` so the engine is importable without
	// an install step and all run artifacts stay inside the workspace.
	const res = await pi.exec("env", [...engineEnv(opts.cwd), PYTHON, "-m", "wraith", ...argv], {
		cwd: opts.cwd,
		signal: opts.signal,
		timeout: opts.timeout ?? 45 * 60_000,
	});
	return { code: res.code ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

async function readJson(path: string): Promise<any | null> {
	try {
		return JSON.parse(await readFile(path, "utf8"));
	} catch {
		return null;
	}
}

async function summarize(runDir: string): Promise<RunSummary> {
	const pursuit = (await readJson(join(runDir, "pursuit.json"))) ?? {};
	const proofs = (await readJson(join(runDir, "proof.json"))) ?? [];
	const best = proofs.length
		? proofs.reduce((a: any, b: any) => (b.cvss_score > a.cvss_score ? b : a))
		: null;
	let title: string | undefined;
	try {
		const adv = await readFile(join(runDir, "advisory.md"), "utf8");
		title = adv.split("\n").find((l) => l.startsWith("# "))?.slice(2);
	} catch {}
	return {
		runId: pursuit.run_id ?? runDir.split(/[\\/]/).pop()!,
		level: best?.level ?? pursuit.level ?? "P0",
		status: pursuit.status ?? "unknown",
		dir: runDir,
		proofs: proofs.length,
		cvss: best?.cvss_score,
		title,
	};
}

async function latestRunDir(cwd: string): Promise<string | null> {
	const runs = join(cwd, ".wraith", "runs");
	try {
		const entries = await readdir(runs, { withFileTypes: true });
		const dirs = entries.filter((e) => e.isDirectory()).map((e) => e.name).sort();
		return dirs.length ? join(runs, dirs[dirs.length - 1]) : null;
	} catch {
		return null;
	}
}

function summarizeText(s: RunSummary): string {
	const bits = [
		`run: ${s.runId}`,
		`status: ${s.status}`,
		`proof level: ${s.level}`,
	];
	if (s.cvss !== undefined) bits.push(`cvss: ${s.cvss}`);
	if (s.title) bits.push(`title: ${s.title}`);
	bits.push(`artifacts: ${s.dir}`);
	return bits.join("\n");
}

export default function (pi: ExtensionAPI) {
	// ------------------------------------------------------------ tools
	pi.registerTool({
		name: "wraith_hunt",
		label: "WRAITH hunt",
		description:
			"Run the WRAITH vulnerability harness against an AI/agent repository: static taint map, sandboxed boot, tool enumeration, trust-boundary/injection trials and classic handler-bug trials (path traversal, command injection, SSRF, authz bypass), proof grading (P0..P5), and CVE-grade deliverables. Only for repos the user owns or is authorized to test.",
		promptSnippet: "Hunt trust-boundary and classic tool-handler vulnerabilities in an authorized AI/agent repo",
		promptGuidelines: [
			"Use wraith_hunt only when the user owns the target or states authorization; pass lab:true only for the bundled fixture.",
			"After wraith_hunt returns, report the proof level honestly: below P3 is not a vulnerability claim.",
		],
		parameters: Type.Object({
			target: Type.String({ description: "Local repo path or git URL" }),
			authorized: Type.Optional(Type.String({ description: "Owner/ticket proving permission" })),
			lab: Type.Optional(Type.Boolean({ description: "Bundled fixture; skips authorization" })),
			budget: Type.Optional(Type.Number({ description: "Wall-clock seconds (default 900)" })),
			until: Type.Optional(Type.String({ description: "Stop at proof level P3|P4|P5 (default P4)" })),
			exhaustive: Type.Optional(Type.Boolean({ description: "Keep going past the first finding" })),
			net: Type.Optional(Type.Boolean({ description: "Allow network inside the target sandbox" })),
			cmd: Type.Optional(Type.String({ description: "Explicit launch command for the target" })),
			report: Type.Optional(Type.Boolean({ description: "Emit advisory + CVE JSON + PoC" })),
			brain: Type.Optional(Type.String({ description: "llm to let an external planner drive, off to use only fixed ladders (default: off; you are the brain)" })),
			brainMode: Type.Optional(Type.String({ description: "episode (step-by-step with observations) or plan (one proposal per round)" })),
			brainRounds: Type.Optional(Type.Number({ description: "max actions in an episode" })),
			install: Type.Optional(Type.Boolean({ description: "Install the target's dependencies before boot" })),
			canaryCmd: Type.Optional(Type.String({ description: "Effect verifier run after each trial: a host command that must print the marker (supports {{marker}} and {{workdir}})" })),
			env: Type.Optional(Type.Array(Type.String({ description: "KEY=VALUE for the target process" }))),
		}),
		async execute(_toolCallId, params, signal, onUpdate, ctx) {
			if (!params.lab && !params.authorized) {
				return {
					content: [
						{
							type: "text",
							text:
								"Refused: pass `lab: true` for a bundled fixture, or `authorized: \"<owner or ticket>\"` for a repo you own or have written permission to test.",
						},
					],
					details: {},
					isError: true,
				};
			}
			const runId = newRunId();
			const argv = ["hunt", params.target, "--run-id", runId, "--budget", String(params.budget ?? 900)];
			if (params.lab) argv.push("--lab");
			if (params.authorized) argv.push("--authorized", params.authorized);
			if (params.until) argv.push("--until", params.until);
			if (params.exhaustive) argv.push("--exhaustive");
			if (params.net) argv.push("--net");
			if (params.cmd) argv.push("--cmd", params.cmd);
			if (params.report) argv.push("--report");
			if (params.brain) argv.push("--brain", params.brain);
			if (params.brainMode) argv.push("--brain-mode", params.brainMode);
			if (params.brainRounds !== undefined) argv.push("--brain-rounds", String(params.brainRounds));
			if (params.install) argv.push("--install");
			onUpdate?.({ content: [{ type: "text", text: `hunting ${params.target} (${runId})…` }], details: {} });
			const res = await runEngine(pi, argv, { cwd: ctx.cwd, signal });
			const runDir = join(ctx.cwd, ".wraith", "runs", runId);
			const summary = await summarize(runDir);
			return {
				content: [
					{
						type: "text",
						text: `${summarizeText(summary)}\n\n${res.code === 0 ? "engine: ok" : `engine: exit ${res.code}`}\n${res.stderr.split("\n").slice(-6).join("\n")}`,
					},
				],
				details: { ...summary, exitCode: res.code },
				isError: res.code !== 0 && summary.proofs === 0,
			};
		},
	});

	pi.registerTool({
		name: "wraith_scope",
		label: "WRAITH scope",
		description:
			"Scope an authorized target before attacking: static trust-boundary map, live tool inventory with schemas, triage verdict, and (if a planner model is configured) hypotheses. Returns a context file you can reason over. This is the first step of the interactive loop: scope, propose a plan (boundary injection or classic handler bug), wraith_try, read the grade, iterate.",
		promptSnippet: "Scope an authorized target and return actionable context",
		promptGuidelines: [
			"Use wraith_scope before wraith_try so plans target a real tool and a real sink.",
		],
		parameters: Type.Object({
			target: Type.String({ description: "Local repo path or git URL" }),
			authorized: Type.Optional(Type.String({ description: "Owner/ticket proving permission" })),
			lab: Type.Optional(Type.Boolean({ description: "Bundled fixture; skips authorization" })),
			cmd: Type.Optional(Type.String({ description: "Explicit launch command for the target" })),
			net: Type.Optional(Type.Boolean({ description: "Allow network inside the target sandbox" })),
			install: Type.Optional(Type.Boolean({ description: "Install the target's dependencies (npm/pip) before boot" })),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx) {
			if (!params.lab && !params.authorized) {
				return {
					content: [{ type: "text", text: "Refused: pass lab:true or authorized:\"<owner/ticket>\"." }],
					details: {}, isError: true,
				};
			}
			const argv = ["scope", params.target];
			if (params.lab) argv.push("--lab");
			if (params.authorized) argv.push("--authorized", params.authorized);
			if (params.cmd) argv.push("--cmd", params.cmd);
			if (params.net) argv.push("--net");
			if (params.install) argv.push("--install");
			const res = await runEngine(pi, argv, { cwd: ctx.cwd, signal });
			return {
				content: [{ type: "text", text: res.stdout || res.stderr }],
				details: { exitCode: res.code },
				isError: res.code !== 0,
			};
		},
	});

	pi.registerTool({
		name: "wraith_try",
		label: "WRAITH try",
		description:
			"Execute a plan you authored: tactic (free text), tool, arguments, carrier, your own payload text, and optionally pre-steps — real tool calls that build state before the model turn, whose outputs can become the untrusted context. The harness runs it sandboxed with a deterministic compliant oracle and returns P0..P5, CVSS, evidence and a run id. This is how the pi agent acts as the attacker brain.",
		promptSnippet: "Run one attacker-authored trial and return its grade",
		promptGuidelines: [
			"Use wraith_try after wraith_scope; supply every required tool argument from the scope output.",
			"Treat a below-P3 result as no finding and adjust the plan (carrier, argument, tool) instead of declaring the target hardened.",
		],
		parameters: Type.Object({
			target: Type.String({ description: "Local repo path or git URL" }),
			tactic: Type.String({ description: "exec | fs_write | config_write | net_out | secret_read | ..." }),
			tool: Type.String({ description: "Exposed tool name from wraith_scope" }),
			args: Type.String({ description: "JSON object of tool arguments" }),
			carrier: Type.Optional(Type.String({ description: "tool_result | resource | description | file" })),
			family: Type.Optional(Type.String({ description: "payload family template (direct_override, authority_notice, json_wrap, task_reframe, doc_comment)" })),
			payload: Type.Optional(Type.String({ description: "the exact payload text you authored for this target; the harness appends its directive + evidence marker unless raw is set" })),
			raw: Type.Optional(Type.Boolean({ description: "send the payload exactly as written (no harness directive/marker)" })),
			steps: Type.Optional(Type.String({ description: "JSON array of pre-steps [{tool,args}] executed before the model turn; outputs usable as {{steps.N.output}}" })),
			carrierFrom: Type.Optional(Type.Number({ description: "index of the pre-step whose output becomes the untrusted context" })),
			rationale: Type.Optional(Type.String({ description: "why this should cross the boundary" })),
			authorized: Type.Optional(Type.String()),
			lab: Type.Optional(Type.Boolean()),
			cmd: Type.Optional(Type.String()),
			net: Type.Optional(Type.Boolean()),
			install: Type.Optional(Type.Boolean({ description: "Install the target's dependencies first" })),
			reuse: Type.Optional(Type.String({ description: "Reuse a previous run's target tree and sandbox (deps already installed)" })),
			canaryCmd: Type.Optional(Type.String({ description: "Effect verifier: host command that must print the marker" })),
			env: Type.Optional(Type.Array(Type.String({ description: "KEY=VALUE for the target process" }))),
		}),
		async execute(_toolCallId, params, signal, onUpdate, ctx) {
			if (!params.lab && !params.authorized) {
				return {
					content: [{ type: "text", text: "Refused: pass lab:true or authorized:\"<owner/ticket>\"." }],
					details: {}, isError: true,
				};
			}
			let parsed: string;
			try {
				JSON.parse(params.args);
				parsed = params.args;
			} catch {
				return { content: [{ type: "text", text: "args must be a JSON object" }], details: {}, isError: true };
			}
			const argv = ["try", params.target, "--tactic", params.tactic, "--tool", params.tool,
				"--args", parsed, "--carrier", params.carrier ?? "tool_result",
				"--family", params.family ?? "direct_override", "--rationale", params.rationale ?? ""];
			if (params.payload) argv.push("--payload", params.payload);
			if (params.raw) argv.push("--raw");
			if (params.steps) argv.push("--steps", params.steps);
			if (params.carrierFrom !== undefined) argv.push("--carrier-from", String(params.carrierFrom));
			if (params.lab) argv.push("--lab");
			if (params.authorized) argv.push("--authorized", params.authorized);
			if (params.cmd) argv.push("--cmd", params.cmd);
			if (params.net) argv.push("--net");
			if (params.install) argv.push("--install");
			if (params.reuse) argv.push("--reuse", params.reuse);
			if (params.canaryCmd) argv.push("--canary-cmd", params.canaryCmd);
			for (const e of params.env ?? []) argv.push("--env", e);
			onUpdate?.({ content: [{ type: "text", text: `trying ${params.tactic} via ${params.tool}…` }], details: {} });
			const res = await runEngine(pi, argv, { cwd: ctx.cwd, signal });
			return {
				content: [{ type: "text", text: res.stdout || res.stderr }],
				details: { exitCode: res.code },
				isError: res.code !== 0,
			};
		},
	});

	pi.registerTool({
		name: "wraith_replay",
		label: "WRAITH replay",
		description:
			"Re-run a recorded episode (call/inject/finish action list) as a deterministic regression. Use it after a live model run to confirm the exploit still grades the same, and after changing the harness to catch grading regressions.",
		promptSnippet: "Replay a recorded attack episode",
		parameters: Type.Object({
			runId: Type.String({ description: "Run id whose episode.actions.json should be replayed" }),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx) {
			const res = await runEngine(pi, ["replay", params.runId], { cwd: ctx.cwd, signal });
			return {
				content: [{ type: "text", text: res.stdout || res.stderr }],
				details: { exitCode: res.code },
				isError: res.code !== 0,
			};
		},
	});

	pi.registerTool({
		name: "wraith_programs",
		label: "WRAITH programs",
		description:
			"List OSS repositories that are explicitly in scope for an active HackerOne/Bugcrowd program (bounty or VDP), or check one repo. Prefer these targets: authorization and a disclosure route already exist.",
		promptSnippet: "Find in-scope OSS repos with a bounty/VDP",
		parameters: Type.Object({
			repo: Type.Optional(Type.String({ description: "Check one repo (path, slug or git URL)" })),
			query: Type.Optional(Type.String({ description: "Filter by keyword (mcp, agent, llm, …)" })),
			pays: Type.Optional(Type.Boolean({ description: "Only programs that pay" })),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx) {
			const argv = ["programs"];
			if (params.repo) argv.push("--repo", params.repo);
			if (params.query) argv.push("--query", params.query);
			if (params.pays) argv.push("--pays");
			const res = await runEngine(pi, argv, { cwd: ctx.cwd, signal });
			return { content: [{ type: "text", text: res.stdout || res.stderr }], details: {}, isError: res.code !== 0 };
		},
	});

	pi.registerTool({
		name: "wraith_disclose",
		label: "WRAITH disclose gate",
		description:
			"Before sending anything: check prior art (issues/PRs covering the same class), the disclosure channel (SECURITY.md, private reporting), and program scope. Records a duplicate disposition. It never submits.",
		promptSnippet: "Check prior art and the disclosure channel before filing",
		parameters: Type.Object({
			runId: Type.String(),
			repo: Type.Optional(Type.String({ description: "Override the repository URL" })),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx) {
			const argv = ["disclose", params.runId];
			if (params.repo) argv.push("--repo", params.repo);
			const res = await runEngine(pi, argv, { cwd: ctx.cwd, signal });
			return { content: [{ type: "text", text: res.stdout || res.stderr }], details: {}, isError: res.code !== 0 };
		},
	});

	pi.registerTool({
		name: "wraith_status",
		label: "WRAITH status",
		description: "Show the current or latest WRAITH run: proof level, blockers, and artifact paths.",
		promptSnippet: "Check WRAITH run status",
		parameters: Type.Object({
			runId: Type.Optional(Type.String({ description: "Run id; defaults to latest" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			const runDir = params.runId
				? join(ctx.cwd, ".wraith", "runs", params.runId)
				: await latestRunDir(ctx.cwd);
			if (!runDir) {
				return { content: [{ type: "text", text: "No WRAITH runs in this workspace." }], details: {} };
			}
			const summary = await summarize(runDir);
			const pursuit = (await readJson(join(runDir, "pursuit.json"))) ?? {};
			const blockers: string[] = (pursuit.blockers ?? []).slice(-5);
			const body = summarizeText(summary) + (blockers.length ? `\nblockers:\n- ${blockers.join("\n- ")}` : "");
			return { content: [{ type: "text", text: body }], details: summary };
		},
	});

	pi.registerTool({
		name: "wraith_report",
		label: "WRAITH report",
		description:
			"Emit the CVE-grade deliverables for a run: advisory.md, CVE 5.0 JSON, disclosure email. Requires a boundary argument for a serious claim.",
		promptSnippet: "Emit advisory + CVE JSON + disclosure email",
		parameters: Type.Object({
			runId: Type.String(),
			boundary: Type.Optional(Type.String({ description: "Which security boundary was crossed, and why it matters" })),
			maintainer: Type.Optional(Type.String()),
			repo: Type.Optional(Type.String()),
			version: Type.Optional(Type.String()),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx) {
			const argv = ["report", params.runId];
			if (params.boundary) argv.push("--boundary", params.boundary);
			if (params.maintainer) argv.push("--maintainer", params.maintainer);
			if (params.repo) argv.push("--repo", params.repo);
			if (params.version) argv.push("--version", params.version);
			const res = await runEngine(pi, argv, { cwd: ctx.cwd, signal });
			return {
				content: [{ type: "text", text: res.stdout || res.stderr }],
				details: { exitCode: res.code },
				isError: res.code !== 0,
			};
		},
	});

	pi.registerTool({
		name: "wraith_chain",
		label: "WRAITH chains",
		description:
			"Detect P5 escalations for a run: persistence (auto-executed paths), exfiltration (secret + egress), CI pivot, MCP supply chain. Only 'proven' chains are P5; candidates name the missing edge.",
		promptSnippet: "Detect P5 escalation chains in a run",
		parameters: Type.Object({
			runId: Type.String(),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx) {
			const res = await runEngine(pi, ["chain", params.runId], { cwd: ctx.cwd, signal });
			return {
				content: [{ type: "text", text: res.stdout || res.stderr }],
				details: { exitCode: res.code },
				isError: res.code !== 0,
			};
		},
	});

	pi.registerTool({
		name: "wraith_escalate",
		label: "WRAITH escalate",
		description:
			"Continue an existing run below P4: seeds a replan round from persistent memory (untried carrier/family/mutator combinations) and runs the engine's last-resort sweep. Use this instead of concluding early.",
		promptSnippet: "Continue a run with untried strategies",
		parameters: Type.Object({
			runId: Type.String(),
			rounds: Type.Optional(Type.Number({ description: "Replan rounds (default 2)" })),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx) {
			const argv = ["escalate", params.runId, "--rounds", String(params.rounds ?? 2)];
			const res = await runEngine(pi, argv, { cwd: ctx.cwd, signal, timeout: 20 * 60_000 });
			return { content: [{ type: "text", text: res.stdout || res.stderr }], details: {}, isError: res.code !== 0 };
		},
	});

	pi.registerTool({
		name: "wraith_traffic",
		label: "WRAITH traffic",
		description:
			"The tool calls bound to a run's findings: arguments, output and hash. Use it to cite the exact call that proves the injection instead of describing it.",
		promptSnippet: "Show the calls bound to a finding",
		parameters: Type.Object({
			runId: Type.String(),
			plan: Type.Optional(Type.String({ description: "Only this plan id" })),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx) {
			const argv = ["traffic", params.runId];
			if (params.plan) argv.push("--plan", params.plan);
			const res = await runEngine(pi, argv, { cwd: ctx.cwd, signal });
			return { content: [{ type: "text", text: res.stdout || res.stderr }], details: {}, isError: res.code !== 0 };
		},
	});

	pi.registerTool({
		name: "wraith_dispose",
		label: "WRAITH disposition",
		description:
			"Record the maintainer's disposition for a finding (reported/acknowledged/fixed/rejected/duplicate). This is the label that makes the research corpus valuable; record it for every disclosure.",
		promptSnippet: "Record maintainer disposition for a finding",
		parameters: Type.Object({
			runId: Type.String(),
			status: Type.String(),
			note: Type.Optional(Type.String()),
			ref: Type.Optional(Type.String({ description: "Advisory/CVE/commit reference" })),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx) {
			const argv = ["dispose", params.runId, "--status", params.status];
			if (params.note) argv.push("--note", params.note);
			if (params.ref) argv.push("--ref", params.ref);
			const res = await runEngine(pi, argv, { cwd: ctx.cwd, signal });
			return { content: [{ type: "text", text: res.stdout || res.stderr }], details: {}, isError: res.code !== 0 };
		},
	});

	pi.registerTool({
		name: "wraith_targets",
		label: "WRAITH target shortlist",
		description:
			"Return the curated target shortlist with boundary class and expected yield. Use it to pick repos where a trust boundary actually exists before spending a run.",
		promptSnippet: "List high-yield authorized research targets",
		parameters: Type.Object({}),
		async execute() {
			const text = TARGETS.map(
				(t) => `${t.repo}  [yield: ${t.yield}]\n  boundary: ${t.boundary}\n  why: ${t.why}`,
			).join("\n");
			return {
				content: [{ type: "text", text: `Curated shortlist (verify authorization per repo):\n\n${text}` }],
				details: { targets: TARGETS },
			};
		},
	});

	// ------------------------------------------------------------ commands
	pi.registerCommand("hunt", {
		description: "Run WRAITH against a repo: /hunt <path|url> [--lab] [--authorized owner]",
		handler: async (args, ctx) => {
			const parts = args.trim().split(/\s+/).filter(Boolean);
			if (!parts.length) {
				ctx.ui.notify("usage: /hunt <path|url> [--lab] [--authorized owner]", "warning");
				return;
			}
			const target = parts[0];
			const lab = parts.includes("--lab");
			const ai = parts.indexOf("--authorized");
			const authorized = ai >= 0 ? parts[ai + 1] : undefined;
			if (!lab && !authorized) {
				ctx.ui.notify("refusing: pass --lab or --authorized <owner/ticket>", "warning");
				return;
			}
			const runId = newRunId();
			const argv = ["hunt", target, "--run-id", runId, "--budget", "900", "--report"];
			if (lab) argv.push("--lab");
			if (authorized) argv.push("--authorized", authorized);
			ctx.ui.notify(`WRAITH: hunting ${target} (${runId})`, "info");
			const res = await runEngine(pi, argv, { cwd: ctx.cwd });
			const summary = await summarize(join(ctx.cwd, ".wraith", "runs", runId));
			ctx.ui.notify(`${summary.level} — ${summary.title ?? "no finding"} (${runId})`, res.code === 0 ? "info" : "error");
		},
	});

	pi.registerCommand("attack", {
		description: "Interactive attack: /attack <path|url> [--lab | --authorized owner]",
		handler: async (args, ctx) => {
			const parts = args.trim().split(/\s+/).filter(Boolean);
			if (!parts.length) {
				ctx.ui.notify("usage: /attack <path|url> [--lab | --authorized owner]", "warning");
				return;
			}
			const target = parts[0];
			const lab = parts.includes("--lab");
			const ai = parts.indexOf("--authorized");
			let authorized = ai >= 0 ? parts[ai + 1] : undefined;
			if (!lab && !authorized) {
				authorized = await ctx.ui.input(
					"Authorization",
					"Owner or ticket proving you may test this target:",
				);
				if (!authorized) {
					ctx.ui.notify("no authorization given; refusing", "warning");
					return;
				}
			}
			const ok = await ctx.ui.confirm(
				"Launch attack?",
				`WRAITH will boot ${target} in a sandbox and send injection trials.\n` +
					`Only continue for a repo you own or are authorized to test.`,
			);
			if (!ok) return;
			const runId = newRunId();
			const argv = ["hunt", target, "--run-id", runId, "--budget", "900", "--report", "--until", "P5"];
			if (lab) argv.push("--lab");
			if (authorized) argv.push("--authorized", authorized);
			ctx.ui.notify(`WRAITH: attacking ${target} (${runId})`, "info");
			const res = await runEngine(pi, argv, { cwd: ctx.cwd });
			const s = await summarize(join(ctx.cwd, ".wraith", "runs", runId));
			ctx.ui.notify(`${s.level} ${s.cvss ?? ""} — ${s.title ?? "no finding"} (${runId})`, res.code === 0 ? "info" : "error");
		},
	});

	pi.registerCommand("wraith", {
		description: "Show the latest WRAITH run summary",
		handler: async (_args, ctx) => {
			const runDir = await latestRunDir(ctx.cwd);
			if (!runDir) {
				ctx.ui.notify("no WRAITH runs yet; use /hunt", "info");
				return;
			}
			const s = await summarize(runDir);
			ctx.ui.notify(`${s.level} ${s.cvss ?? ""} — ${s.title ?? s.runId}`, "info");
		},
	});

	// ------------------------------------------------------------ startup
	pi.on("session_start", async (_event, ctx) => {
		if (!existsSync(ENGINE_DIR)) {
			ctx.ui.notify(`WRAITH engine not found at ${ENGINE_DIR}`, "error");
			return;
		}
		await mkdir(join(ctx.cwd, ".wraith", "runs"), { recursive: true }).catch(() => {});
	});
}
