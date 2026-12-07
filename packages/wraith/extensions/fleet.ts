/**
 * WRAITH fleet — queue and worker pool as pi commands.
 *
 * This port replaces the standalone shell/python fleet drivers: the agent or the
 * human enqueues targets, workers claim them from SQLite, every job is sharded
 * and resumable. The engine still does the executing; this is the surface.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ENGINE = resolve(HERE, "..", "engine");

function envArgs(cwd: string): string[] {
	return [
		`PYTHONPATH=${ENGINE}`,
		`WRAITH_RUNS=${resolve(cwd, ".wraith", "runs")}`,
		`WRAITH_SANDBOX=${resolve(cwd, ".wraith", "sandbox")}`,
		`WRAITH_MEMORY=${resolve(cwd, ".wraith", "memory")}`,
	];
}

async function engine(pi: ExtensionAPI, argv: string[], cwd: string, timeout = 60 * 60_000) {
	return pi.exec("env", [...envArgs(cwd), "python3", "-m", "wraith", ...argv], { cwd, timeout });
}

function parseFleetArgs(args: string) {
	const parts = args.trim().split(/\s+/).filter(Boolean);
	const repos: string[] = [];
	let shards = 1;
	let workers = 2;
	let budget = 420;
	let authorized: string | undefined;
	let lab = false;
	for (let i = 0; i < parts.length; i++) {
		const p = parts[i];
		if (p === "--shards") shards = Number(parts[++i] ?? 1) || 1;
		else if (p === "--workers") workers = Number(parts[++i] ?? 2) || 2;
		else if (p === "--budget") budget = Number(parts[++i] ?? 420) || 420;
		else if (p === "--authorized") authorized = parts[++i];
		else if (p === "--lab") lab = true;
		else repos.push(p);
	}
	return { repos, shards, workers, budget, authorized, lab };
}

export default function (pi: ExtensionAPI) {
	pi.registerCommand("fleet", {
		description: "Queue targets and run the sharded worker pool: /fleet <repos...> [--shards N] [--workers M] [--budget S]",
		handler: async (args, ctx) => {
			const { repos, shards, workers, budget, authorized, lab } = parseFleetArgs(args);
			if (!repos.length) {
				ctx.ui.notify("usage: /fleet <repo|path>... [--shards N] [--workers M] [--authorized owner]", "warning");
				return;
			}
			const enq = ["enqueue", ...repos, "--shards", String(shards), "--budget", String(budget)];
			if (lab) enq.push("--lab");
			if (authorized) enq.push("--authorized", authorized);
			const queued = await engine(pi, enq, ctx.cwd);
			if (queued.code !== 0) {
				ctx.ui.notify(`enqueue failed: ${queued.stderr.slice(-300)}`, "error");
				return;
			}
			ctx.ui.notify(`queued ${repos.length} target(s) at ${shards} shard(s); starting ${workers} worker(s)`, "info");
			const run = await engine(pi, ["daemon", "--workers", String(workers), "--once"], ctx.cwd);
			const tail = (run.stdout || run.stderr).split("\n").slice(-12).join("\n");
			ctx.ui.notify(`fleet finished (exit ${run.code})`, run.code === 0 ? "info" : "error");
			pi.sendMessage({ customType: "wraith-fleet", content: tail, display: true });
		},
	});

	pi.registerCommand("jobs", {
		description: "Show queue counters and recent jobs",
		handler: async (_args, ctx) => {
			const res = await engine(pi, ["jobs", "--limit", "20"], ctx.cwd, 60_000);
			let body = res.stdout || res.stderr;
			try {
				const data = JSON.parse(body);
				const stats = data.stats ?? {};
				const rows = (data.jobs ?? []).slice(0, 10).map((j: any) =>
					`#${j.id} ${j.status} ${j.level ?? "-"} ${j.target} [${j.shard}/${j.shards}]`);
				body = `stats: ${Object.entries(stats).map(([k, v]) => `${k}=${v}`).join(" ")}\n${rows.join("\n")}`;
			} catch {
				/* print raw */
			}
			pi.sendMessage({ customType: "wraith-jobs", content: body, display: true });
		},
	});

	pi.registerCommand("memory", {
		description: "Show what a target has already been through: /memory <run-id|key>",
		handler: async (args, ctx) => {
			const arg = args.trim();
			if (!arg) {
				ctx.ui.notify("usage: /memory <run-id|key>", "warning");
				return;
			}
			const res = await engine(pi, ["memory", arg], ctx.cwd, 60_000);
			pi.sendMessage({ customType: "wraith-memory", content: (res.stdout || res.stderr).slice(0, 4000), display: true });
		},
	});

	pi.registerTool({
		name: "wraith_queue",
		label: "WRAITH queue",
		description:
			"Queue one or more targets for the sharded worker pool and optionally drain it now. Use for batch work across repos; each job is resumable and shares per-target memory.",
		promptSnippet: "Queue targets for the worker pool",
		parameters: Type.Object({
			repos: Type.Array(Type.String({ description: "Local paths or git URLs" })),
			shards: Type.Optional(Type.Number({ description: "Split each target across N workers (default 1)" })),
			workers: Type.Optional(Type.Number({ description: "Worker count when draining (default 2)" })),
			budget: Type.Optional(Type.Number({ description: "Seconds per job (default 420)" })),
			authorized: Type.Optional(Type.String()),
			lab: Type.Optional(Type.Boolean()),
			drain: Type.Optional(Type.Boolean({ description: "Run the pool now (default true)" })),
		}),
		async execute(_id, params, _signal, onUpdate, ctx) {
			const argv = ["enqueue", ...params.repos, "--shards", String(params.shards ?? 1),
				"--budget", String(params.budget ?? 420)];
			if (params.lab) argv.push("--lab");
			if (params.authorized) argv.push("--authorized", params.authorized);
			const enq = await engine(pi, argv, ctx.cwd, 60_000);
			if (enq.code !== 0) {
				return { content: [{ type: "text", text: enq.stderr || enq.stdout }], details: {}, isError: true };
			}
			if (params.drain === false) {
				return { content: [{ type: "text", text: enq.stdout }], details: {} };
			}
			onUpdate?.({ content: [{ type: "text", text: "draining the queue…" }], details: {} });
			const run = await engine(pi, ["daemon", "--workers", String(params.workers ?? 2), "--once"], ctx.cwd);
			return {
				content: [{ type: "text", text: (enq.stdout + "\n" + run.stdout + run.stderr).slice(-4000) }],
				details: { exitCode: run.code },
				isError: run.code !== 0,
			};
		},
	});
}
