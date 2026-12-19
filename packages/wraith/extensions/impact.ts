/**
 * Impact escalation — runs whenever a finding appears.
 *
 * A P4 usually proves one CIA axis. The moment a finding is graded, this asks the
 * engine what the same root cause could also destroy (A), disclose (C) or
 * persist (scope change), and pushes the agent to test those before reporting.
 * Max severity is a search problem, not a write-up problem.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ENGINE = resolve(HERE, "..", "engine");
const ATTACK = new Set(["wraith_try", "wraith_hunt", "wraith_escalate", "wraith_escalation"]);
const RUN_RE = /"run_id"\s*:\s*"([^"]+)"/;
const LEVEL_RE = /"(?:level|proof level)"\s*:\s*"(P\d)"/;
const INDEX: Record<string, number> = { P0: 0, P1: 1, P2: 2, P3: 3, P4: 4, P5: 5 };

export default function (pi: ExtensionAPI) {
	const seen = new Set<string>();

	const runEngine = (argv: string[], cwd: string, timeout = 10 * 60_000) =>
		pi.exec("env", [`PYTHONPATH=${ENGINE}`, `WRAITH_RUNS=${resolve(cwd, ".wraith", "runs")}`,
			`WRAITH_SANDBOX=${resolve(cwd, ".wraith", "sandbox")}`,
			"python3", "-m", "wraith", ...argv], { cwd, timeout });

	pi.on("tool_result", async (event, ctx) => {
		if (!ATTACK.has(event.toolName)) return;
		const text = (Array.isArray(event.content) ? event.content : [])
			.map((c: any) => (typeof c === "string" ? c : c?.text ?? "")).join("\n");
		const runId = RUN_RE.exec(text)?.[1];
		const level = LEVEL_RE.exec(text)?.[1];
		if (!runId || !level || INDEX[level] < 3) return;
		if (seen.has(`${runId}:${level}`)) return;
		seen.add(`${runId}:${level}`);

		const res = await runEngine(["escalation", runId], ctx.cwd, 120_000);
		let data: any = null;
		try {
			data = JSON.parse(res.stdout);
		} catch {
			return;
		}
		if (!data?.candidates?.length) return;
		const top = data.candidates.slice(0, 3);
		const lines = [
			`Impact escalation for ${runId}: currently ${level} ${data.cvss} (${data.vector}), CIA ${JSON.stringify(data.cia_now)}; missing ${data.missing.join(", ") || "none"}.`,
			...top.map((c: any, i: number) => `${i + 1}. [${c.axis}] ${c.tool}  ${JSON.stringify(c.args)}  — ${c.rationale}  (check: ${c.impact_hint})`),
			"Test at least two of these now with wraith_try and an --impact-cmd that proves the missing axis. A finding is not final until every reachable axis is proven or a blocker is named.",
		];
		ctx.ui.notify(`impact: ${data.missing.length} missing axes on ${runId}`, "info");
		// awaited: a queued rejection is not a synchronous throw, so a plain
		// try/catch around the call never sees "agent is already processing"
		try {
			await pi.sendUserMessage(lines.join("\n"));
		} catch {
			await pi.sendUserMessage(lines.join("\n"), { deliverAs: "followUp" });
		}
	});

	pi.registerTool({
		name: "wraith_escalation",
		label: "WRAITH escalation",
		description:
			"Ask what the current finding could escalate to: destruction (A), disclosure/egress (C), credentials, persistence, chain. Returns concrete tools/args and the projected CVSS vector.",
		promptSnippet: "Find higher-impact variants of a finding",
		parameters: Type.Object({
			runId: Type.String(),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			const res = await runEngine(["escalation", params.runId], ctx.cwd, 120_000);
			return { content: [{ type: "text", text: res.stdout || res.stderr }], details: {}, isError: res.code !== 0 };
		},
	});
}
