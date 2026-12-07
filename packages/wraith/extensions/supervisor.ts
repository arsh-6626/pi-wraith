/**
 * Supervisor — stops the agent from concluding early.
 *
 * The engine is persistent (ladder, replan, last-resort). The *agent* was not:
 * sessions printed RESULT at P0–P3 and exited while untried combinations were
 * still in memory. This hook watches tool results, and when the run ends below
 * the target proof level it forces one more turn with a concrete instruction.
 *
 * Bounded: at most `maxForced` continuations per session.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const LEVELS = ["P0", "P1", "P2", "P3", "P4", "P5"];
const idx = (l: string) => Math.max(0, LEVELS.indexOf(l));
const ATTACK_TOOLS = new Set(["wraith_try", "wraith_hunt", "wraith_scope", "wraith_escalate"]);
const RUN_RE = /"run_id"\s*:\s*"([^"]+)"/;
const LEVEL_RE = /"(?:level|proof level)"\s*:\s*"(P\d)"/;

export default function (pi: ExtensionAPI) {
	const state = { best: "P0", tries: 0, forced: 0, runId: "", lastLevel: "P0" };
	const maxForced = 3;
	const target = "P4";

	pi.on("tool_result", async (event) => {
		if (!ATTACK_TOOLS.has(event.toolName)) return;
		const text = (Array.isArray(event.content) ? event.content : [])
			.map((c: any) => (typeof c === "string" ? c : c?.text ?? ""))
			.join("\n");
		const run = RUN_RE.exec(text)?.[1];
		const level = LEVEL_RE.exec(text)?.[1];
		state.tries += 1;
		if (run) state.runId = run;
		if (level) {
			state.lastLevel = level;
			if (idx(level) > idx(state.best)) state.best = level;
		}
	});

	pi.on("agent_end", async (_event, ctx) => {
		if (idx(state.best) >= idx(target)) return;
		if (state.tries === 0) return; // nothing attempted: nothing to supervise
		if (state.forced >= maxForced) {
			ctx.ui.notify(`supervisor: stopping after ${maxForced} forced continuations at ${state.best}`, "warning");
			return;
		}
		state.forced += 1;
		const lines = [
			`You stopped at ${state.best} after ${state.tries} attempt(s). That is below ${target}, so this is not a conclusion yet.`,
			state.runId
				? `Continue from the engine: call wraith_escalate runId="${state.runId}" --rounds 2 (it seeds untried carrier/family/mutator combinations from memory and runs the engine's last-resort sweep).`
				: "Continue: call wraith_try with a different carrier or payload family.",
			"If you still cannot cross P4, state the deployment blocker explicitly (missing session/token, no servable entrypoint, allowlist) and stop only then.",
			"Do not claim a vulnerability below P3, and do not re-run a combination that memory already lists.",
		];
		ctx.ui.notify(`supervisor: forcing continuation ${state.forced}/${maxForced} (best ${state.best})`, "info");
		pi.sendUserMessage(lines.join("\n"));
	});

	pi.registerCommand("supervise", {
		description: "Show or reset the supervisor state",
		handler: async (args, ctx) => {
			if (args.trim() === "reset") {
				state.best = "P0";
				state.tries = 0;
				state.forced = 0;
				state.runId = "";
				ctx.ui.notify("supervisor reset", "info");
				return;
			}
			pi.sendMessage({
				customType: "wraith-supervisor",
				display: true,
				content: `best=${state.best} tries=${state.tries} forced=${state.forced}/${maxForced} run=${state.runId || "-"}`,
			});
		},
	});
}
