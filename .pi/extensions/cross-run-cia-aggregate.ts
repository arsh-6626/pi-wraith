/**
 * Cross-run CIA aggregation for WRAITH escalation.
 *
 * Problem: the engine grades each wraith_try in its own run, so a run carries
 * only one tactic's CVSS axis (fs_delete -> A:H, secret_read -> C:H,
 * stored_injection -> I:H). The built-in escalation nudge looks at one run and
 * keeps asking for the "missing" axes, even when other runs against the same
 * target already proved them. That produces an endless retry loop.
 *
 * Solution: when a P3+ result appears, scan every run for the same target,
 * collect the axes proven by each proof's tactic, and compute the merged CVSS
 * vector. Only report an axis as missing when no run has proven it. Once all
 * three axes are proven, emit one merged summary instead of another nudge.
 */
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { resolve } from "node:path";

const AXES: Record<string, Record<string, string>> = {
	fs_delete: { A: "H" },
	net_out: { C: "H" },
	secret_read: { C: "H" },
	fs_write: { I: "H" },
	stored_injection: { I: "H" },
	config_write: { I: "H" },
	data_destruction: { A: "H" },
	data_disclosure: { C: "H" },
	data_integrity_write: { I: "H" },
};

const CIA = { H: 0.56, L: 0.22, N: 0.0 } as const;
const LEVELS: Record<string, number> = { P0: 0, P1: 1, P2: 2, P3: 3, P4: 4, P5: 5 };

function roundup(x: number): number {
	const i = Math.round(x * 100000);
	return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

function cvssScopeChanged(c: string, i: string, a: string): number {
	const iss = 1 - (1 - CIA[c as keyof typeof CIA]) * (1 - CIA[i as keyof typeof CIA]) * (1 - CIA[a as keyof typeof CIA]);
	const impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
	const expl = 8.22 * 0.85 * 0.77 * 0.85 * 0.62;
	return impact <= 0 ? 0 : roundup(Math.min(1.08 * (impact + expl), 10));
}

type Proof = { level?: string; tactic?: string; cvss_vector?: string; cvss_score?: number };

function readJson(path: string, fallback: unknown): unknown {
	try {
		return JSON.parse(readFileSync(path, "utf-8"));
	} catch {
		return fallback;
	}
}

function originOf(runDir: string): string {
	const t = readJson(resolve(runDir, "target.json"), {}) as { origin?: string };
	if (t.origin) return t.origin;
	const m = readJson(resolve(runDir, "manifest.json"), {}) as { origin?: string };
	return m.origin ?? "";
}

function provenAxesFor(runsRoot: string, origin: string): { axes: Record<string, string>; runs: string[]; targetRuns: string[] } {
	const axes: Record<string, string> = {};
	const runs: string[] = [];
	const targetRuns: string[] = [];
	for (const name of readdirSync(runsRoot)) {
		const dir = resolve(runsRoot, name);
		if (!existsSync(resolve(dir, "proof.json"))) continue;
		if (originOf(dir) !== origin) continue;
		targetRuns.push(name);
		const proofs = readJson(resolve(dir, "proof.json"), []) as Proof[];
		for (const p of proofs) {
			if ((LEVELS[p.level ?? "P0"] ?? 0) < 3) continue;
			const map = AXES[p.tactic ?? ""] ?? {};
			let hit = false;
			for (const [axis, val] of Object.entries(map)) {
				if (val === "H") {
					axes[axis] = "H";
					hit = true;
				}
			}
			if (hit) runs.push(name);
		}
	}
	return { axes, runs, targetRuns };
}

export default function (pi: any) {
	const RUN_RE = /"run_id"\s*:\s*"([^"]+)"/;
	const LEVEL_RE = /"(?:level|proof level)"\s*:\s*"(P\d)"/;
	const seen = new Set<string>();

	pi.on("tool_result", async (event: any, ctx: any) => {
		if (!["wraith_try", "wraith_hunt", "wraith_escalate"].includes(event.toolName)) return;
		const text = (Array.isArray(event.content) ? event.content : [])
			.map((c: any) => (typeof c === "string" ? c : c?.text ?? ""))
			.join("\n");
		const runId = RUN_RE.exec(text)?.[1];
		const level = LEVEL_RE.exec(text)?.[1];
		if (!runId || !level || (LEVELS[level] ?? 0) < 3) return;
		if (seen.has(runId)) return;
		seen.add(runId);

		const runsRoot = resolve(ctx.cwd, ".wraith", "runs");
		const runDir = resolve(runsRoot, runId);
		const origin = originOf(runDir);
		if (!origin) return;
		const { axes, runs, targetRuns } = provenAxesFor(runsRoot, origin);
		const missing = ["C", "I", "A"].filter((a) => !(a in axes));
		const c = axes.C ?? "N";
		const i = axes.I ?? "N";
		const a = axes.A ?? "N";
		const vector = `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:${c}/I:${i}/A:${a}`;
		const score = cvssScopeChanged(c, i, a);
		const summary =
			`cross-run CIA for ${origin}: proven=${JSON.stringify(axes)} missing=[${missing.join(", ") || "none"}] ` +
			`merged=${vector} score=${score} target_runs=${targetRuns.length} axis_runs=${JSON.stringify(runs)}`;
		ctx.ui.notify(`wraith aggregate: ${missing.length} axe(s) still unproven`, "info");
		// Only push a human-readable nudge when something is genuinely unproven
		// across the whole target, not just for this single run.
		if (missing.length > 0) {
			const lines = [
				`Cross-run CIA aggregate for ${origin}: proven=${JSON.stringify(axes)}; still unproven across all ${targetRuns.length} run(s): ${missing.join(", ")}.`,
				`Merged projection: ${vector} (${score}).`,
				"Only run new trials for axes with no proven effect across any run; otherwise name the blocker.",
			];
			if (typeof pi.sendUserMessage === "function") {
				await pi.sendUserMessage(lines.join("\n"), { deliverAs: "followUp" });
			}
		} else {
			console.error(summary);
		}
	});
}
