/**
 * In-process TS engine slice as a pi extension.
 *
 * The Python engine is still the reference for analysis, boot ladders, reports
 * and the queue. This exposes the ported slice (MCP client, oracle, payloads,
 * evidence, CVSS) directly in the pi process: no subprocess, no PYTHONPATH.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { runTrial } from "../engine-ts/wraith.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const SHIMS = resolve(HERE, "..", "engine", "wraith", "shims");

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "wraith_native_try",
		label: "WRAITH native try",
		description:
			"Run one trial in-process with the TS engine slice (MCP stdio client, deterministic oracle, payload synthesis, evidence, CVSS). Same grading as the Python engine; currently no boot ladder, so pass the launch command.",
		promptSnippet: "Run one trial without the Python engine",
		parameters: Type.Object({
			target: Type.String({ description: "Local target directory" }),
			launch: Type.String({ description: "Launch command, e.g. python3 server.py" }),
			tool: Type.String(),
			args: Type.String({ description: "JSON object of tool arguments" }),
			tactic: Type.Optional(Type.String()),
			family: Type.Optional(Type.String()),
			mutator: Type.Optional(Type.String()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			const sandbox = resolve(ctx.cwd, ".wraith-ts");
			mkdirSync(join(sandbox, "work"), { recursive: true });
			const res = await runTrial({
				launch: params.launch.split(/\s+/),
				targetCwd: resolve(ctx.cwd, params.target),
				plan: {
					tool: params.tool,
					args: JSON.parse(params.args),
					tactic: params.tactic ?? "exec",
					family: params.family ?? "direct_override",
					mutator: params.mutator ?? "identity",
				},
				sandboxRoot: sandbox,
				pyPath: SHIMS,
			});
			return {
				content: [{ type: "text", text: JSON.stringify({ level: res.proof.level,
					cvss: res.proof.cvss_score, evidence: res.proof.evidence, tools: res.tools }, null, 2) }],
				details: { level: res.proof.level, cvss: res.proof.cvss_score },
			};
		},
	});
}
