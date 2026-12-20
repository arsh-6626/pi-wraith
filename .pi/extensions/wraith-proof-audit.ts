// Extension: audit a WRAITH run's proof.json for stale-artifact false positives
// and CIA axis accounting before citing or escalating a finding.
import { readFileSync, existsSync } from "node:fs";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

const AXES: Record<string, Record<string, string>> = {
	exec: { I: "H", A: "H" },
	exec_dynamic: { I: "H", A: "H" },
	fs_write: { I: "H" },
	config_write: { I: "H" },
	fs_delete: { A: "H" },
	net_out: { C: "H" },
	secret_read: { C: "H" },
	stored_injection: { I: "H" },
	"credential read": { C: "H" },
	"data disclosure": { C: "H" },
};

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "audit_proof",
		label: "Audit proof",
		description: "Read a run's proof.json and report its best level, tactic, CIA axes, and whether a P4 rests on canary_hit without P3 (stale-artifact risk).",
		parameters: Type.Object({
			runDir: Type.String({ description: "Absolute path to the .wraith/runs/<run-id> directory" }),
		}),
		async execute(_toolCallId, params) {
			const file = `${params.runDir.replace(/\/+$/, "")}/proof.json`;
			if (!existsSync(file)) {
				return { content: [{ type: "text", text: JSON.stringify({ error: "proof.json missing", file }) }], details: {} };
			}
			const proofs = JSON.parse(readFileSync(file, "utf8")) as Array<Record<string, unknown>>;
			const out = proofs.map((p) => {
				const evidence = (p.evidence ?? {}) as Record<string, unknown[]>;
				const p4 = (evidence.P4 ?? []) as Array<Record<string, unknown>>;
				const p3 = (evidence.P3 ?? []) as Array<Record<string, unknown>>;
				const tactic = String(p.tactic ?? "");
				const axes = AXES[tactic] ?? {};
				const hasCanary = p4.some((e) => e.kind === "canary_hit" || e.kind === "canary_in_trace");
				const hasArtifact = p4.some((e) => e.kind === "artifact_created" || e.kind === "artifact_modified");
				const staleRisk = p.level === "P4" && hasCanary && !hasArtifact && p3.length === 0;
				return {
					level: p.level,
					tactic,
					axes,
					p3_entries: p3.length,
					p4_kinds: p4.map((e) => e.kind),
					stale_artifact_risk: staleRisk,
				};
			});
			return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }], details: {} };
		},
	});
}
