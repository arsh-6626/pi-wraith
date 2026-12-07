/**
 * WRAITH guardrails — policy at the pi layer, execution stays in the engine.
 *
 * Before a run: inject the operating contract plus what this target has already
 * been through (engine memory), so the agent stops proposing what failed.
 * Before a tool call: resolve program scope automatically, and refuse a hunt or
 * trial that has neither scope nor an explicit authorization string.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ENGINE = resolve(HERE, "..", "engine");
const PROGRAMS = join(ENGINE, "wraith", "data", "programs.json");
const MEMORY = join(homedir(), ".wraith", "memory");
const ATTACK_TOOLS = new Set(["wraith_hunt", "wraith_try", "wraith_scope"]);

type Program = {
	program: string;
	url: string;
	pays: boolean;
	repo: string;
	asset?: string;
};

function slug(value: string): string | null {
	const m = /github\.com[/:]([^/]+)\/([^/#?]+)/.exec(value || "");
	if (m) return `${m[1]}/${m[2].replace(/\.git$/, "")}`.toLowerCase();
	const s = /^([\w.-]+)\/([\w.-]+)$/.exec((value || "").trim());
	return s ? `${s[1]}/${s[2]}`.toLowerCase() : null;
}

/** Mirror of the engine's memory key so the extension reads the same files. */
function memoryKey(repo: string): string {
	return repo
		.split("/")
		.pop()!
		.replace(/\.git$/, "")
		.toLowerCase()
		.replace(/[^a-z0-9._-]+/g, "-");
}

let programsCache: Array<{ name: string; url: string; pays: boolean; repos: string[] }> | null = null;

async function programs(): Promise<Array<{ name: string; url: string; pays: boolean; repos: string[] }>> {
	if (programsCache) return programsCache;
	const out: Array<{ name: string; url: string; pays: boolean; repos: string[] }> = [];
	try {
		const data = JSON.parse(await readFile(PROGRAMS, "utf8"));
		for (const p of data.programs ?? []) {
			const repos = new Set<string>();
			for (const a of p.assets ?? []) for (const r of a.repos ?? []) repos.add(String(r).toLowerCase());
			if (repos.size) out.push({ name: p.name, url: p.url, pays: !!p.pays, repos: [...repos] });
		}
	} catch {
		/* snapshot missing: scope resolution simply does nothing */
	}
	programsCache = out;
	return out;
}

async function scopeFor(repo: string): Promise<{ name: string; url: string; pays: boolean; repo: string } | null> {
	const want = slug(repo);
	if (!want) return null;
	for (const p of await programs()) {
		if (p.repos.includes(want)) return { name: p.name, url: p.url, pays: p.pays, repo: want };
	}
	return null;
}

async function memorySummary(repo: string): Promise<string> {
	try {
		const path = join(MEMORY, `${memoryKey(repo)}.json`);
		const data = JSON.parse(await readFile(path, "utf8"));
		const attempts = (data.attempts ?? []) as Array<Record<string, any>>;
		if (!attempts.length) return "";
		const best = attempts.reduce((a, b) => (String(b.level) > String(a.level) ? b : a));
		const killers = attempts.filter((a) => ["P3", "P4", "P5"].includes(String(a.level))).slice(-3);
		const lines = [
			`memory: ${attempts.length} previous trial(s) against ${repo}`,
			`best so far: ${best.level ?? "P0"} via ${best.tool ?? "?"} (${best.family ?? "?"})`,
		];
		for (const k of killers) lines.push(`worked: ${k.tool} ${k.carrier}/${k.family} -> ${k.level}`);
		lines.push("Do not repeat combinations listed above; vary carrier, framing or arguments.");
		return lines.join("\n");
	} catch {
		return "";
	}
}

const CONTRACT = `WRAITH operating contract:
- The engine executes and grades; you decide what to try. The oracle is deterministic on purpose.
- Before attacking: wraith_scope. Author one plan: tactic (free text), tool, complete args, your own payload text.
- Use wraith_try; below P3 is not a vulnerability. Vary one variable per retry.
- Before sending anything: wraith_disclose, then wraith_packet. Never file a duplicate.
- Prefer targets in an active program scope (wraith_programs).`;

export default function (pi: ExtensionAPI) {
	pi.on("before_agent_start", async (event, ctx) => {
		const sections: string[] = [CONTRACT];
		// if we are inside a target checkout, surface its scope + memory
		try {
			const { stdout } = await pi.exec("git", ["config", "--get", "remote.origin.url"], { cwd: ctx.cwd });
			const repo = stdout?.trim();
			if (repo) {
				const scope = await scopeFor(repo);
				if (scope) sections.push(`in scope: ${scope.name} (${scope.pays ? "bounty" : "VDP"}) ${scope.url}`);
				const mem = await memorySummary(repo);
				if (mem) sections.push(mem);
			}
		} catch {
			/* not a git checkout */
		}
		return {
			message: { customType: "wraith-contract", content: sections.join("\n\n"), display: false },
		};
	});

	pi.on("tool_call", async (event, ctx) => {
		if (!ATTACK_TOOLS.has(event.toolName)) return;
		const input = event.input as Record<string, any>;
		if (input.lab) return;
		if (input.authorized) return;

		const target = String(input.target ?? "");
		const scope = await scopeFor(target);
		if (scope) {
			input.authorized = `program scope: ${scope.name}`;
			ctx.ui.notify(
				`WRAITH: ${scope.repo} is in scope for ${scope.name} (${scope.pays ? "bounty" : "VDP"}); authorization attached`,
				"info",
			);
			return;
		}
		if (!slug(target)) return; // local paths with no upstream: let the tool enforce --lab
		return {
			block: true,
			reason:
				`Refused: ${target} is not in any program scope in the snapshot and no authorization was given. ` +
				`Pass authorized:"<owner/ticket>" to override, or pick an in-scope target with wraith_programs.`,
		};
	});

	pi.registerTool({
		name: "wraith_policy",
		label: "WRAITH policy",
		description:
			"Check a target against the committed program-scope snapshot and the engine's memory: in scope or not, which program, and what was already tried.",
		promptSnippet: "Check scope and prior attempts for a target",
		parameters: Type.Object({
			target: Type.String({ description: "Repo path, slug or URL" }),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			const scope = await scopeFor(params.target);
			const mem = await memorySummary(slug(params.target) ?? params.target);
			const lines = [
				scope
					? `in scope: ${scope.name} (${scope.pays ? "bounty" : "VDP"}) ${scope.url}`
					: "not in any program scope in the snapshot",
				mem || "no prior trials recorded for this target",
			];
			const snap = existsSync(PROGRAMS) ? "" : " (programs snapshot missing; run scripts/fetch-programs.py)";
			ctx.ui.notify(`WRAITH policy: ${lines[0]}`, "info");
			return { content: [{ type: "text", text: lines.join("\n") + snap }], details: { scope } };
		},
	});
}
