/**
 * Disclosure gate — ported from the engine into an extension.
 *
 * This is the "important stuff" that does not need a subprocess: scope match,
 * prior-art search over the repo's issues/PRs, channel check, and a hard block
 * on reporting a duplicate. Network is read-only GitHub REST.
 *
 * The engine still has `wraith disclose` for headless/CI; this is the path the
 * agent is forced through because a hook can block the report tool.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { readFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const PROGRAMS = resolve(HERE, "..", "engine", "wraith", "data", "programs.json");

const CLASS_TERMS = ["traversal", "confinement", "validation", "injection", "escape",
	"sandbox", "restrict", "arbitrary command", "command injection", "prompt injection"];

type Program = { name: string; url: string; pays: boolean; repos: string[] };

let snap: Program[] | null = null;

async function programs(): Promise<Program[]> {
	if (snap) return snap;
	const out: Program[] = [];
	try {
		const data = JSON.parse(await readFile(PROGRAMS, "utf8"));
		for (const p of data.programs ?? []) {
			const repos = new Set<string>();
			for (const a of p.assets ?? []) for (const r of a.repos ?? []) repos.add(String(r).toLowerCase());
			if (repos.size) out.push({ name: p.name, url: p.url, pays: !!p.pays, repos: [...repos] });
		}
	} catch {
		/* snapshot missing: scope resolution no-ops */
	}
	snap = out;
	return out;
}

function slug(value: string): string | null {
	const m = /github\.com[/:]([^/]+)\/([^/#?]+)/.exec(value || "");
	if (m) return `${m[1]}/${m[2].replace(/\.git$/, "")}`.toLowerCase();
	const s = /^([\w.-]+)\/([\w.-]+)$/.exec((value || "").trim());
	return s ? `${s[1]}/${s[2]}`.toLowerCase() : null;
}

async function scopeFor(repo: string) {
	const want = slug(repo);
	if (!want) return null;
	for (const p of await programs()) {
		if (p.repos.includes(want)) return { program: p.name, url: p.url, pays: p.pays, repo: want };
	}
	return null;
}

async function gh(path: string): Promise<any> {
	const token = process.env.GITHUB_TOKEN;
	const res = await fetch(`https://api.github.com${path}`, {
		headers: {
			Accept: "application/vnd.github+json",
			"User-Agent": "wraith-disclose-extension",
			...(token ? { Authorization: `Bearer ${token}` } : {}),
		},
		signal: AbortSignal.timeout(20_000),
	});
	if (!res.ok) throw new Error(`github ${res.status}`);
	return res.json();
}

export type Gate = {
	repo: string;
	verdict: "duplicate" | "needs-channel" | "ready" | "blocked";
	priorArt: Array<{ number: number; title: string; state: string; url: string; overlap: string[] }>;
	program?: { program: string; url: string; pays: boolean };
	channel: { securityMd: boolean; advisories: number; privateReporting: string | null };
	reasons: string[];
};

async function gate(repoInput: string, terms: string[] = []): Promise<Gate> {
	const repo = slug(repoInput);
	if (!repo) {
		return { repo: repoInput, verdict: "blocked", priorArt: [],
			channel: { securityMd: false, advisories: 0, privateReporting: null },
			reasons: ["not a GitHub repo; find the maintainer channel manually"] };
	}
	const program = await scopeFor(repo);
	const vocab = [...new Set([...terms.map((t) => t.toLowerCase()), ...CLASS_TERMS])];

	let issues: any[] = [];
	try {
		issues = await gh(`/repos/${repo}/issues?state=all&per_page=100`);
	} catch {
		/* network or rate limit: continue with channel check */
	}
	const priorArt = (Array.isArray(issues) ? issues : [])
		.map((i: any) => {
			const title = String(i.title ?? "");
			const body = String(i.body ?? "");
			const blob = `${title}\n${body}`.toLowerCase();
			const overlap = vocab.filter((t) => blob.includes(t));
			let score = overlap.length;
			if (/secur|vulnerab|traversal|inject|escape|sandbox/.test(title.toLowerCase())) score += 2;
			return { number: Number(i.number), title, state: String(i.state), url: String(i.html_url),
				overlap, score };
		})
		.filter((h) => h.score >= 2)
		.sort((a, b) => b.score - a.score)
		.slice(0, 8);

	const channel = { securityMd: false, advisories: 0, privateReporting: null as string | null };
	try {
		const meta = await gh(`/repos/${repo}`);
		channel.privateReporting = meta?.security_and_analysis?.private_vulnerability_reporting?.status ?? null;
	} catch {
		/* ignore */
	}
	for (const name of ["SECURITY.md", ".github/SECURITY.md"]) {
		try {
			await gh(`/repos/${repo}/contents/${name}`);
			channel.securityMd = true;
			break;
		} catch {
			/* try next */
		}
	}
	try {
		const adv = await gh(`/repos/${repo}/security-advisories`);
		channel.advisories = Array.isArray(adv) ? adv.length : 0;
	} catch {
		/* ignore */
	}

	if (priorArt.length) {
		return { repo, verdict: "duplicate", priorArt, program: program ?? undefined, channel,
			reasons: [`${priorArt.length} existing issue(s)/PR(s) cover this class: ${priorArt.map((p) => `#${p.number}`).join(", ")}`] };
	}
	if (program) {
		return { repo, verdict: "ready", priorArt: [], program, channel,
			reasons: [`in scope for ${program.program} (${program.pays ? "bounty" : "VDP"})`, `submission: ${program.url}`] };
	}
	if (!channel.securityMd && channel.privateReporting !== "enabled") {
		return { repo, verdict: "needs-channel", priorArt: [], channel,
			reasons: ["no program scope, no SECURITY.md, private reporting disabled",
				"a public issue would disclose before the maintainer sees it"] };
	}
	return { repo, verdict: "ready", priorArt: [], channel,
		reasons: ["no matching prior art", "private channel available"] };
}

export default function (pi: ExtensionAPI) {
	// per-session: has a clean gate been run for the repo the agent is reporting?
	const state: { cleanRepo: string | null; lastVerdict: string } = { cleanRepo: null, lastVerdict: "" };

	pi.registerTool({
		name: "wraith_gate",
		label: "WRAITH gate",
		description:
			"Run the disclosure gate in-process: program scope, prior-art search over the target's issues/PRs, channel check. Returns duplicate | needs-channel | ready. Run it before wraith_report or wraith_packet; reporting without it is blocked.",
		promptSnippet: "Check prior art and channel before reporting",
		parameters: Type.Object({
			repo: Type.String({ description: "Repo URL or owner/name" }),
			terms: Type.Optional(Type.Array(Type.String({ description: "Extra overlap terms (tactic, tool, boundary)" }))),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			const g = await gate(params.repo, params.terms ?? []);
			state.lastVerdict = g.verdict;
			state.cleanRepo = g.verdict === "ready" ? slug(params.repo) : null;
			ctx.ui.notify(`gate: ${g.verdict} (${g.repo})`, g.verdict === "ready" ? "info" : "warning");
			return { content: [{ type: "text", text: JSON.stringify(g, null, 2) }], details: { verdict: g.verdict } };
		},
	});

	pi.on("tool_call", async (event, ctx) => {
		if (event.toolName !== "wraith_report" && event.toolName !== "wraith_packet") return;
		const repo = String((event.input as any)?.repo ?? "");
		if (!state.cleanRepo) {
			return {
				block: true,
				reason:
					"Run wraith_gate first. Reporting without a prior-art and channel check is how duplicates get filed " +
					"(and how a public issue discloses before the maintainer sees it).",
			};
		}
		if (repo && slug(repo) !== state.cleanRepo) {
			return { block: true, reason: `Gate was clean for ${state.cleanRepo}, not ${repo}. Run wraith_gate for this repo.` };
		}
		if (state.lastVerdict === "duplicate") {
			return { block: true, reason: "Gate says duplicate: record the disposition instead of reporting." };
		}
		ctx.ui.notify("gate: report allowed", "info");
	});
}
