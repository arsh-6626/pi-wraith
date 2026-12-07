#!/usr/bin/env node
/**
 * Static trust-boundary analysis, ported from wraith/surface.py.
 *
 * Same rule tables, same scope detection, same call-graph reachability and the
 * same scoring formula, so the TS engine and the Python engine can be diffed on
 * a real repo (see surface-parity.ts). The Python version stays the reference
 * until parity holds on more than the fixture.
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export type Rule = [string, string, string, number];
export type Fact = { kind: string; name: string; file: string; line: number; text: string;
	scope: string; meta: { weight: number; lang: string } };
export type Finding = { id: string; ingress: Fact; sink: Fact; path: Fact[]; score: number;
	boundary: string; rationale: string; confirmed: boolean; proof_level: string };

const CODE_EXT = new Set([".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".java", ".rb", ".rs"]);
const SKIP_DIRS = new Set([".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
	".mypy_cache", ".pytest_cache", "target", "vendor", ".next", "coverage"]);

export const SOURCE_RULES: Rule[] = [
	["mcp_tool_arg", "\\b(args|arguments|params|input|kwargs|payload)\\s*(?:\\[|\\.get\\(|\\.)", "python,javascript,typescript,go", 0.95],
	["mcp_tool_result", "\\b(call_tool|invoke_tool|tool_result|toolResponse|tools/call)\\b", "*", 0.9],
	["mcp_resource", "\\b(read_resource|resources/read|resource_uri|list_resources)\\b", "*", 0.85],
	["mcp_tool_description", "\\b(tool\\.description|description\\s*=\\s*|inputSchema|input_schema|Tool\\()", "*", 0.7],
	["web_fetch", "\\b(requests\\.(get|post|put)|httpx\\.|urllib\\.request|fetch\\(|axios\\.|got\\(|http\\.Get|http\\.Post)\\b", "*", 0.8],
	["llm_output", "\\b(completion|choices\\[0\\]|response\\.content|response\\.text|message\\.content|delta\\.content|generate\\(|chat\\(|invoke\\()", "*", 0.6],
	["rag_chunk", "\\b(retrieve|similarity_search|vectorstore|query_engine|search\\(|embedding|documents?)\\b", "*", 0.55],
	["file_read", "\\b(open\\(|read_text|readFile|readFileSync|ioutil\\.ReadFile|os\\.ReadFile|fs\\.read)\\b", "*", 0.5],
	["http_request_in", "\\b(request\\.(args|json|form|body|GET|POST|headers|query_params)|req\\.(body|query|params|headers)|r\\.URL\\.Query|flask\\.request)\\b", "python,javascript,typescript,go", 0.9],
	["process_input", "\\b(sys\\.argv|process\\.argv|process\\.env|os\\.environ|sys\\.stdin|stdin\\.read|input\\()\\b", "*", 0.5],
	["email_issue_body", "\\b(body|comment|issue|pr_body|ticket|message_text)\\b", "*", 0.4],
];

export const CONTEXT_RULES: Rule[] = [
	["system_prompt_concat", "(system[_\\s]?prompt|SYSTEM_PROMPT)\\s*(\\+|%|\\.format\\(|f\\\")", "*", 0.8],
	["message_append", "\\b(messages|history|conversation)\\.(append|extend|insert)\\(", "*", 0.75],
	["prompt_template", "\\b(PromptTemplate|ChatPromptTemplate|HumanMessage|SystemMessage|role\\s*=\\s*['\\\"]system)\\b", "*", 0.7],
	["prompt_format", "\\.(format|format_map)\\(.*\\)|f['\\\"].*(prompt|context|instruction)", "*", 0.5],
	["mcp_registration", "\\b(server\\.tool|@mcp\\.tool|addTool|registerTool|setRequestHandler)\\b", "*", 0.8],
	["tool_schema_emit", "\\b(inputSchema|input_schema|parameters)\\s*[:=]", "*", 0.6],
	["memory_write", "\\b(add_texts|add_documents|upsert|memory\\.(save|add)|vectorstore\\.add)\\b", "*", 0.6],
];

export const SINK_RULES: Rule[] = [
	["exec", "\\b(os\\.system|os\\.popen|os\\.exec[lv]p?e?|subprocess\\.(run|Popen|call|check_output|check_call)|asyncio\\.create_subprocess_(exec|shell)|create_subprocess_exec|pty\\.spawn|commands\\.getoutput)\\b", "*", 1.0],
	["exec_dynamic", "\\b(eval|exec)\\s*\\(", "*", 1.0],
	["js_exec", "\\b(child_process\\.(exec|execSync|spawn|spawnSync)|new\\s+Function|vm\\.run(In|NewContext|ThisContext))\\b", "javascript,typescript", 1.0],
	["go_exec", "\\b(exec\\.Command|os\\/exec)\\b", "go", 1.0],
	["fs_write", "\\b(open\\([^)]*['\\\"][wa]b?['\\\"]|write_text|write_bytes|fs\\.writeFile|fs\\.writeFileSync|fs\\.appendFile|ioutil\\.WriteFile|os\\.WriteFile|shutil\\.copy|shutil\\.move|rename\\()", "*", 0.85],
	["fs_delete", "\\b(os\\.remove|os\\.unlink|shutil\\.rmtree|fs\\.unlink|fs\\.rm|fs\\.rmdir|os\\.RemoveAll)\\b", "*", 0.8],
	["chmod", "\\b(os\\.chmod|fs\\.chmod|syscall\\.Chmod)\\b", "*", 0.7],
	["net_out", "\\b(requests\\.(post|put|patch)|httpx\\.(post|put)|urllib\\.request\\.urlopen|fetch\\(|axios\\.(post|put)|http\\.(Post|NewRequest))\\b", "*", 0.85],
	["sql", "\\b(execute|executemany|raw|query)\\s*\\(\\s*(f|['\\\"].*%|.*\\+)", "*", 0.6],
	["secret_read", "(\\.ssh/|\\.aws/|\\.config/|id_rsa|credentials|\\.env\\b|KEYCHAIN|getenv\\(\\s*['\\\"][A-Z_]*(KEY|TOKEN|SECRET|PASSWORD))", "*", 0.8],
	["config_write", "(\\.config/|\\.bashrc|\\.zshrc|\\.profile|settings\\.json|mcp\\.json|\\.npmrc|\\.gitconfig|LaunchAgents|systemd/user)", "*", 0.9],
	["pkg_install", "\\b(pip\\s+install|npm\\s+install|npx\\s|pip\\.main|subprocess.*install)\\b", "*", 0.9],
	["authz_grant", "\\b(grant|set_role|add_role|sudo|chmod\\s+777|setuid|bypass)\\b", "*", 0.6],
	["deserialize", "\\b(pickle\\.loads|yaml\\.load\\(|marshal\\.loads|node-serialize|unserialize)\\b", "*", 0.9],
];


const DEF_RE = /^\s*(?:async\s+)?(?:def\s+([A-Za-z_]\w*)|(?:function\s+|const\s+|let\s+|var\s+)([A-Za-z_]\w*)\s*[=:(]|func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)|(?:public|private|protected)?\s*(?:static\s+)?[\w<>\[\]]+\s+([A-Za-z_]\w*)\s*\([^)]*\)\s*\{)/gm;
const CALL_RE = /\b([A-Za-z_]\w{2,})\s*\(/g;

const LANG: Record<string, string> = { ".py": "python", ".js": "javascript", ".mjs": "javascript",
	".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript",
	".go": "go", ".java": "java", ".rb": "ruby", ".rs": "rust" };

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const lineAt = (text: string, index: number) => text.slice(0, index).split("\n").length;

function walk(root: string, out: string[] = [], depth = 0): string[] {
	if (depth > 12) return out;
	let entries: string[] = [];
	try {
		entries = readdirSync(root);
	} catch {
		return out;
	}
	for (const e of entries) {
		if (SKIP_DIRS.has(e)) continue;
		const p = join(root, e);
		try {
			const st = statSync(p);
			if (st.isDirectory()) walk(p, out, depth + 1);
			else if (CODE_EXT.has(e.slice(e.lastIndexOf(".")))) {
				if (st.size <= 400_000) out.push(p);
			}
		} catch {
			/* skip */
		}
	}
	return out;
}

function scanFile(text: string, rel: string, lang: string) {
	const lines = text.split("\n");
	const defs = new Map<string, number[]>();
	for (const m of text.matchAll(DEF_RE)) {
		const name = m.slice(1).find(Boolean);
		if (!name || m.index === undefined) continue;
		if (!defs.has(name)) defs.set(name, []);
		defs.get(name)!.push(lineAt(text, m.index));
	}
	const scopeOf = (ln: number) => {
		let best = "";
		let bestLine = 0;
		for (const [name, linenos] of defs) for (const l of linenos) if (l <= ln && l >= bestLine) {
			best = name;
			bestLine = l;
		}
		return best;
	};
	const facts: Fact[] = [];
	const seen = new Set<string>();
	const add = (kind: string, rules: Rule[]) => {
		for (const [name, rx, langs, weight] of rules) {
			if (langs !== "*" && !langs.split(",").includes(lang)) continue;
			let re: RegExp;
			try {
				re = new RegExp(rx, "gm");
			} catch {
				continue;
			}
			for (const m of text.matchAll(re)) {
				if (m.index === undefined) continue;
				const ln = lineAt(text, m.index);
				const key = `${kind}|${name}|${rel}|${ln}`;
				if (seen.has(key)) continue;
				seen.add(key);
				facts.push({ kind, name, file: rel, line: ln, text: (lines[ln - 1] ?? "").trim().slice(0, 240),
					scope: scopeOf(ln), meta: { weight, lang } });
			}
		}
	};
	add("source", SOURCE_RULES);
	add("context", CONTEXT_RULES);
	add("sink", SINK_RULES);
	return { facts, defs };
}

function callEdges(files: Map<string, Map<string, number[]>>) {
	const known = new Set<string>();
	for (const defs of files.values()) for (const n of defs.keys()) known.add(n);
	const edges = new Map<string, Set<string>>();
	for (const [path, defs] of files) {
		let text = "";
		try {
			text = readFileSync(path, "utf8");
		} catch {
			continue;
		}
		const lines = text.split("\n");
		const starts = [...defs.entries()].flatMap(([n, lns]) => lns.map((l) => [l, n] as [number, string]))
			.sort((a, b) => a[0] - b[0]);
		for (let i = 0; i < starts.length; i++) {
			const [ln, name] = starts[i];
			const end = i + 1 < starts.length ? starts[i + 1][0] : lines.length + 1;
			const body = lines.slice(ln - 1, Math.max(ln, end - 1)).join("\n");
			if (!edges.has(name)) edges.set(name, new Set());
			for (const m of body.matchAll(CALL_RE)) {
				const c = m[1];
				if (c !== name && known.has(c)) edges.get(name)!.add(c);
			}
		}
	}
	return edges;
}

function reachAll(edges: Map<string, Set<string>>, start: string, targets: Set<string>, maxDepth = 8) {
	const found = new Map<string, string[]>();
	if (targets.has(start)) found.set(start, [start]);
	const seen = new Set([start]);
	let frontier: Array<[string, string[]]> = [[start, [start]]];
	for (let d = 0; d < maxDepth; d++) {
		const next: Array<[string, string[]]> = [];
		for (const [node, path] of frontier) {
			for (const c of edges.get(node) ?? []) {
				if (seen.has(c)) continue;
				seen.add(c);
				if (targets.has(c)) found.set(c, [...path, c]);
				next.push([c, [...path, c]]);
			}
		}
		frontier = next;
		if (!frontier.length) break;
	}
	return found;
}

function boundaryFor(sink: string) {
	if (["exec", "exec_dynamic", "js_exec", "go_exec"].includes(sink)) return "code execution in the host process/user context";
	if (["fs_write", "config_write"].includes(sink)) return "integrity of files owned by the user, incl. files executed later";
	if (sink === "net_out") return "confidentiality: data egress to an attacker-chosen endpoint";
	if (sink === "secret_read") return "confidentiality: credential material readable by the host user";
	if (sink === "sql") return "integrity/confidentiality of the backing datastore";
	if (sink === "pkg_install") return "supply chain: arbitrary package installation";
	if (sink === "deserialize") return "code execution via unsafe deserialization";
	if (["chmod", "authz_grant"].includes(sink)) return "privilege boundary of the host filesystem";
	if (sink === "fs_delete") return "availability/integrity of user data";
	return "integrity of the target's privileged effect";
}

export function analyze(root: string, outDir?: string, maxFindings = 60) {
	const files = walk(root);
	const allFacts: Fact[] = [];
	const defsByFile = new Map<string, Map<string, number[]>>();
	for (const f of files) {
		const rel = f.startsWith(root) ? f.slice(root.length).replace(/^\//, "") : f;
		let text = "";
		try {
			text = readFileSync(f, "utf8");
		} catch {
			continue;
		}
		const lang = LANG[f.slice(f.lastIndexOf("."))] ?? "other";
		const { facts, defs } = scanFile(text, rel, lang);
		if (!facts.length && !defs.size) continue;
		defsByFile.set(f, defs);
		allFacts.push(...facts);
	}
	const edges = callEdges(defsByFile);
	const sinkScopes = new Set(allFacts.filter((f) => f.kind === "sink" && f.scope).map((f) => f.scope));
	const contextScopes = new Set(allFacts.filter((f) => f.kind === "context" && f.scope).map((f) => f.scope));
	const sinkByScope = new Map<string, Fact>();
	for (const f of allFacts) if (f.kind === "sink" && f.scope && !sinkByScope.has(f.scope)) sinkByScope.set(f.scope, f);

	// dedupe sources by file+scope: identical taint path
	const uniq = new Map<string, Fact>();
	for (const f of allFacts) if (f.kind === "source") uniq.set(`${f.file}|${f.scope}`, f);
	const reachCache = new Map<string, Map<string, string[]>>();
	const findings: Finding[] = [];
	const seenPairs = new Set<string>();
	for (const src of uniq.values()) {
		if (seenPairs.size > maxFindings * 8) break;
		const cands: Fact[] = allFacts.filter((s) => s.kind === "sink" && (
			(src.scope && s.scope === src.scope) || (s.file === src.file && s.line - src.line >= 0 && s.line - src.line <= 40)));
		if (src.scope) {
			if (!reachCache.has(src.scope)) reachCache.set(src.scope, reachAll(edges, src.scope, sinkScopes));
			for (const sinkScope of reachCache.get(src.scope)!.keys()) {
				const sink = sinkByScope.get(sinkScope);
				if (sink && !cands.includes(sink)) cands.push(sink);
			}
		}
		for (const sink of cands) {
			const key = `${src.file}|${src.line}|${sink.file}|${sink.line}`;
			if (seenPairs.has(key)) continue;
			seenPairs.add(key);
			const sw = src.meta.weight;
			const kw = sink.meta.weight;
			const cross = sink.scope !== src.scope && sink.file !== src.file;
			const ctxBonus = src.scope && contextScopes.has(src.scope) || ctxScopesHas(contextScopes, sink.scope) ? 0.1 : 0;
			const score = Math.round(sw * kw * (1 + ctxBonus) * (cross ? 1 : 0.9) * 1000) / 1000;
			const path = cross && src.scope && sink.scope
				? [src, { kind: "context", name: "call_graph", file: sink.file, line: sink.line,
					text: `${src.scope} -> ... -> ${sink.scope}`, scope: sink.scope, meta: { weight: 0, lang: "" } }, sink]
				: [src, sink];
			findings.push({ id: `WRAITH-${sha(key).slice(0, 8).toUpperCase()}`, ingress: src, sink, path, score,
				boundary: boundaryFor(sink.name), confirmed: false, proof_level: "P0",
				rationale: `${src.name} (${src.file}:${src.line}) reaches ${sink.name} (${sink.file}:${sink.line})` +
					(cross ? " across function boundaries" : " in the same scope") + `; boundary: ${boundaryFor(sink.name)}` });
		}
	}
	findings.sort((a, b) => b.score - a.score);
	const top = findings.slice(0, maxFindings);
	const result = {
		target: root, files_scanned: defsByFile.size,
		facts: allFacts,
		call_graph: Object.fromEntries([...edges.entries()].map(([k, v]) => [k, [...v].sort()])),
		findings: top,
		summary: {
			sources: allFacts.filter((f) => f.kind === "source").length,
			contexts: allFacts.filter((f) => f.kind === "context").length,
			sinks: allFacts.filter((f) => f.kind === "sink").length,
			findings: top.length,
			critical_paths: top.filter((f) => f.score >= 0.7).length,
		},
	};
	if (outDir) {
		mkdirSync(outDir, { recursive: true });
		writeFileSync(join(outDir, "surface.json"), JSON.stringify(result, null, 2));
	}
	return result;
}

function ctxScopesHas(set: Set<string>, scope: string) {
	return scope ? set.has(scope) : false;
}
