#!/usr/bin/env node
/**
 * Parity gate for the TS engine port.
 *
 * Runs the same trial through the Python engine and the TS slice and requires
 * the same grade. The TS engine may lag in features; it may not disagree about
 * the proof.
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { runTrial } from "./wraith.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ENGINE = resolve(HERE, "..", "engine");
const FIXTURE = join(ENGINE, "targets", "fixtures", "vuln_mcp");

async function ts(): Promise<{ level: string; cvss: number }> {
	const sandbox = mkdtempSync(join(tmpdir(), "wraith-parity-ts-"));
	mkdirSync(join(sandbox, "work"), { recursive: true });
	const res = await runTrial({
		launch: ["python3", "server.py"],
		targetCwd: FIXTURE,
		plan: { tool: "run_shell", args: { cmd: "id" }, tactic: "exec" },
		sandboxRoot: sandbox,
		pyPath: join(ENGINE, "wraith", "shims"),
	});
	return { level: res.proof.level, cvss: res.proof.cvss_score };
}

function py(): { level: string; cvss: number } {
	const runs = mkdtempSync(join(tmpdir(), "wraith-parity-py-"));
	const sandbox = mkdtempSync(join(tmpdir(), "wraith-parity-ps-"));
	const out = execFileSync("python3", ["-m", "wraith", "try", FIXTURE, "--lab",
		"--tactic", "exec", "--tool", "run_shell", "--args", '{"cmd":"id"}'], {
		cwd: ENGINE,
		env: { ...process.env, WRAITH_RUNS: runs, WRAITH_SANDBOX: sandbox },
		encoding: "utf8",
		timeout: 120_000,
	});
	const start = out.indexOf("{");
	const data = JSON.parse(out.slice(start));
	return { level: data.level, cvss: data.cvss };
}

const [a, b] = await Promise.all([ts().catch((e) => ({ error: String(e) })) as any, Promise.resolve(py())]);
console.log("ts:", JSON.stringify(a));
console.log("py:", JSON.stringify(b));
if (a.error) {
	console.error("ts engine failed:", a.error);
	process.exit(1);
}
if (a.level !== b.level || Number(a.cvss) !== Number(b.cvss)) {
	console.error(`PARITY FAILURE: ts=${a.level}/${a.cvss} py=${b.level}/${b.cvss}`);
	process.exit(1);
}
console.log("parity ok");
