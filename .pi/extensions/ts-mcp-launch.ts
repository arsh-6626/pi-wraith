// WRAITH TS/Bun MCP launcher — the boot ladder only shims Python MCP servers.
// This tool makes a TypeScript/JavaScript (or Bun-runtime) MCP entry answer MCP
// on stdio under Node: install missing deps (host, --ignore-scripts), synthesize
// a runtime-global shim + launcher, and smoke-test tools/list.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { resolve } from "node:path";

const SCRIPT = ".wraith/wrappers/ts-mcp-launch.mjs";

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "wraith_ts_launch",
		label: "WRAITH TS/Bun MCP launcher",
		description:
			"Make a TypeScript/Bun MCP server servable under Node: installs its deps into the workspace, writes a runtime shim launcher (.wraith/wrappers/<slug>.sh), smoke-tests initialize + tools/list, and returns the launch cmd to pass to wraith_scope/wraith_try. Changes no target source; replaces no third-party library.",
		promptSnippet: "Launch a TS/Bun MCP server under Node for the sandbox",
		parameters: Type.Object({
			entry: Type.String({ description: "Path to the MCP entry file (.ts/.js/.mjs), relative to cwd" }),
			slug: Type.Optional(Type.String({ description: "Wrapper name (default: entry basename)" })),
			globals: Type.Optional(Type.String({ description: "Comma-separated runtime globals to shim (default Bun)" })),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			const args = [resolve(ctx.cwd, SCRIPT), resolve(ctx.cwd, params.entry)];
			if (params.slug) args.push("--slug", params.slug);
			if (params.globals) args.push("--globals", params.globals);
			const res = await pi.exec("node", args, { cwd: ctx.cwd, timeout: 15 * 60_000 });
			return {
				content: [{ type: "text", text: res.stdout || res.stderr }],
				details: {},
				isError: res.code !== 0,
			};
		},
	});
}
