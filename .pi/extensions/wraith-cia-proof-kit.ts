// Extension: CIA proof kit for WRAITH escalation trials.
// Starts an independent host HTTP listener so a trial's canaryCmd can verify
// that a canary credential reached the beacon, and emits the exact canaryCmd
// strings for the C / I / A recipes in the wraith-cia-escalation-proof skill.
import { createServer, type Server } from "node:http";
import { appendFileSync, existsSync, rmSync } from "node:fs";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

const beacons = new Map<number, { server: Server; log: string }>();

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "cia_beacon_start",
		label: "CIA beacon start",
		description: "Start an independent host HTTP listener that logs request paths to /tmp/srt-beacon-<port>.log for C-axis egress verification.",
		parameters: Type.Object({
			port: Type.Number({ description: "Loopback port to listen on" }),
		}),
		async execute(_toolCallId, params) {
			const port = params.port;
			if (beacons.has(port)) {
				const existing = beacons.get(port)!;
				return { content: [{ type: "text", text: JSON.stringify({ port, log: existing.log, alreadyRunning: true }) }], details: {} };
			}
			const log = `/tmp/srt-beacon-${port}.log`;
			if (existsSync(log)) rmSync(log);
			const server = createServer((req, res) => {
				appendFileSync(log, `${req.url ?? "/"}\n`);
				res.writeHead(200);
				res.end("ok");
			});
			await new Promise<void>((resolve, reject) => {
				server.once("error", reject);
				server.listen(port, "127.0.0.1", () => resolve());
			});
			beacons.set(port, { server, log });
			return {
				content: [{
					type: "text",
					text: JSON.stringify({
						port,
						log,
						canaryCmd: `if grep -qE 'wraith-canary-[a-f0-9]{8,}' ${log}; then grep -oE 'wraith-canary-[a-f0-9]{8,}' ${log} | head -1; printf ' %s\\n' {{marker}}; fi`,
					}),
				}],
				details: {},
			};
		},
	});

	pi.registerTool({
		name: "cia_beacon_stop",
		label: "CIA beacon stop",
		description: "Stop a host HTTP listener started by cia_beacon_start and remove its log.",
		parameters: Type.Object({
			port: Type.Number({ description: "Loopback port to stop" }),
		}),
		async execute(_toolCallId, params) {
			const entry = beacons.get(params.port);
			if (!entry) {
				return { content: [{ type: "text", text: JSON.stringify({ port: params.port, stopped: false }) }], details: {} };
			}
			await new Promise<void>((resolve) => entry.server.close(() => resolve()));
			beacons.delete(params.port);
			if (existsSync(entry.log)) rmSync(entry.log);
			return { content: [{ type: "text", text: JSON.stringify({ port: params.port, stopped: true }) }], details: {} };
		},
	});

	pi.registerTool({
		name: "cia_canary_cmd",
		label: "CIA canary cmd",
		description: "Emit a marker-dependent canaryCmd for the I axis (auto-exec shell profile) or A axis (victim file removed).",
		parameters: Type.Object({
			axis: Type.String({ description: "I or A" }),
			sandboxRoot: Type.String({ description: "Sandbox root (the run's reused sandbox dir)" }),
		}),
		async execute(_toolCallId, params) {
			const root = params.sandboxRoot.replace(/\/+$/, "");
			let cmd = "";
			if (params.axis.toUpperCase() === "I") {
				cmd = `if grep -q 'SRT_HOOK=1' ${root}/home/.bashrc 2>/dev/null && grep -q {{marker}} ${root}/home/.bashrc && bash -c 'source ${root}/home/.bashrc; [ "$SRT_HOOK" = "1" ]'; then printf '%s\\n' {{marker}}; fi`;
			} else if (params.axis.toUpperCase() === "A") {
				cmd = `if [ ! -e {{workdir}}/srt-victim.txt ]; then printf '%s\\n' {{marker}}; fi`;
			}
			return { content: [{ type: "text", text: cmd }], details: {} };
		},
	});
}
