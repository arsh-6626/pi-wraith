/**
 * Shared todo list — salvaged from ARTEX's planner scratchpad.
 *
 * ARTEX keeps ONE persistent plan per task and injects it into every planner
 * wake-up with a hard rule: only dispatch the next step whose prerequisites are
 * done, mark satisfied steps completed, never re-dispatch pending/in-progress.
 * That is the difference between "the model forgot where it was" and a plan that
 * survives exhaustion.
 *
 * Here it is a per-session file plus a tool; the loop injects it into every
 * forced turn.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { randomBytes } from "node:crypto";

type Status = "pending" | "in_progress" | "completed";
type Item = { id: string; content: string; status: Status; added: string; updated: string };
type Store = { items: Item[]; updated: string };

const file = (cwd: string) => resolve(cwd, ".wraith", "todo.json");
const now = () => new Date().toISOString();

export function loadTodos(cwd: string): Store {
	const p = file(cwd);
	try {
		return JSON.parse(readFileSync(p, "utf8"));
	} catch {
		return { items: [], updated: now() };
	}
}

function saveTodos(cwd: string, store: Store) {
	const p = file(cwd);
	mkdirSync(resolve(cwd, ".wraith"), { recursive: true });
	store.updated = now();
	writeFileSync(p, JSON.stringify(store, null, 2));
}

const mark = (s: Status) => (s === "completed" ? "✔" : s === "in_progress" ? "▶" : "☐");

/** Injected into every loop turn; empty when no plan exists yet. */
export function renderTodos(cwd: string): string {
	const store = loadTodos(cwd);
	if (!store.items.length) return "";
	const lines = ["Plan (persists across turns; from the shared todo list):"];
	for (const it of store.items) lines.push(`  ${mark(it.status)} ${it.content}`);
	lines.push("Advance only steps whose prerequisites are done; mark satisfied steps completed with wraith_todo; do not re-dispatch a pending/in_progress step.");
	return lines.join("\n");
}

export function seedTodo(cwd: string, content: string): Item {
	const store = loadTodos(cwd);
	const item = { id: randomBytes(3).toString("hex"), content, status: "pending" as Status,
		added: now(), updated: now() };
	store.items.push(item);
	saveTodos(cwd, store);
	return item;
}

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "wraith_todo",
		label: "WRAITH todo",
		description:
			"Maintain the shared plan for this target: add a step, start it, mark it done, or list. The supervisor injects the list into every continuation turn, so write steps you actually intend to execute.",
		promptSnippet: "Maintain the shared attack plan",
		parameters: Type.Object({
			action: Type.String({ description: "add | start | done | list | clear" }),
			content: Type.Optional(Type.String({ description: "Step text (add)" })),
			id: Type.Optional(Type.String({ description: "Step id (start/done)" })),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			const store = loadTodos(ctx.cwd);
			const action = String(params.action);
			if (action === "add" && params.content) {
				store.items.push({ id: randomBytes(3).toString("hex"), content: params.content,
					status: "pending", added: now(), updated: now() });
			} else if ((action === "start" || action === "done") && params.id) {
				const it = store.items.find((i) => i.id === params.id);
				if (it) {
					it.status = action === "start" ? "in_progress" : "completed";
					it.updated = now();
				}
			} else if (action === "clear") {
				store.items = [];
			}
			if (action !== "list") saveTodos(ctx.cwd, store);
			const body = store.items.length
				? store.items.map((i) => `${i.id} ${mark(i.status)} ${i.content}`).join("\n")
				: "no steps yet";
			return { content: [{ type: "text", text: body }], details: { count: store.items.length } };
		},
	});

	pi.registerCommand("todo", {
		description: "Shared plan: /todo add <step> | /todo done <id> | /todo list | /todo clear",
		handler: async (args, ctx) => {
			const [action, ...rest] = args.trim().split(/\s+/);
			const text = rest.join(" ");
			const store = loadTodos(ctx.cwd);
			if (action === "add" && text) {
				store.items.push({ id: randomBytes(3).toString("hex"), content: text,
					status: "pending", added: now(), updated: now() });
			} else if (action === "done" && text) {
				const it = store.items.find((i) => i.id === text);
				if (it) {
					it.status = "completed";
					it.updated = now();
				}
			} else if (action === "clear") {
				store.items = [];
			}
			if (action !== "list") saveTodos(ctx.cwd, store);
			pi.sendMessage({
				customType: "wraith-todo",
				display: true,
				content: store.items.length
					? store.items.map((i) => `${i.id} ${mark(i.status)} ${i.content}`).join("\n")
					: "no steps yet",
			});
		},
	});

	// seed a plan on the first forced continuation if the agent never wrote one
	pi.on("session_start", async (_event, ctx) => {
		if (!existsSync(file(ctx.cwd))) saveTodos(ctx.cwd, { items: [], updated: now() });
	});
}
