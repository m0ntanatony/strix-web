import { asRecord, coerce } from "@/components/live/AgentTranscript";

/** One line describing a tool call: what was done, to what. */
export interface ToolSummary {
  /** The verb, e.g. "Ran", "Reported", "Edited". */
  verb: string;
  /** The object, e.g. the command or the finding's title. */
  target: string;
  /** Render the target in monospace (commands, paths, filters). */
  mono?: boolean;
  /** A short outcome shown after the line (e.g. "exit 1", "24 requests"). */
  outcome?: string;
}

const str = (v: unknown): string => (typeof v === "string" ? v : v == null ? "" : String(v));
const firstLine = (v: unknown): string => str(v).trim().split("\n")[0] ?? "";

/** Paths in an apply_patch payload ("*** Add File: x", "*** Update File: y"). */
function patchFiles(patch: string): string[] {
  const files: string[] = [];
  for (const m of patch.matchAll(/^\*\*\* (?:Add|Update|Delete) File: (.+)$/gm)) files.push(m[1].trim());
  return files;
}

function exitCode(result: unknown): number | null {
  const m = /Process exited with code (-?\d+)/.exec(str(result));
  return m ? Number(m[1]) : null;
}

function count(result: unknown, key: string): number | null {
  const r = asRecord(coerce(result));
  const v = r[key];
  if (Array.isArray(v)) return v.length;
  return typeof v === "number" ? v : null;
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

export function summarizeTool(tool: string, rawArgs: unknown, result: unknown): ToolSummary {
  const args = asRecord(coerce(rawArgs));
  switch (tool) {
    case "exec_command":
    case "terminal_execute": {
      const code = exitCode(result);
      return {
        verb: "$",
        target: firstLine(args.cmd ?? args.command),
        mono: true,
        outcome: code != null && code !== 0 ? `exit ${code}` : undefined,
      };
    }
    case "write_stdin":
      return { verb: "Typed into session", target: str(args.session_id), mono: true };
    case "python_action":
      return { verb: "Ran Python", target: firstLine(args.code), mono: true };
    case "apply_patch": {
      const files = patchFiles(str(args.patch));
      return {
        verb: "Edited",
        target: files.length ? files.join(", ") : "files",
        mono: true,
      };
    }
    case "create_vulnerability_report":
      return { verb: "Reported", target: str(args.title) };
    case "update_vulnerability_report":
      return { verb: "Updated report", target: `${str(args.report_id)} · ${firstLine(args.update_reason)}` };
    case "get_report":
      return { verb: "Read report", target: str(args.report_id), mono: true };
    case "list_reports": {
      const n = count(result, "reports");
      return { verb: "Listed reports", target: "", outcome: n != null ? plural(n, "report") : undefined };
    }
    case "record_coverage":
      return { verb: "Covered", target: `${str(args.surface)} — ${str(args.risk_area)}`, outcome: str(args.outcome) };
    case "update_coverage":
      return { verb: "Updated coverage", target: str(args.entry_id), outcome: str(args.outcome) };
    case "list_coverage": {
      const n = count(result, "entries");
      return { verb: "Checked coverage", target: "", outcome: n != null ? plural(n, "entry") : undefined };
    }
    case "list_requests": {
      const n = count(result, "entries");
      return {
        verb: "Listed proxy requests",
        target: str(args.httpql_filter),
        mono: true,
        outcome: n != null ? plural(n, "request") : undefined,
      };
    }
    case "view_request":
      return { verb: "Viewed request", target: `#${str(args.request_id)} ${str(args.part)}`.trim(), mono: true };
    case "send_request":
    case "repeat_request":
      return { verb: "Sent", target: `${str(args.method || "GET")} ${str(args.url)}`.trim(), mono: true };
    case "get_threat_model":
      return { verb: "Read the threat model", target: "" };
    case "save_threat_model":
      return { verb: "Wrote the threat model", target: str(args.target), mono: true };
    case "amend_threat_model":
      return { verb: "Amended the threat model", target: firstLine(args.addendum).replace(/^#+\s*/, "") };
    case "create_note":
      return { verb: "Wrote note", target: str(args.title) };
    case "update_note":
      return { verb: "Updated note", target: str(args.title || args.note_id) };
    case "get_note":
      return { verb: "Read note", target: str(args.note_id), mono: true };
    case "list_notes": {
      const n = count(result, "notes");
      return { verb: "Listed notes", target: "", outcome: n != null ? plural(n, "note") : undefined };
    }
    case "create_todo":
      return { verb: "Planned", target: todoTitles(args.todos) };
    case "mark_todo_done": {
      const ids = coerce(args.todo_ids);
      return { verb: "Checked off", target: Array.isArray(ids) ? plural(ids.length, "todo") : "todos" };
    }
    case "list_todos":
      return { verb: "Checked the plan", target: "" };
    case "view_agent_graph":
      return { verb: "Looked at the agent tree", target: "" };
    case "wait_for_agents":
      return { verb: "Waited for agents", target: firstLine(args.reason), outcome: str(asRecord(coerce(result)).wait_outcome).replace(/_/g, " ") };
    case "send_message_to_agent":
      return { verb: "Messaged agent", target: firstLine(args.message), outcome: str(args.target_agent_id) };
    case "register_test_object":
      return { verb: "Registered test object", target: (coerce(args.identifiers) as unknown[] | undefined)?.join?.(", ") ?? "" };
    case "load_skill":
      return { verb: "Loaded skill", target: str(args.skill ?? args.name), mono: true };
    case "web_search":
      return { verb: "Searched the web for", target: str(args.query) };
    case "browser_action":
      return { verb: `Browser ${str(args.action)}`, target: str(args.url ?? args.coordinate ?? args.text), mono: true };
    case "str_replace_editor":
    case "file_edit":
      return { verb: str(args.command) === "view" ? "Read" : "Edited", target: str(args.path), mono: true };
    case "think":
      return { verb: "Thought", target: firstLine(args.thought) };
    case "call_mcp":
      return { verb: "Called", target: `${str(args.connection ?? args.server)} · ${str(args.tool)}` };
    default: {
      const first = Object.values(args).find((v) => typeof v === "string" && v.trim());
      return { verb: tool.replace(/_/g, " "), target: firstLine(first), mono: false };
    }
  }
}

function todoTitles(raw: unknown): string {
  const list = coerce(raw);
  if (!Array.isArray(list)) return "todos";
  const titles = list.map((t) => str(asRecord(t).title)).filter(Boolean);
  if (titles.length === 0) return "todos";
  return titles.length === 1 ? titles[0] : `${plural(titles.length, "todo")}: ${titles[0]}, …`;
}

/** "exec_command ×9, list_requests ×3" for a folded run of tool calls. */
export function toolTally(names: string[]): string {
  const counts = new Map<string, number>();
  for (const n of names) counts.set(n, (counts.get(n) ?? 0) + 1);
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)
    .map(([n, c]) => (c > 1 ? `${n} ×${c}` : n))
    .join(", ") + (counts.size > 3 ? ", …" : "");
}
