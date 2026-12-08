import { useEffect, useState } from "react";
import { Check, Loader2, Plus, Trash2 } from "lucide-react";
import { fetchMcp, saveMcp, type McpServer } from "@/data/serverSource";
import { Card, Field, inputClass } from "@/components/web/LaunchScanView";
import { cn } from "@/lib/utils";

/** Editable form state for one server; secrets hold the keep-sentinel until replaced. */
interface Draft {
  name: string;
  transport: "http" | "stdio";
  url: string;
  token: string;
  command: string;
  args: string;
  env: string;
  allowedTools: string;
  notes: string;
  extra: Record<string, unknown>;
}

const KNOWN = new Set(["name", "transport", "url", "auth", "command", "args", "env", "allowed_tools", "notes"]);

function toDraft(server: McpServer): Draft {
  const extra: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(server)) if (!KNOWN.has(k)) extra[k] = v;
  return {
    name: server.name ?? "",
    transport: server.transport ?? "http",
    url: server.url ?? "",
    token: server.auth?.token ?? "",
    command: server.command ?? "",
    args: (server.args ?? []).join("\n"),
    env: Object.entries(server.env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n"),
    allowedTools: (server.allowed_tools ?? []).join(", "),
    notes: server.notes ?? "",
    extra,
  };
}

function fromDraft(d: Draft): McpServer {
  const server: McpServer = { ...d.extra, name: d.name.trim(), transport: d.transport };
  if (d.transport === "http") {
    if (d.url.trim()) server.url = d.url.trim();
    if (d.token.trim()) server.auth = { kind: "bearer", token: d.token.trim() };
  } else {
    if (d.command.trim()) server.command = d.command.trim();
    const args = d.args.split("\n").map((a) => a.trim()).filter(Boolean);
    if (args.length) server.args = args;
    const env: Record<string, string> = {};
    for (const line of d.env.split("\n")) {
      const idx = line.indexOf("=");
      if (idx > 0) env[line.slice(0, idx).trim()] = line.slice(idx + 1);
    }
    if (Object.keys(env).length) server.env = env;
  }
  const tools = d.allowedTools.split(",").map((t) => t.trim()).filter(Boolean);
  if (tools.length) server.allowed_tools = tools;
  if (d.notes.trim()) server.notes = d.notes.trim();
  return server;
}

const EMPTY: Draft = {
  name: "",
  transport: "http",
  url: "",
  token: "",
  command: "",
  args: "",
  env: "",
  allowedTools: "",
  notes: "",
  extra: {},
};

/**
 * Edits ~/.strix/mcp-servers.json. Every scan connects to these servers
 * (or the subset picked on the new-scan form) and its agents can call their tools.
 */
export default function McpSettings() {
  const [drafts, setDrafts] = useState<Draft[] | null>(null);
  const [path, setPath] = useState("");
  const [keep, setKeep] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = async () => {
    try {
      const data = await fetchMcp();
      setDrafts(data.servers.map(toDraft));
      setPath(data.path);
      setKeep(data.keep_secret);
    } catch {
      setLoadError("Could not load MCP servers.");
    }
  };
  useEffect(() => {
    void load();
  }, []);

  const update = (i: number, patch: Partial<Draft>) => {
    setSaved(false);
    setDrafts((ds) => ds && ds.map((d, j) => (j === i ? { ...d, ...patch } : d)));
  };

  const save = async () => {
    if (!drafts) return;
    setSaving(true);
    setSaved(false);
    const result = await saveMcp(drafts.map(fromDraft));
    setSaving(false);
    setErrors(result.errors);
    if (result.ok) {
      setSaved(true);
      await load();
    }
  };

  return (
    <div className="space-y-5 max-w-3xl">
      <p className="text-sm text-[#888]">
        Model Context Protocol servers give the agents extra tools (your own recon APIs, a Burp/Caido bridge,
        ticketing, internal knowledge). Stored in <code className="font-mono text-[#aaa]">{path || "~/.strix/mcp-servers.json"}</code>.
      </p>
      {loadError && <p className="text-sm text-red-400">{loadError}</p>}
      {!drafts && !loadError && <Loader2 className="h-5 w-5 animate-spin text-[#666]" />}
      {drafts?.length === 0 && (
        <p className="rounded-xl border border-dashed border-[#333] p-6 text-center text-sm text-[#777]">
          No MCP servers configured.
        </p>
      )}
      {drafts?.map((d, i) => {
        const err = errors[d.name || `#${i + 1}`];
        return (
          <Card key={i} className={cn(err && "border-red-500/40")}>
            <div className="flex items-center gap-3">
              <input
                value={d.name}
                onChange={(e) => update(i, { name: e.target.value })}
                placeholder="name (tool prefix, e.g. recon)"
                className={cn(inputClass, "font-mono max-w-xs")}
              />
              <select
                value={d.transport}
                onChange={(e) => update(i, { transport: e.target.value as Draft["transport"] })}
                className={cn(inputClass, "max-w-[10rem]")}
              >
                <option value="http">http</option>
                <option value="stdio">stdio</option>
              </select>
              <button
                onClick={() => {
                  setSaved(false);
                  setDrafts((ds) => ds && ds.filter((_, j) => j !== i));
                }}
                className="ml-auto text-[#666] hover:text-red-400"
                title="Remove server"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </div>
            {d.transport === "http" ? (
              <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
                <Field label="URL">
                  <input value={d.url} onChange={(e) => update(i, { url: e.target.value })} placeholder="https://mcp.example.com/mcp" className={cn(inputClass, "font-mono")} />
                </Field>
                <Field label="Bearer token" hint={d.token === keep ? "Saved. Type to replace, clear to remove." : "Optional."}>
                  <input
                    type="password"
                    value={d.token === keep ? "" : d.token}
                    placeholder={d.token === keep ? "••••••••" : "Not set"}
                    onChange={(e) => update(i, { token: e.target.value })}
                    className={cn(inputClass, "font-mono")}
                  />
                </Field>
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
                <Field label="Command" hint="Executable inside the web server's environment, e.g. npx or uvx.">
                  <input value={d.command} onChange={(e) => update(i, { command: e.target.value })} className={cn(inputClass, "font-mono")} />
                </Field>
                <Field label="Arguments" hint="One per line.">
                  <textarea value={d.args} onChange={(e) => update(i, { args: e.target.value })} rows={3} className={cn(inputClass, "font-mono text-xs")} />
                </Field>
                <Field label="Environment" hint="KEY=VALUE per line. Saved values show as the keep marker; leave them to keep.">
                  <textarea
                    value={d.env.split(keep).join("(saved)")}
                    onChange={(e) => update(i, { env: e.target.value.split("(saved)").join(keep) })}
                    rows={3}
                    className={cn(inputClass, "font-mono text-xs")}
                  />
                </Field>
              </div>
            )}
            <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
              <Field label="Allowed tools" hint="Comma-separated allowlist. Empty exposes every tool.">
                <input value={d.allowedTools} onChange={(e) => update(i, { allowedTools: e.target.value })} className={cn(inputClass, "font-mono")} />
              </Field>
              <Field label="Notes for the agents" hint="What this server is for and when to use it.">
                <input value={d.notes} onChange={(e) => update(i, { notes: e.target.value })} className={inputClass} />
              </Field>
            </div>
            {err && <p className="text-xs text-red-400">{err}</p>}
          </Card>
        );
      })}
      {drafts && (
        <div className="flex items-center gap-3">
          <button
            onClick={() => {
              setSaved(false);
              setDrafts((ds) => [...(ds ?? []), { ...EMPTY }]);
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#333] px-3 py-2 text-sm text-[#ddd] hover:border-[#555]"
          >
            <Plus className="h-4 w-4" /> Add server
          </button>
          <button
            onClick={() => void save()}
            disabled={saving}
            className="inline-flex items-center gap-2 rounded-lg bg-white px-5 py-2 text-sm font-semibold text-black hover:opacity-90 disabled:opacity-40"
          >
            {saving && <Loader2 className="h-4 w-4 animate-spin" />} Save
          </button>
          {saved && (
            <span className="inline-flex items-center gap-1 text-sm text-emerald-400">
              <Check className="h-4 w-4" /> Saved
            </span>
          )}
          {Object.keys(errors).length > 0 && <span className="text-sm text-red-400">Fix the highlighted servers.</span>}
        </div>
      )}
    </div>
  );
}
