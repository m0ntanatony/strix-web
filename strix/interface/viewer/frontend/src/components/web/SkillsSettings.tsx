import { useEffect, useMemo, useState } from "react";
import { Copy, Loader2, Plus, Save, Search, Trash2 } from "lucide-react";
import {
  deleteSkill,
  fetchSkillContent,
  fetchSkills,
  saveSkill,
  type SkillGroup,
} from "@/data/serverSource";
import { inputClass } from "@/components/web/LaunchScanView";
import { cn } from "@/lib/utils";

const TEMPLATE = `---
name: my-skill
description: One line on when the agents should load this skill.
---

# My skill

Methodology, payloads, checks and gotchas the agents should follow.
`;

interface Editing {
  /** Existing id when viewing/editing; null for a new skill. */
  id: string | null;
  custom: boolean;
  category: string;
  name: string;
  content: string;
}

/**
 * Browse the built-in skill library and manage custom skills stored in
 * `<data>/skills/<category>/<name>.md`. Custom skills appear next to built-in
 * ones for every scan; a custom skill with a built-in's id overrides it.
 */
export default function SkillsSettings() {
  const [groups, setGroups] = useState<SkillGroup[] | null>(null);
  const [directory, setDirectory] = useState("");
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<Editing | null>(null);
  const [loadingContent, setLoadingContent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  const load = async () => {
    const data = await fetchSkills();
    setGroups(data.groups);
    setDirectory(data.directory);
  };
  useEffect(() => {
    void load().catch(() => setGroups([]));
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (groups ?? [])
      .map((g) => ({
        ...g,
        skills: g.skills.filter(
          (s) => !q || s.id.toLowerCase().includes(q) || s.description.toLowerCase().includes(q)
        ),
      }))
      .filter((g) => g.skills.length > 0);
  }, [groups, query]);

  const open = async (id: string) => {
    setMessage(null);
    setLoadingContent(true);
    try {
      const data = await fetchSkillContent(id);
      const [category, name] = id.split("/");
      setEditing({ id, custom: data.custom, category, name, content: data.content });
    } catch {
      setMessage({ ok: false, text: "Could not load the skill." });
    }
    setLoadingContent(false);
  };

  const save = async () => {
    if (!editing) return;
    setBusy(true);
    const result = await saveSkill(editing.category.trim(), editing.name.trim(), editing.content);
    setBusy(false);
    if (result.ok) {
      const id = String(result.data.id ?? `${editing.category}/${editing.name}`);
      setEditing({ ...editing, id, custom: true });
      setMessage({ ok: true, text: `Saved ${id}. New scans can use it.` });
      await load();
    } else {
      setMessage({ ok: false, text: result.error });
    }
  };

  const remove = async () => {
    if (!editing?.id || !editing.custom) return;
    if (!window.confirm(`Delete custom skill ${editing.id}?`)) return;
    setBusy(true);
    const result = await deleteSkill(editing.id);
    setBusy(false);
    if (result.ok) {
      setEditing(null);
      setMessage({ ok: true, text: "Deleted." });
      await load();
    } else {
      setMessage({ ok: false, text: result.error });
    }
  };

  const total = (groups ?? []).reduce((n, g) => n + g.skills.length, 0);
  const isNew = editing && (!editing.id || editing.id !== `${editing.category}/${editing.name}`);

  return (
    <div className="space-y-4">
      <p className="text-sm text-[#888]">
        Skills are Markdown knowledge packs the agents load on demand (or preload when picked on the new-scan
        form). Custom skills live in <code className="font-mono text-[#aaa]">{directory || "<data>/skills"}</code>.
      </p>
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-[320px_1fr]">
        <div className="flex max-h-[70vh] flex-col rounded-xl border border-[#222]">
          <div className="space-y-2 border-b border-[#222] p-3">
            <button
              onClick={() => {
                setMessage(null);
                setEditing({ id: null, custom: true, category: "custom", name: "", content: TEMPLATE });
              }}
              className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-white/20 px-3 py-1.5 text-sm text-white hover:bg-white/[0.06]"
            >
              <Plus className="h-4 w-4" /> New skill
            </button>
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#555]" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={groups ? `Search ${total} skills` : "Loading…"}
                className={cn(inputClass, "pl-8 py-1.5 text-[13px]")}
              />
            </div>
          </div>
          <div className="flex-1 overflow-y-auto scrollbar-thin">
            {!groups && <Loader2 className="m-4 h-4 w-4 animate-spin text-[#666]" />}
            {filtered.map((g) => (
              <div key={g.category}>
                <div className="sticky top-0 bg-black px-3 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-wide text-[#555]">
                  {g.category}
                </div>
                {g.skills.map((s) => (
                  <button
                    key={s.id}
                    onClick={() => void open(s.id)}
                    className={cn(
                      "block w-full px-3 py-1.5 text-left hover:bg-white/[0.05]",
                      editing?.id === s.id && "bg-white/[0.08]"
                    )}
                  >
                    <span className="font-mono text-xs text-white">{s.name}</span>
                    {s.custom && (
                      <span className="ml-1.5 rounded bg-emerald-500/10 px-1 text-[9px] text-emerald-300">custom</span>
                    )}
                    <span className="block truncate text-[11px] text-[#666]">{s.description}</span>
                  </button>
                ))}
              </div>
            ))}
          </div>
        </div>

        <div className="min-w-0">
          {loadingContent ? (
            <Loader2 className="h-5 w-5 animate-spin text-[#666]" />
          ) : !editing ? (
            <div className="rounded-xl border border-dashed border-[#333] p-10 text-center text-sm text-[#777]">
              Pick a skill to read it, or create a new one.
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <input
                  value={editing.category}
                  onChange={(e) => setEditing({ ...editing, category: e.target.value.toLowerCase() })}
                  disabled={!editing.custom && !!editing.id}
                  className={cn(inputClass, "w-40 font-mono")}
                  placeholder="category"
                />
                <span className="text-[#555]">/</span>
                <input
                  value={editing.name}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value.toLowerCase() })}
                  disabled={!editing.custom && !!editing.id}
                  className={cn(inputClass, "w-56 font-mono")}
                  placeholder="name"
                />
                {!editing.custom && editing.id && (
                  <span className="rounded bg-white/[0.06] px-2 py-0.5 text-[11px] text-[#999]">built-in · read only</span>
                )}
              </div>
              <textarea
                value={editing.content}
                onChange={(e) => setEditing({ ...editing, content: e.target.value })}
                readOnly={!editing.custom}
                rows={24}
                spellCheck={false}
                className={cn(inputClass, "resize-y font-mono text-xs leading-relaxed", !editing.custom && "text-[#bbb]")}
              />
              <div className="flex flex-wrap items-center gap-2">
                {editing.custom ? (
                  <>
                    <button
                      onClick={() => void save()}
                      disabled={busy || !editing.category.trim() || !editing.name.trim()}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-white px-4 py-2 text-sm font-semibold text-black hover:opacity-90 disabled:opacity-40"
                    >
                      {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
                      {isNew ? "Create" : "Save"}
                    </button>
                    {editing.id && !isNew && (
                      <button
                        onClick={() => void remove()}
                        disabled={busy}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/30 px-3 py-2 text-sm text-red-300 hover:bg-red-500/10"
                      >
                        <Trash2 className="h-4 w-4" /> Delete
                      </button>
                    )}
                  </>
                ) : (
                  <button
                    onClick={() =>
                      setEditing({ ...editing, id: null, custom: true, category: "custom", name: `${editing.name}-custom` })
                    }
                    className="inline-flex items-center gap-1.5 rounded-lg border border-white/20 px-3 py-2 text-sm text-white hover:bg-white/[0.06]"
                  >
                    <Copy className="h-4 w-4" /> Duplicate as custom
                  </button>
                )}
                {message && (
                  <span className={cn("text-sm", message.ok ? "text-emerald-400" : "text-red-400")}>{message.text}</span>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
