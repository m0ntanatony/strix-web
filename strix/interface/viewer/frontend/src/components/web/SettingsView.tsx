import { useEffect, useMemo, useState } from "react";
import { Check, ChevronDown, Loader2, Settings as SettingsIcon } from "lucide-react";
import { fetchSettings, saveSettings, type SettingField } from "@/data/serverSource";
import { cn } from "@/lib/utils";
import { Card } from "@/components/web/LaunchScanView";
import McpSettings from "@/components/web/McpSettings";
import SkillsSettings from "@/components/web/SkillsSettings";

const inputClass =
  "w-full rounded-lg border border-[#333] bg-black px-3 py-2 text-sm text-white outline-none placeholder:text-[#555] focus:border-[#666] disabled:opacity-50";

function toText(value: unknown): string {
  if (value == null) return "";
  if (typeof value === "string") return value;
  return JSON.stringify(value);
}

/**
 * Edits the Strix configuration file (`~/.strix/cli-config.json`) that every
 * scan reads. Secrets are write-only: the server reports only whether one is
 * set, so leaving a secret field empty keeps its stored value.
 */
type SettingsTab = "general" | "mcp" | "skills";

export default function SettingsView() {
  const [tab, setTab] = useState<SettingsTab>("general");
  return (
    <div className="space-y-6">
      <div>
        <div className="flex items-center gap-2">
          <SettingsIcon className="w-5 h-5 text-[#888]" aria-hidden="true" />
          <h1 className="text-2xl font-semibold text-white">Settings</h1>
        </div>
      </div>
      <div className="flex gap-6 border-b border-[#2a2a2a]">
        {(
          [
            ["general", "General"],
            ["mcp", "MCP servers"],
            ["skills", "Skills"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            onClick={() => setTab(id)}
            className={cn(
              "relative pb-2.5 text-sm font-semibold transition-colors",
              tab === id ? "text-white" : "text-[#666] hover:text-white"
            )}
          >
            {label}
            {tab === id && <span className="absolute inset-x-0 bottom-0 h-0.5 rounded-full bg-white" />}
          </button>
        ))}
      </div>
      {tab === "general" ? <GeneralSettings /> : tab === "mcp" ? <McpSettings /> : <SkillsSettings />}
    </div>
  );
}

function GeneralSettings() {
  const [fields, setFields] = useState<SettingField[] | null>(null);
  const [path, setPath] = useState("");
  const [loadError, setLoadError] = useState<string | null>(null);
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [cleared, setCleared] = useState<Set<string>>(new Set());
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const load = async () => {
    try {
      const data = await fetchSettings();
      setFields(data.fields);
      setPath(data.path);
      setDraft({});
      setCleared(new Set());
      setLoadError(null);
    } catch {
      setLoadError("Could not load settings.");
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const groups = useMemo(() => {
    const visible = (fields ?? []).filter((f) => showAdvanced || f.essential);
    const out = new Map<string, SettingField[]>();
    for (const f of visible) {
      const list = out.get(f.group_label) ?? [];
      list.push(f);
      out.set(f.group_label, list);
    }
    return [...out.entries()];
  }, [fields, showAdvanced]);

  const dirty = Object.keys(draft).length > 0 || cleared.size > 0;

  const save = async () => {
    if (!fields || saving) return;
    const values: Record<string, unknown> = {};
    for (const key of cleared) values[key] = null;
    for (const [key, raw] of Object.entries(draft)) {
      const field = fields.find((f) => f.key === key);
      if (!field) continue;
      if (field.secret && raw === "") continue; // keep the stored secret
      values[key] = raw === "" ? null : raw;
    }
    setSaving(true);
    setSaved(false);
    const result = await saveSettings(values);
    setSaving(false);
    setErrors(result.errors);
    if (result.ok) {
      setSaved(true);
      await load();
    }
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <p className="text-sm text-[#888]">
          Applied to every scan started after you save. Stored in{" "}
          <code className="font-mono text-[#aaa]">{path || "~/.strix/cli-config.json"}</code>.
        </p>
      </div>

      {loadError && <p className="text-sm text-red-400">{loadError}</p>}
      {!fields && !loadError && <Loader2 className="h-5 w-5 animate-spin text-[#666]" />}

      {groups.map(([label, list]) => (
        <Card key={label}>
          <h2 className="text-sm font-semibold text-white">{label}</h2>
          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
            {list.map((f) => (
              <SettingInput
                key={f.key}
                field={f}
                value={draft[f.key]}
                cleared={cleared.has(f.key)}
                error={errors[f.key]}
                onChange={(v) => {
                  setSaved(false);
                  setDraft((d) => ({ ...d, [f.key]: v }));
                  setCleared((c) => {
                    const next = new Set(c);
                    next.delete(f.key);
                    return next;
                  });
                }}
                onClear={() => {
                  setSaved(false);
                  setDraft((d) => {
                    const next = { ...d };
                    delete next[f.key];
                    return next;
                  });
                  setCleared((c) => new Set(c).add(f.key));
                }}
              />
            ))}
          </div>
        </Card>
      ))}

      {fields && (
        <button
          type="button"
          onClick={() => setShowAdvanced((v) => !v)}
          className="inline-flex items-center gap-1.5 text-sm text-[#888] hover:text-white transition-colors"
        >
          <ChevronDown className={cn("h-4 w-4 transition-transform", showAdvanced && "rotate-180")} />
          {showAdvanced ? "Hide advanced settings" : `Show all ${fields.length} settings`}
        </button>
      )}

      {fields && (
        <div className="sticky bottom-4 flex items-center gap-3">
          <button
            onClick={() => void save()}
            disabled={!dirty || saving}
            className="inline-flex items-center gap-2 rounded-lg bg-white px-5 py-2.5 text-sm font-semibold text-black shadow-xl transition-opacity hover:opacity-90 disabled:opacity-40"
          >
            {saving && <Loader2 className="h-4 w-4 animate-spin" />}
            Save settings
          </button>
          {saved && (
            <span className="inline-flex items-center gap-1 text-sm text-emerald-400">
              <Check className="h-4 w-4" /> Saved
            </span>
          )}
          {Object.keys(errors).length > 0 && (
            <span className="text-sm text-red-400">Fix the highlighted fields.</span>
          )}
        </div>
      )}
    </div>
  );
}

function SettingInput({
  field,
  value,
  cleared,
  error,
  onChange,
  onClear,
}: {
  field: SettingField;
  value: string | undefined;
  cleared: boolean;
  error?: string;
  onChange: (value: string) => void;
  onClear: () => void;
}) {
  const stored = field.secret ? "" : toText(field.value);
  const current = value ?? (cleared ? "" : stored);
  const defaultText = field.default == null || field.default === "" ? null : toText(field.default);
  const placeholder = field.secret
    ? field.is_set && !cleared
      ? "•••••••• (set — type to replace)"
      : "Not set"
    : defaultText
      ? `Default: ${defaultText}`
      : "Not set";

  let control;
  if (field.kind === "bool") {
    control = (
      <select value={current} onChange={(e) => onChange(e.target.value)} className={inputClass}>
        <option value="">{defaultText != null ? `Default (${defaultText})` : "Default"}</option>
        <option value="true">true</option>
        <option value="false">false</option>
      </select>
    );
  } else if (field.kind === "choice" && field.choices) {
    control = (
      <select value={current} onChange={(e) => onChange(e.target.value)} className={inputClass}>
        <option value="">{defaultText != null ? `Default (${defaultText})` : "Default"}</option>
        {field.choices.map((c) => (
          <option key={c} value={c}>
            {c}
          </option>
        ))}
      </select>
    );
  } else {
    control = (
      <input
        type={field.secret ? "password" : "text"}
        value={current}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        autoComplete="off"
        spellCheck={false}
        className={cn(inputClass, "font-mono", error && "border-red-500/60")}
      />
    );
  }

  const removable = (field.is_set && !cleared) || value !== undefined;
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-2">
        <span className="font-mono text-xs font-medium text-[#ddd]">{field.key}</span>
        {field.env_override && (
          <span
            className="rounded px-1.5 py-0.5 text-[10px] font-medium text-amber-300 bg-amber-500/10"
            title="An environment variable of the server overrides this value in every scan."
          >
            env override
          </span>
        )}
        {removable && (
          <button
            type="button"
            onClick={onClear}
            className="ml-auto text-[11px] text-[#666] hover:text-red-400 transition-colors"
          >
            Clear
          </button>
        )}
      </div>
      {control}
      {error ? (
        <span className="block text-xs text-red-400">{error}</span>
      ) : field.description ? (
        <span className="block text-xs text-[#666]">{field.description}</span>
      ) : null}
    </div>
  );
}
