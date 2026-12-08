import { useEffect, useState } from "react";
import {
  Check,
  EyeOff,
  Loader2,
  Rocket,
  RotateCw,
  Save,
  TriangleAlert,
} from "lucide-react";
import {
  followUpIssue,
  hideIssue,
  ISSUE_STATUSES,
  ISSUE_STATUS_LABELS,
  updateIssue,
  type IssueStatus,
} from "@/data/serverSource";
import type { Vulnerability } from "@/types/issues";
import { cn } from "@/lib/utils";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

const control =
  "rounded-lg border border-[#333] bg-black px-3 py-2 text-sm text-white outline-none focus:border-[#666]";

const FOLLOW_UPS = [
  {
    kind: "retest" as const,
    label: "Retest",
    icon: RotateCw,
    blurb: "Start a scan that only checks whether this still reproduces.",
  },
  {
    kind: "escalate" as const,
    label: "Escalate",
    icon: Rocket,
    blurb:
      "Start a scan that reproduces this, then pushes it as far as it really goes and chains what it unlocks, inside the same scope.",
  },
];

/**
 * Triage panel for one finding in the web UI: correct what the agents reported,
 * record where it stands, and start a follow-up scan aimed at it.
 *
 * Edits never touch the scan's own ``vulnerabilities.json``; the server keeps
 * them alongside the run and merges them in, so the agents' original wording
 * stays recoverable.
 */
export default function IssueTriage({
  issue,
  run,
  onChanged,
  onOpenRun,
}: {
  issue: Vulnerability;
  run: string | null;
  onChanged: () => void;
  onOpenRun?: (name: string) => void;
}) {
  const overlay = issue.web ?? null;
  const [severity, setSeverity] = useState(issue.severity);
  const [status, setStatus] = useState<IssueStatus>(deriveStatus(issue));
  const [note, setNote] = useState(issue.note ?? "");
  const [extra, setExtra] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  // A poll can replace the finding object while the panel is open.
  useEffect(() => {
    setSeverity(issue.severity);
    setStatus(deriveStatus(issue));
    setNote(issue.note ?? "");
  }, [issue]);

  const dirty =
    severity !== issue.severity || status !== deriveStatus(issue) || note !== (issue.note ?? "");

  const act = async (
    name: string,
    fn: () => Promise<{ ok: boolean; error?: string; data?: Record<string, unknown> }>,
    done: string
  ) => {
    setBusy(name);
    setMessage(null);
    const result = await fn();
    setBusy(null);
    if (!result.ok) {
      setMessage({ ok: false, text: result.error ?? "That did not work." });
      return null;
    }
    setMessage({ ok: true, text: done });
    onChanged();
    return result.data ?? {};
  };

  const original = overlay?.original ?? {};
  const originalSeverity = typeof original.severity === "string" ? original.severity : null;

  return (
    <section
      aria-label="Triage"
      className="space-y-4 rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-4"
    >
      <div className="flex flex-wrap items-end gap-3">
        <label className="space-y-1">
          <span className="block text-xs font-medium text-[#999]">Severity</span>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value as Vulnerability["severity"])}
            className={cn(control, "capitalize")}
          >
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label className="space-y-1">
          <span className="block text-xs font-medium text-[#999]">Triage status</span>
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value as IssueStatus)}
            className={control}
          >
            {ISSUE_STATUSES.map((s) => (
              <option key={s} value={s}>
                {ISSUE_STATUS_LABELS[s]}
              </option>
            ))}
          </select>
        </label>
        <button
          onClick={() =>
            void act("save", () => updateIssue(run, issue.id, { severity, status, note }), "Saved.")
          }
          disabled={!dirty || busy !== null}
          className="inline-flex items-center gap-1.5 rounded-lg bg-white px-4 py-2 text-sm font-semibold text-black transition-opacity hover:opacity-90 disabled:opacity-40"
        >
          {busy === "save" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
          Save
        </button>
        <button
          onClick={() => {
            if (window.confirm("Hide this finding from the run? You can bring it back from Issues.")) {
              void act("hide", () => hideIssue(run, issue.id, true), "Hidden.");
            }
          }}
          disabled={busy !== null}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#333] px-3 py-2 text-xs text-[#aaa] transition-colors hover:border-[#555] hover:text-white"
        >
          {busy === "hide" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <EyeOff className="h-3.5 w-3.5" />}
          Not a finding
        </button>
      </div>

      {originalSeverity && originalSeverity !== issue.severity && (
        <p className="flex items-center gap-1.5 text-xs text-amber-300/90">
          <TriangleAlert className="h-3.5 w-3.5" aria-hidden="true" />
          The scan reported this as <span className="capitalize">{originalSeverity}</span>; you changed it.
        </p>
      )}

      <label className="block space-y-1">
        <span className="block text-xs font-medium text-[#999]">Triage note</span>
        <textarea
          value={note}
          onChange={(e) => setNote(e.target.value)}
          rows={2}
          placeholder="What you verified, who it was reported to, why the severity changed…"
          className={cn(control, "w-full resize-y")}
        />
      </label>

      <div className="space-y-2 border-t border-[#222] pt-4">
        <p className="text-xs font-medium text-[#999]">Follow-up scan</p>
        <textarea
          value={extra}
          onChange={(e) => setExtra(e.target.value)}
          rows={2}
          placeholder="Optional: anything to tell the follow-up agents (a test account, an angle to try first)."
          className={cn(control, "w-full resize-y text-xs")}
        />
        <div className="flex flex-wrap gap-2">
          {FOLLOW_UPS.map((f) => (
            <button
              key={f.kind}
              title={f.blurb}
              disabled={busy !== null}
              onClick={async () => {
                const data = await act(
                  f.kind,
                  () => followUpIssue(run, issue.id, f.kind, extra.trim() || undefined),
                  `Started a ${f.label.toLowerCase()} scan.`
                );
                const name = typeof data?.run === "string" ? data.run : null;
                if (name && onOpenRun) onOpenRun(name);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/20 px-3 py-2 text-sm text-white transition-colors hover:bg-white/[0.06] disabled:opacity-40"
            >
              {busy === f.kind ? <Loader2 className="h-4 w-4 animate-spin" /> : <f.icon className="h-4 w-4" />}
              {f.label}
            </button>
          ))}
        </div>
        <p className="text-[11px] text-[#666]">{FOLLOW_UPS[1].blurb}</p>
        {(overlay?.follow_ups ?? []).length > 0 && (
          <ul className="space-y-1 pt-1">
            {(overlay?.follow_ups ?? []).map((f) => (
              <li key={f.run} className="text-xs text-[#999]">
                <button
                  onClick={() => onOpenRun?.(f.run)}
                  className="font-mono text-[#bbb] underline-offset-2 hover:text-white hover:underline"
                >
                  {f.run}
                </button>
                <span className="ml-2 capitalize text-[#666]">{f.kind}</span>
              </li>
            ))}
          </ul>
        )}
      </div>

      {message && (
        <p className={cn("flex items-center gap-1.5 text-sm", message.ok ? "text-emerald-400" : "text-red-400")}>
          {message.ok && <Check className="h-4 w-4" />}
          {message.text}
        </p>
      )}
    </section>
  );
}

/** The operator's own triage status; "open" until they set one. */
function deriveStatus(issue: Vulnerability): IssueStatus {
  const current = issue.triage_status ?? "";
  return (ISSUE_STATUSES as readonly string[]).includes(current)
    ? (current as IssueStatus)
    : "open";
}
