import { useEffect, useState } from "react";
import {
  Check,
  EyeOff,
  Loader2,
  MessageSquare,
  PenLine,
  Rocket,
  RotateCw,
  Save,
  Send,
  Trash2,
  TriangleAlert,
  Wand2,
} from "lucide-react";
import {
  commentOnIssue,
  deleteIssueComment,
  followUpIssue,
  hideIssue,
  ISSUE_STATUSES,
  ISSUE_STATUS_LABELS,
  updateIssue,
  type IssueStatus,
} from "@/data/serverSource";
import type { Vulnerability } from "@/types/issues";
import { formatTimeAgo } from "@/lib/utils";
import { cn } from "@/lib/utils";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

const control =
  "rounded-lg border border-[#333] bg-black px-3 py-2 text-sm text-white outline-none focus:border-[#666]";

const FOLLOW_UPS = [
  {
    kind: "retest" as const,
    label: "Retest",
    icon: RotateCw,
    blurb: "Ask the scan to reproduce this again and report whether it still holds.",
  },
  {
    kind: "escalate" as const,
    label: "Escalate",
    icon: Rocket,
    blurb:
      "Ask the scan to push this as far as it really goes and chain what it unlocks, inside the same scope.",
  },
];

type Activity = NonNullable<Vulnerability["web"]>["activity"][number];

/**
 * Triage panel for one finding: correct what the agents reported, keep a
 * thread of what was done about it, and hand more work on it back to the scan.
 *
 * Edits never touch the scan's own ``vulnerabilities.json``; the server keeps
 * them beside the run and merges them in, so the agents' original wording
 * stays recoverable.
 */
export default function IssueTriage({
  issue,
  run,
  onChanged,
}: {
  issue: Vulnerability;
  run: string | null;
  onChanged: () => void;
}) {
  const overlay = issue.web ?? null;
  const [severity, setSeverity] = useState(issue.severity);
  const [status, setStatus] = useState<IssueStatus>(deriveStatus(issue));
  const [comment, setComment] = useState("");
  const [extra, setExtra] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  // A poll can replace the finding object while the panel is open.
  useEffect(() => {
    setSeverity(issue.severity);
    setStatus(deriveStatus(issue));
  }, [issue]);

  const dirty = severity !== issue.severity || status !== deriveStatus(issue);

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

  const originalSeverity =
    typeof overlay?.original?.severity === "string" ? overlay.original.severity : null;
  const activity = overlay?.activity ?? [];

  return (
    <section
      aria-label="Triage"
      className="space-y-5 rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-4"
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
            void act("save", () => updateIssue(run, issue.id, { severity, status }), "Saved.")
          }
          disabled={!dirty || busy !== null}
          className="inline-flex items-center gap-1.5 rounded-lg bg-white px-4 py-2 text-sm font-semibold text-black transition-opacity hover:opacity-90 disabled:opacity-40"
        >
          {busy === "save" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
          Save
        </button>
        <button
          onClick={() => {
            if (window.confirm("Dismiss this finding? You can restore it from the Issues list.")) {
              void act("hide", () => hideIssue(run, issue.id, true), "Dismissed.");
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

      <div className="space-y-2 border-t border-[#222] pt-4">
        <p className="text-xs font-medium text-[#999]">Give this finding back to the scan</p>
        <textarea
          value={extra}
          onChange={(e) => setExtra(e.target.value)}
          rows={2}
          placeholder="Optional: anything to tell the agents (a test account, an angle to try first)."
          className={cn(control, "w-full resize-y text-xs")}
        />
        <div className="flex flex-wrap gap-2">
          {FOLLOW_UPS.map((f) => (
            <button
              key={f.kind}
              title={f.blurb}
              disabled={busy !== null}
              onClick={() =>
                void act(
                  f.kind,
                  () => followUpIssue(run, issue.id, f.kind, extra.trim() || undefined),
                  "Sent to the scan."
                ).then((data) => {
                  if (data) setExtra("");
                })
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/20 px-3 py-2 text-sm text-white transition-colors hover:bg-white/[0.06] disabled:opacity-40"
            >
              {busy === f.kind ? <Loader2 className="h-4 w-4 animate-spin" /> : <f.icon className="h-4 w-4" />}
              {f.label}
            </button>
          ))}
        </div>
        <p className="text-[11px] text-[#666]">
          The work goes to this scan's agents, so it keeps what they already know and the results
          land here. A finished scan is picked back up to do it.
        </p>
      </div>

      <div className="space-y-3 border-t border-[#222] pt-4">
        <p className="flex items-center gap-1.5 text-xs font-medium text-[#999]">
          <MessageSquare className="h-3.5 w-3.5" aria-hidden="true" />
          History
        </p>
        <Thread
          activity={activity}
          busy={busy}
          onDelete={(entry) =>
            void act("delete-comment", () => deleteIssueComment(run, issue.id, entry), "Deleted.")
          }
        />
        <div className="flex items-start gap-2">
          <textarea
            value={comment}
            onChange={(e) => setComment(e.target.value)}
            rows={2}
            placeholder="Add a comment: what you verified, who it went to, why the severity changed…"
            className={cn(control, "flex-1 resize-y")}
          />
          <button
            onClick={() =>
              void act("comment", () => commentOnIssue(run, issue.id, comment), "Added.").then(
                (data) => {
                  if (data) setComment("");
                }
              )
            }
            disabled={!comment.trim() || busy !== null}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#333] px-3 py-2 text-sm text-[#ddd] transition-colors hover:border-[#555] disabled:opacity-40"
          >
            {busy === "comment" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
            Comment
          </button>
        </div>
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

function Thread({
  activity,
  busy,
  onDelete,
}: {
  activity: Activity[];
  busy: string | null;
  onDelete: (entryId: string) => void;
}) {
  if (activity.length === 0) {
    return <p className="text-xs text-[#666]">Nothing recorded yet.</p>;
  }
  return (
    <ol className="space-y-2.5">
      {[...activity].reverse().map((entry) => (
        <li key={entry.id} className="group flex gap-2.5">
          <span className="mt-1 flex-shrink-0 text-[#555]">{iconFor(entry)}</span>
          <span className="min-w-0 flex-1">
            <span className="block text-sm text-[#ddd]">{describe(entry)}</span>
            <span className="text-[11px] text-[#666]">{formatTimeAgo(entry.at)}</span>
          </span>
          {entry.kind === "comment" && (
            <button
              onClick={() => onDelete(entry.id)}
              disabled={busy !== null}
              title="Delete comment"
              className="flex-shrink-0 text-[#555] opacity-0 transition-opacity hover:text-red-400 group-hover:opacity-100"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          )}
        </li>
      ))}
    </ol>
  );
}

function iconFor(entry: Activity) {
  const cls = "h-3.5 w-3.5";
  if (entry.kind === "comment") return <MessageSquare className={cls} />;
  if (entry.kind === "task") return <Wand2 className={cls} />;
  if (entry.kind === "dismissed" || entry.kind === "restored") return <EyeOff className={cls} />;
  return <PenLine className={cls} />;
}

function describe(entry: Activity): string {
  if (entry.kind === "comment") return entry.text ?? "";
  if (entry.kind === "dismissed") return "Dismissed as not a finding";
  if (entry.kind === "restored") return "Restored to the findings list";
  if (entry.kind === "task") {
    const how =
      entry.delivery === "resumed"
        ? "the scan was picked back up to do it"
        : "sent to the running scan";
    return `${entry.task === "escalate" ? "Escalation" : "Retest"} requested — ${how}`;
  }
  const changes = Object.entries(entry.changes ?? {});
  if (changes.length === 0) return "Edited";
  return changes
    .map(([field, [from, to]]) =>
      from == null || from === ""
        ? `${field} set to ${String(to)}`
        : `${field} ${String(from)} → ${String(to)}`
    )
    .join(", ");
}

/** The operator's own triage status; "open" until they set one. */
function deriveStatus(issue: Vulnerability): IssueStatus {
  const current = issue.triage_status ?? "";
  return (ISSUE_STATUSES as readonly string[]).includes(current)
    ? (current as IssueStatus)
    : "open";
}
