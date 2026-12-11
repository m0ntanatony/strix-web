import { useRef, useState, type ReactNode } from "react";
import { CircleAlert, FlaskConical, Pencil } from "lucide-react";
import { renameScan, type RunWebInfo } from "@/data/serverSource";
import { cn } from "@/lib/utils";
import { RunActions } from "@/components/web/RunControls";

const LAB_KIND: Record<string, string> = {
  one_day: "1-day hunt",
  zero_day: "0-day hunt",
  watch_diff: "commit review",
  silent_fix: "silent-fix hunt",
};

/** Dot colour for the scan's state, the first thing the eye lands on. */
function stateDot(info: RunWebInfo | null, finished: boolean, status: string | null): string {
  if (info?.active && !finished) return "bg-emerald-400 animate-pulse";
  const s = (info?.status ?? status ?? "").toLowerCase();
  if (s === "failed" || s === "error") return "bg-red-400";
  if (s === "interrupted" || s === "stopped" || info?.stale) return "bg-amber-400";
  return "bg-[#555]";
}

/**
 * The top of a scan's workspace, kept to a few lines so the workspace below
 * gets the screen: title (click to rename) and facts, the actions as a small
 * toolbar, why it stopped as one line, then the tabs.
 */
export function ScanHeader({
  run,
  title,
  targets,
  facts,
  info,
  finished,
  status,
  tabs,
  onChanged,
  onDeleted,
  onOpenRun,
}: {
  run: string;
  title: string;
  targets: string[];
  /** Short facts after the targets: mode, duration, status. */
  facts: string[];
  info: RunWebInfo | null;
  finished: boolean;
  status: string | null;
  tabs: ReactNode;
  onChanged: () => void;
  onDeleted: () => void;
  onOpenRun?: (name: string) => void;
}) {
  const lab = info?.job?.lab;
  // A scan with no title of its own is named after its target: don't repeat it.
  const shownTargets = targets[0] === title ? targets.slice(1) : targets;
  return (
    <header className="space-y-3">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className={cn("h-2 w-2 flex-shrink-0 rounded-full", stateDot(info, finished, status))} aria-hidden="true" />
            <EditableTitle run={run} title={title} onChanged={onChanged} />
          </div>
          <p className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 pl-[18px] text-xs text-[#777]">
            {shownTargets.length > 0 && (
              <span className="max-w-[28rem] truncate font-mono text-[#999]" title={shownTargets.join("\n")}>
                {shownTargets.slice(0, 2).join(", ")}
                {shownTargets.length > 2 ? ` +${shownTargets.length - 2}` : ""}
              </span>
            )}
            {facts.map((f, i) => (
              <span key={f} className="flex items-center gap-2 capitalize">
                {(i > 0 || shownTargets.length > 0) && <span className="text-[#3a3a3a]">·</span>}
                {f}
              </span>
            ))}
            {lab && <LabChip lab={lab} preparing={info?.job?.state === "preparing"} />}
          </p>
        </div>
        <RunActions run={run} info={info} finished={finished} onChanged={onChanged} onDeleted={onDeleted} onOpenRun={onOpenRun} />
      </div>
      {info?.stop_reason ? (
        <StopLine reason={info.stop_reason} />
      ) : info?.stale ? (
        <StopLine
          reason={{
            title: "The scan process is gone",
            detail: "The server or container may have restarted. Resume it to continue where it stopped.",
          }}
        />
      ) : null}
      {tabs}
    </header>
  );
}

function EditableTitle({ run, title, onChanged }: { run: string; title: string; onChanged: () => void }) {
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(title);
  const [error, setError] = useState<string | null>(null);
  const saving = useRef(false);

  const save = async () => {
    if (saving.current) return;
    const next = value.trim();
    if (!next || next === title) {
      setEditing(false);
      return;
    }
    saving.current = true;
    const result = await renameScan(run, next);
    saving.current = false;
    if (!result.ok) {
      setError(result.error ?? "Not renamed.");
      return;
    }
    setError(null);
    setEditing(false);
    onChanged();
  };

  if (editing) {
    return (
      <span className="flex min-w-0 flex-1 items-center gap-2">
        <input
          autoFocus
          aria-label="Scan title"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          onBlur={() => void save()}
          onKeyDown={(e) => {
            if (e.key === "Enter") void save();
            if (e.key === "Escape") {
              setValue(title);
              setError(null);
              setEditing(false);
            }
          }}
          className="min-w-0 flex-1 rounded-md border border-[#444] bg-black px-2 py-0.5 text-lg font-semibold text-white outline-none focus:border-[#777]"
        />
        {error && <span className="flex-shrink-0 text-xs text-red-400">{error}</span>}
      </span>
    );
  }
  return (
    <button
      onClick={() => {
        setValue(title);
        setEditing(true);
      }}
      title="Rename"
      className="group flex min-w-0 items-center gap-2 rounded-md text-left"
    >
      <h1 className="truncate text-lg font-semibold leading-7 text-white">{title}</h1>
      <Pencil className="h-3.5 w-3.5 flex-shrink-0 text-[#555] opacity-0 transition-opacity group-hover:opacity-100" aria-hidden="true" />
    </button>
  );
}

function LabChip({
  lab,
  preparing,
}: {
  lab: NonNullable<NonNullable<RunWebInfo["job"]>["lab"]>;
  preparing: boolean;
}) {
  const [open, setOpen] = useState(false);
  const slots = Object.entries(lab.slots);
  return (
    <span className="relative flex items-center gap-2">
      <span className="text-[#3a3a3a]">·</span>
      <button
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="inline-flex items-center gap-1 rounded-full border border-emerald-500/25 bg-emerald-500/[0.06] px-2 py-px text-[11px] text-emerald-300 hover:border-emerald-500/50"
      >
        <FlaskConical className="h-3 w-3" aria-hidden="true" />
        {LAB_KIND[lab.kind] ?? lab.kind} · {lab.project_name}
        {preparing && <span className="text-amber-300"> · starting</span>}
      </button>
      {open && (
        <span className="absolute left-3 top-6 z-40 w-max max-w-[32rem] rounded-lg border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 font-mono text-[11px] leading-5 text-[#999] shadow-2xl">
          {slots.map(([slot, sha]) => (
            <span key={slot} className="block">
              {slot} {sha.slice(0, 10)}
              {lab.urls[slot] ? <span className="text-sky-300"> {lab.urls[slot]}</span> : " (source)"}
            </span>
          ))}
        </span>
      )}
    </span>
  );
}

function StopLine({ reason }: { reason: { title: string; detail: string } }) {
  const [open, setOpen] = useState(false);
  const recurring = /turn limit|Spending limit|stalled/.test(reason.title);
  return (
    <div className="rounded-lg border border-amber-500/20 bg-amber-500/[0.05] px-3 py-1.5 text-xs">
      <button
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full min-w-0 items-center gap-2 text-left"
      >
        <CircleAlert className="h-3.5 w-3.5 flex-shrink-0 text-amber-400" aria-hidden="true" />
        <span className="flex-shrink-0 font-medium text-amber-200">{reason.title}</span>
        {reason.detail && <span className={cn("min-w-0 text-[#999]", !open && "truncate")}>{reason.detail}</span>}
      </button>
      {open && recurring && (
        <p className="mt-1 pl-[22px] leading-relaxed text-[#888]">
          Turn and spending allowances cover one run of the process, so resuming gives the scan a full
          allowance again and it stops on reaching that one too. Raise the limit to get past it, rather than
          resuming repeatedly.
        </p>
      )}
    </div>
  );
}

/** Underline tabs: small, with counts as quiet badges. */
export function ScanTabs<T extends string>({
  tabs,
  active,
  onSelect,
}: {
  tabs: { id: T; label: string; count?: number; live?: boolean }[];
  active: T;
  onSelect: (id: T) => void;
}) {
  return (
    <nav role="tablist" className="flex gap-1 border-b border-[#1f1f1f]">
      {tabs.map((t) => {
        const on = t.id === active;
        return (
          <button
            key={t.id}
            role="tab"
            aria-selected={on}
            onClick={() => onSelect(t.id)}
            className={cn(
              "relative -mb-px flex items-center gap-1.5 border-b-2 px-2.5 pb-2 pt-1 text-[13px] font-medium transition-colors",
              on ? "border-white text-white" : "border-transparent text-[#777] hover:text-[#ddd]"
            )}
          >
            {t.label}
            {t.count != null && t.count > 0 && (
              <span
                className={cn(
                  "rounded-full px-1.5 text-[10.5px] leading-4 tabular-nums",
                  on ? "bg-white/[0.14] text-white" : "bg-white/[0.06] text-[#999]"
                )}
              >
                {t.count}
              </span>
            )}
            {t.live && <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" aria-label="live" />}
          </button>
        );
      })}
    </nav>
  );
}
