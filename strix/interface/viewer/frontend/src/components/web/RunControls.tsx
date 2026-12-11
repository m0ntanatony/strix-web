import { useEffect, useRef, useState } from "react";
import {
  Download,
  FileText,
  Loader2,
  Pencil,
  Play,
  RotateCcw,
  ScrollText,
  Square,
  Trash2,
} from "lucide-react";
import {
  deleteScan,
  downloadUrl,
  fetchScanLog,
  renameScan,
  resumeScan,
  retryScan,
  stopScan,
  type DownloadFormat,
  type JobStatus,
  type LabRunMeta,
  type RunWebInfo,
} from "@/data/serverSource";
import { cn } from "@/lib/utils";

const LAB_KIND: Record<string, string> = {
  one_day: "1-day hunt",
  zero_day: "0-day hunt",
  watch_diff: "commit review",
  silent_fix: "silent-fix hunt",
};

/** Which project and versions a research-lab run is testing, and where they run. */
function LabStrip({ lab, preparing }: { lab: LabRunMeta; preparing: boolean }) {
  return (
    <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/[0.04] px-3 py-2 text-[12px]">
      <div className="flex flex-wrap items-center gap-2 text-[#ccc]">
        <span className="font-medium text-emerald-300">Lab · {LAB_KIND[lab.kind] ?? lab.kind}</span>
        <span>{lab.project_name}</span>
        {preparing && (
          <span className="inline-flex items-center gap-1 text-amber-300">
            <Loader2 className="h-3 w-3 animate-spin" /> bringing the app up
          </span>
        )}
      </div>
      <div className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 font-mono text-[11px] text-[#888]">
        {Object.entries(lab.slots).map(([slot, sha]) => (
          <span key={slot}>
            {slot} {sha.slice(0, 10)}
            {lab.urls[slot] ? <span className="text-sky-300"> {lab.urls[slot]}</span> : " (source)"}
          </span>
        ))}
      </div>
    </div>
  );
}

const button =
  "inline-flex items-center gap-1.5 rounded-lg border border-[#333] px-3 py-1.5 text-xs font-medium text-[#ddd] transition-colors hover:border-[#555] hover:bg-white/[0.05] disabled:opacity-40";

const DOWNLOADS: { format: DownloadFormat; label: string }[] = [
  { format: "pdf", label: "PDF report" },
  { format: "md", label: "Markdown report" },
  { format: "json", label: "Findings (JSON)" },
  { format: "sarif", label: "Findings (SARIF)" },
];

/**
 * Lifecycle controls for one run in the web UI: stop a live scan, resume an
 * interrupted one, open its process log, download reports, or delete it.
 */
export function RunControls({
  run,
  info,
  finished,
  onChanged,
  onOpenLog,
  onDeleted,
  onOpenRun,
}: {
  run: string;
  info: RunWebInfo | null;
  finished: boolean;
  onChanged: () => void;
  onOpenLog: () => void;
  onDeleted: () => void;
  /** Open a run this one spawned (a retry). */
  onOpenRun?: (name: string) => void;
}) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const active = info?.active ?? false;
  // The run name an action created (a retry), so the caller can open it.
  const lastRun = useRef<string | null>(null);

  const act = async (
    name: string,
    fn: () => Promise<{ ok: boolean; error?: string; data?: Record<string, unknown> }>
  ) => {
    setBusy(name);
    setError(null);
    const result = await fn();
    setBusy(null);
    lastRun.current = typeof result.data?.run === "string" ? result.data.run : null;
    if (!result.ok) setError(result.error ?? "Action failed.");
    else onChanged();
    return result.ok;
  };

  const lab = info?.job?.lab;
  return (
    <div className="space-y-2">
      {lab && <LabStrip lab={lab} preparing={info?.job?.state === "preparing"} />}
      <div className="flex flex-wrap items-center gap-2">
        {active && (
          <button
            className={cn(button, "border-red-500/40 text-red-300 hover:border-red-500/70")}
            disabled={busy !== null}
            onClick={() => {
              if (window.confirm("Stop this scan? Findings so far are kept and it can be resumed.")) {
                void act("stop", () => stopScan(run));
              }
            }}
          >
            {busy === "stop" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Square className="h-3.5 w-3.5" />}
            Stop scan
          </button>
        )}
        {!active && info?.resumable && (
          <button
            className={cn(button, "border-emerald-500/40 text-emerald-300 hover:border-emerald-500/70")}
            disabled={busy !== null}
            onClick={() => void act("resume", () => resumeScan(run))}
          >
            {busy === "resume" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            Resume
          </button>
        )}
        {!active && (info?.job?.request != null) && (
          <button
            className={button}
            disabled={busy !== null}
            title="Start the same scan again as a new run"
            onClick={async () => {
              const result = await act("retry", () => retryScan(run));
              if (result && lastRun.current && onOpenRun) onOpenRun(lastRun.current);
            }}
          >
            {busy === "retry" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RotateCcw className="h-3.5 w-3.5" />}
            Run again
          </button>
        )}
        <button
          className={button}
          disabled={busy !== null}
          onClick={async () => {
            const next = window.prompt("Name this scan", info?.job?.title ?? "");
            if (next === null) return;
            await act("rename", () => renameScan(run, next));
          }}
        >
          <Pencil className="h-3.5 w-3.5" /> Rename
        </button>
        {(info?.job?.has_log ?? false) && (
          <button className={button} onClick={onOpenLog}>
            <ScrollText className="h-3.5 w-3.5" /> Process log
          </button>
        )}
        <DownloadMenu run={run} finished={finished} />
        {!active && (
          <button
            className={cn(button, "ml-auto hover:text-red-300")}
            disabled={busy !== null}
            onClick={async () => {
              if (window.confirm(`Delete run "${run}" and all of its files? This cannot be undone.`)) {
                if (await act("delete", () => deleteScan(run))) onDeleted();
              }
            }}
          >
            {busy === "delete" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
            Delete
          </button>
        )}
      </div>
      {info?.stale && !info?.stop_reason && (
        <p className="text-xs text-amber-300/90">
          The scan process for this run is no longer running (the server or container may have restarted).
          Resume it to continue where it stopped.
        </p>
      )}
      {error && <p className="text-xs text-red-400">{error}</p>}
    </div>
  );
}

function DownloadMenu({ run, finished }: { run: string; finished: boolean }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);
  return (
    <div className="relative" ref={ref}>
      <button className={button} onClick={() => setOpen((o) => !o)}>
        <Download className="h-3.5 w-3.5" /> Download
      </button>
      {open && (
        <div className="absolute left-0 z-50 mt-1.5 w-56 overflow-hidden rounded-lg border border-[#333] bg-[#0a0a0a] py-1 shadow-2xl">
          {!finished && (
            <p className="px-3 py-1.5 text-[11px] text-[#777]">The scan is still running; reports are partial.</p>
          )}
          {DOWNLOADS.map((d) => (
            <a
              key={d.format}
              href={downloadUrl(run, d.format)}
              onClick={() => setOpen(false)}
              className="flex items-center gap-2 px-3 py-2 text-sm text-[#ccc] hover:bg-white/[0.06] hover:text-white"
            >
              <FileText className="h-3.5 w-3.5 text-[#777]" />
              {d.label}
            </a>
          ))}
        </div>
      )}
    </div>
  );
}

/** The log view keeps about the last MB; older text is in the file. */
const LOG_KEEP_CHARS = 1_000_000;

function keepTail(text: string): string {
  if (text.length <= LOG_KEEP_CHARS) return text;
  const cut = text.indexOf("\n", text.length - LOG_KEEP_CHARS);
  return text.slice(cut >= 0 ? cut + 1 : text.length - LOG_KEEP_CHARS);
}

/** Tails a web-launched scan's stdout/stderr, polling while it is active. */
export function ScanLogView({ run, embedded = false }: { run: string; embedded?: boolean }) {
  const [log, setLog] = useState("");
  const [job, setJob] = useState<JobStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [follow, setFollow] = useState(true);
  const preRef = useRef<HTMLPreElement>(null);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    // Where the text held so far ends in the file: each poll fetches only what follows.
    let offset: number | null = null;
    setLog("");
    const tick = async () => {
      if (document.hidden) {
        timer = setTimeout(tick, 2000);
        return;
      }
      try {
        const data = await fetchScanLog(run, offset);
        if (cancelled) return;
        offset = data.offset;
        if (data.reset) setLog(data.log);
        else if (data.log) setLog((prev) => keepTail(prev + data.log));
        setJob(data.job);
        setError(null);
        if (data.job?.active) timer = setTimeout(tick, 2000);
      } catch {
        if (!cancelled) {
          setError("Could not load the log.");
          timer = setTimeout(tick, 4000);
        }
      }
    };
    void tick();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [run]);

  useEffect(() => {
    if (follow && preRef.current) preRef.current.scrollTop = preRef.current.scrollHeight;
  }, [log, follow]);

  const state = job?.active ? "running" : (job?.state ?? "unknown");
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        {!embedded && (
          <>
            <ScrollText className="w-5 h-5 text-[#888]" aria-hidden="true" />
            <h1 className="text-2xl font-semibold text-white">Process log</h1>
            <span className="font-mono text-sm text-[#888]">{run}</span>
          </>
        )}
        <span
          className={cn(
            "rounded-full px-2 py-0.5 text-[11px] font-semibold capitalize",
            job?.active ? "bg-emerald-500/10 text-emerald-300" : "bg-white/[0.06] text-[#aaa]"
          )}
        >
          {state}
          {!job?.active && job?.exit_code != null ? ` (exit ${job.exit_code})` : ""}
        </span>
        <label className="ml-auto inline-flex items-center gap-1.5 text-xs text-[#888]">
          <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} />
          Follow
        </label>
      </div>
      {error && <p className="text-sm text-red-400">{error}</p>}
      <pre
        ref={preRef}
        className="h-[65vh] overflow-auto rounded-xl border border-[#222] bg-[#050505] p-4 font-mono text-xs leading-relaxed text-[#bbb] whitespace-pre-wrap break-words"
      >
        {log || (job?.active ? "Waiting for output…" : "No output.")}
      </pre>
    </div>
  );
}
