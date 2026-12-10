import { useMemo, useState } from "react";
import { FlaskConical, LogOut, Plus, Search, Settings } from "lucide-react";
import type { LabRunMeta, PendingJob, RunListEntry, RunsPayload } from "@/data/serverSource";
import { runTitle } from "@/lib/target-utils";
import { cn } from "@/lib/utils";

/**
 * Web UI left rail, laid out like a chat app: "New scan" on top, every scan as
 * a conversation (newest first, running ones pinned), settings and the signed-in
 * user at the bottom. Selecting a scan opens it in the main pane.
 */

interface Item {
  name: string;
  title: string;
  subtitle: string;
  when: string | null;
  state: "running" | "starting" | "failed" | "done" | "stopped";
  counts: { critical: number; high: number; medium: number; low: number } | null;
  lab: string | null;
}

const LAB_KIND: Record<string, string> = {
  one_day: "1-day",
  zero_day: "0-day",
  watch_diff: "commit review",
  silent_fix: "silent fix",
};

function labLabel(lab: LabRunMeta | null | undefined): string | null {
  return lab ? `lab ${LAB_KIND[lab.kind] ?? lab.kind}` : null;
}

function timeAgo(iso: string | null): string | null {
  if (!iso) return null;
  const d = new Date(iso.trim().replace(" UTC", "Z").replace(" ", "T"));
  if (Number.isNaN(d.getTime())) return null;
  const mins = Math.floor((Date.now() - d.getTime()) / 60000);
  if (mins < 1) return "now";
  if (mins < 60) return `${mins}m`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d`;
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

function fromRun(run: RunListEntry): Item {
  const state: Item["state"] = run.active
    ? "running"
    : run.status === "completed"
      ? "done"
      : run.status === "failed"
        ? "failed"
        : run.finished
          ? "stopped"
          : "running";
  return {
    name: run.name,
    title: run.title || runTitle(run.target, run.name),
    subtitle: [run.scan_mode, run.active ? "running" : run.status].filter(Boolean).join(" · "),
    when: run.start_time,
    state,
    counts: run.severity_counts,
    lab: labLabel(run.lab),
  };
}

function fromPending(job: PendingJob): Item {
  return {
    name: job.name,
    title: job.title || runTitle(job.target, job.name),
    subtitle:
      job.state === "preparing"
        ? "bringing the lab app up…"
        : job.active
          ? "starting…"
          : job.state === "stopped"
            ? "cancelled"
            : job.error
              ? `failed: ${job.error}`
              : `failed to start${job.exit_code != null ? ` (exit ${job.exit_code})` : ""}`,
    when: job.started_at,
    state: job.active ? "starting" : job.state === "stopped" ? "stopped" : "failed",
    counts: null,
    lab: labLabel(job.lab),
  };
}

const DOT: Record<Item["state"], string> = {
  running: "bg-emerald-400 animate-pulse",
  starting: "bg-amber-300 animate-pulse",
  failed: "bg-red-500",
  stopped: "bg-amber-500/70",
  done: "bg-[#555]",
};

export default function WebSidebar({
  runs,
  activeRun,
  newScanActive,
  settingsActive,
  labActive,
  username,
  onSelectRun,
  onNewScan,
  onSettings,
  onLab,
  onLogout,
}: {
  runs: RunsPayload | null;
  activeRun: string | null;
  newScanActive: boolean;
  settingsActive: boolean;
  labActive: boolean;
  username: string | null;
  onSelectRun: (name: string) => void;
  onNewScan: () => void;
  onSettings: () => void;
  onLab: () => void;
  onLogout: () => void;
}) {
  const [query, setQuery] = useState("");

  const items = useMemo(() => {
    const all = [...(runs?.pending ?? []).map(fromPending), ...(runs?.runs ?? []).map(fromRun)];
    const q = query.trim().toLowerCase();
    const filtered = q
      ? all.filter((i) => i.title.toLowerCase().includes(q) || i.name.toLowerCase().includes(q))
      : all;
    const live = filtered.filter((i) => i.state === "running" || i.state === "starting");
    const rest = filtered.filter((i) => !(i.state === "running" || i.state === "starting"));
    return { live, rest };
  }, [runs, query]);

  return (
    <aside className="sticky top-0 hidden h-screen w-[280px] flex-shrink-0 flex-col border-r border-white/[0.08] bg-[#050505] lg:flex">
      <div className="flex items-center gap-2 px-4 pt-4 pb-3">
        <img src="./logo.png" alt="" className="h-7 w-9 object-cover" />
        <span className="text-[15px] font-semibold text-white">Strix</span>
        <span className="rounded bg-white/[0.08] px-1.5 py-0.5 text-[10px] font-medium text-[#888]">Web</span>
      </div>

      <div className="px-3">
        <button
          onClick={onNewScan}
          className={cn(
            "flex w-full items-center gap-2 rounded-lg border px-3 py-2 text-sm font-medium transition-colors",
            newScanActive
              ? "border-white/30 bg-white/[0.1] text-white"
              : "border-white/[0.12] text-[#ddd] hover:bg-white/[0.06]"
          )}
        >
          <Plus className="h-4 w-4" /> New scan
        </button>
        <div className="relative mt-3">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#555]" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search scans"
            className="w-full rounded-lg border border-white/[0.08] bg-transparent py-1.5 pl-8 pr-2 text-[13px] text-white outline-none placeholder:text-[#555] focus:border-white/20"
          />
        </div>
      </div>

      <nav className="mt-3 flex-1 overflow-y-auto px-2 pb-4 scrollbar-thin">
        {items.live.length > 0 && <Section label="Running" />}
        {items.live.map((item) => (
          <Row key={item.name} item={item} active={item.name === activeRun} onClick={() => onSelectRun(item.name)} />
        ))}
        {items.rest.length > 0 && <Section label="Scans" />}
        {items.rest.map((item) => (
          <Row key={item.name} item={item} active={item.name === activeRun} onClick={() => onSelectRun(item.name)} />
        ))}
        {runs && items.live.length + items.rest.length === 0 && (
          <p className="px-3 py-6 text-center text-xs text-[#555]">
            {query ? "No matching scans." : "No scans yet."}
          </p>
        )}
      </nav>

      <div className="border-t border-white/[0.08] p-2">
        <button
          onClick={onLab}
          className={cn(
            "flex w-full items-center gap-2 rounded-md px-3 py-2 text-[13px] transition-colors",
            labActive ? "bg-white/[0.1] text-white" : "text-[#999] hover:bg-white/[0.06] hover:text-white"
          )}
        >
          <FlaskConical className="h-4 w-4" /> Research lab
        </button>
        <button
          onClick={onSettings}
          className={cn(
            "flex w-full items-center gap-2 rounded-md px-3 py-2 text-[13px] transition-colors",
            settingsActive ? "bg-white/[0.1] text-white" : "text-[#999] hover:bg-white/[0.06] hover:text-white"
          )}
        >
          <Settings className="h-4 w-4" /> Settings
        </button>
        <div className="flex items-center gap-2 px-3 py-2">
          <span className="flex h-5 w-5 items-center justify-center rounded-full bg-gradient-to-br from-emerald-400 to-cyan-500 text-[9px] font-semibold text-white">
            {(username ?? "A")[0]?.toUpperCase()}
          </span>
          <span className="flex-1 truncate text-[13px] text-[#ccc]">{username ?? "admin"}</span>
          <button onClick={onLogout} title="Sign out" className="text-[#666] transition-colors hover:text-red-400">
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </aside>
  );
}

function Section({ label }: { label: string }) {
  return <div className="px-3 pb-1 pt-3 text-[11px] font-medium uppercase tracking-wide text-[#555]">{label}</div>;
}

function Row({ item, active, onClick }: { item: Item; active: boolean; onClick: () => void }) {
  const ago = timeAgo(item.when);
  const sev = item.counts;
  return (
    <button
      onClick={onClick}
      className={cn(
        "group flex w-full items-start gap-2.5 rounded-lg px-3 py-2 text-left transition-colors",
        active ? "bg-white/[0.1]" : "hover:bg-white/[0.05]"
      )}
    >
      <span className={cn("mt-1.5 h-2 w-2 flex-shrink-0 rounded-full", DOT[item.state])} />
      <span className="min-w-0 flex-1">
        <span className="flex items-baseline gap-2">
          <span className={cn("flex-1 truncate text-[13px] font-medium", active ? "text-white" : "text-[#ddd]")}>
            {item.title}
          </span>
          {ago && <span className="flex-shrink-0 text-[11px] text-[#555]">{ago}</span>}
        </span>
        <span className="mt-0.5 flex items-center gap-2">
          {item.lab && (
            <span className="flex-shrink-0 rounded bg-emerald-500/10 px-1 text-[10px] text-emerald-300">{item.lab}</span>
          )}
          <span className="flex-1 truncate text-[11px] capitalize text-[#666]">{item.subtitle}</span>
          {sev && (
            <span className="flex flex-shrink-0 items-center gap-1.5 text-[10px] tabular-nums">
              {sev.critical > 0 && <span className="text-red-500">{sev.critical}C</span>}
              {sev.high > 0 && <span className="text-orange-500">{sev.high}H</span>}
              {sev.medium > 0 && <span className="text-yellow-500">{sev.medium}M</span>}
              {sev.low > 0 && <span className="text-blue-400">{sev.low}L</span>}
            </span>
          )}
        </span>
      </span>
    </button>
  );
}
