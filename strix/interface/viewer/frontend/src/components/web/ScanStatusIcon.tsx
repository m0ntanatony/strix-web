import { CircleCheck, CirclePause, CircleX, LoaderCircle } from "lucide-react";
import { cn } from "@/lib/utils";

export type ScanState = "running" | "starting" | "failed" | "stopped" | "done";

const ICONS: Record<ScanState, { Icon: typeof CircleCheck; className: string; label: string }> = {
  running: { Icon: LoaderCircle, className: "animate-spin text-emerald-400", label: "Running" },
  starting: { Icon: LoaderCircle, className: "animate-spin text-amber-300 [animation-duration:2s]", label: "Starting" },
  failed: { Icon: CircleX, className: "text-red-400", label: "Failed" },
  stopped: { Icon: CirclePause, className: "text-amber-400", label: "Stopped" },
  done: { Icon: CircleCheck, className: "text-emerald-500/70", label: "Finished" },
};

/** A scan's state as an icon in its colour: spinning while it works. */
export function ScanStatusIcon({ state, className }: { state: ScanState; className?: string }) {
  const { Icon, className: tone, label } = ICONS[state];
  return <Icon className={cn("h-3.5 w-3.5 flex-shrink-0", tone, className)} aria-label={label} role="img" />;
}

/** The state of a scan from what the run list and the run's own record say. */
export function scanState({
  active,
  finished,
  status,
  stale,
  starting,
}: {
  active?: boolean;
  finished?: boolean;
  status?: string | null;
  stale?: boolean;
  starting?: boolean;
}): ScanState {
  if (active && !finished) return starting ? "starting" : "running";
  const s = (status ?? "").toLowerCase();
  if (s === "failed" || s === "error") return "failed";
  if (s === "interrupted" || s === "stopped" || stale) return "stopped";
  return "done";
}
