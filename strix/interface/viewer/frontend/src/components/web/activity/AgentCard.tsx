import { Bot, Check, CircleSlash, Loader2, X } from "lucide-react";
import type { TranscriptEvent } from "@/data/serverSource";
import { asRecord, coerce } from "@/components/live/AgentTranscript";
import { cn } from "@/lib/utils";
import { isLive, type AgentIndex } from "./model";

export function StatusIcon({ status, className }: { status: string; className?: string }) {
  if (isLive(status)) {
    return status === "waiting" ? (
      <span className={cn("inline-flex h-3.5 w-3.5 items-center justify-center", className)}>
        <span className="h-2 w-2 rounded-full bg-yellow-400" />
      </span>
    ) : (
      <Loader2 className={cn("h-3.5 w-3.5 animate-spin text-blue-400", className)} />
    );
  }
  if (status === "completed") return <Check className={cn("h-3.5 w-3.5 text-emerald-400", className)} />;
  if (status === "failed" || status === "crashed") return <X className={cn("h-3.5 w-3.5 text-red-400", className)} />;
  return <CircleSlash className={cn("h-3.5 w-3.5 text-[#777]", className)} />;
}

export const STATUS_LABEL: Record<string, string> = {
  running: "Running",
  waiting: "Waiting",
  budget_paused: "Paused (budget)",
  completed: "Done",
  stopped: "Stopped",
  crashed: "Crashed",
  failed: "Failed",
};

/**
 * Where an agent started a sub-agent: its name and goal, how far it got, and how
 * much its own sub-agents did. Clicking opens its activity in the side panel.
 */
export function AgentCard({
  event,
  childId,
  index,
  selected,
  onOpen,
}: {
  event: TranscriptEvent;
  childId: string | null;
  index: AgentIndex;
  selected: boolean;
  onOpen: (id: string) => void;
}) {
  const args = asRecord(coerce(event.data?.args));
  const child = childId ? index.byId.get(childId) : undefined;
  const name = child?.name ?? String(args.name ?? "Sub-agent");
  const task = String(args.task ?? child?.task ?? "").trim();
  const callStatus = String(event.data?.status ?? "completed");

  if (!child) {
    // The spawn failed (e.g. a bad skill name) or is still being made.
    const result = asRecord(coerce(event.data?.result));
    const pending = callStatus === "running";
    return (
      <div className="flex items-start gap-2.5 rounded-lg border border-dashed border-[#2a2a2a] px-3 py-2 text-[13px]">
        {pending ? (
          <Loader2 className="mt-0.5 h-3.5 w-3.5 flex-shrink-0 animate-spin text-blue-400" />
        ) : (
          <X className="mt-0.5 h-3.5 w-3.5 flex-shrink-0 text-red-400" />
        )}
        <div className="min-w-0 flex-1">
          <p className="truncate text-[#bbb]">
            {pending ? "Starting" : "Could not start"} <span className="font-medium text-white">{name}</span>
          </p>
          {!pending && typeof result.error === "string" && (
            <p className="mt-0.5 line-clamp-2 text-xs text-[#777]">{result.error}</p>
          )}
        </div>
      </div>
    );
  }

  const liveChildren = child.children.filter((id) => isLive(index.byId.get(id)?.status)).length;
  return (
    <button
      onClick={() => onOpen(child.id)}
      aria-pressed={selected}
      className={cn(
        "group block w-full rounded-lg border px-3 py-2.5 text-left transition-colors",
        selected
          ? "border-white/30 bg-white/[0.06]"
          : "border-[#262626] bg-[#0a0a0a] hover:border-[#3a3a3a] hover:bg-white/[0.03]"
      )}
    >
      <div className="flex items-center gap-2">
        <StatusIcon status={child.status} className="flex-shrink-0" />
        <Bot className="h-3.5 w-3.5 flex-shrink-0 text-[#666]" aria-hidden="true" />
        <span className="flex-shrink-0 text-[13px] font-medium text-white">{name}</span>
        <span className="min-w-0 flex-1 truncate text-[13px] text-[#888]">{task}</span>
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 pl-[46px] text-[11px] text-[#666]">
        <span>{STATUS_LABEL[child.status] ?? child.status}</span>
        <span>
          {child.toolCalls} tool call{child.toolCalls === 1 ? "" : "s"}
        </span>
        {child.descendants > 0 && (
          <span>
            +{child.descendantTools} in {child.descendants} sub-agent{child.descendants === 1 ? "" : "s"}
          </span>
        )}
        {liveChildren > 0 && <span className="text-yellow-500/80">waiting on {liveChildren}</span>}
        {child.skills.length > 0 && (
          <span className="truncate">
            skills: <span className="text-[#888]">{child.skills.join(", ")}</span>
          </span>
        )}
        <span className="ml-auto text-[#555] group-hover:text-[#999]">{selected ? "Open ›" : "View ›"}</span>
      </div>
    </button>
  );
}
