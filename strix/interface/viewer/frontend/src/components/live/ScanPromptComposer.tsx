import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { ArrowUp, ChevronDown, ChevronUp, Loader2, Sparkles } from "lucide-react";
import {
  fetchLiveAgents,
  steerAgent,
  type LiveAgent,
  type TranscriptAgent,
  type TranscriptEvent,
} from "@/data/serverSource";
import { addPendingHint } from "@/data/pendingHints";
import { useWebMode } from "@/lib/web-mode";
import { track } from "@/lib/cta";
import { cn } from "@/lib/utils";

const ROOT_TARGET_VALUE = "__root__";

// Statuses whose mailbox is still read; used when the scan's live roster is
// unavailable and only the transcript snapshot is known.
const STEERABLE_STATUSES = new Set(["running", "waiting", "budget_paused"]);

interface ScanPromptComposerProps {
  /** All agents in the run; used to resolve the root and running children. */
  agents: TranscriptAgent[];
  /**
   * Single-agent (modal) mode: pins the composer to one agent and shows a
   * static "Target: <name>" pill instead of the dropdown. Omit for the
   * multi-agent graph variant.
   */
  fixedAgentId?: string;
  /**
   * Web UI: the scan is not running. The message becomes the instruction it
   * resumes with, which only the root agent can receive.
   */
  offline?: boolean;
  /**
   * Web UI activity view: the agent being looked at. The target follows it
   * when that agent can still receive a message, else it falls back to Root.
   */
  targetAgentId?: string | null;
  /** Word it as the operator's hint to the agents (activity view). */
  hint?: boolean;
  className?: string;
  /**
   * The run and its transcript: a sent message is shown as waiting until the
   * transcript carries it (the agent reads it at its next step).
   */
  runName?: string | null;
  events?: TranscriptEvent[];
  /** Sent. "resumed": the scan was not running and is starting back up. */
  onSent?: (delivery: "steered" | "resumed") => void;
}

/**
 * Faithful port of the pro app's ScanPromptComposer for the local viewer.
 * Collapsed by default into a "Guide the agent" pill; expands into a card with
 * an auto-resizing textarea and a target control. The viewer's steering is
 * immediate (no Enterprise lock, no bridge-connecting state), so this is only
 * rendered by callers when steering is available. Sends via steerAgent, which
 * requires a concrete agent id, so "Root agent" resolves to the root agent's id.
 */
export function ScanPromptComposer({
  agents,
  fixedAgentId,
  offline = false,
  targetAgentId,
  hint = false,
  className,
  runName,
  events,
  onSent,
}: ScanPromptComposerProps) {
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const [expanded, setExpanded] = useState(false);
  const [focused, setFocused] = useState(false);
  const [value, setValue] = useState("");
  const [sending, setSending] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const isModal = fixedAgentId != null;

  // Root = the agent with no parent; fall back to the first agent.
  const rootAgent = useMemo(
    () => agents.find((a) => !a.parent_id) ?? agents[0] ?? null,
    [agents]
  );

  // The scan's own roster (web UI). Sub-agents spend most of their life
  // "waiting" (on tools, on their children), and a message still reaches them
  // then, so offer every agent the scan says is reachable -- not only the ones
  // mid-turn, which left Root as the only choice.
  const { web } = useWebMode();
  const [live, setLive] = useState<LiveAgent[] | null>(null);
  useEffect(() => {
    if (!web || isModal || offline) return;
    let cancelled = false;
    const load = () =>
      document.hidden
        ? undefined
        : fetchLiveAgents()
        .then((list) => !cancelled && setLive(list))
        .catch(() => undefined);
    void load();
    const id = setInterval(load, 4000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [web, isModal, offline]);

  // Multi-agent dropdown options: every reachable sub-agent plus Root (added in JSX).
  const targetOptions = useMemo(() => {
    if (live && live.length > 0) {
      return live
        .filter((a) => a.parent_id && a.reachable)
        .map((a) => ({ id: a.agent_id, name: a.name, status: a.status }));
    }
    return agents
      .filter((a) => a.parent_id && STEERABLE_STATUSES.has(String(a.status)))
      .map((a) => ({ id: a.id, name: a.name, status: String(a.status) }));
  }, [agents, live]);

  // Selected target for the multi-agent variant. ROOT sentinel by default.
  const [selectedTarget, setSelectedTarget] = useState<string>(ROOT_TARGET_VALUE);
  const [menuOpen, setMenuOpen] = useState(false);

  // Follow the agent the operator is looking at.
  useEffect(() => {
    if (targetAgentId === undefined) return;
    setSelectedTarget(
      targetAgentId && targetOptions.some((a) => a.id === targetAgentId) ? targetAgentId : ROOT_TARGET_VALUE
    );
    // Only when the focused agent changes; a manual pick stays until then.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetAgentId, targetOptions.length]);

  // If the selected child target disappears (finished), fall back to Root.
  useEffect(() => {
    if (
      selectedTarget !== ROOT_TARGET_VALUE &&
      !targetOptions.some((a) => a.id === selectedTarget)
    ) {
      setSelectedTarget(ROOT_TARGET_VALUE);
    }
  }, [selectedTarget, targetOptions]);

  // Resolve the concrete agent id + display name for the current target.
  const { targetId, targetName } = useMemo(() => {
    if (isModal) {
      const agent = agents.find((a) => a.id === fixedAgentId) ?? null;
      return {
        targetId: fixedAgentId ?? null,
        targetName: agent?.name ?? "this agent",
      };
    }
    if (offline) {
      return { targetId: rootAgent?.id ?? null, targetName: "Root agent" };
    }
    if (selectedTarget === ROOT_TARGET_VALUE) {
      return {
        targetId: rootAgent?.id ?? null,
        targetName: "Root agent",
      };
    }
    const option = targetOptions.find((a) => a.id === selectedTarget) ?? null;
    return {
      targetId: option?.id ?? rootAgent?.id ?? null,
      targetName: option?.name ?? "Root agent",
    };
  }, [agents, fixedAgentId, isModal, offline, rootAgent, selectedTarget, targetOptions]);

  const empty = value.trim().length === 0;

  // Grow the textarea with its content, capped by max-h via CSS.
  useLayoutEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${el.scrollHeight}px`;
  }, [value]);

  const handleExpand = useCallback(() => {
    setExpanded(true);
    requestAnimationFrame(() => textareaRef.current?.focus());
  }, []);

  const handleCollapse = useCallback(() => {
    setExpanded(false);
    setFocused(false);
    setMenuOpen(false);
  }, []);

  const handleSend = useCallback(async () => {
    if (sending) return;
    const message = value.trim();
    if (!message || !targetId) return;

    setSending(true);
    setFeedback(null);
    const name = targetName;
    const res = await steerAgent(targetId, message);
    setSending(false);
    if (res.ok) {
      setValue("");
      addPendingHint(runName ?? null, targetId, message, res.delivery, events ?? []);
      onSent?.(res.delivery);
      setFeedback(
        res.delivery === "resumed" ? "Sent — the scan is starting back up" : `Sent to ${name}`
      );
      track("agent_steered");
    } else if (res.error === "not_delivered") {
      setFeedback("Could not reach that agent (it may have finished).");
    } else {
      setFeedback("Could not send that message. Try again.");
    }
  }, [sending, value, targetId, targetName, runName, events, onSent]);

  if (!expanded) {
    return (
      <button
        type="button"
        onClick={handleExpand}
        className={cn(
          "mt-4 flex w-full items-center justify-between gap-3 rounded-2xl border border-white/[0.08] bg-[#050505] px-5 py-3 text-left transition-colors duration-300 hover:border-white/[0.12] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/20",
          className
        )}
        aria-expanded={false}
        aria-label="Expand live prompt composer"
      >
        <div className="flex min-w-0 items-center gap-2">
          <Sparkles className="h-4 w-4 shrink-0 text-[#666]" />
          <span className="truncate text-sm font-medium text-white">
            {offline ? "Give the scan another task" : hint ? "Give the agents a hint" : "Guide the agent"}
          </span>
          {hint && !offline && (
            <span className="truncate text-xs text-[#666]">→ {targetName}</span>
          )}
        </div>
        <ChevronUp className="h-4 w-4 shrink-0 text-[#777]" />
      </button>
    );
  }

  return (
    <div
      className={cn(
        "mt-4 rounded-2xl border border-white/[0.08] bg-[#050505] overflow-hidden transition-colors duration-300",
        focused ? "border-white/[0.18]" : "hover:border-white/[0.12]",
        className
      )}
    >
      <div className="flex items-center justify-between gap-3 border-b border-white/[0.06] px-5 py-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-[#666]" />
            <p className="text-sm font-medium text-white">{hint ? "Operator hint" : "Live prompt"}</p>
          </div>
          <p className="mt-0.5 text-xs text-[#777]">
            {offline
              ? "Not running — sending picks the scan back up"
              : hint
                ? "The agent reads it at its next step"
                : "Connected"}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {isModal || offline ? (
            <div className="rounded-full border border-white/[0.08] bg-white/[0.03] px-3 py-1 text-xs text-[#aaa]">
              Target: <span className="text-white">{offline ? "Root agent" : targetName}</span>
            </div>
          ) : (
            <div className="flex items-center gap-1.5">
              <span className="text-xs text-[#aaa]">Target:</span>
              <div className="relative">
                <button
                  type="button"
                  onClick={() => setMenuOpen((o) => !o)}
                  onBlur={() => requestAnimationFrame(() => setMenuOpen(false))}
                  className="inline-flex h-7 items-center gap-1 rounded-full border border-white/[0.08] bg-white/[0.03] px-3 text-xs text-white transition-colors hover:border-white/[0.16] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/20"
                  aria-haspopup="listbox"
                  aria-expanded={menuOpen}
                >
                  <span className="max-w-[140px] truncate">{targetName}</span>
                  <ChevronDown className="h-3.5 w-3.5 text-[#999]" />
                </button>
                {menuOpen && (
                  <div
                    className="animate-pop-in absolute right-0 z-10 mt-1 max-h-72 min-w-[220px] overflow-y-auto rounded-lg border border-[#333] bg-[#0a0a0a] py-1 shadow-xl"
                    role="listbox"
                  >
                    <TargetMenuItem
                      label="Root agent"
                      active={selectedTarget === ROOT_TARGET_VALUE}
                      onSelect={() => {
                        setSelectedTarget(ROOT_TARGET_VALUE);
                        setMenuOpen(false);
                      }}
                    />
                    {targetOptions.length === 0 && (
                      <p className="px-3 py-1.5 text-[11px] text-[#666]">No sub-agents are running.</p>
                    )}
                    {targetOptions.map((option) => (
                      <TargetMenuItem
                        key={option.id}
                        label={`${option.name} · ${option.status}`}
                        active={selectedTarget === option.id}
                        onSelect={() => {
                          setSelectedTarget(option.id);
                          setMenuOpen(false);
                        }}
                      />
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
          <button
            type="button"
            onClick={handleCollapse}
            className="inline-flex h-7 w-7 items-center justify-center rounded-full text-[#777] transition-colors hover:bg-white/[0.06] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/20"
            aria-label="Collapse live prompt composer"
          >
            <ChevronDown className="h-4 w-4" />
          </button>
        </div>
      </div>

      <div className="px-5 pt-4 pb-3">
        <textarea
          ref={textareaRef}
          rows={1}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          onFocus={() => setFocused(true)}
          onBlur={() => setFocused(false)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              void handleSend();
            }
          }}
          placeholder={
            offline
              ? "Give the scan its next task; it starts back up to do it…"
              : hint
                ? "A lead to follow, a correction, something to skip…"
                : "Send a live prompt to the running pentest…"
          }
          maxLength={4000}
          disabled={sending}
          className="block w-full resize-none border-0 bg-transparent p-0 text-[15px] leading-6 text-white placeholder:text-[#444] focus:outline-none disabled:opacity-60 max-h-[160px] overflow-y-auto"
        />
      </div>

      <div className="flex items-center justify-between gap-3 px-4 pb-4">
        <div className="text-xs text-[#666]">{feedback ?? "Press Enter to send."}</div>
        <button
          type="button"
          onClick={(event) => {
            event.stopPropagation();
            void handleSend();
          }}
          disabled={sending || empty}
          className={cn(
            "inline-flex h-10 min-w-[112px] items-center justify-center gap-2 rounded-full px-4 text-sm font-medium transition-colors",
            sending || empty
              ? "bg-white/[0.08] text-[#666]"
              : "bg-white text-black hover:bg-neutral-200"
          )}
        >
          {sending ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <ArrowUp className="h-4 w-4" strokeWidth={2.5} />
          )}
          <span>{hint ? "Send hint" : "Send prompt"}</span>
        </button>
      </div>
    </div>
  );
}

function TargetMenuItem({
  label,
  active,
  onSelect,
}: {
  label: string;
  active: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      role="option"
      aria-selected={active}
      // onMouseDown so the click lands before the trigger's onBlur closes the menu.
      onMouseDown={(e) => {
        e.preventDefault();
        onSelect();
      }}
      className={cn(
        "block w-full truncate px-3 py-1.5 text-left text-xs transition-colors hover:bg-white/[0.06]",
        active ? "text-white" : "text-[#aaa]"
      )}
    >
      {label}
    </button>
  );
}

export default ScanPromptComposer;
