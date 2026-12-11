import { useSyncExternalStore } from "react";
import type { TranscriptEvent } from "@/data/serverSource";

/**
 * Hints the operator sent that the agent has not read yet.
 *
 * A steered message reaches the transcript only when the agent drains its
 * mailbox at its next step (and a hint that resumes a stopped scan only once
 * the scan is back up), so without this the feed shows nothing between
 * "Send" and that moment and the hint looks lost. Kept in sessionStorage so a
 * reload in that window still shows it.
 */
export interface PendingHint {
  id: string;
  run: string;
  agentId: string;
  text: string;
  /** "resumed": the hint restarts a stopped scan with it as the task. */
  delivery: "steered" | "resumed";
  at: string;
  /** Matching transcript events that already existed when it was sent. */
  seen: string[];
}

const KEY = "strix.pendingHints";
// A hint the transcript never shows (the scan died first) stops waiting.
const MAX_AGE_MS = 30 * 60 * 1000;

let hints: PendingHint[] = load();
const listeners = new Set<() => void>();

function load(): PendingHint[] {
  try {
    const raw = window.sessionStorage.getItem(KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    if (!Array.isArray(parsed)) return [];
    const now = Date.now();
    return parsed.filter(
      (h): h is PendingHint =>
        !!h && typeof h.id === "string" && typeof h.run === "string" && typeof h.text === "string" &&
        Array.isArray(h.seen) && now - Date.parse(h.at) < MAX_AGE_MS
    );
  } catch {
    return [];
  }
}

function commit(next: PendingHint[]): void {
  hints = next;
  try {
    window.sessionStorage.setItem(KEY, JSON.stringify(next));
  } catch {
    /* storage full or blocked: the in-memory list still works */
  }
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** The text as it lands in the transcript: the engine stores the message verbatim. */
function matches(event: TranscriptEvent, hint: Pick<PendingHint, "agentId" | "text">): boolean {
  const role = event.data?.role;
  return (
    event.type === "chat" &&
    (role === "user" || role === "human") &&
    event.agent_id === hint.agentId &&
    String(event.data?.content ?? "").trim() === hint.text
  );
}

export function addPendingHint(
  run: string | null,
  agentId: string,
  text: string,
  delivery: PendingHint["delivery"],
  events: TranscriptEvent[]
): void {
  if (!run) return;
  const trimmed = text.trim();
  const seen = events.filter((e) => matches(e, { agentId, text: trimmed })).map((e) => e.id);
  commit([
    ...hints,
    {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      run,
      agentId,
      text: trimmed,
      delivery,
      at: new Date().toISOString(),
      seen,
    },
  ]);
}

/** Drop the hints the transcript now shows (and any too old to still be coming). */
export function settlePendingHints(run: string | null, events: TranscriptEvent[]): void {
  if (!run) return;
  const now = Date.now();
  const next = hints.filter((hint) => {
    if (hint.run !== run) return true;
    if (now - Date.parse(hint.at) > MAX_AGE_MS) return false;
    return !events.some((e) => matches(e, hint) && !hint.seen.includes(e.id));
  });
  if (next.length !== hints.length) commit(next);
}

const EMPTY: PendingHint[] = [];
// Per run, so the snapshot stays the same object until that run's list changes.
const cache = new Map<string, { key: string; value: PendingHint[] }>();

function snapshot(run: string | null): PendingHint[] {
  if (!run) return EMPTY;
  const mine = hints.filter((h) => h.run === run);
  const key = mine.map((h) => h.id).join(",");
  const held = cache.get(run);
  if (held && held.key === key) return held.value;
  const value = mine.length ? mine : EMPTY;
  cache.set(run, { key, value });
  return value;
}

/** The run's hints still waiting to be read, oldest first. */
export function usePendingHints(run: string | null): PendingHint[] {
  return useSyncExternalStore(subscribe, () => snapshot(run));
}
