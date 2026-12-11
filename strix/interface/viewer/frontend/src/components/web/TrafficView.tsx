import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Check, Copy, Download, Link2, Plus, Search, X } from "lucide-react";
import {
  fetchTraffic,
  fetchTrafficItem,
  linkTraffic,
  trafficRawUrl,
  type TrafficExchange,
  type TrafficList,
  type TrafficMessage,
  type TrafficSummary,
} from "@/data/serverSource";
import { useUrlParam } from "@/lib/urlState";
import type { Vulnerability } from "@/types/issues";

const PAGE = 100;
const POLL_MS = 3000;
const STATUS_FILTERS = [
  { id: "", label: "All" },
  { id: "2xx", label: "2xx" },
  { id: "3xx", label: "3xx" },
  { id: "4xx", label: "4xx" },
  { id: "5xx", label: "5xx" },
  { id: "none", label: "No response" },
] as const;
const METHODS = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"];

export function statusTone(status: number | null): string {
  if (status === null) return "text-[#666]";
  if (status >= 500) return "text-red-400";
  if (status >= 400) return "text-amber-300";
  if (status >= 300) return "text-sky-300";
  if (status >= 200) return "text-emerald-400";
  return "text-[#aaa]";
}

export function methodTone(method: string | null): string {
  switch (method) {
    case "GET":
      return "text-sky-300";
    case "POST":
      return "text-emerald-300";
    case "PUT":
    case "PATCH":
      return "text-amber-300";
    case "DELETE":
      return "text-red-300";
    default:
      return "text-[#aaa]";
  }
}

export function formatBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function formatTime(iso: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString([], { hour12: false });
}

function useDebounced<T>(value: T, ms: number): T {
  const [out, setOut] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setOut(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return out;
}

/** The scan's recorded HTTP traffic: filter, read, and cite as a finding's evidence. */
export default function TrafficView({
  run,
  live,
  findings,
  onOpenFinding,
  onFindingsChanged,
}: {
  run: string;
  live: boolean;
  findings: Vulnerability[];
  onOpenFinding: (id: string) => void;
  /** A request was linked to or unlinked from a finding. */
  onFindingsChanged?: () => void;
}) {
  const [draft, setDraft] = useState("");
  const query = useDebounced(draft.trim(), 300);
  const [method, setMethod] = useUrlParam<string>("tmethod", "");
  const [status, setStatus] = useUrlParam<string>("tstatus", "");
  const [host, setHost] = useUrlParam<string>("thost", "");
  const [finding, setFinding] = useUrlParam<string>("tfinding", "");
  const [selected, setSelected] = useUrlParam<string>("req", "");
  const [limit, setLimit] = useState(PAGE);
  const [list, setList] = useState<TrafficList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [version, setVersion] = useState(0);

  useEffect(() => setLimit(PAGE), [query, method, status, host, finding]);

  useEffect(() => {
    let cancelled = false;
    const load = () =>
      fetchTraffic(run, { q: query, method, status, host, finding, limit })
        .then((data) => {
          if (!cancelled) {
            setList(data);
            setError(null);
          }
        })
        .catch((e: unknown) => !cancelled && setError(e instanceof Error ? e.message : String(e)));
    void load();
    const timer = live ? window.setInterval(load, POLL_MS) : undefined;
    return () => {
      cancelled = true;
      if (timer) window.clearInterval(timer);
    };
  }, [run, live, query, method, status, host, finding, limit, version]);

  const findingTitle = findings.find((f) => f.id === finding)?.title;
  const filtered = !!(query || method || status || host || finding);
  const refresh = useCallback(() => {
    setVersion((v) => v + 1);
    onFindingsChanged?.();
  }, [onFindingsChanged]);

  if (list && !list.recorded) {
    return (
      <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-8 text-center">
        <p className="text-sm font-medium text-white">No traffic recorded for this scan</p>
        <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-[#777]">
          Scans record every request the agents send through the proxy. Scans started before this
          version of Strix web, and scans run without the proxy, have none.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#666]" />
          <input
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="Search URLs, headers and bodies"
            aria-label="Search traffic"
            className="w-full rounded-lg border border-[#2a2a2a] bg-transparent py-1.5 pl-8 pr-3 text-sm text-white placeholder:text-[#555] focus:border-[#555] focus:outline-none"
          />
        </label>
        <select
          value={method}
          onChange={(e) => setMethod(e.target.value)}
          aria-label="Method"
          className="rounded-lg border border-[#2a2a2a] bg-black px-2 py-1.5 text-sm text-[#ccc] focus:border-[#555] focus:outline-none"
        >
          {METHODS.map((m) => (
            <option key={m} value={m}>
              {m || "Any method"}
            </option>
          ))}
        </select>
        {list && list.hosts.length > 1 && (
          <select
            value={host}
            onChange={(e) => setHost(e.target.value)}
            aria-label="Host"
            className="max-w-[220px] rounded-lg border border-[#2a2a2a] bg-black px-2 py-1.5 text-sm text-[#ccc] focus:border-[#555] focus:outline-none"
          >
            <option value="">Any host</option>
            {list.hosts.map((h) => (
              <option key={h} value={h}>
                {h}
              </option>
            ))}
          </select>
        )}
        <div className="flex rounded-lg border border-[#2a2a2a] p-0.5" role="group" aria-label="Status">
          {STATUS_FILTERS.map((s) => (
            <button
              key={s.id}
              onClick={() => setStatus(s.id)}
              aria-pressed={status === s.id}
              className={`rounded-md px-2 py-1 text-xs transition-colors ${
                status === s.id ? "bg-white/10 text-white" : "text-[#888] hover:text-white"
              }`}
            >
              {s.label}
            </button>
          ))}
        </div>
      </div>

      <div className="flex min-h-[20px] flex-wrap items-center gap-2 text-xs text-[#777]">
        <span>
          {list ? `${list.total.toLocaleString()} ${list.total === 1 ? "request" : "requests"}` : "Loading…"}
          {filtered && list ? " match" : ""}
        </span>
        {live && (
          <span className="inline-flex items-center gap-1 text-emerald-400/80">
            <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" /> recording
          </span>
        )}
        {finding && (
          <span className="inline-flex items-center gap-1 rounded-full border border-[#333] py-0.5 pl-2 pr-1 text-[#ccc]">
            Evidence of: {findingTitle ?? finding}
            <button onClick={() => setFinding("")} aria-label="Show all traffic" className="rounded-full p-0.5 hover:bg-white/10">
              <X className="h-3 w-3" />
            </button>
          </span>
        )}
        {error && <span className="text-red-400">{error}</span>}
      </div>

      <div className={`grid gap-3 ${selected ? "lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]" : ""}`}>
        <TrafficTable
          items={list?.items ?? []}
          selected={selected}
          onSelect={(ref) => setSelected(ref === selected ? "" : ref)}
          more={!!list && list.items.length < list.total}
          onMore={() => setLimit((l) => l + PAGE)}
        />
        {selected && (
          <ExchangeDetail
            key={selected}
            run={run}
            exchangeRef={selected}
            findings={findings}
            onClose={() => setSelected("")}
            onOpenFinding={onOpenFinding}
            onLinked={refresh}
          />
        )}
      </div>
    </div>
  );
}

function TrafficTable({
  items,
  selected,
  onSelect,
  more,
  onMore,
}: {
  items: TrafficSummary[];
  selected: string;
  onSelect: (ref: string) => void;
  more: boolean;
  onMore: () => void;
}) {
  const multiSession = useMemo(() => new Set(items.map((i) => i.session)).size > 1, [items]);
  const listRef = useRef<HTMLDivElement>(null);
  const hasSelected = items.some((i) => i.ref === selected);
  // Arriving with a request already chosen (from a finding): bring it into view.
  useEffect(() => {
    if (!hasSelected) return;
    listRef.current?.querySelector("[aria-current=true]")?.scrollIntoView({ block: "nearest" });
  }, [hasSelected, selected]);
  if (items.length === 0) {
    return (
      <div className="rounded-xl border border-[#222] p-8 text-center text-sm text-[#777]">No requests match.</div>
    );
  }
  return (
    <div className="self-start overflow-hidden rounded-xl border border-[#222]">
      <div ref={listRef} role="list" className="max-h-[calc(100vh-260px)] min-h-[200px] overflow-y-auto">
        {items.map((item) => (
          <button
            key={item.ref}
            role="listitem"
            onClick={() => onSelect(item.ref)}
            aria-current={item.ref === selected}
            className={`grid w-full grid-cols-[3.5rem_3.25rem_2.5rem_minmax(0,1fr)_4.5rem_1rem] items-center gap-2 border-b border-[#181818] px-3 py-1.5 text-left font-mono text-[12px] transition-colors last:border-b-0 ${
              item.ref === selected ? "bg-white/[0.07]" : "hover:bg-white/[0.03]"
            }`}
          >
            <span className="truncate text-[#555]" title={`Session ${item.session}, request ${item.id}`}>
              {multiSession ? `${item.session}·` : "#"}
              {item.id}
            </span>
            <span className={`truncate font-semibold ${methodTone(item.method)}`}>{item.method}</span>
            <span className={statusTone(item.status)}>{item.status ?? "—"}</span>
            <span className="truncate" title={item.url}>
              <span className="text-[#777]">{item.host}</span>
              <span className="text-[#ddd]">
                {item.path}
                {item.query ? `?${item.query}` : ""}
              </span>
            </span>
            <span className="text-right text-[#666]">{formatBytes(item.resp_len)}</span>
            <span title={item.findings.map((f) => f.title).join("\n")}>
              {item.findings.length > 0 && <Link2 className="h-3.5 w-3.5 text-amber-300" aria-label="Evidence of a finding" />}
            </span>
          </button>
        ))}
        {more && (
          <button onClick={onMore} className="w-full py-2 text-center text-xs text-[#888] hover:text-white">
            Load more
          </button>
        )}
      </div>
    </div>
  );
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** The exchange's request as a curl command (Host and Content-Length are curl's own). */
export function toCurl(item: TrafficExchange): string {
  const lines = (item.request.head ?? "").split(/\r?\n/);
  const parts = [`curl -X ${item.method ?? "GET"} ${shellQuote(item.url)}`];
  for (const line of lines.slice(1)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const name = line.slice(0, idx).trim().toLowerCase();
    if (name === "host" || name === "content-length") continue;
    parts.push(`-H ${shellQuote(line.trim())}`);
  }
  if (item.request.body) parts.push(`--data-binary ${shellQuote(item.request.body)}`);
  return parts.join(" \\\n  ");
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => {
          setDone(true);
          window.setTimeout(() => setDone(false), 1200);
        });
      }}
      className="inline-flex items-center gap-1 rounded-md border border-[#2a2a2a] px-2 py-1 text-xs text-[#aaa] hover:border-[#444] hover:text-white"
    >
      {done ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />} {label}
    </button>
  );
}

function ExchangeDetail({
  run,
  exchangeRef,
  findings,
  onClose,
  onOpenFinding,
  onLinked,
}: {
  run: string;
  exchangeRef: string;
  findings: Vulnerability[];
  onClose: () => void;
  onOpenFinding: (id: string) => void;
  onLinked: () => void;
}) {
  const [item, setItem] = useState<TrafficExchange | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [part, setPart] = useState<"request" | "response">("response");
  const [busy, setBusy] = useState(false);
  const [version, setVersion] = useState(0);

  useEffect(() => {
    let cancelled = false;
    fetchTrafficItem(run, exchangeRef)
      .then((data) => !cancelled && setItem(data))
      .catch((e: unknown) => !cancelled && setError(e instanceof Error ? e.message : String(e)));
    return () => {
      cancelled = true;
    };
  }, [run, exchangeRef, version]);

  const link = async (issueId: string, linked: boolean) => {
    setBusy(true);
    const result = await linkTraffic(run, issueId, exchangeRef, linked);
    setBusy(false);
    if (!result.ok) {
      setError(result.error);
      return;
    }
    setVersion((v) => v + 1);
    onLinked();
  };

  const linkedIds = new Set(item?.findings.map((f) => f.id) ?? []);
  const linkable = findings.filter((f) => !linkedIds.has(f.id));

  return (
    <section
      aria-label="Request details"
      className="animate-view-in self-start overflow-hidden rounded-xl border border-[#2a2a2a] bg-[rgba(255,255,255,0.015)] lg:sticky lg:top-4"
    >
      <header className="space-y-2 border-b border-[#222] px-4 py-3">
        <div className="flex items-start gap-2">
          <p className="min-w-0 flex-1 break-all font-mono text-[13px] leading-snug">
            <span className={`mr-2 font-semibold ${methodTone(item?.method ?? null)}`}>{item?.method}</span>
            <span className="text-[#ddd]">{item?.url ?? exchangeRef}</span>
          </p>
          <button onClick={onClose} aria-label="Close" className="rounded-md p-1 text-[#777] hover:bg-white/10 hover:text-white">
            <X className="h-4 w-4" />
          </button>
        </div>
        {item && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-[#777]">
            <span className={`font-mono font-semibold ${statusTone(item.status)}`}>{item.status ?? "no response"}</span>
            <span>{formatTime(item.created_at)}</span>
            {item.roundtrip_ms ? <span>{item.roundtrip_ms} ms</span> : null}
            <span>
              {formatBytes(item.req_len)} → {formatBytes(item.resp_len)}
            </span>
            <span className="font-mono text-[#555]">#{item.id}</span>
          </div>
        )}
        {item && (
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
            {item.findings.map((f) => (
              <span key={f.id} className="inline-flex items-center rounded-full border border-amber-400/30 bg-amber-400/[0.06] text-xs text-amber-100">
                <button onClick={() => onOpenFinding(f.id)} className="max-w-[260px] truncate py-0.5 pl-2 pr-1 hover:underline" title={f.title}>
                  {f.title}
                </button>
                <button
                  onClick={() => void link(f.id, false)}
                  disabled={busy}
                  aria-label={`Unlink from ${f.title}`}
                  className="rounded-full p-0.5 pr-1.5 text-amber-200/60 hover:text-white"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
            {linkable.length > 0 && (
              <label className="relative inline-flex items-center gap-1 rounded-full border border-dashed border-[#3a3a3a] px-2 py-0.5 text-xs text-[#999] focus-within:border-[#666] hover:border-[#555] hover:text-white">
                <Plus className="h-3 w-3" /> Evidence for…
                <select
                  value=""
                  disabled={busy}
                  onChange={(e) => e.target.value && void link(e.target.value, true)}
                  aria-label="Link this request to a finding"
                  className="absolute inset-0 cursor-pointer opacity-0"
                >
                  <option value="">Choose a finding</option>
                  {linkable.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.title}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
        )}
        {error && <p className="text-xs text-red-400">{error}</p>}
      </header>
      {item && (
        <>
          <div className="flex items-center gap-1 border-b border-[#222] px-3 py-1.5">
            {(["request", "response"] as const).map((p) => (
              <button
                key={p}
                onClick={() => setPart(p)}
                aria-pressed={part === p}
                className={`rounded-md px-2.5 py-1 text-xs capitalize ${part === p ? "bg-white/10 text-white" : "text-[#888] hover:text-white"}`}
              >
                {p}
              </button>
            ))}
            <span className="flex-1" />
            {part === "request" && <CopyButton text={toCurl(item)} label="curl" />}
            <a
              href={trafficRawUrl(run, exchangeRef, part)}
              className="inline-flex items-center gap-1 rounded-md border border-[#2a2a2a] px-2 py-1 text-xs text-[#aaa] hover:border-[#444] hover:text-white"
            >
              <Download className="h-3 w-3" /> Raw
            </a>
          </div>
          <MessageView message={part === "request" ? item.request : item.response} />
        </>
      )}
    </section>
  );
}

function prettyJson(body: string): string | null {
  const trimmed = body.trim();
  if (!trimmed || !"[{".includes(trimmed[0])) return null;
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return null;
  }
}

/** A raw HTTP message: the start line, headers with their names set apart, the body. */
export function MessageView({ message, maxHeight = "max-h-[60vh]" }: { message: TrafficMessage; maxHeight?: string }) {
  const [pretty, setPretty] = useState(true);
  const body = message.body ?? "";
  const json = useMemo(() => prettyJson(body), [body]);
  const scroller = useRef<HTMLDivElement>(null);
  if (!message.present) {
    return (
      <p className="px-4 py-6 text-center text-xs text-[#666]">
        {message.cut === 2 ? "Not kept: the scan's traffic file reached its size limit." : "Not recorded."}
      </p>
    );
  }
  const [start, ...headers] = (message.head ?? "").split(/\r?\n/);
  return (
    <div ref={scroller} className={`${maxHeight} overflow-auto px-4 py-3 font-mono text-[12px] leading-[1.6]`}>
      <p className="whitespace-pre-wrap break-all font-semibold text-white">{start}</p>
      {headers.map((line, i) => {
        const idx = line.indexOf(":");
        return (
          <p key={i} className="whitespace-pre-wrap break-all">
            {idx > 0 ? (
              <>
                <span className="text-sky-300/80">{line.slice(0, idx)}</span>
                <span className="text-[#ccc]">{line.slice(idx)}</span>
              </>
            ) : (
              <span className="text-[#ccc]">{line}</span>
            )}
          </p>
        );
      })}
      {message.binary ? (
        <p className="mt-3 text-[#777]">{formatBytes(message.body_size)} of binary data. Use Raw to download it.</p>
      ) : body ? (
        <>
          <div className="mt-3 flex items-center gap-2 border-t border-[#1d1d1d] pt-2 font-sans text-[11px] text-[#666]">
            <span>Body · {formatBytes(message.body_size)}</span>
            {json && (
              <button onClick={() => setPretty((p) => !p)} className="rounded px-1.5 py-0.5 hover:bg-white/10 hover:text-white">
                {pretty ? "Raw" : "Pretty"}
              </button>
            )}
          </div>
          <pre className="mt-1 whitespace-pre-wrap break-all text-[#ddd]">{json && pretty ? json : body}</pre>
        </>
      ) : null}
      {message.cut === 1 && (
        <p className="mt-2 font-sans text-[11px] text-amber-300/80">Cut at {formatBytes(message.size)}; the rest was not kept.</p>
      )}
    </div>
  );
}
