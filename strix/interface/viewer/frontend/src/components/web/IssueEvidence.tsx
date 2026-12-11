import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { ArrowUpRight, ChevronDown, ChevronLeft, ChevronRight, ImagePlus, Trash2, X } from "lucide-react";
import {
  evidenceUrl,
  fetchTraffic,
  fetchTrafficItem,
  linkTraffic,
  removeScreenshot,
  uploadScreenshot,
  type TrafficExchange,
  type TrafficSummary,
} from "@/data/serverSource";
import { navigateTo } from "@/lib/urlState";
import { MessageView, formatBytes, methodTone, statusTone } from "@/components/web/TrafficView";
import type { Vulnerability } from "@/types/issues";

const MAX_UPLOAD = 8 * 1024 * 1024;
const IMAGE_TYPES = ["image/png", "image/jpeg", "image/webp", "image/gif"];

type Shot = NonNullable<Vulnerability["screenshots"]>[number];

/** A finding's screenshots and the recorded requests that prove it. */
export default function IssueEvidence({
  issue,
  run,
  onChanged,
}: {
  issue: Vulnerability;
  run: string;
  onChanged: () => void;
}) {
  const shots = issue.screenshots ?? [];
  const refs = issue.traffic_refs ?? [];
  const [error, setError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(0);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);

  const upload = useCallback(
    async (files: File[]) => {
      const images = files.filter((f) => IMAGE_TYPES.includes(f.type));
      if (images.length === 0) {
        if (files.length) setError("Only PNG, JPEG, WebP or GIF images.");
        return;
      }
      setError(null);
      setUploading((n) => n + images.length);
      for (const file of images) {
        if (file.size > MAX_UPLOAD) {
          setError(`${file.name || "The image"} is larger than 8 MB.`);
        } else {
          const result = await uploadScreenshot(run, issue.id, file, "");
          if (!result.ok) setError(result.error);
        }
        setUploading((n) => n - 1);
      }
      onChanged();
    },
    [run, issue.id, onChanged]
  );

  // Paste an image anywhere on the page (outside a text field) to attach it.
  useEffect(() => {
    const onPaste = (event: ClipboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target?.closest("input, textarea, [contenteditable=true]")) return;
      const files = Array.from(event.clipboardData?.files ?? []).filter((f) => IMAGE_TYPES.includes(f.type));
      if (files.length === 0) return;
      event.preventDefault();
      void upload(files);
    };
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, [upload]);

  const remove = async (shot: Shot) => {
    if (!window.confirm("Remove this screenshot from the finding?")) return;
    const result = await removeScreenshot(run, issue.id, shot.file);
    if (!result.ok) setError(result.error);
    onChanged();
  };

  return (
    <section
      onDragOver={(e) => {
        if (Array.from(e.dataTransfer.items).some((i) => i.kind === "file")) {
          e.preventDefault();
          setDragging(true);
        }
      }}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        void upload(Array.from(e.dataTransfer.files));
      }}
      className={`relative rounded-xl transition-shadow ${dragging ? "ring-2 ring-sky-400/50 ring-offset-8 ring-offset-black" : ""}`}
    >
      <div className="mb-3 flex items-center gap-3 border-b border-[#1f1f1f] pb-2">
        <h2 className="text-base font-semibold text-white">Evidence</h2>
        <div className="ml-auto flex items-center gap-3">
          <button
            onClick={() => fileInput.current?.click()}
            className="inline-flex items-center gap-1 text-xs text-[#888] transition-colors hover:text-white"
          >
            <ImagePlus className="h-3.5 w-3.5" /> Add screenshot
          </button>
          <button
            onClick={() => navigateTo({ view: "traffic", issue: null, req: null, tfinding: null })}
            className="inline-flex items-center gap-1 text-xs text-[#888] transition-colors hover:text-white"
          >
            <ArrowUpRight className="h-3.5 w-3.5" /> Link requests
          </button>
        </div>
        <input
          ref={fileInput}
          type="file"
          accept={IMAGE_TYPES.join(",")}
          multiple
          hidden
          onChange={(e) => {
            void upload(Array.from(e.target.files ?? []));
            e.target.value = "";
          }}
        />
      </div>

      {shots.length === 0 && refs.length === 0 && uploading === 0 ? (
        <p className="rounded-lg border border-dashed border-[#2a2a2a] px-4 py-5 text-center text-[13px] leading-relaxed text-[#666]">
          No screenshots or requests yet. Paste or drop an image here, or open Traffic and mark a request as
          evidence for this finding.
        </p>
      ) : (
        <div className="space-y-4">
          {(shots.length > 0 || uploading > 0) && (
            <Gallery run={run} shots={shots} uploading={uploading} onRemove={(s) => void remove(s)} />
          )}
          {refs.length > 0 && <LinkedRequests run={run} issue={issue} count={refs.length} onChanged={onChanged} />}
        </div>
      )}
      {error && <p className="mt-2 text-xs text-red-400">{error}</p>}
    </section>
  );
}

function Gallery({
  run,
  shots,
  uploading,
  onRemove,
}: {
  run: string;
  shots: Shot[];
  uploading: number;
  onRemove: (shot: Shot) => void;
}) {
  const [open, setOpen] = useState<number | null>(null);
  return (
    <>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        {shots.map((shot, i) => (
          <figure key={shot.file} className="group relative">
            <button
              onClick={() => setOpen(i)}
              className="block aspect-[16/10] w-full overflow-hidden rounded-lg border border-[#222] bg-[#0b0b0b] transition-colors hover:border-[#444]"
              aria-label={`Open screenshot ${i + 1}${shot.caption ? `: ${shot.caption}` : ""}`}
            >
              <img
                src={evidenceUrl(run, shot.file)}
                alt={shot.caption || `Screenshot ${i + 1}`}
                loading="lazy"
                className="h-full w-full object-cover object-top"
              />
            </button>
            <button
              onClick={() => onRemove(shot)}
              aria-label="Remove screenshot"
              className="absolute right-1.5 top-1.5 rounded-md bg-black/70 p-1 text-[#aaa] opacity-0 transition-opacity hover:text-white focus:opacity-100 group-hover:opacity-100"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
            {(shot.caption || shot.source === "operator") && (
              <figcaption className="mt-1.5 line-clamp-2 text-xs text-[#888]">
                {shot.caption || "Added by you"}
              </figcaption>
            )}
          </figure>
        ))}
        {Array.from({ length: uploading }, (_, i) => (
          <div key={`up-${i}`} className="aspect-[16/10] animate-pulse rounded-lg border border-[#222] bg-white/[0.03]" />
        ))}
      </div>
      {open !== null && shots[open] && (
        <Lightbox run={run} shots={shots} index={open} onIndex={setOpen} onClose={() => setOpen(null)} />
      )}
    </>
  );
}

function Lightbox({
  run,
  shots,
  index,
  onIndex,
  onClose,
}: {
  run: string;
  shots: Shot[];
  index: number;
  onIndex: (i: number) => void;
  onClose: () => void;
}) {
  const shot = shots[index];
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      else if (e.key === "ArrowRight" && index < shots.length - 1) onIndex(index + 1);
      else if (e.key === "ArrowLeft" && index > 0) onIndex(index - 1);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [index, shots.length, onIndex, onClose]);
  const nav = (dir: -1 | 1, icon: ReactNode, label: string) => {
    const next = index + dir;
    if (next < 0 || next >= shots.length) return null;
    return (
      <button
        onClick={(e) => {
          e.stopPropagation();
          onIndex(next);
        }}
        aria-label={label}
        className={`absolute top-1/2 -translate-y-1/2 rounded-full bg-white/10 p-2 text-white hover:bg-white/20 ${dir < 0 ? "left-4" : "right-4"}`}
      >
        {icon}
      </button>
    );
  };
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Screenshot"
      onClick={onClose}
      className="animate-view-in fixed inset-0 z-50 flex flex-col items-center justify-center gap-3 bg-black/90 p-6 backdrop-blur-sm"
    >
      <button onClick={onClose} aria-label="Close" className="absolute right-4 top-4 rounded-full p-2 text-[#aaa] hover:bg-white/10 hover:text-white">
        <X className="h-5 w-5" />
      </button>
      {nav(-1, <ChevronLeft className="h-5 w-5" />, "Previous screenshot")}
      <img
        src={evidenceUrl(run, shot.file)}
        alt={shot.caption || "Screenshot"}
        onClick={(e) => e.stopPropagation()}
        className="max-h-[85vh] max-w-full rounded-lg border border-[#333] object-contain shadow-2xl"
      />
      {nav(1, <ChevronRight className="h-5 w-5" />, "Next screenshot")}
      <p className="max-w-3xl text-center text-sm text-[#bbb]" onClick={(e) => e.stopPropagation()}>
        {shot.caption}
        <span className="ml-2 text-xs text-[#666]">
          {index + 1} / {shots.length}
        </span>
      </p>
    </div>
  );
}

function LinkedRequests({
  run,
  issue,
  count,
  onChanged,
}: {
  run: string;
  issue: Vulnerability;
  count: number;
  onChanged: () => void;
}) {
  const [items, setItems] = useState<TrafficSummary[] | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const key = (issue.traffic_refs ?? []).join(",");

  useEffect(() => {
    let cancelled = false;
    fetchTraffic(run, { finding: issue.id, limit: 50 })
      .then((list) => !cancelled && setItems(list.items))
      .catch(() => !cancelled && setItems([]));
    return () => {
      cancelled = true;
    };
  }, [run, issue.id, key]);

  const missing = items ? Math.max(0, count - items.length) : 0;
  return (
    <div className="overflow-hidden rounded-lg border border-[#1f1f1f]">
      <p className="border-b border-[#1c1c1c] px-3 py-2 text-xs font-medium uppercase tracking-wider text-[#777]">
        HTTP requests · {items ? items.length : count}
      </p>
      {items === null ? (
        <p className="px-3 py-3 text-xs text-[#666]">Loading…</p>
      ) : (
        <div className="divide-y divide-[#1c1c1c]">
          {items.map((item) => (
            <LinkedRequest
              key={item.ref}
              run={run}
              item={item}
              open={open === item.ref}
              onToggle={() => setOpen(open === item.ref ? null : item.ref)}
              onUnlink={async () => {
                await linkTraffic(run, issue.id, item.ref, false);
                onChanged();
              }}
            />
          ))}
          {missing > 0 && (
            <p className="px-3 py-2 text-xs text-[#666]">
              {missing} cited {missing === 1 ? "request was" : "requests were"} not recorded (the scan ran before
              traffic recording, or without the proxy).
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function LinkedRequest({
  run,
  item,
  open,
  onToggle,
  onUnlink,
}: {
  run: string;
  item: TrafficSummary;
  open: boolean;
  onToggle: () => void;
  onUnlink: () => Promise<void>;
}) {
  const [full, setFull] = useState<TrafficExchange | null>(null);
  const [part, setPart] = useState<"request" | "response">("request");
  useEffect(() => {
    if (!open || full) return;
    let cancelled = false;
    fetchTrafficItem(run, item.ref).then((data) => !cancelled && setFull(data)).catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [open, full, run, item.ref]);

  return (
    <div>
      <div className="group flex items-center gap-2 px-3 py-2 font-mono text-[12px]">
        <button onClick={onToggle} aria-expanded={open} className="flex min-w-0 flex-1 items-center gap-2 text-left">
          <ChevronDown className={`h-3.5 w-3.5 flex-shrink-0 text-[#666] transition-transform ${open ? "" : "-rotate-90"}`} />
          <span className={`font-semibold ${methodTone(item.method)}`}>{item.method}</span>
          <span className="min-w-0 flex-1 truncate text-[#ddd]" title={item.url}>
            {item.url}
          </span>
          <span className={statusTone(item.status)}>{item.status ?? "—"}</span>
          <span className="w-16 text-right text-[#666]">{formatBytes(item.resp_len)}</span>
        </button>
        <button
          onClick={() => navigateTo({ view: "traffic", issue: null, req: item.ref, tfinding: null })}
          aria-label="Open in Traffic"
          title="Open in Traffic"
          className="rounded p-1 text-[#666] hover:bg-white/10 hover:text-white"
        >
          <ArrowUpRight className="h-3.5 w-3.5" />
        </button>
        <button
          onClick={() => void onUnlink()}
          aria-label="Unlink"
          title="Not evidence for this finding"
          className="rounded p-1 text-[#666] opacity-0 hover:bg-white/10 hover:text-white focus:opacity-100 group-hover:opacity-100"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>
      {open && (
        <div className="animate-view-in border-t border-[#1c1c1c] bg-white/[0.015]">
          <div className="flex gap-1 px-3 pt-2">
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
          </div>
          {full ? (
            <MessageView message={part === "request" ? full.request : full.response} maxHeight="max-h-[420px]" />
          ) : (
            <p className="px-4 py-3 text-xs text-[#666]">Loading…</p>
          )}
        </div>
      )}
    </div>
  );
}
