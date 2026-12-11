import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { cn } from "@/lib/utils";

/** true or nothing: saved. false: failed. A string: failed, with that reason. */
export type InlineSaveResult = boolean | string | void;

/**
 * Text that turns into its own editor in place.
 *
 * The text and the editor share one box (same border, padding, font and line
 * height; the border is just transparent until editing), so nothing moves when
 * editing starts. A multi-line editor grows with a hidden copy of its text in
 * the same grid cell instead of measuring itself after the fact. Saving shows
 * the new text at once (pulsing faintly until saved) and keeps it
 * until the parent's value catches up, so the old text never flashes back.
 */
export function InlineText({
  value,
  onSave,
  ariaLabel,
  className,
  multiline = false,
  truncate = false,
  render,
  placeholder,
  editing: controlled,
  onEditingChange,
  activateOnClick = true,
  selectAll,
  normalize = (s) => s.replace(/\s+/g, " ").trim(),
  as: Display = "span",
  title,
}: {
  value: string;
  onSave: (next: string) => Promise<InlineSaveResult>;
  ariaLabel: string;
  /** Typography and colour, shared by the text and the editor. */
  className?: string;
  /** Wraps over lines (Enter still saves; the text has no line breaks). */
  multiline?: boolean;
  /** One line cut with an ellipsis while not editing. */
  truncate?: boolean;
  /** How the value is shown when not editing (links, for example). */
  render?: (value: string) => ReactNode;
  placeholder?: string;
  /** Controlled editing, for a "Rename" menu item for example. */
  editing?: boolean;
  onEditingChange?: (editing: boolean) => void;
  activateOnClick?: boolean;
  /** Select the whole text when editing starts (default: single-line only). */
  selectAll?: boolean;
  normalize?: (s: string) => string;
  as?: "span" | "h1" | "h2" | "div";
  title?: string;
}) {
  const [own, setOwn] = useState(false);
  const editing = controlled ?? own;
  const setEditing = (next: boolean) => {
    if (controlled === undefined) setOwn(next);
    onEditingChange?.(next);
  };
  const [draft, setDraft] = useState(value);
  const [pending, setPending] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const committing = useRef(false);
  const field = useRef<HTMLInputElement & HTMLTextAreaElement>(null);

  // The parent caught up (or moved on): stop showing our own copy.
  useEffect(() => setPending(null), [value]);

  // Editing starts: load the current text, then focus once the field shows it
  // (selecting before React swaps the value in would drop the selection).
  const focusFor = useRef<string | null>(null);
  useLayoutEffect(() => {
    if (!editing) return;
    const text = pending ?? value;
    focusFor.current = text;
    setDraft(text);
    setError(null);
    // Only when editing starts.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editing]);
  useLayoutEffect(() => {
    const el = field.current;
    if (!editing || !el || focusFor.current === null || el.value !== focusFor.current) return;
    focusFor.current = null;
    el.focus({ preventScroll: true });
    if (selectAll ?? !multiline) el.select();
    else el.setSelectionRange(el.value.length, el.value.length);
  }, [editing, draft, selectAll, multiline]);

  const shown = pending ?? value;

  const commit = async () => {
    if (committing.current) return;
    const next = normalize(draft);
    if (!next || next === shown) {
      setEditing(false);
      return;
    }
    committing.current = true;
    setPending(next);
    setEditing(false);
    setSaving(true);
    let result: InlineSaveResult;
    try {
      result = await onSave(next);
    } catch {
      result = false;
    }
    setSaving(false);
    committing.current = false;
    if (result === false || typeof result === "string") {
      setPending(null);
      setDraft(next);
      setError(typeof result === "string" && result ? result : "Not saved.");
      setEditing(true);
    }
  };

  const cancel = () => {
    setError(null);
    setEditing(false);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    e.stopPropagation();
    if (e.key === "Enter" && !e.nativeEvent.isComposing) {
      e.preventDefault();
      void commit();
    } else if (e.key === "Escape") {
      e.preventDefault();
      cancel();
    }
  };

  // Border and padding are identical in both states; only their colour changes.
  const box = cn(
    "relative -mx-1.5 block min-w-0 rounded-md border px-1.5 transition-[background-color,border-color] duration-150",
    editing
      ? "border-white/25 bg-black/40"
      : cn("border-transparent", activateOnClick && "cursor-text hover:bg-white/[0.04]"),
    className
  );
  const fieldClass =
    "m-0 block w-full min-w-0 border-0 bg-transparent p-0 outline-none [color:inherit] [font:inherit] [letter-spacing:inherit] placeholder:text-[#555]";

  return (
    <span className="relative block min-w-0">
      {editing ? (
        multiline ? (
          <span className={cn(box, "grid")}>
            {/* Sizes the cell: the textarea sits on top and takes its height. */}
            <span aria-hidden="true" className="invisible whitespace-pre-wrap break-words [grid-area:1/1]">
              {draft + " "}
            </span>
            <textarea
              ref={field}
              aria-label={ariaLabel}
              value={draft}
              rows={1}
              placeholder={placeholder}
              onChange={(e) => setDraft(e.target.value.replace(/\n/g, " "))}
              onBlur={() => void commit()}
              onKeyDown={onKeyDown}
              onClick={(e) => e.stopPropagation()}
              className={cn(fieldClass, "resize-none overflow-hidden whitespace-pre-wrap break-words [grid-area:1/1]")}
            />
          </span>
        ) : (
          <span className={box}>
            <input
              ref={field}
              aria-label={ariaLabel}
              value={draft}
              placeholder={placeholder}
              onChange={(e) => setDraft(e.target.value)}
              onBlur={() => void commit()}
              onKeyDown={onKeyDown}
              onClick={(e) => e.stopPropagation()}
              className={fieldClass}
            />
          </span>
        )
      ) : (
        <Display
          tabIndex={activateOnClick ? 0 : undefined}
          title={title ?? (activateOnClick ? "Click to edit" : undefined)}
          onClick={
            activateOnClick
              ? (e: React.MouseEvent) => {
                  if ((e.target as HTMLElement).closest("a")) return;
                  setEditing(true);
                }
              : undefined
          }
          onKeyDown={
            activateOnClick
              ? (e: React.KeyboardEvent) => {
                  if (e.key === "Enter" || e.key === "F2") {
                    e.preventDefault();
                    setEditing(true);
                  }
                }
              : undefined
          }
          aria-busy={saving || undefined}
          className={cn(box, truncate && "truncate", saving && "animate-pulse")}
        >
          {shown ? (render ? render(shown) : shown) : <span className="text-[#555]">{placeholder}</span>}
        </Display>
      )}
      {error && (
        <span
          role="alert"
          className="animate-pop-in absolute left-0 top-full z-30 mt-1 whitespace-nowrap rounded-md border border-red-500/30 bg-[#140808] px-2 py-1 text-[11px] font-normal text-red-300 shadow-lg"
        >
          {error} Enter to retry · Esc to cancel
        </span>
      )}
    </span>
  );
}
