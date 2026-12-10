import { useCallback, useRef, useState } from "react";
import { cn } from "@/lib/utils";

/** State kept in localStorage, so a layout choice survives reloads. */
export function usePersisted<T>(key: string, initial: T): [T, (value: T) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      const raw = window.localStorage.getItem(key);
      return raw == null ? initial : (JSON.parse(raw) as T);
    } catch {
      return initial;
    }
  });
  const set = useCallback(
    (next: T) => {
      setValue(next);
      try {
        window.localStorage.setItem(key, JSON.stringify(next));
      } catch {
        /* private mode: keep it for this page only */
      }
    },
    [key]
  );
  return [value, set];
}

/**
 * A thin bar to drag. ``onDrag`` gets the distance moved since the press, so the
 * owner applies it to the size it had when the drag started.
 */
export function DragHandle({
  axis,
  onStart,
  onDrag,
  label,
  className,
}: {
  axis: "x" | "y";
  onStart: () => void;
  onDrag: (delta: number) => void;
  label: string;
  className?: string;
}) {
  const origin = useRef<number | null>(null);
  const [active, setActive] = useState(false);
  return (
    <div
      role="separator"
      aria-orientation={axis === "x" ? "vertical" : "horizontal"}
      aria-label={label}
      title={label}
      onPointerDown={(e) => {
        e.preventDefault();
        (e.target as HTMLElement).setPointerCapture(e.pointerId);
        origin.current = axis === "x" ? e.clientX : e.clientY;
        setActive(true);
        onStart();
      }}
      onPointerMove={(e) => {
        if (origin.current == null) return;
        onDrag((axis === "x" ? e.clientX : e.clientY) - origin.current);
      }}
      onPointerUp={() => {
        origin.current = null;
        setActive(false);
      }}
      onPointerCancel={() => {
        origin.current = null;
        setActive(false);
      }}
      className={cn(
        "group relative flex-shrink-0 touch-none select-none",
        axis === "x" ? "w-1.5 cursor-col-resize" : "h-1.5 cursor-row-resize",
        className
      )}
    >
      <span
        className={cn(
          "absolute rounded-full transition-colors",
          axis === "x" ? "inset-y-0 left-1/2 w-px -translate-x-1/2" : "inset-x-0 top-1/2 h-px -translate-y-1/2",
          active ? "bg-white/50" : "bg-[#222] group-hover:bg-white/30"
        )}
      />
    </div>
  );
}
