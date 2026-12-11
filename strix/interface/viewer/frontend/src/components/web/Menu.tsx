import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { createPortal } from "react-dom";
import { Check, type LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";

/**
 * A small floating panel that closes on an outside click or Escape.
 *
 * Without ``anchor`` it is positioned below its (relative) parent. With
 * ``anchor`` it is rendered into the page body at the anchor's position, so a
 * scrolling container (the sidebar's scan list) cannot clip it; it opens upwards
 * when there is no room below.
 */
export function Popover({
  children,
  onClose,
  className,
  anchor,
  width = 224,
}: {
  children: ReactNode;
  onClose: () => void;
  className?: string;
  anchor?: RefObject<HTMLElement | null>;
  width?: number;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);

  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (ref.current?.contains(target) || anchor?.current?.contains(target)) return;
      onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    // Deferred, so the click that opened it does not close it.
    const id = window.setTimeout(() => document.addEventListener("mousedown", onDown));
    document.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(id);
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [onClose, anchor]);

  useLayoutEffect(() => {
    if (!anchor?.current) return;
    const place = () => {
      const box = anchor.current?.getBoundingClientRect();
      if (!box) return;
      const height = ref.current?.offsetHeight ?? 0;
      const below = box.bottom + 4;
      const top = below + height > window.innerHeight - 8 ? Math.max(8, box.top - height - 4) : below;
      const left = Math.min(Math.max(8, box.right - width), window.innerWidth - width - 8);
      setPos({ top, left });
    };
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [anchor, width]);

  const panel = (
    <div
      ref={ref}
      role="menu"
      style={anchor ? { position: "fixed", top: pos?.top ?? -9999, left: pos?.left ?? -9999, width } : undefined}
      className={cn(
        "animate-pop-in z-50 rounded-lg border border-[#2a2a2a] bg-[#0d0d0d] py-1 shadow-xl shadow-black/60",
        !anchor && "absolute right-0 top-full mt-1.5",
        className
      )}
    >
      {children}
    </div>
  );
  return anchor ? createPortal(panel, document.body) : panel;
}

export function MenuItem({
  icon: Icon,
  label,
  onClick,
  danger,
  checked,
  iconClass,
  disabled,
  hint,
}: {
  icon?: LucideIcon;
  label: ReactNode;
  onClick: () => void;
  danger?: boolean;
  checked?: boolean;
  iconClass?: string;
  disabled?: boolean;
  /** Muted text on the right, e.g. why the item is disabled or a shortcut. */
  hint?: string;
}) {
  return (
    <button
      role="menuitem"
      onClick={onClick}
      disabled={disabled}
      className={cn(
        "flex w-full items-center gap-2 px-3 py-1.5 text-left text-sm transition-colors",
        disabled ? "cursor-not-allowed text-[#555]" : "hover:bg-white/[0.06]",
        !disabled && (danger ? "text-red-400" : "text-[#ddd]")
      )}
    >
      {Icon && <Icon className={cn("h-3.5 w-3.5 flex-shrink-0", iconClass)} aria-hidden="true" />}
      <span className="min-w-0 flex-1 truncate">{label}</span>
      {hint && <span className="flex-shrink-0 text-[11px] text-[#555]">{hint}</span>}
      {checked && <Check className="h-3.5 w-3.5 flex-shrink-0 text-white" aria-hidden="true" />}
    </button>
  );
}

export function MenuDivider() {
  return <div className="my-1 border-t border-[#222]" />;
}
