import { useCallback, useEffect, useState } from "react";

/**
 * Where the operator is in the web UI (open scan, view, issue, lab project,
 * settings tab) lives in the address bar, so a reload or a shared link lands
 * on the same place and Back/Forward move between places.
 */

export function readParam(name: string): string | null {
  try {
    const value = new URLSearchParams(window.location.search).get(name);
    return value ? value : null;
  } catch {
    return null;
  }
}

/** Sets (or, with null, removes) query parameters. Push adds a history entry. */
export function writeParams(values: Record<string, string | null>, push = false): void {
  const url = new URL(window.location.href);
  for (const [key, value] of Object.entries(values)) {
    if (value) url.searchParams.set(key, value);
    else url.searchParams.delete(key);
  }
  const next = url.pathname + url.search + url.hash;
  const current = window.location.pathname + window.location.search + window.location.hash;
  if (next === current) return;
  if (push) window.history.pushState(window.history.state, "", next);
  else window.history.replaceState(window.history.state, "", next);
  // Components holding their own part of the address follow Back/Forward via
  // popstate; tell them about our own writes too, so siblings stay in step.
  window.dispatchEvent(new Event(URL_STATE_EVENT));
}

export const URL_STATE_EVENT = "strix:urlstate";

/**
 * State kept in one query parameter. Changing it pushes a history entry (Back
 * returns to the previous value); Back/Forward and other writers update it.
 */
export function useUrlParam<T extends string>(
  name: string,
  fallback: T,
  allowed?: readonly T[]
): [T, (value: T) => void] {
  const parse = useCallback((): T => {
    const raw = readParam(name);
    if (raw === null) return fallback;
    if (allowed && !(allowed as readonly string[]).includes(raw)) return fallback;
    return raw as T;
  }, [name, fallback, allowed]);
  const [value, setValue] = useState<T>(parse);
  useEffect(() => {
    const sync = () => setValue(parse());
    window.addEventListener("popstate", sync);
    window.addEventListener(URL_STATE_EVENT, sync);
    return () => {
      window.removeEventListener("popstate", sync);
      window.removeEventListener(URL_STATE_EVENT, sync);
    };
  }, [parse]);
  const set = useCallback(
    (next: T) => {
      setValue(next);
      writeParams({ [name]: next === fallback ? null : next }, true);
    },
    [name, fallback]
  );
  return [value, set];
}

/**
 * Go somewhere else in the app as if the address bar had been followed:
 * a history entry, then the same handling Back/Forward get.
 */
export function navigateTo(values: Record<string, string | null>): void {
  writeParams(values, true);
  window.dispatchEvent(new PopStateEvent("popstate"));
}
