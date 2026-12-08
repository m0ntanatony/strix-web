import { createContext, useContext } from "react";

/**
 * Whether the SPA is served by the persistent `strix web` server (many runs,
 * scan launching, settings, password login) or by the single-run `strix view`
 * viewer. Components read this to swap cloud upsells for local controls.
 */
export interface WebMode {
  web: boolean;
  username: string | null;
}

export const WebModeContext = createContext<WebMode>({ web: false, username: null });

export function useWebMode(): WebMode {
  return useContext(WebModeContext);
}
