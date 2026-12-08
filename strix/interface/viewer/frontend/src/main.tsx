import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import LoginView from "./components/web/LoginView";
import { fetchWebSession, SESSION_EXPIRED_EVENT, type WebSession } from "./data/serverSource";
import { setTrackingEnabled } from "./lib/cta";
import { WebModeContext } from "./lib/web-mode";
import "./index.css";

/**
 * Detects which server serves the SPA. The persistent `strix web` server
 * answers /api/web/session and requires a password login; the single-run
 * `strix view` viewer does not, and renders exactly as before.
 */
function Root() {
  const [session, setSession] = useState<WebSession | null>(null);

  useEffect(() => {
    void fetchWebSession().then(setSession);
    const expired = () =>
      setSession((s) => (s && s.web ? { ...s, authenticated: false, username: null } : s));
    window.addEventListener(SESSION_EXPIRED_EVENT, expired);
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, expired);
  }, []);

  useEffect(() => {
    if (session?.web) {
      setTrackingEnabled(false);
      document.title = "Strix";
    }
  }, [session?.web]);

  if (!session) {
    return <div className="min-h-screen bg-black" />;
  }
  if (session.web && !session.authenticated) {
    return (
      <LoginView
        onLoggedIn={(username) => setSession({ web: true, authenticated: true, username })}
      />
    );
  }
  return (
    <WebModeContext.Provider value={{ web: session.web, username: session.username }}>
      {/* Re-mount the app per login so no state survives a sign-out. */}
      <App key={session.username ?? "viewer"} />
    </WebModeContext.Provider>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>
);
