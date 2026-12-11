import hljs from "highlight.js/lib/common";
import http from "highlight.js/lib/languages/http";
import nginx from "highlight.js/lib/languages/nginx";
import apache from "highlight.js/lib/languages/apache";
import dockerfile from "highlight.js/lib/languages/dockerfile";
import properties from "highlight.js/lib/languages/properties";

hljs.registerLanguage("http", http);
hljs.registerLanguage("nginx", nginx);
hljs.registerLanguage("apache", apache);
hljs.registerLanguage("dockerfile", dockerfile);
hljs.registerLanguage("properties", properties);

// strix web: highlighting (auto-detection most of all) is costly and the same
// code is shown again on every re-render, so results are kept, newest last.
const HIGHLIGHT_CACHE_SIZE = 300;
const highlighted = new Map<string, string>();

/**
 * Highlight code, preferring an explicit language when it's recognized,
 * otherwise auto-detecting. Falls back to Python when auto-detection is
 * inconclusive, since legacy (unfenced) PoC scripts are Python.
 */
export function highlightCode(code: string, language?: string | null): string {
  const key = `${language ?? ""}\u0000${code}`;
  const hit = highlighted.get(key);
  if (hit !== undefined) {
    highlighted.delete(key);
    highlighted.set(key, hit);
    return hit;
  }
  const html = highlightUncached(code, language);
  highlighted.set(key, html);
  if (highlighted.size > HIGHLIGHT_CACHE_SIZE) highlighted.delete(highlighted.keys().next().value as string);
  return html;
}

function highlightUncached(code: string, language?: string | null): string {
  try {
    if (language && hljs.getLanguage(language)) {
      return hljs.highlight(code, { language, ignoreIllegals: true }).value;
    }
    const auto = hljs.highlightAuto(code);
    if (auto.language) return auto.value;
    return hljs.highlight(code, { language: "python", ignoreIllegals: true }).value;
  } catch {
    return hljs.highlight(code, { language: "python", ignoreIllegals: true }).value;
  }
}

export default hljs;
