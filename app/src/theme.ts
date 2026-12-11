// Colour themes. The main theme (purple) is the CSS defaults; every other theme is a block
// in style.css on <html data-theme="…"> that only changes colours. The choice lives in
// localStorage, shared by all windows of the app (main window, host bar).

export const THEMES = ["purple", "graphite"] as const;
export type Theme = (typeof THEMES)[number];

const KEY = "peerdesk.theme";

export function getTheme(): Theme {
  const t = localStorage.getItem(KEY);
  return (THEMES as readonly string[]).includes(t ?? "") ? (t as Theme) : "purple";
}

function apply(t: Theme) {
  if (t === "purple") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = t;
}

export function setTheme(t: Theme) {
  localStorage.setItem(KEY, t);
  apply(t);
}

/** Applies the saved theme and follows changes made in another window. */
export function initTheme() {
  apply(getTheme());
  addEventListener("storage", (e) => {
    if (e.key === KEY) apply(getTheme());
  });
}
