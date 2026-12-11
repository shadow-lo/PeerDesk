// Sets the saved theme before the first paint, so a window never flashes the wrong colours.
// Kept as a plain file in public/: the CSP allows no inline scripts. Same key as src/theme.ts.
try {
  const t = localStorage.getItem("peerdesk.theme");
  if (t && t !== "purple") document.documentElement.dataset.theme = t;
} catch {}
