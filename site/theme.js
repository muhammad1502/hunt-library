// Runs before first paint so a saved theme never flashes. A file, not inline, so the CSP can forbid inline scripts.
document.documentElement.classList.add('js');
try { const t = localStorage.getItem('theme'); if (t) document.documentElement.dataset.theme = t; } catch {}
