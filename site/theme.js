// Runs before first paint so a saved theme never flashes. A file, not inline, so the CSP can forbid inline scripts.
document.documentElement.classList.add('js');
try { const t = localStorage.getItem('theme'); if (t) document.documentElement.dataset.theme = t; } catch {}
// Going back to the list, the pack's title returns to the row it came from. Here, because app.js can load after the page is shown.
// The pack is remembered in this tab, because the no-referrer policy hides the previous address.
const opened = location.pathname.match(/\/packs\/([^/]+)\/$/)?.[1];
addEventListener('pagereveal', e => {
  let id;
  try { if (opened) sessionStorage.setItem('pack', opened); else { id = sessionStorage.getItem('pack'); sessionStorage.removeItem('pack'); } } catch {}
  if (!e.viewTransition || location.search) id = null;
  for (const old of document.querySelectorAll('.item a,.lead h2')) old.style.viewTransitionName = '';
  const link = id && document.querySelector(`.home a[href="packs/${CSS.escape(id)}/"]`);
  if (!link) return;
  const title = link.closest('.lead')?.querySelector('h2') || link, box = title.getBoundingClientRect();
  if (box.bottom < 52 || box.top > innerHeight) return;
  title.style.viewTransitionName = 'pack-title';
  e.viewTransition.finished.finally(() => { title.style.viewTransitionName = ''; });
});
