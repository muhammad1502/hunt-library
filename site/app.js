const $ = (s, el = document) => el.querySelector(s), $$ = (s, el = document) => [...el.querySelectorAll(s)];
const root = document.documentElement;
const still = matchMedia('(prefers-reduced-motion: reduce)');
const save = (k, v) => { try { localStorage.setItem(k, v); } catch {} };
const saved = k => { try { return localStorage.getItem(k); } catch { return null; } };

// Move the shared pill behind the chosen option.
function glide(box, target) {
  let pill = $('.glide', box);
  if (!pill) { pill = document.createElement('span'); pill.className = 'glide'; box.prepend(pill); }
  pill.hidden = !target;
  if (!target) return;
  const b = box.getBoundingClientRect(), t = target.getBoundingClientRect();
  pill.style.translate = `${t.left - b.left}px ${t.top - b.top}px`;
  pill.style.width = t.width + 'px'; pill.style.height = t.height + 'px';
}
const placeAll = () => {
  for (const box of $$('.pick')) glide(box, $('label:has(:checked),[aria-selected=true]', box));
  const toc = $('.toc'); if (toc) glide(toc, $('[aria-current]', toc));
};

// Theme switch. The new theme spreads out of the switch itself.
const toggle = $('.switch'), systemDark = matchMedia('(prefers-color-scheme: dark)');
const isDark = () => root.dataset.theme ? root.dataset.theme === 'dark' : systemDark.matches;
const showTheme = () => toggle.setAttribute('aria-checked', isDark());
systemDark.addEventListener('change', showTheme);
showTheme();
toggle.onclick = () => {
  const swap = () => { root.dataset.theme = isDark() ? 'light' : 'dark'; save('theme', root.dataset.theme); showTheme(); };
  if (!document.startViewTransition || still.matches) return swap();
  const r = toggle.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
  const far = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
  root.classList.add('spreading');
  const change = document.startViewTransition(swap);
  change.ready.then(() => root.animate({ clipPath: [`circle(0 at ${x}px ${y}px)`, `circle(${far}px at ${x}px ${y}px)`] },
    { duration: 500, easing: 'cubic-bezier(.2,0,0,1)', pseudoElement: '::view-transition-new(root)' })).catch(() => {});
  change.finished.finally(() => root.classList.remove('spreading'));
};

// Menus open from their button: below it, or above when there is no room.
for (const menu of $$('.menu')) {
  const button = $(`[popovertarget="${menu.id}"]`);
  let openedAt = 0;
  menu.addEventListener('beforetoggle', e => {
    if (e.newState !== 'open') return;
    const r = button.getBoundingClientRect(), below = innerHeight - r.bottom - 24, above = r.top - 24, up = below < 260 && above > below;
    const right = r.left > innerWidth / 2, phone = innerWidth <= 600, middle = r.left + r.width / 2;
    menu.style.minWidth = Math.max(200, r.width) + 'px';
    // On phones the menu is centred under its button, then kept inside the page margins. It has no width until it is displayed.
    menu.style.display = 'block'; const width = menu.offsetWidth; menu.style.display = '';
    const x = Math.max(20, Math.min(middle - width / 2, root.clientWidth - 20 - width));
    Object.assign(menu.style, {
      top: up ? 'auto' : r.bottom + 8 + 'px', bottom: up ? innerHeight - r.top + 8 + 'px' : 'auto',
      left: phone ? x + 'px' : right ? 'auto' : r.left + 'px', right: phone ? 'auto' : right ? root.clientWidth - r.right + 'px' : 'auto',
      maxHeight: Math.min(440, up ? above : below) + 'px',
      transformOrigin: `${phone ? middle - x + 'px' : right ? `calc(100% - ${r.width / 2}px)` : r.width / 2 + 'px'} ${up ? 'bottom' : 'top'}`,
    });
    openedAt = scrollY;
  });
  addEventListener('scroll', () => { if (menu.matches(':popover-open') && Math.abs(scrollY - openedAt) > 24) menu.hidePopover(); }, { passive: true });
  // Arrow keys move through the options with the menu open. A click or Enter picks one and closes it.
  menu.addEventListener('click', e => { if (e.target.closest('a') || (e.target.closest('label') && !e.target.matches('input'))) menu.hidePopover(); });
  menu.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.matches('input')) { e.preventDefault(); menu.hidePopover(); } });
  menu.addEventListener('toggle', e => { if (e.newState === 'open') $('input:checked', menu)?.focus({ preventScroll: true }); });
}

// Query language tabs. The choice applies to every hunt and is remembered.
function setLanguage(lang) {
  for (const q of $$('.query')) {
    const tabs = $$('[role=tab]', q), on = tabs.find(t => t.dataset.lang === lang) || tabs[0];
    if (!on) continue;
    for (const t of tabs) {
      t.setAttribute('aria-selected', t === on); t.tabIndex = t === on ? 0 : -1;
      document.getElementById(t.getAttribute('aria-controls')).classList.toggle('on', t === on);
    }
    const kibana = $('.kibana', q); if (kibana) kibana.hidden = on.dataset.lang !== 'esql';
    glide($('.pick', q), on);
  }
}
for (const list of $$('.query .pick')) {
  const tabs = $$('[role=tab]', list);
  const choose = tab => {
    // Hunts above this one can change height, so keep the clicked tab where it is.
    const before = list.getBoundingClientRect().top;
    setLanguage(tab.dataset.lang); save('language', tab.dataset.lang);
    scrollBy({ top: list.getBoundingClientRect().top - before, behavior: 'instant' });
  };
  list.addEventListener('click', e => { const t = e.target.closest('[role=tab]'); if (t) choose(t); });
  list.addEventListener('keydown', e => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const next = tabs[(tabs.indexOf(document.activeElement) + step + tabs.length) % tabs.length];
    choose(next); next.focus({ preventScroll: true });
  });
}
if ($('.query')) setLanguage(saved('language') || 'esql');

for (const button of $$('.copy')) button.onclick = async () => {
  const code = $('.panel.on pre', button.closest('.query')), label = $('span', button);
  try { await navigator.clipboard.writeText(code.textContent); label.textContent = 'Copied'; button.classList.add('done'); }
  catch { getSelection().selectAllChildren(code); label.textContent = 'Press Ctrl+C'; }
  clearTimeout(button.timer);
  button.timer = setTimeout(() => { label.textContent = 'Copy'; button.classList.remove('done'); }, 2000);
};

// Copy text from the page, with the same feedback as the query copy button.
async function copyText(button, text, label = $('span', button) || button) {
  const before = label.textContent;
  try { await navigator.clipboard.writeText(text); label.textContent = 'Copied'; }
  catch { label.textContent = 'Copy failed'; }
  clearTimeout(button.timer);
  button.timer = setTimeout(() => { label.textContent = before; }, 2000);
}
const ticket = $('.ticket');
if (ticket) ticket.onclick = () => copyText(ticket, $('#ticket').textContent);
const values = $('.copyvalues');
if (values) values.onclick = () => copyText(values, $$('.iocs td:nth-child(2) code').map(c => c.textContent).join('\n'));

// Open an ES|QL query in Discover on the reader's own Kibana. The address stays in this browser.
const rison = s => `'${s.replace(/!/g, '!!').replace(/'/g, "!'")}'`;
function kibanaAddress(ask) {
  let base = saved('kibana');
  if (ask || !base) {
    base = prompt('Your Kibana address, such as https://kibana.example.com:5601. Add /s/space-name for a space.', base || '');
    if (base === null) return null;
    base = base.trim().replace(/\/+$/, '');
    if (!/^https?:\/\/\S+$/i.test(base)) { alert('The address must start with https:// or http://'); return null; }
    save('kibana', base);
  }
  return base;
}
for (const button of $$('.kibana')) button.onclick = () => {
  const base = kibanaAddress(false);
  if (!base) return;
  const query = $('.panel[id$=esql] pre', button.closest('.query')).textContent.trim();
  // The query sets its own time filter, so the picker only needs to be wider than any pack uses.
  const url = `${base}/app/discover#/?_g=(time:(from:now-1y,to:now))&_a=(dataSource:(type:esql),query:(esql:${encodeURIComponent(rison(query))}))`;
  window.open(url, '_blank', 'noopener');
};
const kibanaSet = $('.kibana-set');
if (kibanaSet) kibanaSet.onclick = () => kibanaAddress(true);

const showAll = $('.showall');
if (showAll) showAll.onclick = () => {
  const table = $('.iocs'), first = $('.extra', table);
  table.classList.remove('cut'); showAll.hidden = true;
  first.tabIndex = -1; first.focus({ preventScroll: true });
};

// Page contents follow the reader.
const toc = $('.toc');
if (toc) {
  const links = $$('a', toc), heads = links.map(a => document.getElementById(decodeURIComponent(a.hash.slice(1))));
  let current;
  const follow = () => {
    const end = innerHeight + scrollY >= root.scrollHeight - 4;
    const i = end ? heads.length - 1 : Math.max(0, heads.findLastIndex(h => h.getBoundingClientRect().top < innerHeight * .3));
    if (i === current) return;
    current = i;
    links.forEach((a, n) => n === i ? a.setAttribute('aria-current', 'true') : a.removeAttribute('aria-current'));
    $('.toc-bar span').textContent = links[i].textContent;
    glide(toc, links[i]);
  };
  addEventListener('scroll', () => requestAnimationFrame(follow), { passive: true });
  follow();
}

// Home page search and filters.
const list = $('#list');
if (list) {
  const KEYS = ['severity', 'platforms', 'attack', 'cves'], q = $('#q'), more = $('#more'), STEP = 30;
  const value = k => $(`[name=${k}]:checked`)?.value || '';
  const pick = (k, v) => { const input = $$(`[name=${k}]`).find(i => i.value === v); if (input) input.checked = true; };
  let packs, shown = STEP;
  const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids); return e; };
  const day = d => new Date(d + 'T00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
  // Same markup as item() and days() in tools/build_site.py.
  const item = p => {
    const a = el('a', '', p.title); a.href = `packs/${p.id}/`;
    return el('li', 'item', el('p', 'meta', el('span', `sev ${p.severity}`, p.severity[0].toUpperCase() + p.severity.slice(1)), p.platforms.join(', ')),
      el('h4', '', a), el('p', '', p.summary));
  };
  const text = p => [p.title, p.summary, p.id, ...p.cves, ...p.malware, ...p.actors, ...p.attack, ...p.platforms, ...p.tags].join(' ').toLowerCase();
  const draw = () => {
    const words = q.value.toLowerCase().split(/\s+/).filter(Boolean), active = words.length > 0 || KEYS.some(value);
    const hits = packs.filter(p => words.every(w => p.text.includes(w)) && KEYS.every(k => !value(k) || [].concat(p[k]).includes(value(k))));
    const groups = Object.groupBy ? Object.groupBy(hits.slice(0, shown), p => p.date) : hits.slice(0, shown).reduce((g, p) => ((g[p.date] ||= []).push(p), g), {});
    list.replaceChildren(...Object.entries(groups).map(([d, ps]) => el('section', 'day', el('h3', '', day(d)), el('ul', '', ...ps.map(item)))));
    if (!hits.length) list.append(el('p', 'none', 'No pack matches. Clear the filters or try another word.'));
    $('#heading').textContent = active ? `${hits.length} matching ${hits.length === 1 ? 'pack' : 'packs'}` : 'All packs';
    $('#count').textContent = active ? $('#heading').textContent : '';
    $('#clear').hidden = !active; more.hidden = hits.length <= shown;
    for (const k of KEYS.slice(1)) {
      const b = $(`[popovertarget=menu-${k}]`); b.classList.toggle('set', !!value(k));
      $('span', b).textContent = value(k) || b.dataset.name;
    }
    glide($('.filters .pick'), $('.filters .pick label:has(:checked)'));
    const url = new URLSearchParams(); if (q.value) url.set('q', q.value); for (const k of KEYS) if (value(k)) url.set(k, value(k));
    history.replaceState(null, '', url.size ? '?' + url : location.pathname);
  };
  fetch('packs.json').then(r => r.json()).then(d => {
    packs = d.packs.map(p => ({ ...p, text: text(p) }));
    const url = new URLSearchParams(location.search), change = () => { shown = STEP; draw(); };
    q.value = url.get('q') || q.value; for (const k of KEYS) if (url.has(k)) pick(k, url.get(k));
    q.addEventListener('input', change); $('.filters').addEventListener('change', change);
    $('#clear').onclick = () => { q.value = ''; KEYS.forEach(k => pick(k, '')); change(); q.focus(); };
    more.onclick = () => { shown += STEP; draw(); };
    draw();
    if (url.size) $('.filters').scrollIntoView();
  }).catch(() => { $('.filters').hidden = true; });
  // The clicked title becomes the heading of the pack page.
  document.addEventListener('click', e => {
    const a = e.target.closest('a[href^="packs/"]'); if (!a || !a.hash && !a.pathname.endsWith('/')) return;
    for (const t of $$('[style*=view-transition-name]')) t.style.viewTransitionName = '';
    (a.closest('.lead') ? $('.lead h2') : a).style.viewTransitionName = 'pack-title';
  });
}

placeAll();
document.fonts.ready.then(() => { placeAll(); requestAnimationFrame(() => root.classList.add('ready')); });
new ResizeObserver(placeAll).observe(document.body);
