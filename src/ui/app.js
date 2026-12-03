// SecondLook web UI. Every piece of message content is inserted with textContent,
// never as HTML, so a hostile message cannot run code or load anything.
import { analyze, LEVELS, STRENGTH_LABEL } from '../core/analyze.js';
import { buildReport } from '../core/report.js';
import { SAMPLES } from '../core/samples.js';

const $ = (id) => document.getElementById(id);
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}

const MAX_CHARS = 200_000;
const ICON = { high: '!', medium: '?', low: '✓' };
const GROUPS = [['message', 'In the words'], ['link', 'In the links'], ['sender', 'About the sender'], ['attachment', 'In the attachments']];
const state = { dismissed: new Set(), result: null, timer: 0 };

const msg = $('msg');

function setTheme(dark) {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  $('theme-toggle').setAttribute('aria-pressed', String(dark));
  $('theme-toggle').textContent = dark ? '☀ Light' : '🌙 Dark';
}

function fillSamples() {
  const sel = $('sample');
  sel.append(h('option', { value: '' }, 'Choose an example…'));
  for (const group of ['Suspicious', 'Genuine']) {
    const og = h('optgroup', { label: group === 'Suspicious' ? 'Suspicious (synthetic)' : 'Genuine (synthetic)' });
    for (const s of SAMPLES.filter((x) => x.group === group)) og.append(h('option', { value: s.id }, s.title));
    sel.append(og);
  }
}

function loadSample(id) {
  const s = SAMPLES.find((x) => x.id === id);
  if (!s) return;
  $('sample').value = id;
  $('sample-desc').textContent = `${s.description} All names, numbers and addresses are made up.`;
  msg.value = s.text;
  state.dismissed.clear();
  run();
}

function schedule() { clearTimeout(state.timer); state.timer = setTimeout(run, 150); }

function run() {
  let text = msg.value;
  const status = $('status');
  status.replaceChildren();
  if (text.length > MAX_CHARS) {
    status.append(h('span', { class: 'bad' }, `Only the first ${MAX_CHARS.toLocaleString('en')} characters are checked.`), ' ');
    text = text.slice(0, MAX_CHARS);
  }
  if (!text.trim()) { renderEmpty(); return; }
  let r;
  try { r = analyze(text, { dismissed: state.dismissed }); }
  catch (e) {
    status.append(h('span', { class: 'bad' }, 'Something in this message could not be read. Try pasting only the text part.'));
    console.warn(e);
    return;
  }
  state.result = r;
  const kind = r.isEmail ? `Email with headers${r.email.attachments.length ? `, ${r.email.attachments.length} attachment${r.email.attachments.length > 1 ? 's' : ''}` : ''}` : 'Message text';
  status.append(`Checked as: ${kind} · ${r.links.length} link${r.links.length === 1 ? '' : 's'} found · nothing was opened or sent.`);
  render(r);
  document.body.dataset.ready = 'true';
}

function renderEmpty() {
  state.result = null;
  $('verdict').dataset.level = 'low';
  $('verdict-icon').textContent = '…';
  $('verdict-title').textContent = 'Paste a message to begin';
  $('verdict-summary').textContent = 'Or pick one of the examples to see how it works.';
  $('verdict-playbook').hidden = true;
  $('verdict-counts').textContent = '';
  $('uncertainty').textContent = '';
  for (const id of ['count-why', 'count-links']) $(id).textContent = '';
  $('panel-why').replaceChildren(h('div', { class: 'empty' }, h('div', { class: 'big' }, '🔎'), h('p', {}, 'Paste the message that made you hesitate.')));
  $('panel-links').replaceChildren();
  $('panel-todo').replaceChildren();
  $('report').value = '';
  document.body.dataset.ready = 'true';
}

function render(r) {
  const level = LEVELS[r.level];
  $('verdict').dataset.level = r.level;
  $('verdict-icon').textContent = ICON[r.level];
  $('verdict-title').textContent = level.title;
  $('verdict-summary').textContent = level.summary;
  const pb = $('verdict-playbook');
  pb.hidden = !r.playbook;
  pb.replaceChildren(...(r.playbook ? ['Looks like: ', h('span', {}, r.playbook.name)] : []));
  const n = (s) => r.active.filter((x) => x.strength === s).length;
  $('verdict-counts').textContent = r.active.length
    ? `Based on ${r.active.length} sign${r.active.length === 1 ? '' : 's'}: ${n('strong')} strong, ${n('moderate')} warning, ${n('weak')} weak.`
    : 'No warning signs matched.';
  $('uncertainty').replaceChildren(h('b', {}, 'How sure is this? '), level.uncertainty);
  $('count-why').textContent = r.active.length || '';
  $('count-links').textContent = r.links.length || '';
  renderWhy(r);
  renderLinks(r);
  renderTodo(r);
  renderReport();
}

function signalCard(s, open) {
  return h('details', { class: `signal ${s.strength}`, open, 'data-key': s.key },
    h('summary', {},
      h('span', { class: `sev ${s.strength}` }, STRENGTH_LABEL[s.strength]),
      h('h4', {}, s.title)),
    s.evidence ? h('p', { class: 'evidence' }, 'Found: ', h('q', {}, s.evidence)) : null,
    h('p', { class: 'why' }, s.detail),
    h('div', { class: 'actions' },
      h('button', { class: 'btn small dismiss', type: 'button', onclick: () => { state.dismissed.add(s.key); run(); announce(`"${s.title}" marked as expected. You can undo this below.`); } }, 'I know this is expected'),
      h('span', { class: 'note' }, 'Removes it from the assessment. You can undo it.')));
}

function renderWhy(r) {
  const p = $('panel-why');
  const out = [];
  if (r.playbook) {
    out.push(h('div', { class: 'playbook' }, h('h4', {}, `How the "${r.playbook.name}" scam works`), h('p', {}, r.playbook.how)));
  }
  if (!r.active.length) {
    out.push(h('div', { class: 'empty' }, h('div', { class: 'big' }, '🙂'), h('p', {}, 'None of the common warning signs were found.')));
  }
  const openKey = r.level === 'low' ? null : (r.active.find((s) => s.strength === 'strong') || r.active[0])?.key;
  for (const [g, label] of GROUPS) {
    const list = r.active.filter((s) => s.group === g).sort((a, b) => ['strong', 'moderate', 'weak'].indexOf(a.strength) - ['strong', 'moderate', 'weak'].indexOf(b.strength));
    if (!list.length) continue;
    out.push(h('h3', { class: 'section' }, label));
    for (const s of list) out.push(signalCard(s, s.key === openKey));
  }
  if (r.good.length) {
    out.push(h('h3', { class: 'section' }, 'What looks normal'));
    out.push(h('ul', { class: 'good' }, r.good.map((g) => h('li', {}, g))));
  }
  const dismissed = r.signals.filter((s) => s.dismissed);
  if (dismissed.length) {
    out.push(h('h3', { class: 'section' }, 'You marked as expected'));
    out.push(h('div', { class: 'dismissed' }, h('ul', {}, dismissed.map((s) => h('li', {}, h('span', {}, s.title),
      h('button', { class: 'btn small undo', type: 'button', onclick: () => { state.dismissed.delete(s.key); run(); announce(`"${s.title}" restored.`); } }, 'Undo'))))));
  }
  out.push(h('h3', { class: 'section' }, 'The message, with what was found highlighted'));
  out.push(h('div', { class: 'legend' }, h('span', {}, h('mark', { class: 'strong' }, 'strong')), h('span', {}, h('mark', { class: 'moderate' }, 'warning')), h('span', {}, h('mark', { class: 'weak' }, 'weak')), h('span', {}, 'Links are plain text and cannot be clicked.')));
  out.push(highlighted(r));
  p.replaceChildren(...out);
}

function highlighted(r) {
  const rank = { strong: 3, moderate: 2, weak: 1 };
  const marks = [];
  for (const s of r.active) for (const sp of s.spans || []) marks.push({ ...sp, strength: s.strength, title: s.title });
  marks.sort((a, b) => a.index - b.index || rank[b.strength] - rank[a.strength]);
  const box = h('div', { class: 'message-view', tabindex: '0', 'aria-label': 'Message with highlights' });
  let pos = 0;
  for (const m of marks) {
    if (m.index < pos) continue; // overlapping: keep the first (strongest) one
    box.append(r.text.slice(pos, m.index));
    box.append(h('mark', { class: m.strength, title: m.title }, r.text.slice(m.index, m.index + m.length)));
    pos = m.index + m.length;
  }
  box.append(r.text.slice(pos));
  return box;
}

function renderLinks(r) {
  const p = $('panel-links');
  if (!r.links.length) {
    p.replaceChildren(h('div', { class: 'empty' }, h('div', { class: 'big' }, '🔗'), h('p', {}, 'No links found in this message.')));
    return;
  }
  const cards = r.links.map((l) => {
    const bad = l.findings.some((f) => f.strength === 'strong');
    const owner = l.domain || '(cannot tell)';
    const disguised = l.unicodeDomain && l.unicodeDomain !== l.domain;
    return h('article', { class: `link-card${bad ? ' bad' : ''}` },
      h('dl', {},
        l.shownAs && l.shownAs !== l.raw ? [h('dt', {}, 'You see'), h('dd', {}, l.shownAs)] : null,
        h('dt', {}, 'Real link'), h('dd', {}, l.raw),
        h('dt', {}, 'Owned by'), h('dd', { class: 'owner' }, owner,
          l.official ? h('span', { class: 'badge good' }, `official ${l.official.name} site`) : bad ? h('span', { class: 'badge bad' }, 'not who it claims') : h('span', { class: 'badge neutral' }, 'unknown site')),
        disguised ? [h('dt', {}, 'Made to look like'), h('dd', {}, markForeign(l.unicodeDomain))] : null,
        l.redirect ? [h('dt', {}, 'Then goes to'), h('dd', {}, l.redirect.domain || l.redirect.raw)] : null),
      l.findings.length
        ? h('ul', {}, l.findings.map((f) => h('li', {}, h('b', { class: f.strength }, `${f.title}. `), f.detail)))
        : h('p', { class: 'muted' }, l.official ? 'Nothing unusual about this address.' : 'Nothing unusual in the address itself. SecondLook cannot see what the page contains.'));
  });
  p.replaceChildren(
    h('p', { class: 'muted' }, 'What counts is the end of the address, just before the first "/". That is who owns the site. SecondLook reads links as text; it never opens them.'),
    ...cards);
}

/** Shows look-alike letters from other alphabets in red: pаypal.com */
function markForeign(text) {
  const span = h('span', {});
  for (const ch of text) span.append(/[\u0000-\u007f]/.test(ch) ? ch : h('mark', { class: 'strong', title: `Not a Latin letter: U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}` }, ch));
  return span;
}

function renderTodo(r) {
  $('panel-todo').replaceChildren(
    h('h3', { class: 'section' }, 'Safe next steps'),
    h('ol', { class: 'steps' }, r.advice.now.map((a) => h('li', {}, h('b', {}, a.title), a.text))),
    h('details', { class: 'already', open: r.level === 'high' },
      h('summary', {}, 'Already clicked, replied or paid? Do this now'),
      h('ul', {}, r.advice.already.map((a) => h('li', {}, h('b', {}, `${a.title}: `), a.text)))),
    h('p', { class: 'muted' }, 'SecondLook is not an emergency service. If someone is in danger or you are being threatened, contact the police.'));
}

function renderReport() {
  if (!state.result) return;
  $('report').value = buildReport(state.result, { redactPersonal: $('redact').checked });
}

let announceTimer = 0;
function announce(text) {
  clearTimeout(announceTimer);
  $('announcer').textContent = text;
  $('report-status').textContent = text;
  announceTimer = setTimeout(() => { $('report-status').textContent = ''; $('announcer').textContent = ''; }, 4000);
}

function initTabs() {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const select = (tab, focus = true) => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
      $(t.getAttribute('aria-controls')).hidden = !on;
    }
    if (focus) tab.focus();
  };
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => select(t));
    t.addEventListener('keydown', (e) => {
      const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
      if (next === undefined) return;
      e.preventDefault();
      select(tabs[(next + tabs.length) % tabs.length]);
    });
  });
}

function readFile(file) {
  if (!file) return;
  if (file.size > 5 * 1024 * 1024) { $('status').replaceChildren(h('span', { class: 'bad' }, 'That file is larger than 5 MB. Paste the text part instead.')); return; }
  const reader = new FileReader();
  reader.onload = () => {
    const text = String(reader.result);
    if (/\u0000/.test(text.slice(0, 2000))) { $('status').replaceChildren(h('span', { class: 'bad' }, 'That does not look like a text or .eml file.')); return; }
    $('sample').value = '';
    $('sample-desc').textContent = `Opened "${file.name}" on this device. It was not uploaded.`;
    msg.value = text;
    state.dismissed.clear();
    run();
  };
  reader.onerror = () => $('status').replaceChildren(h('span', { class: 'bad' }, 'The file could not be read.'));
  reader.readAsText(file);
}

function init() {
  const prefersDark = window.matchMedia?.('(prefers-color-scheme: dark)').matches;
  setTheme(!!prefersDark);
  $('theme-toggle').addEventListener('click', () => setTheme(document.documentElement.dataset.theme !== 'dark'));
  fillSamples();
  initTabs();
  $('sample').addEventListener('change', (e) => { if (e.target.value) loadSample(e.target.value); });
  msg.addEventListener('input', () => { state.dismissed.clear(); $('sample').value = ''; $('sample-desc').textContent = 'Your own message. It stays on this device.'; schedule(); });
  $('clear-btn').addEventListener('click', () => { msg.value = ''; $('sample').value = ''; $('sample-desc').textContent = 'Paste a message, or choose an example.'; state.dismissed.clear(); run(); msg.focus(); });
  $('file-input').addEventListener('change', (e) => { readFile(e.target.files[0]); e.target.value = ''; });
  $('upload-btn').addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('file-input').click(); } });
  msg.addEventListener('dragover', (e) => { e.preventDefault(); msg.classList.add('drag'); });
  msg.addEventListener('dragleave', () => msg.classList.remove('drag'));
  msg.addEventListener('drop', (e) => { msg.classList.remove('drag'); if (e.dataTransfer?.files?.length) { e.preventDefault(); readFile(e.dataTransfer.files[0]); } });
  $('redact').addEventListener('change', renderReport);
  $('copy-report').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('report').value); announce('Report copied. Links in it are defanged.'); }
    catch { $('report').select(); announce('Press Ctrl+C (or Cmd+C) to copy the selected report.'); }
  });
  $('download-report').addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([$('report').value], { type: 'text/plain;charset=utf-8' }));
    const a = h('a', { href: url, download: 'secondlook-report.txt' });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    announce('Report saved as secondlook-report.txt.');
  });
  loadSample(SAMPLES[0].id);
}

init();
