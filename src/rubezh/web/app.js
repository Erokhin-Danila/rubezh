/* Рубеж — веб-интерфейс межсетевого экрана.
   Одностраничное приложение на чистом JavaScript (ES2020), без сборки и внешних ресурсов.
   Адрес с ?demo включает демо-режим со встроенными данными. */
(() => {
'use strict';

/* =====================================================================
   Утилиты
   ===================================================================== */
const DEMO = /[?&]demo(?:[=&]|$)/.test(location.search);
const QS = new URLSearchParams(location.search);
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ESC[c]);

const S = { me: null, status: null, sec: null, netErr: false, skew: 0 };
const now = () => Date.now() / 1000 + S.skew / 1000;

const pad = n => String(n).padStart(2, '0');
const fmtHM = ts => { const d = new Date(ts * 1000); return pad(d.getHours()) + ':' + pad(d.getMinutes()); };
const fmtTime = ts => { const d = new Date(ts * 1000); return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()); };
const fmtDM = ts => { const d = new Date(ts * 1000); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1); };
const fmtDT = ts => ts ? fmtDM(ts) + ' ' + fmtTime(ts) : '—';
const fmtNum = n => (Number.isFinite(+n) ? Math.round(+n) : 0).toLocaleString('ru-RU');
const fmtRate = v => v < 10 ? v.toFixed(1).replace('.', ',') : fmtNum(v);
const fmtBytes = b => {
  b = +b || 0;
  if (b < 1024) return Math.round(b) + ' Б';
  if (b < 1048576) return (b / 1024).toFixed(1).replace('.', ',') + ' КБ';
  if (b < 1073741824) return (b / 1048576).toFixed(1).replace('.', ',') + ' МБ';
  return (b / 1073741824).toFixed(2).replace('.', ',') + ' ГБ';
};
const fmtDur = s => {
  s = Math.max(0, Math.round(+s || 0));
  if (s < 60) return s + ' с';
  if (s < 3600) return Math.floor(s / 60) + ' мин' + (s % 60 ? ' ' + (s % 60) + ' с' : '');
  if (s < 86400) return Math.floor(s / 3600) + ' ч ' + pad(Math.floor(s % 3600 / 60)) + ' мин';
  return Math.floor(s / 86400) + ' дн ' + Math.floor(s % 86400 / 3600) + ' ч';
};
const fmtMMSS = s => pad(Math.floor(s / 60)) + ':' + pad(Math.floor(s % 60));
const ago = ts => fmtDur(now() - ts) + ' назад';
const addr = (a, p) => {
  a = a || '—';
  if (!p) return a;
  return (String(a).includes(':') ? '[' + a + ']' : a) + ':' + p;
};
const asList = v => Array.isArray(v) ? v : [];
const itemName = v => (v && typeof v === 'object') ? String(v.name ?? v.ifname ?? v.dev ?? v.iface ?? JSON.stringify(v)) : String(v);

const MODES = [
  { id: 'learning', label: 'Обучение', mark: '○', color: '#9AA7B6', desc: 'Всё разрешено, программа наблюдает и предлагает правила', short: 'всё разрешено, идёт наблюдение' },
  { id: 'interactive', label: 'Интерактивный', mark: '◆', color: '#B69CFF', desc: 'Правила «спросить» показывают запрос оператору', short: '«спросить» → запрос оператору' },
  { id: 'strict', label: 'Строгий', mark: '■', color: '#FF8A3D', desc: '«Спросить» означает «запретить», запросов нет', short: '«спросить» → запретить' }
];
const MODE = Object.fromEntries(MODES.map(m => [m.id, m]));
const ROLE = { admin: 'администратор', operator: 'оператор', viewer: 'наблюдатель' };
const HOOK = { input: 'Входящий', output: 'Исходящий', forward: 'Транзитный', connect: 'Исходящий (connect)', xdp: 'Ранний отсев' };
const hookL = h => HOOK[h] || h || '—';

/* Вердикты: всегда цвет И форма */
const VERDICT = {
  accept: { m: '●', l: 'разрешено', act: 'разрешить' },
  drop: { m: '■', l: 'отброшено', act: 'отбросить' },
  reject: { m: '▲', l: 'отклонено', act: 'отклонить' },
  ask: { m: '◆', l: 'спросить', act: 'спросить' }
};
const vNorm = v => {
  v = String(v ?? '').toLowerCase();
  if (['accept', 'allow', 'allowed', 'pass', 'permit'].includes(v)) return 'accept';
  if (['drop', 'deny', 'denied', 'block', 'blocked', 'dropped'].includes(v)) return 'drop';
  if (['reject', 'rejected'].includes(v)) return 'reject';
  if (['ask', 'prompt', 'query'].includes(v)) return 'ask';
  return null;
};
const vBadge = (v, asAction) => {
  const k = vNorm(v);
  if (!k) return `<span class="vd v-none">${esc(v || '—')}</span>`;
  const d = VERDICT[k];
  return `<span class="vd v-${k}"><span aria-hidden="true">${d.m}</span> ${asAction ? d.act : d.l}</span>`;
};

/* Права: viewer — только просмотр; operator — запросы, список блокировок, соединения; admin — всё */
const PERM = { rules: ['admin'], mode: ['admin'], users: ['admin'], ops: ['admin', 'operator'] };
const can = p => !!S.me && PERM[p].includes(S.me.role);
const denied = () => 'Недоступно для роли «' + (ROLE[S.me?.role] || S.me?.role || '—') + '»';
const dis = p => can(p) ? '' : ` disabled title="${esc(denied())}"`;

/* =====================================================================
   Сеть и API
   ===================================================================== */
class ApiError extends Error {
  constructor(message, status, data) { super(message); this.status = status; this.data = data || {}; }
}

async function api(method, path, body, opts = {}) {
  if (DEMO) return demoApi(method, path, body);
  const init = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
  if (method !== 'GET') {
    init.headers['X-Rubezh'] = '1';
    init.headers['Content-Type'] = 'application/json';
    if (method !== 'DELETE') init.body = JSON.stringify(body ?? {});
  }
  let res;
  try { res = await fetch(path, init); }
  catch (e) { throw new ApiError('Нет связи со службой «Рубеж»', 0); }
  const dh = res.headers.get('Date');
  if (dh) { const diff = Date.parse(dh) - Date.now(); S.skew = Math.abs(diff) > 3000 ? diff : 0; }
  let data = null;
  try { const t = await res.text(); data = t ? JSON.parse(t) : {}; } catch (e) { data = null; }
  if (res.status === 401 && !opts.noRedirect) { onUnauthorized(); throw new ApiError((data && data.error) || 'Требуется вход', 401, data); }
  if (!res.ok) throw new ApiError((data && data.error) || ('Ошибка ответа службы (HTTP ' + res.status + ')'), res.status, data);
  return data ?? {};
}
const post = (path, body) => api('POST', path, body);

/* =====================================================================
   Интерфейсные помощники: сообщения, перерисовка, события
   ===================================================================== */
const recentToasts = new Map();
function toast(msg, kind = 'info') {
  const key = kind + msg, t = Date.now();
  if (recentToasts.get(key) > t - 6000) return;
  recentToasts.set(key, t);
  const box = $('#toasts');
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  if (kind === 'err') el.setAttribute('role', 'alert');
  const mark = kind === 'err' ? '■' : kind === 'ok' ? '●' : '◆';
  const col = kind === 'err' ? '#FF8A3D' : kind === 'ok' ? '#5AA9FF' : '#B69CFF';
  el.innerHTML = `<span aria-hidden="true" style="color:${col}">${mark}</span><span>${esc(msg)}</span><button type="button" aria-label="Закрыть сообщение">×</button>`;
  el.querySelector('button').addEventListener('click', () => el.remove());
  box.appendChild(el);
  while (box.children.length > 5) box.firstChild.remove();
  setTimeout(() => el.remove(), kind === 'err' ? 9000 : 5000);
}
function onErr(e) {
  if (!e || e.status === 401) return;
  if (e.status === 0 && S.netErr) return;
  toast(e.message || String(e), 'err');
}

/* Замена содержимого только при изменении; фокус возвращается на тот же элемент */
const sig = n => n.tagName + JSON.stringify(Object.assign({}, n.dataset));
function setHtml(el, html) {
  if (!el || el._h === html) return;
  const ae = document.activeElement;
  let key = null, tag = null;
  if (ae && ae !== document.body && el.contains(ae)) { key = sig(ae); tag = ae.tagName; }
  el._h = html;
  el.innerHTML = html;
  tickClock();
  if (key) {
    for (const n of el.querySelectorAll(tag)) {
      if (sig(n) === key) { n.focus({ preventScroll: true }); break; }
    }
  }
}

let lastPointer = 0;
document.addEventListener('pointerdown', () => { lastPointer = Date.now(); }, true);
const uiBusy = () => Date.now() - lastPointer < 500;

const ACT = {}, FLD = {}, SUB = {};
document.addEventListener('click', e => {
  const el = e.target.closest('[data-act]');
  if (!el || el.disabled) return;
  const f = ACT[el.dataset.act];
  if (!f) return;
  e.preventDefault();
  Promise.resolve().then(() => f(el, e)).catch(onErr);
});
document.addEventListener('input', e => {
  const el = e.target.closest('[data-f]');
  if (el && FLD[el.dataset.f]) FLD[el.dataset.f](el, e);
});
document.addEventListener('submit', e => {
  const f = e.target.closest('[data-submit]');
  if (!f) return;
  e.preventDefault();
  Promise.resolve().then(() => SUB[f.dataset.submit](f)).catch(onErr);
});
document.addEventListener('keydown', e => {
  const t = e.target;
  if (t.matches && t.matches('[role=radio],[role=tab]') && ['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp'].includes(e.key)) {
    const g = t.closest('[role=radiogroup],[role=tablist]');
    if (g) {
      const items = $$('[role=radio]:not(:disabled),[role=tab]:not(:disabled)', g);
      const i = items.indexOf(t);
      if (i >= 0 && items.length > 1) {
        const d = (e.key === 'ArrowRight' || e.key === 'ArrowDown') ? 1 : -1;
        const n = items[(i + d + items.length) % items.length];
        e.preventDefault(); n.focus(); n.click();
      }
    }
    return;
  }
});

/* Секундные часы: обратные отсчёты (подтверждение правил) не пересоздают разметку */
function tickClock() {
  const t = now();
  for (const el of $$('.js-left')) {
    const left = Math.max(0, Math.ceil(+el.dataset.end - t));
    const txt = el.dataset.fmt === 'mmss' ? fmtMMSS(left) : String(left);
    if (el.textContent !== txt) el.textContent = txt;
    if (el.dataset.alert) el.classList.toggle('c-drop', left < +el.dataset.alert);
  }
}
setInterval(tickClock, 1000);

function downloadText(name, text, type) {
  const b = new Blob(['﻿' + text], { type: (type || 'text/csv') + ';charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(b); a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1500);
}
function toCsv(rows, cols) {
  const q = v => {
    if (v == null) return '';
    v = typeof v === 'object' ? JSON.stringify(v) : String(v);
    if (/^[=+\-@\t\r]/.test(v) && isNaN(+v)) v = "'" + v;
    return /[",;\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
  };
  return [cols.join(','), ...rows.map(r => cols.map(c => q(r[c])).join(','))].join('\r\n');
}
const stamp = () => { const d = new Date(); return d.getFullYear() + pad(d.getMonth() + 1) + pad(d.getDate()) + '-' + pad(d.getHours()) + pad(d.getMinutes()); };

const SVG_SEARCH = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><path d="M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM16 16l4.5 4.5"></path></svg>';
const SVG_SHIELD = c => `<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="${c}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.8l7.6 2.9v5.8c0 4.8-3.2 8.3-7.6 9.7-4.4-1.4-7.6-4.9-7.6-9.7V5.7z"></path><path d="M8.6 12.1l2.4 2.4 4.4-4.6"></path></svg>`;
const SVG_CHEV = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"></path></svg>';
const SVG_WARN = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#E7ECF2" stroke-width="1.6" stroke-linejoin="round" aria-hidden="true" style="margin-top:1px"><path d="M12 3.5l9 16H3z"></path><path d="M12 10v4.5M12 17v.5" stroke-linecap="round"></path></svg>';

/* =====================================================================
   Вход, выход, сеанс
   ===================================================================== */
let loginLockTimer = null;

function showLogin(msg) {
  stopPolling();
  S.me = null; S.status = null;
  $('#app-view').hidden = true;
  $('#login-view').hidden = false;
  $('#login-pass').value = '';
  if (msg) loginError(msg);
  setTimeout(() => $('#login-user').focus(), 0);
}
function loginError(msg) { const p = $('#login-err'); p.textContent = '■ ' + msg; p.hidden = false; }
function onUnauthorized() { if (S.me) { toast('Сеанс завершён. Войдите снова.', 'err'); } showLogin(); }

function startLoginLock(sec) {
  clearInterval(loginLockTimer);
  const end = Date.now() / 1000 + sec, btn = $('#login-btn');
  const upd = () => {
    const left = Math.ceil(end - Date.now() / 1000);
    if (left <= 0) { clearInterval(loginLockTimer); btn.disabled = false; $('#login-err').hidden = true; return; }
    btn.disabled = true;
    loginError('Слишком много неудачных попыток. Повторите через ' + fmtMMSS(left) + '.');
  };
  upd(); loginLockTimer = setInterval(upd, 1000);
}

SUB.login = async () => {
  const login = $('#login-user').value.trim(), password = $('#login-pass').value;
  $('#login-err').hidden = true;
  if (!login || !password) return loginError('Введите имя пользователя и пароль');
  const btn = $('#login-btn');
  btn.disabled = true;
  try {
    const r = await api('POST', '/api/login', { login, password }, { noRedirect: true });
    S.me = { login: r.login || login, role: r.role || 'viewer' };
    btn.disabled = false;
    enterApp();
  } catch (e) {
    btn.disabled = false;
    if (e.status === 429) startLoginLock(+e.data.retry_after || 900);
    else loginError(e.status === 401 ? (e.message || 'Неверное имя пользователя или пароль') : e.message);
  }
};

ACT.logout = async () => {
  try { await post('/api/logout', {}); } catch (e) { if (e.status !== 401) throw e; }
  if (!DEMO) showLogin();
};

/* =====================================================================
   Оболочка: шапка, боковая панель, плашка подтверждения
   ===================================================================== */
function modeCardsHtml(kind) {
  const cur = S.status && S.status.mode, off = !can('mode');
  return MODES.map(m => {
    const on = m.id === cur;
    const d = off ? ` disabled title="${esc(denied())}"` : '';
    if (kind === 'rows') {
      return `<button type="button" role="radio" aria-checked="${on}" class="mode-row" data-act="set-mode" data-mode="${m.id}"${d}><span class="radio-dot" aria-hidden="true"><i></i></span><span><span class="t"><span style="color:${m.color}" aria-hidden="true">${m.mark}</span> ${m.label}</span><span class="d">${m.desc}</span></span></button>`;
    }
    return `<button type="button" role="radio" aria-checked="${on}" class="mode-card" data-act="set-mode" data-mode="${m.id}"${d}><span class="t"><span style="color:${m.color}" aria-hidden="true">${m.mark}</span>${m.label}</span><span class="d">${m.desc}</span></button>`;
  }).join('');
}

ACT['set-mode'] = async el => {
  const m = el.dataset.mode;
  if (!S.status || S.status.mode === m) return;
  await post('/api/mode', { mode: m });
  toast('Режим работы: «' + MODE[m].label + '»', 'ok');
  await refreshStatus();
};
ACT['rules-confirm'] = async () => { await post('/api/rules/confirm', {}); toast('Правила подтверждены', 'ok'); await refreshStatus(); if (S.sec === 'rules') await SEC.rules.refresh(); };
ACT['rules-rollback'] = async () => {
  await post('/api/rules/rollback', {}); toast('Выполнен откат правил', 'ok'); await refreshStatus();
  if (S.sec === 'rules') { RL.dirty = false; await SEC.rules.refresh(); }
};

async function refreshStatus() {
  try {
    S.status = await api('GET', '/api/status');
    S.netErr = false;
  } catch (e) {
    if (e.status === 401) return;
    S.netErr = true;
  }
  renderChrome();
}

function renderChrome() {
  const st = S.status;
  const pill = $('#prot-pill');
  if (S.netErr) setHtml(pill, '<span aria-hidden="true" style="color:#FF8A3D">■</span><span>Нет связи со службой</span>');
  else if (st) setHtml(pill, `<span aria-hidden="true" style="color:#5AA9FF">●</span><span>Защита включена</span><span class="ver">· v${esc(st.version)}</span>`);
  setHtml($('#mode-group'), st ? MODES.map(m => {
    const on = m.id === st.mode, d = can('mode') ? '' : ` disabled`;
    return `<button type="button" role="radio" class="seg-btn" aria-checked="${on}" data-act="set-mode" data-mode="${m.id}" title="${esc(can('mode') ? m.desc : denied())}"${d}><span style="color:${m.color}" aria-hidden="true">${m.mark}</span>${m.label}</button>`;
  }).join('') : '');

  const bar = $('#pending-bar');
  if (st && st.status === 'pending' && st.deadline) {
    setHtml(bar, `<div class="pending" role="status"><span class="pending-mark" aria-hidden="true">!</span>
      <div class="pending-text"><strong>Правила ждут подтверждения: осталось <span class="js-left" data-end="${+st.deadline}"></span> с</strong>
      <span class="muted sm">Версия v${esc(st.version)} применена временно. Если не подтвердить, фаервол сам вернёт прежнюю версию.</span></div>
      <button type="button" class="btn btn-primary" data-act="rules-confirm"${dis('rules')}>Подтвердить</button>
      <button type="button" class="btn" data-act="rules-rollback"${dis('rules')}>Откатить</button></div>`);
  } else setHtml(bar, '');

  const badge = $('#badge-requests');
  const n = st ? +st.prompts || 0 : 0;
  if (st && n > 0 && st.mode !== 'strict') { badge.hidden = false; badge.textContent = n; badge.setAttribute('aria-label', 'ожидают решения: ' + n); }
  else badge.hidden = true;

  if (st) {
    const m = MODE[st.mode];
    if (m) {
      $('#side-mode-mark').textContent = m.mark; $('#side-mode-mark').style.color = m.color;
      $('#side-mode-label').textContent = m.label; $('#side-mode-desc').textContent = m.short;
    }
    $('#side-host').textContent = st.host || '—';
    $('#side-addr').textContent = asList(st.addrs)[0] || '';
  }
  if (S.me) {
    $('#side-login').textContent = S.me.login;
    $('#side-role').textContent = ROLE[S.me.role] || S.me.role;
    $('#side-avatar').textContent = S.me.login.slice(0, 2).toUpperCase();
  }
  const cur = SEC[S.sec];
  if (cur) { setSubtitle(); if (cur.status) cur.status(); }
  tickClock();
}
function setSubtitle() {
  const cur = SEC[S.sec];
  if (cur) $('#page-sub').textContent = typeof cur.sub === 'function' ? cur.sub() : cur.sub;
}

/* =====================================================================
   Маршрутизация и опрос
   ===================================================================== */
const SEC = {};
let pollTimer = null, polling = false;

function stopPolling() { clearTimeout(pollTimer); pollTimer = null; }
function schedulePoll() { clearTimeout(pollTimer); pollTimer = setTimeout(poll, 2000); }
async function poll() {
  if (!S.me) return;
  if (!document.hidden && !uiBusy() && !polling) {
    polling = true;
    try {
      const cur = SEC[S.sec];
      await Promise.all([refreshStatus(), cur && cur.refresh ? cur.refresh() : null]);
    } catch (e) { if (e.status !== 0) onErr(e); }
    finally { polling = false; }
  }
  if (S.me) schedulePoll();
}
document.addEventListener('visibilitychange', () => { if (!document.hidden && S.me) poll(); });

function route(fromUser) {
  let id = location.hash.replace(/^#/, '');
  if (!SEC[id]) { if (S.sec) return; id = 'overview'; }
  if (id === S.sec) return;
  S.sec = id;
  const sec = SEC[id], main = $('#main');
  main.innerHTML = ''; main._h = null;
  sec.mount(main);
  $('#page-title').textContent = sec.title;
  document.title = sec.title + ' — Рубеж';
  setSubtitle();
  for (const a of $$('.nav-link')) {
    if (a.dataset.sec === id) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  if (fromUser) $('#page-title').focus({ preventScroll: true });
  window.scrollTo(0, 0);
  if (S.me) Promise.resolve(sec.refresh && sec.refresh()).catch(e => { if (e.status !== 0) onErr(e); });
  if (S.status) renderChrome();
}
window.addEventListener('hashchange', () => route(true));
$('.skip').addEventListener('click', e => { e.preventDefault(); $('#main').focus(); });

function enterApp() {
  $('#login-view').hidden = true;
  $('#app-view').hidden = false;
  $('#demo-tag').hidden = !DEMO;
  S.sec = null;
  renderChrome();
  refreshStatus().then(() => { route(false); schedulePoll(); });
}

async function boot() {
  try {
    const me = await api('GET', '/api/me', null, { noRedirect: true });
    S.me = { login: me.login, role: me.role };
    enterApp();
  } catch (e) {
    showLogin(e.status === 401 ? '' : e.message);
    if (e.status === 401) $('#login-err').hidden = true;
  }
}

/* =====================================================================
   Раздел «Обзор»
   ===================================================================== */
const OV = { ov: null, prompts: null, prev: null, rate: null };

SEC.overview = {
  title: 'Обзор',
  sub: () => 'Состояние защиты и трафик узла ' + ((S.status && S.status.host) || 'rubezh-fw'),
  mount(root) {
    root.innerHTML = `<div class="stack">
      <div class="grid g-2">
        <section id="ov-prot" class="card" aria-label="Состояние защиты"></section>
        <section id="ov-mode" class="card card-col" aria-labelledby="ov-mode-h"></section>
      </div>
      <div id="ov-dirs" class="grid g-dirs"></div>
      <section id="ov-sites" class="card" aria-label="Сайты" hidden></section>
      <div class="grid g-main">
        <section id="ov-chart" class="card card-col span2" aria-labelledby="ov-chart-h"></section>
        <section id="ov-pend" class="card card-col" aria-labelledby="ov-pend-h"></section>
      </div>
      <div class="grid g-main">
        <section id="ov-ev" class="card card-flush span2" aria-labelledby="ov-ev-h"></section>
        <section id="ov-top" class="card" aria-labelledby="ov-top-h"></section>
      </div>
    </div>`;
    ovRender();
  },
  async refresh() {
    const [ov, pr] = await Promise.all([api('GET', '/api/overview'), api('GET', '/api/prompts')]);
    ovRates(ov);
    OV.ov = ov; OV.prompts = pr;
    ovRender();
  },
  status() { ovRender(); }
};

const sum3 = (a, b) => ({ accept: (a?.accept || 0) + (b?.accept || 0), drop: (a?.drop || 0) + (b?.drop || 0), reject: (a?.reject || 0) + (b?.reject || 0) });
function ovTotals(o) {
  const H = o.hooks || {}, X = o.xdp || {};
  return {
    input: sum3(H.input), output: sum3(H.output, H.connect), forward: sum3(H.forward),
    xdp: { accept: X.pass || 0, drop: (X.drop_bl || 0) + (X.drop_bad || 0) + (X.drop_syn || 0), reject: 0 }
  };
}
function ovRates(o) {
  const t = now(), cur = ovTotals(o);
  if (OV.prev && t - OV.prev.t >= 1) {
    const dt = t - OV.prev.t, r = {};
    for (const k of Object.keys(cur)) {
      r[k] = {};
      for (const f of ['accept', 'drop', 'reject']) { const d = cur[k][f] - OV.prev.v[k][f]; r[k][f] = d >= 0 ? d / dt : null; }
    }
    OV.rate = r;
  }
  if (!OV.prev || t - OV.prev.t >= 1) OV.prev = { t, v: cur };
}

function ovRender() {
  if (!$('#ov-prot')) return;
  const st = S.status;
  if (st) {
    const pend = st.status === 'pending', m = MODE[st.mode];
    const names = a => asList(a).map(itemName).join(', ') || 'нет';
    const o = OV.ov;
    setHtml($('#ov-prot'), `<div class="prot"><div class="prot-ring${pend ? ' pend' : ''}">${SVG_SHIELD(pend ? '#E8B93C' : '#5AA9FF')}</div>
      <div class="prot-text"><span class="big">${S.netErr ? 'Нет связи со службой' : 'Защита включена'}</span>
        <span class="muted sm">Активная версия правил <span class="mono" style="color:#E7ECF2">v${esc(st.version)}</span>${pend ? ' · ждёт подтверждения' : ''}${m ? ' · режим «' + m.label + '»' : ''}</span>
        <span class="muted sm">Программы eBPF: XDP — ${esc(names(st.xdp))}; tc — ${esc(names(st.tc))}; cgroup — ${esc(names(st.cgroup))}</span>
        ${o ? `<span class="muted sm">Соединений в таблице ядра: ${fmtNum(o.ct?.total)} · адресов в @blacklist: ${fmtNum(o.blacklist)}</span>` : ''}
      </div></div>`);
    setHtml($('#ov-mode'), `<h2 id="ov-mode-h" class="h2">Режим работы</h2><div role="radiogroup" aria-labelledby="ov-mode-h" class="mode-cards">${modeCardsHtml('cards')}</div>`);
  }
  if (!OV.ov) return;
  setHtml($('#ov-dirs'), ovDirs());
  setHtml($('#ov-sites'), ovSites());
  $('#ov-sites').hidden = !OV.ov.domains;
  setHtml($('#ov-chart'), ovChart());
  setHtml($('#ov-pend'), ovPend());
  setHtml($('#ov-ev'), ovEvents());
  setHtml($('#ov-top'), ovTop());
}

function ovDirs() {
  const o = OV.ov, T = ovTotals(o), R = OV.rate || {}, ct = o.ct?.by_hook || {};
  const stat = (k, f, cls, mark, label) => {
    const rt = R[k] && R[k][f];
    return `<div class="stat"><span class="l"><span class="${cls}" aria-hidden="true">${mark}</span> ${label}</span><span class="v ${cls}">${fmtNum(T[k][f])}</span><span class="s">${rt != null ? '≈ ' + fmtRate(rt) + ' пак/с' : 'пакетов'}</span></div>`;
  };
  const card = (name, chain, k) => `<section class="dir"><div class="dir-head"><h2 class="h2">${name}</h2><span class="chain">${chain}</span></div>
    <div class="dir-stats">${stat(k, 'accept', 'c-accept', '●', 'разрешено')}${stat(k, 'drop', 'c-drop', '■', 'отброшено')}${stat(k, 'reject', 'c-reject', '▲', 'отклонено')}</div>
    <div class="dir-foot"><span><b>${fmtNum(ct[k])}</b> соединений</span></div></section>`;
  const X = o.xdp || {};
  const xr = R.xdp || {};
  const xdp = `<section class="dir"><div class="dir-head"><h2 class="h2">Ранний отсев</h2><span class="chain">xdp</span></div>
    <div class="dir-stats">
      <div class="stat"><span class="l"><span class="c-accept" aria-hidden="true">●</span> пропущено</span><span class="v c-accept">${fmtNum(X.pass)}</span><span class="s">${xr.accept != null ? '≈ ' + fmtRate(xr.accept) + ' пак/с' : 'пакетов'}</span></div>
      <div class="stat"><span class="l"><span class="c-drop" aria-hidden="true">■</span> отброшено</span><span class="v c-drop">${fmtNum(T.xdp.drop)}</span><span class="s">${xr.drop != null ? '≈ ' + fmtRate(xr.drop) + ' пак/с' : 'пакетов'}</span></div></div>
    <div class="dir-foot"><span>чёрный список <b>${fmtNum(X.drop_bl)}</b></span><span>некорректные <b>${fmtNum(X.drop_bad)}</b></span><span>SYN-флуд <b>${fmtNum(X.drop_syn)}</b></span><span><b>${fmtNum(o.blacklist)}</b> адресов в @blacklist</span></div></section>`;
  return card('Входящий', 'input', 'input') + card('Исходящий', 'output · connect', 'output') + card('Транзитный', 'forward', 'forward') + xdp;
}

/* плитка «Сайты»: сколько заблокировано фильтром по доменным именам */
function ovSites() {
  const d = OV.ov.domains;
  if (!d) return '';
  return `<div class="row" style="gap:8px 18px"><h2 class="h2">Сайты</h2>${d.enabled
    ? `<span class="big-n c-drop">${fmtNum(d.blocked)}</span><span class="muted sm">заблокировано · распознано имён: ${fmtNum(d.seen)} · отклонено QUIC: ${fmtNum(d.quic)}</span>`
    : '<span class="muted sm">фильтр сайтов выключен</span>'}
    <a class="btn btn-link row-end" href="#sites" style="text-decoration:none">Открыть раздел →</a></div>`;
}

function niceMax(v) {
  if (!(v > 0)) return 1;
  const e = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 1.5, 2, 3, 5, 7.5, 10]) if (m * e >= v) return m * e;
  return 10 * e;
}
function ovChart() {
  const ser = asList(OV.ov.series), N = ser.length;
  if (N < 2) return `<h2 id="ov-chart-h" class="h2">Пакеты за интервал</h2><p class="muted sm">Данных для графика пока нет.</p>`;
  const span = ser[N - 1].t - ser[0].t, step = span / (N - 1);
  const maxA = niceMax(Math.max(...ser.map(p => +p.accept || 0)));
  const maxD = niceMax(Math.max(...ser.map(p => +p.drop || 0)));
  const X = i => (i / (N - 1) * 1000).toFixed(1);
  const aPts = ser.map((p, i) => X(i) + ',' + (100 - (+p.accept || 0) / maxA * 100).toFixed(1)).join(' ');
  const dPts = ser.map((p, i) => X(i) + ',' + (100 - Math.max((+p.drop || 0) / maxD * 100, 0.6)).toFixed(1)).join(' L');
  let pk = 0; ser.forEach((p, i) => { if ((+p.drop || 0) > (+ser[pk].drop || 0)) pk = i; });
  const pkLeft = pk / (N - 1) * 100, pkV = +ser[pk].drop || 0;
  const peak = pkV > 0 ? `<div class="peak" style="${pkLeft > 55 ? 'right:' + (100 - pkLeft).toFixed(1) + '%' : 'left:' + pkLeft.toFixed(1) + '%'}"><span style="font-weight:600">Пик отброшенного · ${esc(fmtHM(ser[pk].t))}</span><span class="muted">${fmtNum(pkV)} пакетов за интервал</span></div>` : '';
  const idx = [0, Math.round((N - 1) / 4), Math.round((N - 1) / 2), Math.round(3 * (N - 1) / 4)];
  const xl = idx.map(i => `<span>${esc(fmtHM(ser[i].t))}</span>`).join('') + '<span>сейчас</span>';
  const tA = ser.reduce((s, p) => s + (+p.accept || 0), 0), tD = ser.reduce((s, p) => s + (+p.drop || 0), 0);
  return `<div class="card-head"><h2 id="ov-chart-h" class="h2">Пакеты за интервал ${esc(fmtDur(step))} · последние ${esc(fmtDur(span))}</h2>
      <div class="legend"><span><span class="c-accept" aria-hidden="true">━</span> разрешено</span><span><span class="c-drop" aria-hidden="true">■</span> отброшено</span></div></div>
    <div class="chart" role="img" aria-label="График числа пакетов за интервал. Разрешено всего ${fmtNum(tA)}, отброшено всего ${fmtNum(tD)}, пик отброшенного ${fmtNum(pkV)} в ${esc(fmtHM(ser[pk].t))}.">
      <div class="ax" style="height:90px"><span>${fmtNum(maxA)}</span><span>${fmtNum(maxA / 2)}</span><span>0</span></div>
      <div class="plot" style="height:90px"><svg height="90" viewBox="0 0 1000 100" preserveAspectRatio="none" aria-hidden="true"><line x1="0" y1="50" x2="1000" y2="50" stroke="#263140" stroke-dasharray="4 4" vector-effect="non-scaling-stroke"></line><polyline points="${aPts}" fill="none" stroke="#5AA9FF" stroke-width="2" vector-effect="non-scaling-stroke"></polyline></svg><span class="cap">разрешено</span></div>
      <div class="ax" style="height:150px;padding-top:10px"><span>${fmtNum(maxD)}</span><span>${fmtNum(maxD / 2)}</span><span>0</span></div>
      <div class="plot" style="height:150px;padding-top:10px"><svg height="140" viewBox="0 0 1000 100" preserveAspectRatio="none" aria-hidden="true"><line x1="0" y1="50" x2="1000" y2="50" stroke="#263140" stroke-dasharray="4 4" vector-effect="non-scaling-stroke"></line><path d="M0,100 L${dPts} L1000,100 Z" fill="#FF8A3D" fill-opacity="0.85"></path></svg><span class="cap" style="top:12px">отброшено</span>${peak}</div>
      <span></span><div class="xl">${xl}</div>
    </div>`;
}

const INFO_L = { src: 'Откуда', dst: 'Куда', sport: 'Порт источника', dport: 'Порт назначения', proto: 'Протокол', comm: 'Программа', path: 'Путь к файлу', pid: 'PID', uid: 'UID', user: 'Пользователь', ifname: 'Интерфейс', iface: 'Интерфейс', service: 'Служба', port: 'Порт', addr: 'Адрес', sha256: 'SHA-256', hash: 'SHA-256', parent: 'Родительский процесс', rule: 'Сработавшее правило', family: 'Семейство', hook: 'Точка перехвата' };
const KIND_L = { input: 'Входящее соединение', app: 'Новая программа' };
function infoLine(p) {
  const i = p.info || {};
  if (i.src || i.dst) return addr(i.src, i.sport) + ' → ' + addr(i.dst, i.dport) + (i.proto ? '/' + i.proto : '');
  return Object.values(i).filter(v => v != null && typeof v !== 'object').slice(0, 2).join(' · ');
}
function ovPend() {
  const list = asList(OV.prompts && OV.prompts.prompts).slice().sort((a, b) => b.last - a.last);
  const strict = S.status && S.status.mode === 'strict';
  const items = list.slice(0, 5).map(p => `<li class="pend-item"><span class="hd"><span><span style="color:#B69CFF" aria-hidden="true">◆</span> ${esc(KIND_L[p.kind] || p.kind)}</span><span>${esc(ago(p.last))}</span></span><span style="font-size:13.5px">${esc(p.title)}</span><span class="mono muted xs wrap-any">${esc(infoLine(p))}</span></li>`).join('');
  return `<div class="card-head"><h2 id="ov-pend-h" class="h2">Ожидают решения</h2><span class="count-pill" aria-label="Ожидают решения: ${list.length}">${list.length}</span></div>
    ${strict ? '<p class="muted sm">Строгий режим: правила «спросить» работают как «запретить», запросы не создаются.</p>'
      : (list.length ? `<ul class="pend-list">${items}</ul>${list.length > 5 ? `<p class="muted sm">и ещё ${list.length - 5}</p>` : ''}` : '<p class="muted sm">Очередь пуста.</p>')}
    <a class="btn btn-primary" href="#requests" style="text-decoration:none">Перейти к запросам</a>`;
}

function sortedEvents(a) {
  return asList(a).slice().sort((x, y) => (+y.id || 0) - (+x.id || 0) || (+y.ts || 0) - (+x.ts || 0));
}
function progCell(e) {
  if (!e.comm && !e.path) return '—';
  return `<span title="${esc((e.path || '') + (e.uid != null && e.uid !== '' ? ' · uid ' + e.uid : ''))}">${esc(e.comm || e.path)}</span>`;
}
/* назначение события: у событий фильтра сайтов — имя сайта, а адрес в скобках */
const evDst = e => e.domain ? `${esc(e.domain)} <span class="muted">(${esc(addr(e.dst, e.dport))})</span>` : esc(addr(e.dst, e.dport));
function evRow(e) {
  return `<tr><td class="m muted nowrap">${esc(fmtTime(e.ts))}</td><td class="nowrap">${esc(hookL(e.hook))}</td><td>${vBadge(e.verdict)}</td>
    <td class="m nowrap">${esc(addr(e.src, e.sport))} <span class="muted">→</span> ${evDst(e)}</td><td class="m nowrap">${progCell(e)}</td><td class="m muted">${esc(e.prefix || '—')}</td></tr>`;
}
const EV_HEAD = '<thead><tr><th scope="col">Время</th><th scope="col">Направление</th><th scope="col">Вердикт</th><th scope="col">Откуда → куда</th><th scope="col">Программа</th><th scope="col">Правило</th></tr></thead>';
function ovEvents() {
  const ev = sortedEvents(OV.ov.events).slice(0, 8);
  return `<div class="card-head"><h2 id="ov-ev-h" class="h2">Последние события</h2><a class="btn btn-link" href="#journal" style="text-decoration:none">Открыть журнал →</a></div>
    <div class="tbl-wrap"><table class="tbl t-min-820">${EV_HEAD}<tbody>${ev.map(evRow).join('') || '<tr><td colspan="6" class="empty">Событий пока нет.</td></tr>'}</tbody></table></div>`;
}
function ovTop() {
  const top = asList(OV.ov.top);
  return `<h2 id="ov-top-h" class="h2" style="margin-bottom:6px">Чаще всего блокируются</h2>
    <ol class="top-list">${top.map(b => `<li><span class="ip">${esc(b.ip)}</span><span class="n">${fmtNum(b.n)}</span><span class="muted xs">${esc(b.why)}</span><span class="muted xs right">пакетов</span></li>`).join('') || '<li class="muted sm">Пока никого.</li>'}</ol>`;
}

/* =====================================================================
   Раздел «Правила»
   ===================================================================== */
const RL = { view: 'struct', chain: null, data: null, dirty: false, draft: '', loadedVer: null, hist: false, check: null, err: null, goto: null, an: false, hl: null };
const RULE_KEYS = new Set(['iifname', 'oifname', 'iif', 'oif', 'ip', 'ip6', 'tcp', 'udp', 'icmp', 'icmpv6', 'ct', 'meta', 'limit', 'app', 'ether', 'vlan', 'sctp', 'fib', 'socket', 'log', 'mark', 'meter', 'frag']);
const VERBS = new Set(['accept', 'drop', 'reject', 'ask', 'jump', 'goto', 'return', 'continue']);

function splitTop(s) {
  const out = []; let cur = '', depth = 0, q = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { cur += c; if (c === '\\' && i + 1 < s.length) cur += s[++i]; else if (c === '"') q = false; continue; }
    if (c === '"') { q = true; cur += c; continue; }
    if (c === '{') depth++;
    if (c === '}') depth = Math.max(0, depth - 1);
    if (/\s/.test(c) && depth === 0) { if (cur) { out.push(cur); cur = ''; } continue; }
    cur += c;
  }
  if (cur) out.push(cur);
  return out;
}
function parseRule(line) {
  let s = line, handle = null, comment = '', pkts = null, bytes = null, m;
  if ((m = /#\s*handle\s+(\d+)\s*$/.exec(s))) { handle = m[1]; s = s.slice(0, m.index).trim(); }
  // счётчики службы «Рубеж»: «… # пакетов N, байт M» (правила XDP — «# XDP»)
  if ((m = /#\s*пакетов\s+(\d+),\s*байт\s+(\d+)\s*$/.exec(s))) { pkts = +m[1]; bytes = +m[2]; s = s.slice(0, m.index).trim(); }
  else if ((m = /#\s*XDP\s*$/.exec(s))) { comment = 'ранний отсев (XDP)'; s = s.slice(0, m.index).trim(); }
  if ((m = /\bcomment\s+"((?:[^"\\]|\\.)*)"/.exec(s))) { comment = m[1].replace(/\\(.)/g, '$1'); s = s.replace(m[0], ' ').trim(); }
  if ((m = /\bcounter\s+packets\s+(\d+)\s+bytes\s+(\d+)/.exec(s))) { pkts = +m[1]; bytes = +m[2]; s = s.replace(m[0], ' ').trim(); }
  else s = s.replace(/\bcounter\b/, ' ').trim();
  const tok = splitTop(s);
  let vi = -1;
  tok.forEach((t, i) => { if (VERBS.has(t)) vi = i; });
  const verb = vi >= 0 ? tok[vi] : null;
  const target = (verb === 'jump' || verb === 'goto') ? (tok[vi + 1] || '') : '';
  const rest = vi >= 0 ? tok.slice(vi + (target ? 2 : 1)).join(' ') : '';
  const condTok = vi >= 0 ? tok.slice(0, vi) : tok;
  const chips = [];
  for (const t of condTok) {
    if (!chips.length || RULE_KEYS.has(t)) chips.push(t); else chips[chips.length - 1] += ' ' + t;
  }
  return { handle, pkts, bytes, chips, verb, target, rest, comment };
}
function parseListing(text) {
  const chains = []; let cur = null, skip = 0, table = '';
  for (const raw of String(text || '').split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    if (skip > 0) { if (/\{$/.test(line)) skip++; if (line.startsWith('}')) skip--; continue; }
    let m;
    if ((m = /^table\s+(\S+)\s+(\S+)\s*\{$/.exec(line))) { table = m[1] + ' ' + m[2]; continue; }
    if ((m = /^chain\s+(\S+)\s*\{$/.exec(line))) { cur = { table, name: m[1], hook: null, prio: null, policy: null, rules: [] }; chains.push(cur); continue; }
    if (line === '}') { cur = null; continue; }
    if (!cur) { if (/\{$/.test(line)) skip = 1; continue; }
    if ((m = /^type\s+(\w+)\s+hook\s+(\w+)\s+priority\s+([^;]+?)\s*;(?:\s*policy\s+(\w+)\s*;)?/.exec(line))) {
      cur.hook = m[2]; cur.prio = m[1] + ' (' + m[3] + ')'; cur.policy = m[4] || cur.policy; continue;
    }
    if ((m = /^policy\s+(\w+)\s*;?$/.exec(line))) { cur.policy = m[1]; continue; }
    if (line.startsWith('#')) continue;
    cur.rules.push(parseRule(line));
  }
  return chains;
}

SEC.rules = {
  title: 'Правила',
  sub: () => 'Таблица inet rubezh: цепочки, порядок и проверка правил',
  mount(root) {
    const off = !can('rules');
    root.innerHTML = `<div class="stack-sm">
      <div class="rl-bar"><div id="rl-sum" class="row" style="gap:6px 24px"></div>
        <div class="row row-end">
          <button type="button" class="btn btn-primary btn-sm" data-act="rl-add" title="Собрать правило из полей: цепочка, протокол, адреса, порты, действие — без ручной правки текста"${dis('rules')}>＋ Добавить правило</button>
          <button type="button" class="btn btn-link" id="rl-hist-btn" data-act="rl-hist" aria-expanded="${RL.hist}">История версий</button>
          <div class="seg seg-dark" role="radiogroup" aria-label="Вид" id="rl-views"></div>
        </div></div>
      <div id="rl-notice"></div>
      <div id="rl-warn"></div>
      <section id="rl-histbox" class="card" aria-label="История версий" ${RL.hist ? '' : 'hidden'}></section>
      <div id="rl-struct"></div>
      <div id="rl-text" class="stack-sm" ${RL.view === 'text' ? '' : 'hidden'}>
        <div class="ed"><div id="rl-gut" class="ed-gut" aria-hidden="true"></div>
          <div class="ed-main"><div id="rl-hl" class="ed-hl"></div>
            <textarea id="rl-ta" class="ed-ta" spellcheck="false" wrap="off" aria-label="Текст правил" data-f="rl-ta"${off ? ' readonly' : ''}></textarea></div></div>
        <div id="rl-check"></div>
        <div class="actions-row">
          <label class="field">Комментарий к версии<input id="rl-comment" class="inp" type="text" maxlength="200" placeholder="Что изменилось и зачем"${off ? ' disabled' : ''}></label>
          <button type="button" class="btn" data-act="rl-check"${dis('rules')}>Проверить</button>
          <button type="button" class="btn btn-primary" data-act="rl-apply"${dis('rules')}>Применить с подтверждением</button>
          <button type="button" class="btn btn-drop" data-act="rl-apply0"${dis('rules')}>Применить без подтверждения</button>
        </div>
        <p class="muted sm" style="max-width:820px">После применения с подтверждением у вас 60 секунд, чтобы подтвердить изменения. Если подтверждения не будет — например, новые правила закрыли вам доступ — фаервол сам вернётся к предыдущей версии.</p>
      </div>
      <div id="rl-managed" class="stack-sm" ${RL.view === 'managed' ? '' : 'hidden'}></div></div>`;
    const ta = $('#rl-ta');
    if (RL.dirty) ta.value = RL.draft;
    ta.addEventListener('scroll', () => { $('#rl-gut').scrollTop = ta.scrollTop; rlHl(); });
    rlViews(); rlGutter();
    if (RL.data) rlRender();
    if (RL.goto) setTimeout(rlGoto);
  },
  async refresh() { RL.data = await api('GET', '/api/rules'); rlRender(); },
  status() { if (RL.data) rlSummary(); }
};

function rlViews() {
  setHtml($('#rl-views'), [['struct', 'Структура'], ['text', 'Текст'], ['managed', 'Решения']].map(([id, l]) =>
    `<button type="button" role="radio" class="seg-btn" aria-checked="${RL.view === id}" data-act="rl-view" data-view="${id}">${l}</button>`).join(''));
  $('#rl-struct').hidden = RL.view !== 'struct';
  $('#rl-text').hidden = RL.view !== 'text';
  $('#rl-managed').hidden = RL.view !== 'managed';
}
ACT['rl-view'] = el => { RL.view = el.dataset.view; rlViews(); if (RL.view === 'text') { rlGutter(); } };
ACT['rl-hist'] = () => {
  RL.hist = !RL.hist; $('#rl-histbox').hidden = !RL.hist; $('#rl-hist-btn').setAttribute('aria-expanded', RL.hist);
};
FLD['rl-ta'] = el => { RL.dirty = true; RL.draft = el.value; RL.err = null; rlGutter(); rlRender(true); };
ACT['rl-reload'] = () => { RL.dirty = false; RL.err = null; RL.check = null; $('#rl-check').innerHTML = ''; rlRender(); };

function rlGutter() {
  const ta = $('#rl-ta'), g = $('#rl-gut');
  if (!ta || !g) return;
  const n = ta.value.split('\n').length, el = RL.err ? RL.err.line : 0;
  if (g._n !== n || g._e !== el) {
    g._n = n; g._e = el;
    let s = '';
    for (let i = 1; i <= n; i++) s += (i === el ? `<span class="err">■${i}</span>` : i) + '\n';
    g.innerHTML = s;
  }
  g.scrollTop = ta.scrollTop;
  rlHl();
}
function rlHl() {
  const hl = $('#rl-hl'), ta = $('#rl-ta');
  if (!hl) return;
  if (RL.err && RL.err.line > 0) { hl.style.display = 'block'; hl.style.top = (12 + (RL.err.line - 1) * 20 - ta.scrollTop) + 'px'; }
  else hl.style.display = 'none';
}

function rlSummary() {
  const d = RL.data, st = S.status || {};
  const pend = (st.status || d.status) === 'pending';
  const dl = st.deadline || d.deadline;
  setHtml($('#rl-sum'), `<span class="k muted">Версия <span class="mono" style="color:#E7ECF2">v${esc(d.version)}</span></span>
    <span class="k muted">Состояние ${pend ? '<span class="vd v-none">▲ ждёт подтверждения' + (dl ? ': <span class="js-left" data-end="' + (+dl) + '"></span> с' : '') + '</span>' : '<span class="vd v-accept">● активна</span>'}</span>`);
}
function rlRender(light) {
  const d = RL.data;
  if (!d) return;
  const ta = $('#rl-ta');
  if (!light) {
    if (!RL.dirty) {
      if (ta.value !== d.text && document.activeElement !== ta) { ta.value = d.text || ''; rlGutter(); }
      if (ta.value === (d.text || '')) RL.loadedVer = d.version;
    }
  }
  // конфликт: на сервере новая версия, а в редакторе несохранённые правки
  const conflict = RL.dirty && RL.loadedVer != null && d.version !== RL.loadedVer;
  setHtml($('#rl-notice'), conflict ? `<div class="notice" role="status">${SVG_WARN}<div class="body"><strong>На сервере появилась новая версия правил v${esc(d.version)}.</strong><span class="muted">Ваши правки не потеряны и не перезаписаны.</span></div><button type="button" class="btn btn-sm" data-act="rl-reload" style="margin-left:auto">Загрузить версию с сервера</button></div>` : '');
  rlSummary();
  setHtml($('#rl-warn'), rlAnalysis(d));
  setHtml($('#rl-struct'), rlStruct(d));
  setHtml($('#rl-histbox'), rlHistory(d));
  setHtml($('#rl-managed'), rlManaged(d));
}

/* Анализатор правил: одна строка «Анализатор: 1 ошибка · 1 к сведению ▸»; список раскрывается по нажатию и не сворачивается
   при обновлении раздела (RL.an). Служба присылает analysis; у старой службы — только warnings (пункты-ошибки). */
const RL_AN_UNBAN = 'Решение будет удалено везде: в чёрном списке, правилах и разделах.';
function rlAnItems(d) {
  if (Array.isArray(d.analysis)) return d.analysis.filter(i => i && typeof i === 'object');
  return asList(d.warnings).map(w => ({ level: 'error', title: String(w), text: '', chain: '', handle: null, line: 0, rule: '', actions: [] }));
}
function rlAnalysis(d) {
  const items = rlAnItems(d);
  if (!items.length) return '';
  const errs = items.filter(i => i.level === 'error').length, info = items.length - errs;
  const sum = 'Анализатор: ' + [errs ? `${errs} ${plural(errs, 'ошибка', 'ошибки', 'ошибок')}` : '', info ? `${info} к сведению` : ''].filter(Boolean).join(' · ');
  const acts = can('ops');
  const row = i => {
    const err = i.level === 'error', go = i.chain && i.handle != null;
    const mark = err ? '<span class="an-mark c-warn" aria-hidden="true">▲</span>' : '<span class="an-mark muted" aria-hidden="true">ⓘ</span>';
    const main = `${mark}<div class="an-body"><strong>${esc(i.title || '')}</strong>${i.text ? `<span class="an-text muted">${esc(i.text)}</span>` : ''}</div>`;
    const btns = acts ? asList(i.actions).map(a => `<button type="button" class="btn btn-sm" data-act="rl-an-act" data-kind="${esc(a.action)}" data-id="${a.id == null ? '' : esc(a.id)}" data-section="${esc(a.section || '')}">${esc(a.label || (a.action === 'verdict_del' ? 'Снять запрет' : 'Открыть'))}</button>`).join('') : '';
    return `<li class="an-item an-${err ? 'error' : 'info'}"><div class="an-main${go ? ' an-go' : ''}"${go ? ` role="button" tabindex="0" title="Показать правило в таблице" data-act="rl-an-goto" data-chain="${esc(i.chain)}" data-handle="${esc(i.handle)}"` : ''}>${main}</div>${btns ? `<div class="an-acts">${btns}</div>` : ''}</li>`;
  };
  return `<div class="an"><button type="button" class="an-btn ${errs ? 'an-btn-warn' : ''}" data-act="rl-an" aria-expanded="${RL.an}" aria-controls="rl-an-list"><span>${esc(sum)}</span> <span aria-hidden="true">${RL.an ? '▾' : '▸'}</span></button>
    <ul id="rl-an-list" class="an-list" ${RL.an ? '' : 'hidden'}>${items.map(row).join('')}</ul></div>`;
}
ACT['rl-an'] = () => { RL.an = !RL.an; setHtml($('#rl-warn'), rlAnalysis(RL.data)); };
/* нажатие на пункт: вкладка его цепочки и выделенная строка с этим handle */
ACT['rl-an-goto'] = el => {
  const chain = el.dataset.chain, handle = el.dataset.handle;
  if (!RL.data || !parseListing(RL.data.listing).some(c => c.name === chain)) return;
  RL.view = 'struct'; rlViews(); RL.chain = chain; RL.hl = handle;
  setHtml($('#rl-struct'), rlStruct(RL.data));
  const tr = $$('#rl-struct tbody tr[data-handle]').find(t => t.dataset.handle === handle);
  if (tr) tr.scrollIntoView({ block: 'center', behavior: 'smooth' });
};
document.addEventListener('keydown', e => {                       // пункт анализатора — «кнопка» и для клавиатуры
  const t = e.target;
  if ((e.key === 'Enter' || e.key === ' ') && t.matches && t.matches('.an-go[data-act]')) { e.preventDefault(); t.click(); }
});
ACT['rl-an-act'] = async el => {
  if (el.dataset.kind === 'open') { location.hash = '#' + (el.dataset.section || 'blacklist'); return; }
  if (el.dataset.kind === 'verdict_del' && el.dataset.id) {
    if (await verdictDel(el.dataset.id, RL_AN_UNBAN, 'Запрет снят')) { await refreshStatus(); await SEC.rules.refresh(); }
  }
};

/* блок «Решения — управляется Рубежом»: только чтение; снять решение можно кнопкой «Снять» */
const MANAGED_NOTE = 'Запреты из «Запросов», «Чёрного списка», «Приложений» и «Сайтов» автоматически попадают сюда и в карты ядра; правится в тех разделах.';
function rlManaged(d) {
  const m = d.managed || { text: '', verdicts: [], error: '' }, list = asList(m.verdicts);
  return `<section class="card card-col" aria-labelledby="rl-mh"><h2 id="rl-mh" class="h2">Решения — управляется Рубежом</h2>
    <p class="muted sm" style="max-width:860px">${esc(MANAGED_NOTE)}</p>
    ${m.error ? `<div class="notice" role="status">${SVG_WARN}<div class="body"><strong>Блок решений собран с ошибкой</strong><span class="muted">${esc(m.error)}</span></div></div>` : ''}
    <pre class="mono managed-text" tabindex="0" aria-label="Текст блока решений (только чтение)">${esc(m.text || '— решений нет —')}</pre></section>
    <section class="card card-flush" aria-labelledby="rl-mth"><div class="card-head"><h2 id="rl-mth" class="h2">Решения · ${list.length}</h2></div>
    <div class="tbl-wrap"><table class="tbl t-min-900"><thead><tr><th scope="col">Вид</th><th scope="col">Объект</th><th scope="col">Происхождение</th><th scope="col">Кто</th><th scope="col">Срок</th><th scope="col"><span class="vh">Действия</span></th></tr></thead>
    <tbody>${list.map(v => { const blk = verdictBlock(Object.assign({ action: 'deny' }, v)); return `<tr><td>${esc(VK_L[v.kind] || v.kind || '—')}</td><td>${decObj(v)}</td><td class="sm">${esc(v.origin_text || '—')}</td><td class="m">${esc(v.who || '—')}</td><td class="nowrap">${esc(decUntil(v))}</td>
      <td><div class="act"><button type="button" class="btn btn-sm" data-act="rl-mdel" data-id="${esc(v.id)}"${blk ? ` disabled title="${esc(blk)}"` : ''}>Снять</button></div></td></tr>`; }).join('') || '<tr><td colspan="6" class="empty">Решений нет.</td></tr>'}</tbody></table></div></section>`;
}
ACT['rl-mdel'] = async el => { if (await verdictDel(el.dataset.id, UNDO_ASK, 'Решение снято')) await SEC.rules.refresh(); };

function ruleVerdict(r) {
  const k = vNorm(r.verb);
  if (k) return vBadge(k, true) + (r.rest ? `<div class="muted xs mono">${esc(r.rest)}</div>` : '');
  if (r.verb === 'jump' || r.verb === 'goto') return `<span class="vd v-jump"><span aria-hidden="true">→</span> в цепочку ${esc(r.target)}</span>`;
  if (r.verb === 'return') return '<span class="vd v-jump"><span aria-hidden="true">↩</span> вернуться</span>';
  if (r.verb === 'continue') return '<span class="vd v-jump"><span aria-hidden="true">→</span> продолжить</span>';
  return '<span class="muted">—</span>';
}
function rlStruct(d) {
  const chains = parseListing(d.listing);
  if (!chains.length) return '<div class="card empty">Цепочек в таблице нет.</div>';
  if (!chains.some(c => c.name === RL.chain)) RL.chain = (chains.find(c => c.hook === 'input') || chains.find(c => c.hook) || chains[0]).name;
  const ch = chains.find(c => c.name === RL.chain);
  const tabName = c => c.hook === 'ingress' ? '<span>Ранний отсев · XDP</span>'
    : `<span>${esc(HOOK[c.name] ? HOOK[c.name] + ' · ' : '')}<span class="mono">${esc(c.name)}</span></span>`;
  const tabs = chains.map(c => `<button type="button" role="tab" class="tab" aria-selected="${c.name === RL.chain}" data-act="rl-chain" data-chain="${esc(c.name)}">${tabName(c)}<span class="n">${c.rules.length}</span></button>`).join('');
  const pol = vNorm(ch.policy);
  const delOff = dis('rules');
  const early = ch.hook === 'ingress', EX = (S.status && S.status.early) || {};
  const cond = r => {
    if (!early) return `<div class="chips">${r.chips.map(c => `<span class="chip">${esc(c)}</span>`).join('') || '<span class="muted">любой пакет</span>'}</div>`;
    return `<span title="${esc(r.chips.join(' '))}">${esc(earlyText(r)[0])}</span>`;
  };
  const pkts = r => {
    if (early) {
      const k = earlyText(r)[1], n = k === 'synlimit' ? EX.drop_syn : k === 'block' ? EX.drop_bl : null;
      const tip = k === 'synlimit' ? 'Отброшено по пределу SYN' : 'Общий счётчик чёрного списка XDP (адреса из правил и из раздела «Чёрный список»)';
      return `<td class="num" title="${n == null ? '' : esc(tip)}">${n == null ? '—' : fmtNum(n)}</td>`;
    }
    return `<td class="num" style="color:${r.pkts === 0 ? '#E7ECF2' : '#9AA7B6'}" ${r.pkts === 0 ? 'title="Правило ещё не срабатывало"' : ''}>${r.pkts == null ? '—' : fmtNum(r.pkts)}</td>`;
  };
  const rows = ch.rules.map((r, i) => `<tr${r.handle != null ? ` data-handle="${esc(r.handle)}"` : ''} aria-selected="${r.handle != null && String(r.handle) === String(RL.hl)}">
      <td class="num muted" style="text-align:left">${esc(r.handle != null ? r.handle : i + 1)}</td>
      <td>${cond(r)}</td>
      <td>${ruleVerdict(r)}</td>
      ${pkts(r)}
      <td class="muted">${esc(r.comment)}</td>
      <td class="right">${r.handle != null ? `<button type="button" class="btn btn-sm btn-drop-soft" data-act="rl-del" data-chain="${esc(ch.name)}" data-handle="${esc(r.handle)}" data-what="${esc(r.chips.join('  ') + (r.verb ? '  → ' + r.verb : ''))}" title="Удалить правило handle ${esc(r.handle)}"${delOff}>Удалить</button>` : ''}</td></tr>`).join('');
  return `<div class="stack-sm"><div class="tabs" role="tablist" aria-label="Цепочки">${tabs}</div>
    <div class="chain-info" role="tabpanel">${early ? (() => {
      const on = asList(EX.ifaces).filter(i => i.on).map(i => i.name);
      return `<span class="k">Где работает<span class="v">XDP — в драйвере сетевой карты, раньше всех остальных цепочек</span></span>
      <span class="k">Интерфейсы<span class="mono">${on.length ? esc(on.join(', ')) : 'не включён (Настройки → Сетевые интерфейсы)'}</span></span>
      <span class="k">Что делает<span class="v">только отбрасывает; остальное идёт дальше</span></span>`;
    })() : `
      <span class="k">Таблица<span class="mono">${esc(ch.table || '—')}</span></span>
      <span class="k">Точка перехвата<span class="mono">${esc(ch.hook || 'нет (цепочка-приёмник)')}</span></span>
      ${ch.prio ? `<span class="k">Приоритет<span class="mono">${esc(ch.prio)}</span></span>` : ''}
      ${ch.hook ? `<span class="k">Политика по умолчанию${pol ? vBadge(pol, true) : `<span class="mono">${esc(ch.policy || '—')}</span>`}</span>` : ''}`}
    </div>
    <div class="card card-flush" style="padding:0"><div class="tbl-wrap"><table class="tbl t-min-900">
      <thead><tr><th scope="col" style="width:70px">Handle</th><th scope="col">Условия</th><th scope="col">Вердикт</th><th scope="col" class="right">Пакетов</th><th scope="col">Комментарий</th><th scope="col"><span class="vh">Действия</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="6" class="empty">В цепочке нет правил, действует политика по умолчанию.</td></tr>'}</tbody></table></div></div>
    ${early ? `<p class="muted sm">В ранний отсев можно добавить только два вида правил: «Заблокировать адреса источника» и «Ограничить SYN с одного адреса» («＋ Добавить правило» → направление «Ранний отсев (XDP)»). Кроме правил, XDP всегда отбрасывает адреса из раздела «Чёрный список»${EX.drop_bad === false ? '' : ' и битые пакеты'}. Счётчики — с запуска службы.</p>` : ''}
    <div class="rl-struct-foot"><button type="button" class="btn btn-sm" data-act="rl-show-text" data-chain="${esc(ch.name)}" title="Открыть вид «Текст» на этой цепочке">Показать в тексте</button></div></div>`;
}
/* правило раннего отсева → [понятное описание, вид: synlimit / block / ''] (как early_text в gui/listing.py) */
function earlyText(r) {
  const src = (r.chips || []).join(' ');
  let m = src.match(/limit\s+rate\s+over\s+(\d+)\/second(?:\s+burst\s+(\d+)\s+packets)?/);
  if (src.startsWith('tcp flags syn') && m) return [`SYN: больше ${m[1]}/с с одного адреса (запас ${m[2] || m[1]})`, 'synlimit'];
  m = src.match(/^ip6?\s+saddr\s+(.+)$/);
  if (m) {
    let v = m[1].trim();
    if (v.startsWith('{') && v.endsWith('}')) v = v.slice(1, -1).trim();
    return [v.startsWith('@') ? `источник из набора ${v}` : `источник: ${v}`, 'block'];
  }
  return [src, ''];
}
ACT['rl-show-text'] = el => {
  const ta = $('#rl-ta');
  if (!ta) return;
  const name = el.dataset.chain, lines = ta.value.split('\n');
  const re = new RegExp('^\\s*chain\\s+' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s*\\{');
  const n = lines.findIndex(l => re.test(l));
  if (n < 0) { toast(`Цепочка ${name} не найдена в тексте`, 'warn'); return; }
  RL.view = 'text'; rlViews(); rlGutter();
  let a = 0; for (let i = 0; i < n; i++) a += lines[i].length + 1;
  ta.focus(); ta.setSelectionRange(a, a + lines[n].length);
  ta.scrollTop = Math.max(0, (n - 3) * 20); rlGutter();
};
ACT['rl-del'] = el => {
  RL.del = { chain: el.dataset.chain, handle: +el.dataset.handle };
  openModal('Удалить правило',
    `<p>Цепочка <span class="mono">${esc(RL.del.chain)}</span>, правило handle <span class="mono">${esc(RL.del.handle)}</span>:</p>
     <div class="rb-prev mono sm">${esc(el.dataset.what || '—')}</div>
     <p class="muted sm">Изменение применится с подтверждением: если не подтвердить за 60 с (например, удаление закрыло вам доступ), правило вернётся само.</p>
     ${RL.dirty ? '<p class="sm c-drop">В редакторе есть неприменённые правки — после удаления загрузится версия с сервера.</p>' : ''}`,
    `<button type="button" class="btn" data-act="modal-close">Отмена</button><button type="button" class="btn btn-drop" data-act="rl-del-go" autofocus>Удалить правило</button>`);
};
ACT['rl-del-go'] = async () => {
  const d = RL.del;
  closeModal();
  if (!d) return;
  await post('/api/rules/delete', { chain: d.chain, handle: d.handle, version: RL.data ? RL.data.version : null, confirm: 60 });
  RL.dirty = false;
  toast('Правило ' + d.handle + ' удалено из ' + d.chain + '. Подтвердите изменение в течение 60 с.', 'ok');
  await refreshStatus(); await SEC.rules.refresh();
};
ACT['rl-chain'] = el => { RL.chain = el.dataset.chain; RL.hl = null; rlRender(true); setHtml($('#rl-struct'), rlStruct(RL.data)); };

const HIST_ST = { active: 'активна', old: 'прежняя', pending: 'ждёт подтверждения', superseded: 'заменена', rolled_back: 'откатана', reverted: 'откатана', rejected: 'отклонена', failed: 'не применена' };
function rlHistory(d) {
  const h = asList(d.history), off = dis('rules');
  return `<div class="tbl-wrap" style="margin:-4px -20px"><table class="tbl t-min-900"><thead><tr><th scope="col">Версия</th><th scope="col">Создана</th><th scope="col">Автор</th><th scope="col">Источник</th><th scope="col">Комментарий</th><th scope="col">Статус</th><th scope="col"><span class="vh">Действия</span></th></tr></thead>
    <tbody>${h.map(v => {
      const cur = v.id === d.version && v.status === 'active';
      return `<tr><td class="m">v${esc(v.id)}</td><td class="muted nowrap">${esc(fmtDT(v.created))}</td><td>${esc(v.author)}</td><td class="muted">${esc(v.source)}</td><td>${esc(v.comment)}</td><td>${esc(HIST_ST[v.status] || v.status)}</td>
        <td><div class="act"><button type="button" class="btn btn-sm" data-act="rl-restore" data-id="${esc(v.id)}"${cur ? ' disabled title="Это активная версия"' : off}>Вернуть</button></div></td></tr>`;
    }).join('') || '<tr><td colspan="7" class="empty">История пуста.</td></tr>'}</tbody></table></div>`;
}
ACT['rl-restore'] = async el => {
  if (!confirm('Вернуть правила версии v' + el.dataset.id + '?')) return;
  await post('/api/rules/rollback', { version: isNaN(+el.dataset.id) ? el.dataset.id : +el.dataset.id });
  toast('Версия v' + el.dataset.id + ' возвращена', 'ok');
  RL.dirty = false;
  await refreshStatus(); await SEC.rules.refresh();
};

function rlCheckBox(html) { $('#rl-check').innerHTML = html; }
function rlError(e) {
  if (e.status === 400 && e.data && e.data.line) {
    const line = +e.data.line, col = +e.data.col || 1;
    RL.err = { line, col };
    rlGutter();
    const ta = $('#rl-ta'), lines = ta.value.split('\n');
    let idx = 0; for (let i = 0; i < line - 1 && i < lines.length; i++) idx += lines[i].length + 1;
    ta.focus();
    ta.setSelectionRange(Math.min(idx + col - 1, ta.value.length), idx + (lines[line - 1] || '').length);
    ta.scrollTop = Math.max(0, (line - 4) * 20); rlGutter();
    rlCheckBox(`<div class="notice notice-err" role="alert"><span style="color:#FF8A3D" aria-hidden="true">■</span><div class="body"><strong>Ошибка в строке ${line}, столбец ${col}</strong><span>${esc(e.message)}</span></div></div>`);
  } else {
    RL.err = null; rlGutter();
    rlCheckBox(`<div class="notice notice-err" role="alert"><span style="color:#FF8A3D" aria-hidden="true">■</span><div class="body"><span>${esc(e.message)}</span></div></div>`);
  }
}
ACT['rl-check'] = async () => {
  const text = $('#rl-ta').value;
  try {
    const r = await post('/api/rules/check', { text });
    RL.err = null; rlGutter();
    const W = asList(r.warnings);
    rlCheckBox(`<div class="notice notice-ok" role="status"><span style="color:#5AA9FF" aria-hidden="true">●</span><div class="body"><span>Проверка пройдена: синтаксис корректен, разобрано правил — ${fmtNum(Array.isArray(r.rules) ? r.rules.length : r.rules)}, предупреждений — ${W.length}.</span>${W.length ? `<ul>${W.map(w => `<li>▲ ${esc(w)}</li>`).join('')}</ul>` : ''}</div></div>`);
  } catch (e) { if (e.status === 401) return; rlError(e); }
};
async function rlApply(confirmSec) {
  const text = $('#rl-ta').value, comment = $('#rl-comment').value.trim();
  if (confirmSec === 0 && !confirm('Применить правила без подтверждения? Автоматического отката не будет.')) return;
  try {
    await post('/api/rules/apply', { text, confirm: confirmSec, comment });
    RL.err = null; RL.dirty = false; rlGutter();
    rlCheckBox('');
    toast(confirmSec ? 'Правила применены. Подтвердите их в течение ' + confirmSec + ' с.' : 'Правила применены без подтверждения.', 'ok');
    await refreshStatus(); await SEC.rules.refresh();
  } catch (e) { if (e.status === 401) return; rlError(e); }
}
ACT['rl-apply'] = () => rlApply(60);
ACT['rl-apply0'] = () => rlApply(0);

/* =====================================================================
   Окна (диалоги) и конструктор правил (этап 13 — как в приложении)
   ===================================================================== */
let MODAL = null;
function openModal(title, body, foot, opts = {}) {
  closeModal();
  const bg = document.createElement('div');
  bg.className = 'modal-bg';
  bg.innerHTML = `<div class="modal${opts.wide ? ' modal-wide' : ''}" role="dialog" aria-modal="true" aria-labelledby="modal-t">
    <div class="modal-head"><h2 id="modal-t" class="h2">${esc(title)}</h2><button type="button" class="modal-x" data-act="modal-close" aria-label="Закрыть">×</button></div>
    <div class="modal-body">${body}</div><div class="modal-foot">${foot}</div></div>`;
  bg.addEventListener('mousedown', e => { if (e.target === bg) closeModal(); });
  bg.addEventListener('keydown', e => {
    if (e.key === 'Escape') { e.stopPropagation(); closeModal(); }
    if (e.key === 'Tab') {                                     // фокус не уходит из окна
      const f = $$('button:not(:disabled),input:not(:disabled),select:not(:disabled),textarea', bg);
      if (!f.length) return;
      if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
    }
  });
  MODAL = { el: bg, back: document.activeElement, onClose: opts.onClose };
  document.body.appendChild(bg);
  const first = bg.querySelector('[autofocus]') || bg.querySelector('.modal-body input:not(:disabled),.modal-body select');
  if (first) first.focus();
  return bg;
}
function closeModal() {
  if (!MODAL) return;
  const m = MODAL; MODAL = null;
  m.el.remove();
  if (m.onClose) m.onClose();
  if (m.back && document.contains(m.back)) m.back.focus({ preventScroll: true });
}
ACT['modal-close'] = () => closeModal();

const RB_HOOKS = [['input', 'Входящий (input) — к этому узлу'], ['forward', 'Транзитный (forward) — через этот узел'], ['output', 'Исходящий (output) — от этого узла'], ['ingress', 'Ранний отсев (XDP) — до обработки пакета ядром']];
const RB_EARLY = [['block', 'Заблокировать адреса источника'], ['synlimit', 'Ограничить SYN с одного адреса (защита от SYN-флуда)']];
const RB_EARLY_SHOW = { block: ['hook', 'early_kind', 'saddr', 'comment', 'where'], synlimit: ['hook', 'early_kind', 'syn_rate', 'syn_burst', 'comment', 'where'] };
const RB_EARLY_ONLY = ['early_kind', 'syn_rate', 'syn_burst'];
const RB_PROTOS = [['any', 'Любой'], ['tcp', 'TCP'], ['udp', 'UDP'], ['tcp+udp', 'TCP и UDP'], ['icmp', 'ICMP']];
const RB_VERDICTS = [['drop', 'Запретить (молча отбросить)'], ['reject', 'Отклонить (ответить отказом)'], ['accept', 'Разрешить'], ['ask', 'Спросить оператора']];
const RB_WHERE = [['top', 'В начало цепочки — действует сразу, и на уже открытые соединения'], ['after_est', 'После «ct state established» — только на новые соединения'], ['end', 'В конец цепочки (перед итоговым запретом)']];
const RB_LABEL = {
  saddr: 'Адрес источника — IP, подсеть, диапазон через «-» или домен',
  daddr: 'Адрес назначения — IP, подсеть, диапазон через «-» или домен',
  sport: 'Порт источника — номер, диапазон через «-» или имя службы',
  dport: 'Порт назначения — номер, диапазон через «-» или имя службы',
  iif: 'Входной интерфейс — откуда пакет пришёл',
  oif: 'Выходной интерфейс — куда пакет уйдёт'
};
const RB_WHY = {
  iif: 'у исходящих пакетов нет входного интерфейса — они рождаются на этом узле',
  oif: 'у входящих пакетов нет выходного интерфейса — они остаются на этом узле',
  port: 'порты есть только у TCP и UDP'
};
const RB = { seq: 0, timer: null, res: null, base: null, after: null };
const RB_DEF = { hook: 'input', proto: 'any', saddr: '', daddr: '', sport: '', dport: '', iif: '', oif: '', new_only: false, verdict: 'drop', log: false, log_prefix: '', comment: '', where: 'top', early_kind: 'block', syn_rate: '200', syn_burst: '400' };

const rbSel = (id, opts, v) => `<select class="sel" id="rb-${id}" data-f="rb">${opts.map(([k, l]) => `<option value="${k}"${k === v ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
const rbInp = (id, v, extra = '') => `<input class="inp mono" id="rb-${id}" data-f="rb" type="text" value="${esc(v)}" placeholder="любой" autocomplete="off" spellcheck="false"${extra}>`;
const rbFld = (id, label, ctl, span) => `<label class="field${span ? ' span2' : ''}" id="rbf-${id}"><span>${esc(label)}</span>${ctl}<span class="rb-err" id="rbe-${id}" hidden></span></label>`;

/* base — текст правил, куда вставлять; after(r) — что сделать с результатом */
function openRuleBuilder(spec, base, after) {
  const s = Object.assign({}, RB_DEF, spec || {});
  RB.base = base; RB.after = after; RB.res = null;
  const body = `<p class="muted sm">Пустое поле — любое значение. Несколько значений — через запятую.</p>
    <div class="rb-grid">
      ${rbFld('hook', 'Направление (цепочка)', rbSel('hook', RB_HOOKS, s.hook))}
      ${rbFld('verdict', 'Действие', rbSel('verdict', RB_VERDICTS, s.verdict))}
      ${rbFld('early_kind', 'Что отсеивать', rbSel('early_kind', RB_EARLY, s.early_kind), true)}
      ${rbFld('syn_rate', 'Предел — SYN в секунду с одного адреса', `<input class="inp mono" id="rb-syn_rate" data-f="rb" type="text" inputmode="numeric" value="${esc(s.syn_rate)}" placeholder="например, 200" autocomplete="off">`)}
      ${rbFld('syn_burst', 'Запас — сколько SYN пропустить разом, прежде чем ограничивать', `<input class="inp mono" id="rb-syn_burst" data-f="rb" type="text" inputmode="numeric" value="${esc(s.syn_burst)}" placeholder="не меньше предела" autocomplete="off">`)}
      ${rbFld('proto', 'Протокол', rbSel('proto', RB_PROTOS, s.proto))}
      <div class="field" id="rbf-new_only"><span>Состояние соединения</span><label class="rb-chk"><input type="checkbox" id="rb-new_only" data-f="rb"${s.new_only ? ' checked' : ''}> Только новые соединения</label></div>
      ${rbFld('saddr', RB_LABEL.saddr, rbInp('saddr', s.saddr))}
      ${rbFld('daddr', RB_LABEL.daddr, rbInp('daddr', s.daddr))}
      ${rbFld('sport', RB_LABEL.sport, rbInp('sport', s.sport))}
      ${rbFld('dport', RB_LABEL.dport, rbInp('dport', s.dport))}
      ${rbFld('iif', RB_LABEL.iif, rbInp('iif', s.iif, ' maxlength="15"'))}
      ${rbFld('oif', RB_LABEL.oif, rbInp('oif', s.oif, ' maxlength="15"'))}
      <div class="field" id="rbf-log"><span>Журнал</span><label class="rb-chk"><input type="checkbox" id="rb-log" data-f="rb"${s.log ? ' checked' : ''}> Записывать в журнал</label></div>
      ${rbFld('log_prefix', 'Метка в журнале', `<input class="inp" id="rb-log_prefix" data-f="rb" type="text" maxlength="32" value="${esc(s.log_prefix)}" placeholder="метка записи в журнале">`)}
      ${rbFld('comment', 'Комментарий (попадёт в текст правил после #)', `<input class="inp" id="rb-comment" data-f="rb" type="text" maxlength="120" value="${esc(s.comment)}" placeholder="необязательно">`, true)}
      ${rbFld('where', 'Куда вставить', rbSel('where', RB_WHERE, s.where), true)}
    </div>
    <p class="muted sm" id="rb-hint"></p>
    <div class="rb-prev"><div class="muted xs">Будет добавлено в правила</div><div id="rb-lines" class="mono sm"></div><div id="rb-notes" class="muted xs"></div></div>`;
  const foot = `<span class="muted sm" style="margin-right:auto">После добавления — «Проверить» и «Применить».</span>
    <button type="button" class="btn" data-act="modal-close">Отмена</button>
    <button type="button" class="btn btn-primary" id="rb-ok" data-act="rb-ok" disabled>Добавить в правила</button>`;
  openModal('Новое правило', body, foot, { wide: true, onClose: () => { clearTimeout(RB.timer); RB.seq++; } });
  rbView(); rbBuild();
}
function rbSpec() {
  const v = id => $('#rb-' + id).value, c = id => $('#rb-' + id).checked;
  const hook = v('hook'), proto = v('proto'), ports = ['tcp', 'udp', 'tcp+udp'].includes(proto);
  if (hook === 'ingress') {
    const kind = v('early_kind');
    return { hook, verdict: 'drop', early_kind: kind, saddr: kind === 'block' ? v('saddr') : '', syn_rate: v('syn_rate').trim(), syn_burst: v('syn_burst').trim(), comment: v('comment'), where: v('where') };
  }
  return { hook, proto, saddr: v('saddr'), daddr: v('daddr'), sport: ports ? v('sport') : '', dport: ports ? v('dport') : '',
    iif: hook !== 'output' ? v('iif') : '', oif: hook !== 'input' ? v('oif') : '', new_only: c('new_only'), verdict: v('verdict'),
    log: c('log'), log_prefix: v('log_prefix').trim(), comment: v('comment'), where: v('where') };
}
function rbView() {
  const s = rbSpec(), ports = ['tcp', 'udp', 'tcp+udp'].includes(s.proto), early = s.hook === 'ingress';
  for (const f of $$('[id^="rbf-"]')) {
    const k = f.id.slice(4);
    f.hidden = early ? !RB_EARLY_SHOW[s.early_kind].includes(k) : RB_EARLY_ONLY.includes(k);
  }
  $('#rbf-saddr > span').textContent = early ? 'Адреса источника — IP, подсеть, диапазон через «-» или домен' : RB_LABEL.saddr;
  if (early) {
    $('#rb-hint').textContent = 'Ранний отсев работает в драйвере сетевой карты (XDP) на интерфейсах, где он включён («Настройки» → «Сетевые интерфейсы»), — раньше всех остальных правил. Здесь только отбрасывают: журнала, портов и состояния соединения нет. '
      + (s.early_kind === 'synlimit' ? 'С одного адреса пропускается не больше «предела» SYN в секунду (плюс «запас» разом), лишние отбрасываются. Предел может быть один: прежний будет заменён.'
        : 'Все пакеты с этих адресов отбрасываются сразу — до правил, таблицы соединений и журнала.');
    return;
  }
  const on = { iif: s.hook !== 'output', oif: s.hook !== 'input', sport: ports, dport: ports };
  for (const [k, en] of Object.entries(on)) {
    const el = $('#rb-' + k), why = RB_WHY[k] || RB_WHY.port;
    el.disabled = !en;
    el.placeholder = en ? 'любой' : 'не применяется: ' + why;
    el.title = en ? '' : 'Не применяется: ' + why;
  }
  $('#rb-log_prefix').disabled = !s.log;
  const what = { input: 'пакеты, адресованные этому узлу', forward: 'пакеты, которые узел пересылает между сетями', output: 'пакеты, которые отправляет сам узел' }[s.hook];
  const act = { drop: 'будут молча отброшены', reject: 'получат отказ (TCP — сброс, UDP — «порт недоступен»)', accept: 'будут пропущены', ask: 'вызовут запрос оператору («Разрешить / Запретить»)' }[s.verdict];
  const where = { top: 'Правило станет первым и подействует и на уже открытые соединения.', after_est: 'Уже открытые соединения правило не затронет.', end: 'Правило проверится последним: если выше совпадёт другое правило, сработает оно.' }[s.where];
  $('#rb-hint').textContent = `Совпавшие ${what} ${act}. ${where}`;
}
FLD['rb'] = el => {
  if (el.id === 'rb-verdict') {
    if (el.value === 'ask') $('#rb-new_only').checked = true;
    if (el.value === 'accept' && $('#rb-where').value === 'top') $('#rb-where').value = 'after_est';
  }
  rbView();
  $('#rb-ok').disabled = true;
  clearTimeout(RB.timer);
  RB.timer = setTimeout(rbBuild, 350);
};
async function rbBuild() {
  if (!MODAL || !$('#rb-ok')) return null;
  const seq = ++RB.seq;
  $('#rb-lines').innerHTML = '<span class="muted">проверяю…</span>';
  let r;
  try { r = await post('/api/rules/build', { spec: rbSpec(), text: RB.base }); }
  catch (e) { if (seq === RB.seq) $('#rb-lines').innerHTML = `<span class="rb-bad">${esc(e.message)}</span>`; return null; }
  if (seq !== RB.seq || !$('#rb-ok')) return null;
  RB.res = r;
  const E = r.errors || {};
  for (const el of $$('.rb-err')) {
    const k = el.id.slice(4), m = E[k] || (k === (rbSpec().hook === 'ingress' ? 'hook' : 'proto') && E.duplicate) || '';
    el.textContent = m; el.hidden = !m;
    const inp = $('#rb-' + k);
    if (inp) inp.setAttribute('aria-invalid', m ? 'true' : 'false');
  }
  const bad = Object.keys(E).length > 0;
  const vc = { accept: 'var(--ok)', drop: 'var(--drop)', reject: 'var(--reject)', ask: 'var(--ask)' }[rbSpec().verdict];
  const hook = rbSpec().hook;
  $('#rb-lines').innerHTML = bad ? `<span class="muted">${E.duplicate ? esc(E.duplicate) : 'исправьте поля, отмеченные красным'}</span>`
    : asList(r.lines).map(l => `<div><span class="muted">chain ${esc(hook === 'ingress' ? 'early' : hook)} › </span><span style="color:${vc}">${esc(l)}</span></div>`).join('');
  $('#rb-notes').textContent = bad ? '' : asList(r.notes).join(' · ');
  $('#rb-ok').disabled = bad;
  return r;
}
ACT['rb-ok'] = async () => {
  clearTimeout(RB.timer);
  const r = await rbBuild();
  if (!r || Object.keys(r.errors || {}).length || r.text == null) return;
  const after = RB.after;
  closeModal();
  after(r);
};

/* вставить результат конструктора в редактор раздела «Правила» */
function rlInsertBuilt(r) {
  RL.dirty = true; RL.draft = r.text; RL.err = null; RL.view = 'text'; RL.goto = { line: r.line, n: asList(r.lines).length };
  if (S.sec !== 'rules') { location.hash = 'rules'; return; }        // окно откроется с черновиком
  $('#rl-ta').value = r.text;
  rlViews(); rlGutter(); rlRender(true); rlGoto();
}
function rlGoto() {
  const g = RL.goto, ta = $('#rl-ta');
  if (!g || !ta) return;
  RL.goto = null;
  const lines = ta.value.split('\n');
  let a = 0; for (let i = 0; i < g.line - 1 && i < lines.length; i++) a += lines[i].length + 1;
  let b = a; for (let i = g.line - 1; i < g.line - 1 + g.n && i < lines.length; i++) b += lines[i].length + 1;
  ta.focus(); ta.setSelectionRange(a, Math.max(a, b - 1));
  ta.scrollTop = Math.max(0, (g.line - 4) * 20); rlGutter();
  const c = $('#rl-comment');
  if (c && !c.value.trim()) c.value = 'правило: ' + (ta.value.split('\n')[g.line - 1] || '').trim().slice(0, 120);
  toast('Правило добавлено (строка ' + g.line + '). Проверьте и нажмите «Применить».', 'ok');
  ACT['rl-check']();
}
const rlCurHook = () => { const ch = RL.data && parseListing(RL.data.listing).find(c => c.name === RL.chain); return ch && ['input', 'forward', 'output', 'ingress'].includes(ch.hook) ? ch.hook : 'input'; };
ACT['rl-add'] = () => openRuleBuilder({ hook: rlCurHook() }, $('#rl-ta').value, rlInsertBuilt);

/* =====================================================================
   Раздел «Соединения»
   ===================================================================== */
const CN = { hook: 'all', q: '', conns: null, sel: null };
const cnKey = c => c.proto + '|' + c.src + '|' + c.dst;
const TCP_ST = { new: 'новое', established: 'установлено', related: 'связанное', invalid: 'некорректное', syn_sent: 'SYN отправлен', syn_recv: 'SYN получен', fin_wait: 'закрывается', close_wait: 'закрывается', last_ack: 'закрывается', time_wait: 'ожидание', close: 'закрыто', closing: 'закрывается' };
const stateL = s => { const k = String(s || '').toLowerCase(); return TCP_ST[k] || s || '—'; };

SEC.connections = {
  title: 'Соединения',
  sub: () => 'Таблица отслеживания соединений ядра',
  mount(root) {
    root.innerHTML = `<div class="stack-sm">
      <div class="row">
        <div id="cn-filters" class="seg" role="radiogroup" aria-label="Направление"></div>
        <label class="search"><span class="vh">Поиск по адресу, порту, сайту или программе</span>${SVG_SEARCH}<input type="search" id="cn-q" data-f="cn-q" placeholder="Адрес, порт, сайт или программа" value="${esc(CN.q)}" autocomplete="off"></label>
        <div class="row-end row muted sm"><span class="pulse" aria-hidden="true"></span><span id="cn-count"></span></div>
      </div>
      <div class="row cn-acts" id="cn-acts"></div>
      <div class="card" style="padding:0"><div id="cn-table" class="tbl-wrap"></div></div></div>`;
    cnRender();
  },
  async refresh() { const r = await api('GET', '/api/connections'); CN.conns = asList(r.conns); cnRender(); }
};
FLD['cn-q'] = el => { CN.q = el.value; cnRender(); };
ACT['cn-hook'] = el => { CN.hook = el.dataset.hook; cnRender(); };

function cnRender() {
  if (!$('#cn-table')) return;
  const all = CN.conns || [], q = CN.q.trim().toLowerCase();
  const cnt = k => k === 'all' ? all.length : all.filter(c => c.hook === k).length;
  setHtml($('#cn-filters'), [['all', 'Все'], ['input', 'Входящие'], ['output', 'Исходящие'], ['forward', 'Транзитные']].map(([id, l]) =>
    `<button type="button" role="radio" class="seg-btn" aria-checked="${CN.hook === id}" data-act="cn-hook" data-hook="${id}">${l}<span class="n">${cnt(id)}</span></button>`).join(''));
  const rows = all.filter(c => (CN.hook === 'all' || c.hook === CN.hook) && (!q || [c.prog, c.pid, c.src, c.dst, c.proto, c.site].join(' ').toLowerCase().includes(q)));
  $('#cn-count').textContent = rows.length + ' из ' + all.length + ' · conntrack';
  if (!CN.conns) { setHtml($('#cn-table'), '<p class="empty">Загрузка…</p>'); return; }
  if (CN.sel && !all.some(c => cnKey(c) === CN.sel)) CN.sel = null;          // соединение закрылось
  const sel = all.find(c => cnKey(c) === CN.sel);
  const noSel = sel ? '' : ' disabled title="Выберите соединение в таблице"';
  const opOff = can('ops') ? noSel : dis('ops'), rlOff = can('rules') ? noSel : dis('rules');
  setHtml($('#cn-acts'), `<span class="muted sm">${sel ? `Выбрано: <span class="mono">${esc(sel.src)} → ${esc(sel.dst)}</span>${sel.site ? ` (${esc(sel.site)})` : ''} · ${esc(sel.proto)}` : 'Выберите соединение в таблице:'}</span>
    <div class="row row-end">
      <button type="button" class="btn" data-act="cn-kill" data-block="0" title="Оборвать сейчас; новые соединения пройдут по правилам"${opOff}>Разорвать</button>
      <button type="button" class="btn btn-drop" data-act="cn-kill" data-block="1" title="Оборвать и внести адрес в чёрный список: новые соединения с ним не пройдут"${opOff}>Разорвать и заблокировать</button>
      <button type="button" class="btn" data-act="cn-rule" title="Создать правило по этому соединению"${rlOff}>Правило…</button></div>`);
  setHtml($('#cn-table'), `<table class="tbl t-min-1000 tbl-sel"><thead><tr><th scope="col">Программа</th><th scope="col">Направление</th><th scope="col">Источник</th><th scope="col">Назначение</th><th scope="col">Сайт</th><th scope="col">Протокол</th><th scope="col">Состояние</th><th scope="col" class="right">Пакеты / байты</th><th scope="col">Возраст / простой</th><th scope="col">Основание</th></tr></thead>
    <tbody>${rows.map(c => {
      const on = cnKey(c) === CN.sel;
      return `<tr data-act="cn-sel" data-key="${esc(cnKey(c))}" tabindex="0" aria-selected="${on}"><td><div style="display:flex;flex-direction:column;line-height:1.3"><span class="mono" style="font-size:13px;font-weight:500">${esc(c.prog || '—')}</span>${c.pid ? `<span class="muted xs">PID ${esc(c.pid)}</span>` : ''}</div></td>
        <td>${esc(hookL(c.hook))}</td><td class="m nowrap">${esc(c.src)}</td><td class="m nowrap">${esc(c.dst)}</td><td class="m nowrap${c.site ? '' : ' muted'}"${c.site ? ' title="Имя сайта по адресу назначения"' : ''}>${esc(c.site || '—')}</td><td class="m">${esc(c.proto)}</td>
        <td><span class="tag ${/estab/i.test(c.tcp || c.state) ? 'tag-solid' : /new/i.test(c.tcp || c.state) ? 'tag-dash' : 'tag-dot'}">${esc(stateL(c.tcp || c.state))}</span></td>
        <td class="num">${fmtNum(c.pkts)} / ${fmtBytes(c.bytes)}</td><td class="muted nowrap">${esc(fmtDur(c.age))} / ${esc(fmtDur(c.idle))}</td><td class="nowrap">${cnBasis(c)}</td></tr>`;
    }).join('') || '<tr><td colspan="10" class="empty">Ничего не найдено. Измените фильтр или запрос.</td></tr>'}</tbody></table>`);
}
/* основание пропуска: соединение пропущено по разрешению оператора на запрос (поле decision) */
function cnBasis(c) {
  const d = c.decision;
  if (!d) return '';
  const tip = `Разрешено по запросу: ${d.object || ''}; кто: ${d.who || '—'}; до: ${d.expires ? fmtDT(d.expires) : 'бессрочно'}`;
  return `<span class="c-ask" title="${esc(tip)}"><span aria-hidden="true">◆</span> решение оператора</span>`;
}
function cnHost(hp) {
  hp = String(hp || '');
  if (hp.startsWith('[')) { const i = hp.indexOf(']:'); return i > 0 ? [hp.slice(1, i), hp.slice(i + 2)] : [hp.slice(1, -1), '']; }
  const i = hp.lastIndexOf(':');
  return i > 0 && !hp.slice(0, i).includes(':') ? [hp.slice(0, i), hp.slice(i + 1)] : [hp, ''];
}
const cnConn = () => (CN.conns || []).find(c => cnKey(c) === CN.sel) || null;
ACT['cn-sel'] = el => { CN.sel = CN.sel === el.dataset.key ? null : el.dataset.key; cnRender(); };
document.addEventListener('keydown', e => {
  const tr = e.target.closest && e.target.closest('tr[data-act="cn-sel"]');
  if (tr && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); tr.click(); }
});
ACT['cn-kill'] = async el => {
  const c = cnConn();
  if (!c) return;
  if (el.dataset.block !== '1') {
    await post('/api/connections/kill', { proto: c.proto, src: c.src, dst: c.dst, block: false });
    toast('Соединение разорвано; новые соединения пройдут по правилам', 'ok');
    await SEC.connections.refresh();
    return;
  }
  const src = cnHost(c.src)[0], dst = cnHost(c.dst)[0], def = c.hook === 'input' ? src : dst;
  const opt = (a, who) => `<label class="rb-chk"><input type="radio" name="cn-victim" value="${esc(a)}"${a === def ? ' checked' : ''}> ${who}: <span class="mono">${esc(a)}</span>${a === def ? ' <span class="muted">— удалённая сторона</span>' : ''}</label>`;
  openModal('Разорвать и заблокировать',
    `<div class="stack-sm"><p class="sm"><span class="mono">${esc(c.src)}</span> → <span class="mono">${esc(c.dst)}</span> · ${esc(c.proto)} · ${esc(hookL(c.hook))}</p>
     <p class="muted sm">Соединение будет разорвано, выбранный адрес — внесён в чёрный список: ни это, ни новые соединения с ним не пройдут. Снять блокировку — в разделе «Чёрный список».</p>
     <fieldset class="rb-set"><legend class="muted sm">Какой адрес заблокировать</legend>${src === dst ? opt(src, 'Адрес') : opt(src, 'Источник') + opt(dst, 'Назначение')}</fieldset></div>`,
    `<button type="button" class="btn" data-act="modal-close">Отмена</button><button type="button" class="btn btn-drop" data-act="cn-kill-go" autofocus>Разорвать и заблокировать</button>`);
  CN.pend = c;
};
ACT['cn-kill-go'] = async () => {
  const c = CN.pend, v = $('input[name="cn-victim"]:checked');
  if (!c || !v) return;
  const addr = v.value;
  closeModal();
  await post('/api/connections/kill', { proto: c.proto, src: c.src, dst: c.dst, block: true, block_addr: addr });
  toast('Соединение разорвано, ' + addr + ' в чёрном списке', 'ok');
  await SEC.connections.refresh();
};
/* правило по соединению: запрет этого направления к удалённой стороне (как spec_from_conn в службе) */
ACT['cn-rule'] = async () => {
  const c = cnConn();
  if (!c) return;
  const hook = c.hook === 'connect' ? 'output' : (['input', 'forward', 'output'].includes(c.hook) ? c.hook : 'input');
  const proto = ['tcp', 'udp'].includes(c.proto) ? c.proto : (/icmp/.test(c.proto) ? 'icmp' : 'any');
  const [sa] = cnHost(c.src), [da, dp] = cnHost(c.dst);
  const s = { hook, proto, verdict: 'drop', where: 'top', log: true, log_prefix: 'блок' };
  if (hook === 'input') s.saddr = sa; else if (hook === 'output') s.daddr = da; else { s.saddr = sa; s.daddr = da; }
  if (['tcp', 'udp'].includes(proto) && /^\d+$/.test(dp)) s.dport = dp;
  const base = RL.dirty ? RL.draft : (await api('GET', '/api/rules')).text || '';
  openRuleBuilder(s, base, rlInsertBuilt);
};

async function stXdpSet(iface, on) {
  await post('/api/xdp', { iface, enabled: on });
  toast(`Ранний отсев на ${iface} ${on ? 'включён' : 'выключен'}`, 'ok');
  await refreshStatus();
}
ACT['st-xdp'] = async el => {
  const iface = el.dataset.if, on = el.dataset.on !== '1';
  if (on) { el.disabled = true; try { await stXdpSet(iface, true); } finally { el.disabled = false; } return; }
  openModal('Выключить ранний отсев',
    `<p>Выключить ранний отсев (XDP) на <b class="mono">${esc(iface)}</b>?</p><p class="muted sm">Защита от SYN-флуда и битых пакетов на этом интерфейсе будет снята. Чёрный список продолжит действовать в основном фильтре (tc).</p>`,
    `<button class="btn" data-act="modal-close">Отмена</button><button class="btn btn-drop-solid" data-act="st-xdp-off" data-if="${esc(iface)}">Выключить</button>`);
};
ACT['st-xdp-off'] = async el => { const iface = el.dataset.if; closeModal(); await stXdpSet(iface, false); };

ACT['st-cgroup'] = async el => {
  if (el.dataset.on === '1') { apCgroupOff(); return; }
  el.disabled = true;
  try { await post('/api/cgroup', { enabled: true }); toast('Фильтр программ включён', 'ok'); } finally { await refreshStatus(); }
};
ACT['st-export'] = async el => {
  const on = el.dataset.on !== '1';
  el.disabled = true;
  try {
    await post('/api/export', { enabled: on });
    toast(on ? 'Экспорт в SIEM включён' : 'Экспорт в SIEM выключен', 'ok');
  } finally { await refreshStatus(); }
};

/* =====================================================================
   Единые решения (этап 20): общие помощники «Запросов», «Приложений», «Сайтов», «Чёрного списка» и «Правил».
   Решение — одна запись (адрес, порт, программа или сайт); удаление снимает его везде.
   ===================================================================== */
const VK_L = { address: 'адрес', port: 'порт', app: 'программа', site: 'сайт' };
const V_ACT = { allow: ['v-accept', '●', 'разрешено'], deny: ['v-drop', '■', 'запрещено'], ask: ['v-ask', '◆', 'спросить'] };
const vAct = a => { const k = V_ACT[a] || ['v-none', '', a || '—']; return `<span class="vd ${k[0]}"><span aria-hidden="true">${k[1]}</span> ${esc(k[2])}</span>`; };
const decUntil = d => d.expires ? fmtDT(d.expires) : 'бессрочно';
const decObj = d => `<span class="mono wrap-any" title="${esc(d.title || d.object || '')}">${esc(d.label || d.object || '')}</span>`;
const UNDO_ASK = 'Решение будет удалено везде: в чёрном списке, правилах и разделах. Следующее подключение снова пойдёт по правилам и режиму работы.';
const VERDICT_ADMIN_TIP = 'Решения по пакету, папке и «спросить» снимает администратор';
const verdictAdmin = v => (v.kind === 'app' && ['package', 'folder'].includes(v.scope)) || v.action === 'ask';
/* почему кнопка снятия решения недоступна (пустая строка — доступна) */
const verdictBlock = v => !can('ops') ? denied() : (verdictAdmin(v) && !can('rules')) ? VERDICT_ADMIN_TIP : '';
async function verdictDel(id, ask = UNDO_ASK, done = 'Решение удалено') {
  if (!confirm(ask)) return false;
  await api('DELETE', '/api/verdicts/' + encodeURIComponent(id));
  toast(done, 'ok');
  return true;
}
/* confirm — подтверждение запрета важных программ (интерпретатор, системный компонент): без него служба их не запретит */
const verdictMany = (action, items, confirm = false) => post('/api/verdicts/many', confirm ? { action, items, confirm: true } : { action, items });
/* итог массового решения: «Запрещено: 3, ошибок: 1 — текст первой ошибки» */
function verdictText(r, word) {
  const done = asList(r && r.done), errs = asList(r && r.errors);
  return `${word}: ${done.length}` + (errs.length ? `, ошибок: ${errs.length} — ${errs[0].error || 'ошибка'}` : '');
}
const VERDICT_WORD = { allow: 'Разрешено', deny: 'Запрещено', ask: 'Спрашивать', mode: 'По режиму работы' };
/* срок автоблокировки: «на 24 ч», «на 7 суток», «бессрочно» */
const ttlText = s => !s ? 'бессрочно' : s % 604800 === 0 ? `на ${s / 604800 === 1 ? '7 суток' : (s / 86400) + ' суток'}` : s % 86400 === 0 ? `на ${s / 86400 === 1 ? '24 ч' : (s / 86400) + ' суток'}` : 'на ' + fmtDur(s);
/* пояснение над очередью запросов: что будет без решения */
function timeoutNote(tm) {
  if (!tm) return '';
  const inp = tm.input === 'port' ? 'входящее — запрет только порта' : `входящее — адрес источника в чёрный список ${ttlText(tm.ttl)}`;
  return `Без решения через ${tm.prompt_ttl || 120} с: ${inp}; программа — запрет. Адреса администратора и своей подсети блокируются только по порту. Настройка — в «Настройках».`;
}

/* =====================================================================
   Раздел «Приложения»
   ===================================================================== */
const AP = { f: 'all', q: '', data: null, sel: new Set(), busy: false, add: { q: '', items: null, sel: null, seq: 0 } };
const AP_MODE = {
  learning: ['Обучение', 'незнакомые программы пропускаются и записываются — их можно разрешить или запретить здесь же'],
  interactive: ['Интерактивный', 'о незнакомой программе спрашивается оператор (раздел «Запросы»)'],
  strict: ['Строгий', 'незнакомые программы запрещены без вопросов']
};
const AP_ORIGIN_C = { verified: 'c-accept', snap: 'c-accept', modified: 'c-drop', foreign: 'c-ask' };
const AP_STATE = { allow: ['v-accept', '●', 'разрешена'], deny: ['v-drop', '■', 'запрещена'], ask: ['v-ask', '◆', 'спросить'], mode: ['v-none', '○', 'по режиму работы'], pending: ['v-warn', '⏱', 'ждёт решения'] };
const AP_FILTERS = [['all', 'Все'], ['allow', 'Разрешены'], ['deny', 'Запрещены'], ['ask', 'Спросить'], ['mode', 'По режиму'], ['pending', 'Ждут решения']];
const AP_ASK_TIP = 'Решение «спросить» принимает только администратор';
const VO_L = { prompt: 'по запросу', manual: 'вручную', auto: 'автоматически — нет решения за 120 с', kill: 'разрыв соединения' };
SEC.apps = {
  title: 'Приложения',
  sub: () => 'Программы этого компьютера, которые выходят в сеть: разрешить, запретить или спросить',
  mount(root) {
    root.innerHTML = `<div class="stack-sm">
      <section class="card card-col" aria-labelledby="ap-ctl-h"><h2 id="ap-ctl-h" class="vh">Фильтр программ</h2><div id="ap-ctl"></div></section>
      <div id="ap-alarm"></div>
      <div class="row"><div id="ap-filters" class="seg seg-wrap" role="radiogroup" aria-label="Показать"></div></div>
      <div class="row"><label class="search"><span class="vh">Поиск по программам</span>${SVG_SEARCH}<input type="search" id="ap-q" data-f="ap-q" placeholder="Название, путь, пакет" value="${esc(AP.q)}" autocomplete="off"></label>
        <button type="button" class="btn row-end" id="ap-addbtn" data-act="ap-add">Добавить программу…</button></div>
      <div class="rq-bar" id="ap-acts"></div>
      <div class="card" style="padding:0"><div id="ap-body" class="tbl-wrap"></div></div>
      <div id="ap-detail"></div></div>`;
    apRender();
  },
  async refresh() {
    AP.data = await api('GET', '/api/apps');
    const paths = new Set(asList(AP.data.apps).map(a => a.path));
    for (const p of AP.sel) if (!paths.has(p)) AP.sel.delete(p);
    apRender();
  }
};
const apList = () => asList(AP.data && AP.data.apps);
const apName = a => a.name || a.comm || String(a.path || '?').split('/').pop();
const apDests = (a, n = 2) => asList(a.dests).slice(0, n).map(d => d.site || `${String(d.dst).includes(':') ? '[' + d.dst + ']' : d.dst}:${d.dport}/${d.proto}`).join(', ') || '—';
const apOriginHtml = a => `<span class="${AP_ORIGIN_C[a.origin] || 'muted'}">${a.origin === 'modified' ? '<span aria-hidden="true">⚠</span> ' : ''}${esc(a.origin_text || '—')}</span>`;
function apStateHtml(a) {
  const k = AP_STATE[a.state] || AP_STATE.mode, note = a.state_auto ? (a.state === 'deny' ? 'изменена' : 'из пакета') : '';
  return `<span class="vd ${k[0]}"><span aria-hidden="true">${k[1]}</span> ${esc(k[2])}</span>${note ? ` <span class="muted xs">(${note})</span>` : ''}`;
}
function apShown() {
  const q = AP.q.trim().toLowerCase();
  return apList().filter(a => (AP.f === 'all' || a.state === AP.f) && (!q || `${apName(a)} ${a.path} ${a.pkg || ''} ${a.desc || ''}`.toLowerCase().includes(q)));
}
function apRender() {
  if (!$('#ap-body')) return;
  const d = AP.data || {}, cg = !!d.cgroup;
  const [mName, mWhat] = AP_MODE[d.mode || (S.status && S.status.mode)] || AP_MODE.interactive;
  const hint = cg ? `Программы из пакетов (сверены с контрольными суммами dpkg) — разрешены, изменённые после установки — запрещены. Режим работы «${mName}»: ${mWhat}. Режим меняется в «Обзоре» и «Настройках».`
    : 'Выключен — программы выходят в сеть без проверки, решения по программам не действуют. Учёт ведётся опросом сокетов раз в 5 с (короткие соединения могут не попасть).';
  setHtml($('#ap-ctl'), `<div class="st-exp-row"><span class="st-exp-state ${cg ? 'c-accept' : 'muted'}">${cg ? '● Фильтр программ включён' : '○ Фильтр программ выключен'}</span>
    <button class="btn ${cg ? 'btn-drop' : 'btn-primary'} st-exp-btn" data-act="ap-cgroup" data-on="${cg ? 1 : 0}" aria-pressed="${cg}"${AP.data ? dis('mode') : ' disabled'}>${cg ? 'Выключить фильтр программ' : 'Включить фильтр программ'}</button></div>
    <p class="muted sm">${esc(hint)}</p>`);
  const mod = d.modified || 0;
  setHtml($('#ap-alarm'), mod ? `<p class="c-drop" style="font-weight:600"><span aria-hidden="true">⚠</span> Изменённых программ из пакетов: ${mod}. Их подключения запрещены, записи — в журнале аудита. Проверьте систему (переустановите пакет: apt install --reinstall …).</p>` : '');
  $('#ap-addbtn').disabled = !can('ops');
  if (!can('ops')) $('#ap-addbtn').title = denied(); else $('#ap-addbtn').removeAttribute('title');
  if (!AP.data) { setHtml($('#ap-body'), '<p class="empty">Загрузка…</p>'); setHtml($('#ap-filters'), ''); setHtml($('#ap-acts'), ''); setHtml($('#ap-detail'), ''); return; }
  const all = apList();
  setHtml($('#ap-filters'), AP_FILTERS.map(([k, l]) => `<button type="button" role="radio" class="seg-btn" aria-checked="${AP.f === k}" data-act="ap-filter" data-f="${k}">${l}<span class="n">${k === 'all' ? all.length : all.filter(a => a.state === k).length}</span></button>`).join(''));
  const shown = apShown(), allOn = shown.length > 0 && shown.every(a => AP.sel.has(a.path)), n = AP.sel.size;
  const b = (act, cls, text, tip, off) => `<button type="button" class="btn ${cls}" data-act="ap-set" data-a="${act}"${off ? ` disabled title="${esc(tip)}"` : tip ? ` title="${esc(tip)}"` : ''}>${text}</button>`;
  const off = !can('ops') || n === 0 || AP.busy, tip = !can('ops') ? denied() : n === 0 ? 'Выделите программы в таблице' : '';
  const askOff = off || !can('rules'), askTip = !can('rules') ? AP_ASK_TIP : tip;
  setHtml($('#ap-acts'), `<span class="muted sm rq-sel-n">${n ? 'Выделено: ' + n : 'Выделите программы в таблице'}</span><span class="rq-btns">
    ${b('allow', 'btn-ok', '<span aria-hidden="true">●</span> Разрешить', tip, off)}${b('deny', 'btn-drop', '<span aria-hidden="true">■</span> Запретить', tip, off)}
    ${b('ask', '', '<span aria-hidden="true">◆</span> Спросить', askTip, askOff)}${b('mode', '', '<span aria-hidden="true">○</span> По режиму работы', tip ? tip : 'Снять решение: программа обрабатывается по происхождению и режиму работы', off)}</span>`);
  setHtml($('#ap-body'), `<table class="tbl t-min-1000"><thead><tr><th scope="col" style="width:44px"><input type="checkbox" data-f="ap-all" aria-label="Выделить все показанные программы"${allOn ? ' checked' : ''}${shown.length ? '' : ' disabled'}></th><th scope="col">Название</th><th scope="col">Пакет</th><th scope="col">Происхождение</th><th scope="col">Состояние</th><th scope="col">Последняя активность</th><th scope="col">Куда</th></tr></thead>
    <tbody>${shown.map(a => {
      const on = AP.sel.has(a.path), tipRow = [a.path, a.desc, a.critical ? '⚠ ' + a.critical : ''].filter(Boolean).join('\n');
      return `<tr data-id="${esc(a.path)}" aria-selected="${on}"><td><input type="checkbox" data-f="ap-row" data-id="${esc(a.path)}" aria-label="Выделить программу ${esc(apName(a))}"${on ? ' checked' : ''}></td>
        <td title="${esc(tipRow)}"><div style="display:flex;flex-direction:column;line-height:1.3;min-width:0"><b>${a.critical ? '<span class="c-warn" aria-label="Важная программа: запрет спросит подтверждение">⚠</span> ' : ''}${esc(apName(a))}</b>${a.desc ? `<span class="muted xs">${esc(a.desc)}</span>` : ''}</div></td>
        <td class="m xs">${esc(a.pkg || '—')}</td><td>${apOriginHtml(a)}</td><td>${apStateHtml(a)}</td>
        <td class="muted nowrap">${esc(a.last ? fmtDT(a.last) : '—')}</td><td class="m xs wrap-any" title="${esc(apDests(a, 6))}">${esc(apDests(a))}</td></tr>`;
    }).join('') || `<tr><td colspan="7" class="empty">${all.length ? 'Нет программ по фильтру.' : 'Программы ещё не выходили в сеть.'}</td></tr>`}</tbody></table>`);
  const one = n === 1 ? all.find(a => AP.sel.has(a.path)) : null;
  setHtml($('#ap-detail'), one ? apDetail(one) : '');
}
function apDetail(a) {
  const v = a.verdict, dests = asList(a.dests);
  const dec = v ? `${vAct(v.action)} <span class="muted">· ${esc(v.who || '—')}, ${esc(fmtDT(v.created))}; ${esc(VO_L[v.origin] || v.origin || '')}; ${v.expires ? 'до ' + esc(fmtDT(v.expires)) : 'бессрочно'}${v.scope && v.scope !== 'path' ? '; ' + esc(v.scope === 'folder' ? 'папка ' : v.scope === 'package' ? 'пакет ' : '') + esc(v.object) : ''}</span>`
    : a.state_auto ? `<span class="muted">нет решения — ${a.state === 'deny' ? 'файл изменён после установки пакета' : 'программа из пакета'}</span>` : '<span class="muted">нет — по режиму работы</span>';
  const rows = [['Путь', `<span class="mono wrap-any">${esc(a.path)}</span>`], ['Пакет', esc(a.pkg ? a.pkg + (a.ver ? ' ' + a.ver : '') : '—')], ['Пользователи', esc(asList(a.users).join(', ') || '—')],
    ['Подключений', `${fmtNum(a.conns)}${a.denied ? ` <span class="c-drop">(отказов: ${fmtNum(a.denied)})</span>` : ''}`], ['Впервые / последний раз', esc(`${a.first ? fmtDT(a.first) : '—'} / ${a.last ? fmtDT(a.last) : '—'}`)],
    ['Куда подключалась', dests.length ? dests.map(d => `<span class="mono">${esc(`${String(d.dst).includes(':') ? '[' + d.dst + ']' : d.dst}:${d.dport}/${d.proto}`)}</span>${d.site ? ' — ' + esc(d.site) : ''} <span class="muted">(${fmtNum(d.n)})</span>`).join('<br>') : '—'],
    ['Состояние', apStateHtml(a)], ['Решение', dec]];
  if (a.critical) rows.push(['Важная программа', `<span class="c-warn">⚠</span> ${esc(a.critical)}`]);
  const open = a.state === 'pending' && a.prompt ? `<div class="actions-row"><button type="button" class="btn btn-primary" data-act="ap-open-rq" data-id="${esc(a.prompt.id)}">Открыть в «Запросах»</button><span class="muted sm">Программа ждёт решения оператора.</span></div>` : '';
  return `<article class="card card-col" aria-label="Подробности программы"><h3 class="rq-title">${esc(apName(a))}</h3>${a.desc ? `<p class="muted sm">${esc(a.desc)}</p>` : ''}
    <dl class="info-dl">${rows.map(([k, v2]) => `<dt>${esc(k)}</dt><dd>${v2}</dd>`).join('')}</dl>${open}</article>`;
}
FLD['ap-q'] = el => { AP.q = el.value; apRender(); };
ACT['ap-filter'] = el => { AP.f = el.dataset.f; apRender(); };
FLD['ap-all'] = el => { for (const a of apShown()) el.checked ? AP.sel.add(a.path) : AP.sel.delete(a.path); apRender(); };
FLD['ap-row'] = el => { el.checked ? AP.sel.add(el.dataset.id) : AP.sel.delete(el.dataset.id); apRender(); };
/* щелчок по строке (не по флажку) переключает выделение */
document.addEventListener('click', e => {
  const tr = e.target.closest && e.target.closest('#ap-body tbody tr[data-id]');
  if (!tr || e.target.closest('input,button,a')) return;
  const id = tr.dataset.id;
  AP.sel.has(id) ? AP.sel.delete(id) : AP.sel.add(id);
  apRender();
});
ACT['ap-open-rq'] = el => { RQ.sel = new Set([String(el.dataset.id)]); RQ.kind = 'all'; RQ.q = ''; location.hash = '#requests'; };
async function apAfter(msg) { if (msg) toast(msg, 'ok'); await refreshStatus(); await SEC.apps.refresh(); }
ACT['ap-set'] = async el => {
  const a = el.dataset.a, paths = [...AP.sel];
  if (!paths.length || AP.busy) return;
  if (!can('ops')) { toast(denied(), 'err'); return; }
  if (a === 'ask' && !can('rules')) { toast(AP_ASK_TIP, 'err'); return; }
  let confirmed = false;
  if (a === 'deny') {                                   // интерпретатор или системный компонент — сначала спросить
    const crit = apList().filter(x => AP.sel.has(x.path) && x.critical).map(x => apCritLine(apName(x), x.critical));
    if (crit.length) { if (!await apConfirmCritical(crit)) return; confirmed = true; }
  }
  AP.busy = true; apRender();
  try {
    const r = await apVerdicts(a, paths.map(p => ({ kind: 'app', scope: 'path', object: p })), confirmed);
    if (r && (asList(r.done).length || asList(r.errors).length)) toast(verdictText(r, VERDICT_WORD[a]), asList(r.done).length || !asList(r.errors).length ? 'ok' : 'err');
  } finally { AP.busy = false; }
  await apAfter();
};

/* Запрет важных программ (0.19.1): диалог «Запретить важные программы?» со списком «название — причина».
   Служба без confirm ответит 409 (одно решение) или пунктом errors «нужно подтверждение: …» (массовое) — тогда спрашиваем и повторяем. */
const NEED_CONFIRM = 'нужно подтверждение:';
const apCritLine = (name, why) => !name || String(why).toLowerCase().startsWith(String(name).toLowerCase()) ? String(why) : `${name} — ${why}`;
const apObjName = path => { const a = apList().find(x => x.path === path); return a ? apName(a) : String(path || '').split('/').pop(); };
let apCritAnswer = null;
function apConfirmCritical(lines) {
  return new Promise(resolve => {
    let done = false;
    const fin = v => { if (!done) { done = true; resolve(v); } };
    apCritAnswer = fin;
    openModal('Запретить важные программы?', `<p>Запрет может нарушить работу компьютера или самого межсетевого экрана:</p><ul class="crit-list">${lines.map(l => `<li>${esc(l)}</li>`).join('')}</ul>`,
      '<button type="button" class="btn" data-act="modal-close" autofocus>Отмена</button><button type="button" class="btn btn-drop-solid" data-act="ap-crit-yes">Всё равно запретить</button>', { onClose: () => fin(false) });
  });
}
ACT['ap-crit-yes'] = () => { if (apCritAnswer) apCritAnswer(true); closeModal(); };
async function apVerdicts(a, items, confirmed) {
  let r;
  try { r = await verdictMany(a, items, confirmed); }
  catch (e) {
    if (e.status === 409 && e.data && e.data.confirm && !confirmed) {
      if (!await apConfirmCritical([apCritLine(items.length === 1 ? apObjName(items[0].object) : '', e.data.confirm)])) return null;
      return apVerdicts(a, items, true);
    }
    throw e;
  }
  const need = confirmed ? [] : asList(r.errors).filter(x => String(x.error || '').startsWith(NEED_CONFIRM));
  if (!need.length) return r;
  const rest = asList(r.errors).filter(x => !need.includes(x));
  if (!await apConfirmCritical(need.map(x => apCritLine(apObjName(x.object), String(x.error).slice(NEED_CONFIRM.length).trim())))) return { done: asList(r.done), errors: rest };
  const objs = new Set(need.map(x => x.object)), r2 = await verdictMany(a, items.filter(i => objs.has(i.object)), true);
  return { done: asList(r.done).concat(asList(r2.done)), errors: rest.concat(asList(r2.errors)) };
}
ACT['ap-cgroup'] = el => {
  const on = el.dataset.on !== '1';
  if (on) { el.disabled = true; post('/api/cgroup', { enabled: true }).then(() => apAfter('Фильтр программ включён')).finally(() => { el.disabled = false; }); return; }
  apCgroupOff();
};
function apCgroupOff() {
  openModal('Выключить фильтр программ', '<p>Выключить фильтр программ (cgroup)?</p><p class="muted sm">Решения по программам перестанут действовать: любая программа сможет подключаться к сети, если её не остановят остальные правила output. Учёт программ продолжится опросом сокетов.</p>',
    '<button class="btn" data-act="modal-close">Отмена</button><button class="btn btn-drop-solid" data-act="ap-cgroup-off">Выключить</button>');
}
ACT['ap-cgroup-off'] = async () => { closeModal(); await post('/api/cgroup', { enabled: false }); await apAfter('Фильтр программ выключен'); if (S.sec === 'settings') stRender(); };

/* «Добавить программу…»: поиск среди установленных, затем решение */
function apAddOpen() {
  AP.add = { q: '', items: null, sel: null, seq: 0 };
  const askBtn = `<button type="button" class="btn" data-act="ap-add-go" data-a="ask" id="ap-add-ask"${can('rules') ? '' : ` disabled title="${esc(AP_ASK_TIP)}"`}>◆ Спросить</button>`;
  openModal('Добавить программу', `<div class="stack-sm"><label class="field">Поиск среди установленных программ<input id="ap-add-q" class="inp" type="search" data-f="ap-add-q" placeholder="Название, путь или пакет" autocomplete="off" spellcheck="false"></label>
    <div id="ap-add-list" class="tbl-wrap" style="max-height:320px;overflow:auto"></div>
    <p class="muted xs">Выберите программу и примите решение: оно сразу действует и видно в таблице «Приложения», в чёрном списке (запрет) и в правилах.</p></div>`,
    `<button type="button" class="btn" data-act="modal-close">Отмена</button>${askBtn}<button type="button" class="btn btn-drop" data-act="ap-add-go" data-a="deny" id="ap-add-deny" disabled>■ Запретить</button><button type="button" class="btn btn-ok-solid" data-act="ap-add-go" data-a="allow" id="ap-add-allow" disabled>● Разрешить</button>`, { wide: true });
  apAddLoad();
}
async function apAddLoad() {
  const seq = ++AP.add.seq;
  const r = await api('GET', '/api/apps/installed?q=' + encodeURIComponent(AP.add.q.trim()));
  if (seq !== AP.add.seq) return;
  AP.add.items = asList(r.items);
  apAddRender();
}
function apAddRender() {
  const box = $('#ap-add-list');
  if (!box) return;
  const items = AP.add.items;
  if (items && AP.add.sel && !items.some(i => i.path === AP.add.sel)) AP.add.sel = null;
  for (const id of ['ap-add-deny', 'ap-add-allow']) { const b = $('#' + id); if (b) b.disabled = !AP.add.sel; }
  const ask = $('#ap-add-ask'); if (ask) ask.disabled = !AP.add.sel || !can('rules');
  setHtml(box, !items ? '<p class="empty">Загрузка…</p>' : `<table class="tbl tbl-sel t-min-820"><thead><tr><th scope="col">Название</th><th scope="col">Путь</th><th scope="col">Пакет</th></tr></thead>
    <tbody>${items.map(i => `<tr data-act="ap-add-pick" data-path="${esc(i.path)}" tabindex="0" aria-selected="${i.path === AP.add.sel}"><td title="${esc(i.desc || '')}"><b>${esc(i.name)}</b>${i.desc ? `<br><span class="muted xs">${esc(i.desc)}</span>` : ''}</td><td class="m xs wrap-any">${esc(i.path)}</td><td class="m xs">${esc(i.pkg || '—')}</td></tr>`).join('') || '<tr><td colspan="3" class="empty">Ничего не найдено.</td></tr>'}</tbody></table>`);
}
let apAddTimer = null;
FLD['ap-add-q'] = el => { AP.add.q = el.value; clearTimeout(apAddTimer); apAddTimer = setTimeout(() => apAddLoad().catch(onErr), 200); };
ACT['ap-add'] = () => apAddOpen();
ACT['ap-add-pick'] = el => { AP.add.sel = el.dataset.path; apAddRender(); };
ACT['ap-add-go'] = async el => {
  const path = AP.add.sel, a = el.dataset.a;
  if (!path) return;
  const it = asList(AP.add.items).find(i => i.path === path);
  closeModal();
  const r = await apVerdicts(a, [{ kind: 'app', scope: 'path', object: path }], false);
  if (r) toast(asList(r.errors).length ? verdictText(r, VERDICT_WORD[a]) : `${it ? it.name : path}: ${{ allow: 'разрешена', deny: 'запрещена', ask: 'спрашивать' }[a]}`, asList(r.errors).length ? 'err' : 'ok');
  if (S.sec === 'apps') await apAfter();
};

/* =====================================================================
   Раздел «Сайты» (этап 18): фильтр по доменным именам — DNS, TLS SNI, HTTP Host
   ===================================================================== */
const SI = { view: 'visits', f: 'all', q: '', data: null, sel: new Set(), busy: false, check: null, checkErr: '' };
const SI_MODE = {
  learning: 'Режим «Обучение»: опасные сайты блокируются, подозрительные пропускаются и записываются в журнал',
  interactive: 'Режим «Интерактивный»: опасные и подозрительные сайты блокируются сразу — оператору по сайтам вопросов не задают, разрешить сайт можно в списке посещений',
  strict: 'Режим «Строгий»: опасные и подозрительные сайты блокируются'
};
const SI_DONE = { allow: 'разрешён', deny: 'запрещён', mode: 'по режиму работы' };
/* категория: значок, подпись, класс цвета (обычные сайты — без выделения) */
const SI_CAT = {
  listed: ['■', 'опасный', 'v-danger'], suspicious: ['▲', 'подозрительный', 'v-drop'], doh: ['●', 'сервер DoH', 'v-muted'],
  exception: ['◆', 'исключение', 'v-accept'], normal: ['', 'обычный', '']
};
const SI_VERDICT = {
  allow: ['v-accept', '●', 'разрешён'], block: ['v-drop', '■', 'блокируется'],
  'allow+log': ['v-warn', '▲', 'обучение: пропуск + журнал']
};
const SI_FMT = { domains: 'домены', hosts: 'hosts', urls: 'адреса (URL)' };
const SI_ECH = 'браузер шифрует имя: виден только внешний SNI';
const SI_HELP = 'Фильтр видит только имя сайта (DNS-запрос, TLS SNI, HTTP Host): содержимое и адрес страницы не расшифровываются. Работает для этого компьютера и для клиентов сети за ним.';
const SI_MAX_IMPORT = 20 * 1024 * 1024;
const SI_PICK = { all: () => true, bad: d => ['listed', 'suspicious'].includes(d.cat), denied: d => (+d.denied || 0) > 0, dec: d => !!d.exception };

SEC.sites = {
  title: 'Сайты',
  sub: () => 'Фильтр сайтов по доменным именам: DNS, TLS SNI, HTTP Host',
  mount(root) {
    root.innerHTML = `<div class="stack-sm">
      <section class="card card-col" aria-labelledby="si-ctl-h"><h2 id="si-ctl-h" class="vh">Фильтр сайтов</h2>
        <div id="si-ctl"></div>
        <form class="actions-row" data-submit="si-check" novalidate>
          <label class="field">Проверить имя<input id="si-check-in" class="inp mono" type="text" placeholder="например, example.com" autocomplete="off" spellcheck="false"></label>
          <button type="submit" class="btn">Проверить</button></form>
        <div id="si-check-res" role="status" aria-live="polite"></div>
        <p class="muted xs">${esc(SI_HELP)}</p></section>
      <div class="row"><div id="si-views" class="seg" role="radiogroup" aria-label="Вид"></div></div>
      <div class="row"><div id="si-filters" class="seg seg-wrap" role="radiogroup" aria-label="Показать"></div>
        <label class="search" id="si-qbox"><span class="vh">Поиск по имени сайта</span>${SVG_SEARCH}<input type="search" id="si-q" data-f="si-q" placeholder="Имя сайта или причина" value="${esc(SI.q)}" autocomplete="off"></label></div>
      <div class="rq-bar" id="si-acts"></div>
      <div class="card" style="padding:0"><div id="si-body" class="tbl-wrap"></div></div>
      <section id="si-prot" class="card card-col" aria-labelledby="si-prot-h" hidden>
        <p id="si-ref" class="muted sm"></p>
        <h2 id="si-prot-h" class="h2">Защищаемые имена</h2>
        <p class="muted sm">Домены вашей организации. Они сами считаются обычными, а похожие на них имена (опечатки, подмена букв, другая зона) — подозрительными.</p>
        <div id="si-prot-list" class="tbl-wrap"></div>
        <form class="actions-row" data-submit="si-prot-add" novalidate>
          <label class="field">Домен организации<input id="si-prot-in" class="inp mono" type="text" placeholder="zavod-rubezh.ru" autocomplete="off" spellcheck="false"></label>
          <button type="submit" class="btn btn-primary" id="si-prot-btn">Добавить</button></form></section>
      <input type="file" id="si-file" accept=".txt,.list,.hosts,text/plain" hidden></div>`;
    siRender();
  },
  async refresh() {
    SI.data = await api('GET', '/api/domains');
    const names = new Set(siRows().map(d => d.name));
    for (const n of SI.sel) if (!names.has(n)) SI.sel.delete(n);
    siRender();
  }
};
const siList = () => asList(SI.data && SI.data.domains);
/* список посещений плюс сайты с решением, которых ещё не посещали (имя — по решению) */
function siRows() {
  const rows = siList().slice(), have = new Set(rows.map(d => d.registrable || d.name));
  for (const e of asList(SI.data && SI.data.exceptions)) {
    if (have.has(e.name) || rows.some(d => d.name === e.name || String(d.name).endsWith('.' + e.name))) continue;
    rows.push({ name: e.name, registrable: e.name, cat: 'exception', cat_text: 'исключение', reason: '', n: 0, denied: 0, last: 0, clients: [], verdict: e.action === 'allow' ? 'allow' : 'block', exception: { id: e.id, name: e.name, action: e.action }, nov: true });
    have.add(e.name);
  }
  return rows;
}
/* столбец «Решение» */
function siDecHtml(d) {
  const ex = d.exception;
  if (!ex) return '<span class="muted"><span aria-hidden="true">○</span> по режиму работы</span>';
  return `<span class="vd ${ex.action === 'allow' ? 'v-accept' : 'v-drop'}" title="${esc('Решение для ' + ex.name + ' и всех поддоменов')}"><span aria-hidden="true">${ex.action === 'allow' ? '●' : '■'}</span> ${esc(SI_DONE[ex.action] || ex.action)}</span>`;
}
const siCatHtml = (c, text) => { const k = SI_CAT[c] || SI_CAT.normal; return k[2] ? `<span class="vd ${k[2]}"><span aria-hidden="true">${k[0]}</span> ${esc(text || k[1])}</span>` : `<span class="muted2">${esc(text || k[1])}</span>`; };
/* итог для сайта: решение называется явно */
function siVerdict(d) {
  const base = SI_VERDICT[d.verdict] || ['v-none', '', '—'], ex = d.exception;
  if (ex) return [base[0], base[1], 'решение: ' + (SI_DONE[ex.action] || ex.action)];
  return base;
}
const siClient = c => String(c).startsWith('/') ? String(c).split('/').pop() : String(c);
function siClients(d) {
  const cl = asList(d.clients), names = cl.map(c => siClient(c.client || '?'));
  const tip = cl.map(c => `${c.client} — обращений: ${fmtNum(c.n)}, последнее ${fmtDT(c.last)}`).join('\n');
  return `<span class="m xs" title="${esc(tip)}">${esc(names.slice(0, 2).join(', ') + (names.length > 2 ? ` и ещё ${names.length - 2}` : '') || '—')}</span>`;
}

function siCtlHtml() {
  const d = SI.data || {}, adm = can('mode'), on = !!d.enabled, L = d.lists || {}, c = d.counters || {}, upd = !!L.updating;
  const mode = d.mode || (S.status && S.status.mode) || 'interactive';
  const hint = on ? SI_MODE[mode] + '. Режим меняется в «Обзоре» и «Настройках».' : 'Выключен — сайты не проверяются и не блокируются, правила по доменным именам не действуют.';
  const lists = L.updated ? `Списки опасных сайтов: ${fmtNum(L.total)} имён, обновлены ${fmtDT(L.updated)}` : 'Списки опасных сайтов: ещё не загружены';
  const opt = (k, text, note) => `<label class="check"><input type="checkbox" data-f="si-opt" data-k="${k}"${d[k] ? ' checked' : ''}${SI.data ? dis('mode') : ' disabled'}> ${text}</label><span class="muted xs" style="margin:-10px 0 0 30px">${note}</span>`;
  return `<div class="st-exp-row"><span class="st-exp-state ${on ? 'c-accept' : 'muted'}">${on ? '● Фильтр сайтов включён' : '○ Фильтр сайтов выключен'}</span>
    <button type="button" class="btn ${on ? 'btn-drop' : 'btn-primary'} st-exp-btn" data-act="si-power" data-on="${on ? 1 : 0}" aria-pressed="${on}"${SI.data ? dis('mode') : ' disabled'}>${on ? 'Выключить фильтр сайтов' : 'Включить фильтр сайтов'}</button></div>
    <p class="muted sm">${esc(hint)}</p>
    <div class="st-exp-row" style="margin:12px 0 6px"><span class="sm">${esc(lists)}${upd ? ' <span class="c-ask">· обновляется…</span>' : ''}</span>
      <button type="button" class="btn btn-sm" data-act="si-update"${!SI.data ? ' disabled' : upd ? ' disabled' : dis('mode')}>${upd ? 'Обновляется…' : 'Обновить списки'}</button></div>
    <p class="muted sm" style="margin-bottom:8px">Распознано имён: ${fmtNum(c.seen)} · заблокировано: ${fmtNum(c.blocked)} · отклонено QUIC: ${fmtNum(c.quic)} · заблокировано за сутки: ${fmtNum(d.blocked24h)}</p>
    ${opt('noquic', 'Запрещать QUIC (HTTP/3)', 'браузер перейдёт на обычный HTTPS, где имя сайта видно')}
    ${opt('nodoh', 'Запрещать DNS-over-HTTPS', 'браузер вернётся к обычному DNS; известных серверов DoH: ' + fmtNum(d.doh_hosts))}
    ${SI.data && on && !asList(d.protect).length ? '<p class="si-warn" role="status"><span aria-hidden="true">▲</span> Добавьте домены своей организации в «Защищаемые имена» (вкладка «Списки»): их подделки будут считаться подозрительными</p>' : ''}`;
}
function siCheckHtml() {
  if (SI.checkErr) return `<p class="c-drop sm"><span aria-hidden="true">■</span> ${esc(SI.checkErr)}</p>`;
  const r = SI.check;
  if (!r) return '';
  const k = SI_CAT[r.cat] || SI_CAT.normal;
  return `<div class="notice notice-ok"><span aria-hidden="true" class="${{ 'v-danger': 'c-danger', 'v-drop': 'c-drop', 'v-muted': 'muted', 'v-accept': 'c-accept' }[k[2]] || 'muted'}">${k[0] || '●'}</span>
    <div class="body"><span><b class="mono wrap-any">${esc(r.name)}</b> — ${siCatHtml(r.cat, r.cat_text)}${r.reason ? ' · ' + esc(r.reason) : ''}</span>
    ${r.registrable && r.registrable !== r.name ? `<span class="muted sm">Основной домен: <span class="mono">${esc(r.registrable)}</span></span>` : ''}
    <span class="sm">Что сделает фильтр: ${esc(r.verdict_text || '—')}</span></div></div>`;
}

function siRender() {
  if (!$('#si-body')) return;
  const adm = can('mode'), v = SI.view;
  setHtml($('#si-ctl'), siCtlHtml());
  setHtml($('#si-check-res'), siCheckHtml());
  setHtml($('#si-views'), [['visits', 'Посещения'], ['lists', 'Списки']].map(([k, l]) => `<button type="button" role="radio" class="seg-btn" aria-checked="${v === k}" data-act="si-view" data-v="${k}">${l}</button>`).join(''));
  $('#si-qbox').hidden = v !== 'visits'; $('#si-prot').hidden = v !== 'lists';
  for (const id of ['si-prot-in', 'si-prot-btn']) {
    const el = $('#' + id); el.disabled = !adm; if (adm) el.removeAttribute('title'); else el.title = denied();
  }
  if (!SI.data) { setHtml($('#si-filters'), ''); setHtml($('#si-acts'), ''); setHtml($('#si-body'), '<p class="empty">Загрузка…</p>'); return; }
  if (v === 'visits') siRenderVisits(); else siRenderLists();
}
function siRenderVisits() {
  const all = siRows(), q = SI.q.trim().toLowerCase(), ops = can('ops');
  setHtml($('#si-filters'), [['all', 'Все'], ['bad', 'Опасные и подозрительные'], ['denied', 'С отказами'], ['dec', 'С решением']].map(([k, l]) => `<button type="button" role="radio" class="seg-btn" aria-checked="${SI.f === k}" data-act="si-f" data-v="${k}">${l}<span class="n">${all.filter(SI_PICK[k]).length}</span></button>`).join(''));
  const rows = all.filter(d => SI_PICK[SI.f](d) && (!q || `${d.name} ${d.reason || ''}`.toLowerCase().includes(q)));
  const allOn = rows.length > 0 && rows.every(d => SI.sel.has(d.name)), n = SI.sel.size;
  const off = !ops || n === 0 || SI.busy, tip = !ops ? denied() : n === 0 ? 'Выделите сайты в таблице' : 'Решение действует на имя и все его поддомены';
  const b = (a, cls, text, t2) => `<button type="button" class="btn ${cls}" data-act="si-set" data-a="${a}"${off ? ' disabled' : ''} title="${esc(t2 || tip)}">${text}</button>`;
  setHtml($('#si-acts'), `<span class="muted sm rq-sel-n">${n ? 'Выделено: ' + n : 'Выделите сайты в таблице'}</span><span class="rq-btns">
    <button type="button" class="btn" data-act="si-add"${ops ? '' : ` disabled title="${esc(denied())}"`}>Добавить сайт…</button>
    ${b('allow', 'btn-ok', '<span aria-hidden="true">●</span> Разрешить')}${b('deny', 'btn-drop', '<span aria-hidden="true">■</span> Запретить')}${b('mode', '', '<span aria-hidden="true">○</span> По режиму работы', n ? 'Снять решение: сайт обрабатывается списками и режимом работы' : tip)}</span>`);
  setHtml($('#si-body'), `<table class="tbl t-min-1100"><thead><tr><th scope="col" style="width:44px"><input type="checkbox" data-f="si-all" aria-label="Выделить все показанные сайты"${allOn ? ' checked' : ''}${rows.length ? '' : ' disabled'}></th><th scope="col">Сайт</th><th scope="col">Категория</th><th scope="col">Причина</th><th scope="col">Кто</th><th scope="col" class="right">Обращений / отказов</th><th scope="col">Последнее</th><th scope="col">Решение</th><th scope="col">Итог</th></tr></thead>
    <tbody>${rows.map(d => {
      const [vc, vm, vt] = siVerdict(d), den = +d.denied || 0, on = SI.sel.has(d.name);
      const tipRow = [d.name, d.registrable && d.registrable !== d.name ? 'основной домен: ' + d.registrable : '', d.via ? 'имя получено из: ' + siVia(d.via) : '', d.first ? 'впервые: ' + fmtDT(d.first) : '', d.nov ? 'сайт ещё не посещали: есть только решение' : ''].filter(Boolean).join('\n');
      return `<tr data-id="${esc(d.name)}" aria-selected="${on}"><td><input type="checkbox" data-f="si-row" data-id="${esc(d.name)}" aria-label="Выделить сайт ${esc(d.name)}"${on ? ' checked' : ''}></td>
        <td class="m wrap-any" title="${esc(tipRow)}">${esc(d.name)}${d.ech ? ` <span class="tag" title="${esc(SI_ECH)}">ECH</span>` : ''}</td>
        <td>${siCatHtml(d.cat, d.nov ? 'не посещался' : (SI_CAT[d.cat] || SI_CAT.normal)[1])}</td><td class="sm wrap-any" title="${esc(d.reason || '')}">${esc(d.reason || '—')}</td><td>${siClients(d)}</td>
        <td class="num">${fmtNum(d.n)} / ${den ? `<span class="c-drop">${fmtNum(den)}</span>` : '0'}</td><td class="muted nowrap">${esc(d.last ? fmtDT(d.last) : '—')}</td>
        <td>${siDecHtml(d)}</td><td><span class="vd ${vc}"><span aria-hidden="true">${vm}</span> ${esc(vt)}</span></td></tr>`;
    }).join('') || '<tr><td colspan="9" class="empty">Сайтов не найдено. Имена появятся, когда программы начнут открывать сайты.</td></tr>'}</tbody></table>`);
}
function siRenderLists() {
  const L = SI.data.lists || {}, src = asList(L.sources), upd = !!L.updating, adm = can('mode');
  setHtml($('#si-filters'), '');
  setHtml($('#si-acts'), `<span class="muted sm" style="flex:1 1 380px">Источники списков опасных сайтов. Встроенные списки удалить нельзя — только выключить.</span>
    <div class="row row-end"><button type="button" class="btn" data-act="si-src-add"${dis('mode')}>Добавить список…</button>
    <button type="button" class="btn" data-act="si-import"${dis('mode')} title="${adm ? 'Текстовый файл до 20 МБ: одна строка — одно имя сайта' : esc(denied())}">Загрузить свой список…</button></div>`);
  setHtml($('#si-body'), `<table class="tbl t-min-1000"><thead><tr><th scope="col">Вкл.</th><th scope="col">Список</th><th scope="col">Формат</th><th scope="col" class="right">Имён</th><th scope="col">Обновлён</th><th scope="col">Состояние</th><th scope="col">Лицензия</th><th scope="col"><span class="vh">Удалить</span></th></tr></thead>
    <tbody>${src.map(s => {
      const st = String(s.status || '');
      const state = upd && s.enabled ? '<span class="c-ask">обновляется…</span>' : st === 'ok' ? '<span class="c-accept"><span aria-hidden="true">●</span> загружен</span>' : st.startsWith('ошибка') ? `<span class="c-drop" title="${esc(st)}"><span aria-hidden="true">■</span> ${esc(st)}</span>` : '<span class="muted">—</span>';
      return `<tr><td><input type="checkbox" data-f="si-src-on" data-id="${esc(s.id)}" aria-label="Включить список «${esc(s.name)}»"${s.enabled ? ' checked' : ''}${dis('mode')}></td>
        <td><div style="display:flex;flex-direction:column;line-height:1.3;min-width:0"><span>${esc(s.name)}${s.builtin ? ' <span class="muted xs">· встроенный</span>' : ''}</span><span class="muted xs mono wrap-any">${esc(s.url || 'загружен из файла')}</span></div></td>
        <td>${esc(SI_FMT[s.fmt] || s.fmt)}</td><td class="num">${fmtNum(s.count)}</td><td class="muted nowrap">${s.updated ? esc(fmtDT(s.updated)) : '—'}</td><td>${state}</td><td class="sm">${esc(s.license || '—')}</td>
        <td><button type="button" class="btn btn-sm btn-drop-soft" data-act="si-srcdel" data-id="${esc(s.id)}" data-name="${esc(s.name)}"${s.builtin ? ' disabled title="Встроенные списки удалить нельзя — только выключить"' : dis('mode')}>Удалить</button></td></tr>`;
    }).join('') || '<tr><td colspan="8" class="empty">Источников нет.</td></tr>'}</tbody></table>`);
  const R = SI.data.ref_list || {}, rn = R.count != null ? R.count : SI.data.refs;
  setHtml($('#si-ref'), `Эталон известных сайтов: рейтинг ${R.url ? `<a href="${esc(R.url)}" target="_blank" rel="noopener">Tranco</a>` : 'Tranco'}${R.list_id ? ', список ' + esc(R.list_id) : ''}${R.date ? ' от ' + esc(R.date.split('-').reverse().join('.')) : ''} — ${fmtNum(rn || 0)} самых популярных доменов. Используется только для поиска похожих имён: сам по себе сайт не разрешает и не запрещает.`);
  const pr = asList(SI.data.protect);
  setHtml($('#si-prot-list'), `<table class="tbl t-min-820"><thead><tr><th scope="col">Имя</th><th scope="col">Кто</th><th scope="col">Когда</th><th scope="col"><span class="vh">Удалить</span></th></tr></thead>
    <tbody>${pr.map(p => `<tr><td class="m wrap-any">${esc(p.name)}</td><td class="m">${esc(p.who || '')}</td><td class="muted nowrap">${esc(fmtDT(p.created))}</td>
      <td><button type="button" class="btn btn-sm btn-drop-soft" data-act="si-protdel" data-id="${esc(p.id)}"${dis('mode')}>Удалить</button></td></tr>`).join('') || '<tr><td colspan="4" class="empty">Защищаемых имён нет.</td></tr>'}</tbody></table>`);
}

async function siAfter(msg) { if (msg) toast(msg, 'ok'); await refreshStatus(); if (S.sec === 'sites') await SEC.sites.refresh(); }
FLD['si-q'] = el => { SI.q = el.value; siRender(); };
ACT['si-view'] = el => { SI.view = el.dataset.v; siRender(); };
ACT['si-f'] = el => { SI.f = el.dataset.v; siRender(); };
FLD['si-all'] = el => { const q = SI.q.trim().toLowerCase(); for (const d of siRows().filter(d => SI_PICK[SI.f](d) && (!q || `${d.name} ${d.reason || ''}`.toLowerCase().includes(q)))) el.checked ? SI.sel.add(d.name) : SI.sel.delete(d.name); siRender(); };
FLD['si-row'] = el => { el.checked ? SI.sel.add(el.dataset.id) : SI.sel.delete(el.dataset.id); siRender(); };
/* щелчок по строке (не по флажку) переключает выделение */
document.addEventListener('click', e => {
  const tr = e.target.closest && e.target.closest('#si-body tbody tr[data-id]');
  if (!tr || e.target.closest('input,button,a')) return;
  const id = tr.dataset.id;
  SI.sel.has(id) ? SI.sel.delete(id) : SI.sel.add(id);
  siRender();
});
ACT['si-power'] = async el => {
  const on = el.dataset.on !== '1';
  el.disabled = true;
  try { await post('/api/domains/filter', { enabled: on }); await siAfter('Фильтр сайтов ' + (on ? 'включён' : 'выключен')); } finally { el.disabled = false; }
};
ACT['si-update'] = async () => { await post('/api/domains/update', {}); await siAfter('Обновление списков запущено'); };
FLD['si-opt'] = async el => {
  const k = el.dataset.k, on = el.checked;
  try {
    await post('/api/domains/options', { [k]: on });
    await siAfter((k === 'noquic' ? 'Запрет QUIC' : 'Запрет DNS-over-HTTPS') + ': ' + (on ? 'включён' : 'выключен'));
  } catch (e) { el.checked = !on; onErr(e); }
};
SUB['si-check'] = async () => {
  const name = $('#si-check-in').value.trim();
  if (!name) return;
  try { SI.check = await api('GET', '/api/domains/check?name=' + encodeURIComponent(name)); SI.checkErr = ''; }
  catch (e) { if (e.status !== 400) throw e; SI.check = null; SI.checkErr = e.message; }
  siRender();
};
/* решение для выделенных сайтов: действует на основной домен и все поддомены */
ACT['si-set'] = async el => {
  const a = el.dataset.a, regs = [...new Set(siRows().filter(d => SI.sel.has(d.name)).map(d => d.registrable || d.name))];
  if (!regs.length || SI.busy) return;
  if (!can('ops')) { toast(denied(), 'err'); return; }
  SI.busy = true; siRender();
  try {
    const r = await verdictMany(a, regs.map(object => ({ kind: 'site', object })));
    toast(verdictText(r, VERDICT_WORD[a]), asList(r.done).length || !asList(r.errors).length ? 'ok' : 'err');
  } finally { SI.busy = false; }
  await siAfter();
};
ACT['si-add'] = () => {
  openModal('Добавить сайт', `<div class="stack-sm"><label class="field">Имя сайта<input id="si-add-name" class="inp mono" type="text" placeholder="example.com" autocomplete="off" spellcheck="false"></label>
    <label class="field">Решение<select id="si-add-act" class="sel"><option value="deny">запретить</option><option value="allow">разрешить</option></select></label>
    <p class="muted xs">Решение действует на имя и все его поддомены. Запрет сразу попадает в чёрный список и правила; снять решение можно в списке посещений.</p></div>`,
    '<button type="button" class="btn" data-act="modal-close">Отмена</button><button type="button" class="btn btn-primary" data-act="si-add-go">Добавить</button>');
};
ACT['si-add-go'] = async () => {
  const name = $('#si-add-name').value.trim(), a = $('#si-add-act').value;
  if (!name) { toast('Укажите имя сайта', 'err'); $('#si-add-name').focus(); return; }
  closeModal();
  const r = await verdictMany(a, [{ kind: 'site', object: name }]);
  if (asList(r.errors).length) { toast(verdictText(r, VERDICT_WORD[a]), 'err'); return; }
  toast(`${name} и поддомены: ${SI_DONE[a]}`, 'ok');
  await siAfter();
};
FLD['si-src-on'] = async el => {
  const on = el.checked;
  try { await post('/api/domains/sources/toggle', { id: +el.dataset.id, enabled: on }); await siAfter('Список ' + (on ? 'включён' : 'выключен')); }
  catch (e) { el.checked = !on; onErr(e); }
};
ACT['si-src-add'] = () => {
  openModal('Добавить список', `<div class="stack-sm">
    <label class="field">Название<input id="si-src-name" class="inp" type="text" maxlength="100" autocomplete="off"></label>
    <label class="field">Адрес (http или https)<input id="si-src-url" class="inp mono" type="text" placeholder="https://example.com/domains.txt" autocomplete="off" spellcheck="false"></label>
    <label class="field">Формат<select id="si-src-fmt" class="sel"><option value="domains">домены — по одному в строке</option><option value="hosts">hosts — «0.0.0.0 имя»</option><option value="urls">адреса (URL) — берётся имя сайта</option></select></label>
    <p class="muted xs">Список скачивается службой «Рубеж» при обновлении. Лицензию и надёжность источника проверьте сами.</p></div>`,
    '<button type="button" class="btn" data-act="modal-close">Отмена</button><button type="button" class="btn btn-primary" data-act="si-src-go">Добавить</button>');
};
ACT['si-src-go'] = async () => {
  const name = $('#si-src-name').value.trim(), url = $('#si-src-url').value.trim(), format = $('#si-src-fmt').value;
  if (!name || !url) { toast('Укажите название и адрес списка', 'err'); return; }
  closeModal();
  await post('/api/domains/sources', { name, url, fmt: format });
  await siAfter(`Список «${name}» добавлен — нажмите «Обновить списки», чтобы загрузить его`);
};
ACT['si-srcdel'] = async el => {
  if (!confirm(`Удалить список «${el.dataset.name}»?`)) return;
  await post('/api/domains/sources/delete', { id: +el.dataset.id });
  await siAfter('Список удалён');
};
ACT['si-import'] = () => { const f = $('#si-file'); if (f) f.click(); };
document.addEventListener('change', e => {
  const el = e.target;
  if (!el || el.id !== 'si-file' || !el.files || !el.files[0]) return;
  const file = el.files[0];
  el.value = '';
  (async () => {
    if (file.size > SI_MAX_IMPORT) { toast('Файл больше 20 МБ — такой список загрузить нельзя', 'err'); return; }
    const text = await file.text();
    await post('/api/domains/import', { name: file.name, text });
    await siAfter(`Список «${file.name}» загружен`);
  })().catch(onErr);
});
SUB['si-prot-add'] = async () => {
  const name = $('#si-prot-in').value.trim();
  if (!name) { toast('Укажите домен организации', 'err'); $('#si-prot-in').focus(); return; }
  await post('/api/domains/protect', { name });
  $('#si-prot-in').value = '';
  await siAfter('Защищаемое имя ' + name + ' добавлено');
};
ACT['si-protdel'] = async el => { await post('/api/domains/protect/delete', { id: +el.dataset.id }); await siAfter('Защищаемое имя удалено'); };

/* =====================================================================
   Раздел «Запросы»
   ===================================================================== */
const RQ = { prompts: null, decisions: null, tm: null, df: 'all', kind: 'all', q: '', sel: new Set(), busy: false };
const RQ_KINDS = [['all', 'Все'], ['input', 'Соединения'], ['app', 'Программы']];
const RQ_KIND_S = { input: 'Соединение', app: 'Программа' };
const RQ_ALERT = 30;                                       // меньше стольких секунд — отсчёт красный
/* Решение сразу для всех выделенных запросов. Запрет — по порту или программе (точечный); весь адрес источника
   в чёрный список вносит отдельная кнопка, и только для входящих соединений */
const RQ_ACTS = {
  once: { text: 'Разрешить один раз', cls: 'btn-ok', body: { action: 'allow' }, verb: 'Разрешить один раз', done: 'Разрешено один раз', ok: true },
  always: { text: 'Разрешить всегда', cls: 'btn-ok-solid', body: { action: 'allow', duration: 0 }, verb: 'Разрешить всегда', done: 'Разрешено всегда', ok: true },
  deny: { text: 'Запретить порт', cls: 'btn-drop', body: { action: 'deny' }, verb: 'Запретить', done: 'Запрещено' },
  bl: { text: 'В чёрный список', cls: 'btn-drop-solid', body: { action: 'deny', blacklist: true }, verb: 'Запретить и внести в чёрный список', done: 'Внесено в чёрный список', bl: true }
};
const RQ_BL_TIP = 'Внести адрес источника в чёрный список: отбрасываются все его пакеты, на любой порт';
const RQ_BL_MIXED = 'В чёрный список вносятся только адреса входящих соединений: снимите выделение с программ';
const plural = (n, one, few, many) => { n = Math.abs(n); return n % 10 === 1 && n % 100 !== 11 ? one : (n % 10 >= 2 && n % 10 <= 4 && (n % 100 < 12 || n % 100 > 14)) ? few : many; };
/* порядок строк не меняется, пока запрос в очереди: по сроку, затем по номеру */
const rqSorted = () => asList(RQ.prompts).slice().sort((a, b) => ((a.deadline || 0) - (b.deadline || 0)) || (+a.id - +b.id));
function rqText(p) {
  const i = p.info || {};
  return [p.title, i.src, i.dst, i.dport, i.comm, i.path, i.user].filter(v => v != null && v !== '').join(' ').toLowerCase();
}
function rqShown() {
  const q = RQ.q.trim().toLowerCase();
  return rqSorted().filter(p => (RQ.kind === 'all' || p.kind === RQ.kind) && (!q || rqText(p).includes(q)));
}
/* откуда: адрес источника (входящее) или программа и пользователь (исходящее) */
function rqFrom(p) {
  const i = p.info || {};
  if (p.kind === 'app') { const u = i.user || (i.uid != null ? 'uid ' + i.uid : ''); return [(i.comm || String(i.path || '').split('/').pop() || '?') + (u ? ' (' + u + ')' : ''), i.path || '']; }
  return [i.src || '—', ''];
}
/* куда: адрес:порт/протокол */
function rqTo(p) {
  const i = p.info || {}, pr = i.proto ? '/' + i.proto : '';
  return [i.dst ? addr(i.dst, i.dport) + pr : 'порт ' + i.dport + pr, ''];
}

SEC.requests = {
  title: 'Запросы',
  sub: () => 'Очередь соединений, ожидающих решения оператора, и принятые решения',
  mount(root) {
    root.innerHTML = `<div class="stack">
      <div id="rq-strict"></div>
      <p class="lead">Сюда попадают соединения по правилам «спросить» (только в режиме «Интерактивный»). Запрос ждёт решения 120 секунд; повторные попытки того же источника не создают новый запрос, а увеличивают счётчик попыток. Пока решения нет, соединения не пропускаются. Окон с запросами нет — все ожидающие запросы только здесь.</p>
      <section class="stack-sm" aria-labelledby="rq-ph"><h2 id="rq-ph" class="h2">Ожидают решения · <span id="rq-cnt">0</span></h2>
        <p id="rq-note" class="muted sm"></p>
        <div class="row"><div id="rq-kinds" class="seg" role="radiogroup" aria-label="Вид запроса"></div>
          <label class="search"><span class="vh">Поиск по запросам</span>${SVG_SEARCH}<input type="search" id="rq-q" data-f="rq-q" placeholder="Адрес, программа" value="${esc(RQ.q)}" autocomplete="off"></label>
          <button type="button" class="btn" id="rq-all" data-act="rq-all">Выделить все показанные</button></div>
        <div class="card" style="padding:0"><div id="rq-queue" class="tbl-wrap"></div></div>
        <div id="rq-bar" class="rq-bar"></div>
        <div id="rq-detail"></div></section>
      <section id="rq-dec" class="card card-flush" aria-labelledby="rq-dh"></section></div>`;
    rqRender();
  },
  async refresh() {
    const [p, d, tm] = await Promise.all([api('GET', '/api/prompts'), api('GET', '/api/verdicts'), api('GET', '/api/settings/timeout').catch(() => null)]);
    RQ.prompts = asList(p.prompts); RQ.decisions = asList(d.verdicts); RQ.tm = tm;
    const ids = new Set(RQ.prompts.map(x => String(x.id)));
    for (const id of RQ.sel) if (!ids.has(id)) RQ.sel.delete(id);          // решённые в другом месте выпадают из выделения
    rqRender();
  },
  status() { rqRender(); }
};
FLD['rq-q'] = el => { RQ.q = el.value; rqRender(); };
ACT['rq-kind'] = el => { RQ.kind = el.dataset.v; rqRender(); };
ACT['rq-all'] = () => {
  const ids = rqShown().map(p => String(p.id)), all = ids.length && ids.every(id => RQ.sel.has(id));
  for (const id of ids) all ? RQ.sel.delete(id) : RQ.sel.add(id);
  rqRender();
};
FLD['rq-all'] = el => { for (const p of rqShown()) el.checked ? RQ.sel.add(String(p.id)) : RQ.sel.delete(String(p.id)); rqRender(); };
FLD['rq-sel'] = el => { el.checked ? RQ.sel.add(el.dataset.id) : RQ.sel.delete(el.dataset.id); rqRender(); };
/* щелчок по строке (не по флажку) переключает выделение; ACT здесь нельзя: он отменяет действие по умолчанию у флажка */
document.addEventListener('click', e => {
  const tr = e.target.closest && e.target.closest('#rq-queue tbody tr[data-id]');
  if (!tr || e.target.closest('input,button,a')) return;
  const id = tr.dataset.id;
  RQ.sel.has(id) ? RQ.sel.delete(id) : RQ.sel.add(id);
  rqRender();
});
ACT['rq-decide'] = el => rqDecide(el.dataset.k);
const SI_VIA = { tls: 'TLS (SNI)', dns: 'DNS', http: 'HTTP (Host)', quic: 'QUIC (SNI)' };
const siVia = v => String(v || '').split(',').map(x => x.trim()).filter(Boolean).map(x => SI_VIA[x] || x).join(', ');
function infoDl(info) {
  const rows = Object.entries(info || {}).filter(([, v]) => v != null && v !== '');
  if (!rows.length) return '';
  return `<dl class="info-dl">${rows.map(([k, v]) => `<dt>${esc(INFO_L[k] || k)}</dt><dd>${esc(Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v)}</dd>`).join('')}</dl>`;
}
function rqRender() {
  if (!$('#rq-queue')) return;
  const strict = S.status && S.status.mode === 'strict';
  setHtml($('#rq-strict'), strict ? '<div role="status" class="notice notice-ok"><span style="color:#FF8A3D" aria-hidden="true">■</span><span>Строгий режим: правила с действием «спросить» работают как «запретить». Новые запросы не создаются.</span></div>' : '');
  setHtml($('#rq-note'), esc(timeoutNote(RQ.tm)));
  const lst = asList(RQ.prompts);
  $('#rq-cnt').textContent = lst.length;
  setHtml($('#rq-kinds'), RQ_KINDS.map(([k, l]) => `<button type="button" role="radio" class="seg-btn" aria-checked="${RQ.kind === k}" data-act="rq-kind" data-v="${k}">${l}<span class="n">${k === 'all' ? lst.length : lst.filter(p => p.kind === k).length}</span></button>`).join(''));
  if (!RQ.prompts) setHtml($('#rq-queue'), '<p class="empty">Загрузка…</p>');
  else {
    const shown = rqShown(), allOn = shown.length > 0 && shown.every(p => RQ.sel.has(String(p.id)));
    $('#rq-all').textContent = allOn ? 'Снять выделение' : 'Выделить все показанные';
    $('#rq-all').disabled = !shown.length;
    /* «Осталось» — пустой span с data-end: секунды обновляет tickClock, разметка таблицы не пересоздаётся */
    setHtml($('#rq-queue'), `<table class="tbl t-min-900"><thead><tr><th scope="col" style="width:44px"><input type="checkbox" data-f="rq-all" aria-label="Выделить все показанные запросы"${allOn ? ' checked' : ''}${shown.length ? '' : ' disabled'}></th><th scope="col">Вид</th><th scope="col">Откуда</th><th scope="col">Куда</th><th scope="col" class="right">Попыток</th><th scope="col">Первая попытка</th><th scope="col">Последняя</th><th scope="col" class="right">Осталось</th></tr></thead>
      <tbody>${shown.map(p => {
        const id = String(p.id), on = RQ.sel.has(id), [f, ft] = rqFrom(p), [t, tt] = rqTo(p);
        return `<tr data-id="${esc(id)}" aria-selected="${on}"><td><input type="checkbox" data-f="rq-sel" data-id="${esc(id)}" aria-label="Выделить запрос ${esc(p.id)}"${on ? ' checked' : ''}></td>
          <td>${esc(RQ_KIND_S[p.kind] || p.kind || '—')}</td><td class="m wrap-any" title="${esc(ft)}">${esc(f)}</td><td class="m wrap-any" title="${esc(tt)}">${esc(t)}</td>
          <td class="num">${fmtNum(p.hits || 1)}</td><td class="m muted nowrap">${esc(fmtDT(p.created))}</td><td class="m muted nowrap" title="${esc(ago(p.last))}">${esc(fmtDT(p.last))}</td>
          <td class="num nowrap"><span class="js-left" data-end="${+p.deadline || 0}" data-alert="${RQ_ALERT}"></span> с</td></tr>`;
      }).join('') || `<tr><td colspan="8" class="empty">${lst.length ? 'Нет запросов по фильтру.' : strict ? 'Запросы не создаются.' : 'Очередь пуста.'}</td></tr>`}</tbody></table>`);
  }
  const sel = lst.filter(p => RQ.sel.has(String(p.id))), n = sel.length, onlyInput = n > 0 && sel.every(p => p.kind === 'input');
  const hasApp = sel.some(p => p.kind === 'app');
  const btn = (k, b) => {
    const blOff = b.bl && n > 0 && !onlyInput, dsb = !can('ops') || n === 0 || RQ.busy || blOff;
    const tip = !can('ops') ? denied() : blOff ? RQ_BL_MIXED : b.bl ? RQ_BL_TIP : '';
    const text = k === 'deny' && hasApp ? 'Запретить' : b.text;
    return `<button type="button" class="btn btn-lg ${b.cls}" data-act="rq-decide" data-k="${k}"${dsb ? ' disabled' : ''}${tip ? ` title="${esc(tip)}"` : ''}><span aria-hidden="true">${b.ok ? '●' : '■'}</span> ${esc(text)}</button>`;
  };
  setHtml($('#rq-bar'), `<span class="muted sm rq-sel-n">${n ? 'Выделено: ' + n : 'Выделите запросы в таблице'}</span><span class="rq-btns">${Object.entries(RQ_ACTS).map(([k, b]) => btn(k, b)).join('')}</span>`);
  setHtml($('#rq-detail'), n === 1 ? rqDetail(sel[0]) : '');
  const all = asList(RQ.decisions), dec = all.filter(d => RQ.df === 'all' || d.action === RQ.df);
  const cnt = k => k === 'all' ? all.length : all.filter(d => d.action === k).length;
  setHtml($('#rq-dec'), `<div class="card-head"><h2 id="rq-dh" class="h2">Принятые решения · ${all.length}</h2>
    <div class="seg" role="radiogroup" aria-label="Показать решения">${[['all', 'Все'], ['allow', 'Разрешено'], ['deny', 'Запрещено']].map(([k, l]) => `<button type="button" role="radio" class="seg-btn" aria-checked="${RQ.df === k}" data-act="rq-df" data-v="${k}">${l}<span class="n">${cnt(k)}</span></button>`).join('')}</div></div>
    <div class="tbl-wrap"><table class="tbl t-min-1100"><thead><tr><th scope="col">Время</th><th scope="col">Кто</th><th scope="col">Вид</th><th scope="col">Объект</th><th scope="col">Действие</th><th scope="col">Происхождение</th><th scope="col">Действует до</th><th scope="col">Где видно</th><th scope="col"><span class="vh">Действия</span></th></tr></thead>
    <tbody>${dec.map(d => { const blk = verdictBlock(d); return `<tr><td class="m muted nowrap">${esc(fmtDT(d.created))}</td><td class="m">${esc(d.who || '—')}</td><td>${esc(VK_L[d.kind] || d.kind || '—')}</td><td>${decObj(d)}</td><td>${vAct(d.action)}</td><td class="sm">${esc(d.origin_text || '—')}</td><td class="nowrap">${esc(decUntil(d))}</td><td class="muted sm">${esc(d.where || '—')}</td>
      <td><div class="act"><button type="button" class="btn btn-sm" data-act="dec-del" data-id="${esc(d.id)}"${blk ? ` disabled title="${esc(blk)}"` : ''}>Удалить решение</button></div></td></tr>`; }).join('') || '<tr><td colspan="9" class="empty">Принятых решений нет.</td></tr>'}</tbody></table></div>`);
}
/* подробности одного выделенного запроса: все сведения */
function rqDetail(p) {
  const head = [['Попыток', fmtNum(p.hits || 1)], ['Первая попытка', fmtDT(p.created)], ['Последняя попытка', fmtDT(p.last)]];
  return `<article class="card card-col" aria-label="Подробности запроса ${esc(p.id)}"><span class="kind rq-kind"><span aria-hidden="true">◆</span> ${esc(KIND_L[p.kind] || p.kind)} · запрос №${esc(p.id)}</span><h3 class="rq-title">${esc(p.title)}</h3>
    <dl class="info-dl">${head.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>${infoDl(p.info)}</article>`;
}
ACT['rq-df'] = el => { RQ.df = el.dataset.v; rqRender(); };
/* итог массового решения: «Запрещено: 35, ошибок: 2 — текст первой ошибки» */
function rqDoneText(r, b) {
  const done = asList(r && r.done), errs = asList(r && r.errors);
  if (done.length === 1 && !errs.length && done[0].blacklisted) return `${b.body.action === 'deny' ? 'Запрещено' : b.done}; ${done[0].blacklisted} — в чёрном списке`;
  return `${b.done}: ${done.length}` + (errs.length ? `, ошибок: ${errs.length} — ${errs[0].error || 'ошибка'}` : '');
}
async function rqDecide(k) {
  const b = RQ_ACTS[k], ids = [...RQ.sel];
  if (!b || !ids.length || RQ.busy) return;
  if (!can('ops')) { toast(denied(), 'err'); return; }
  if (b.bl && !ids.every(id => (asList(RQ.prompts).find(p => String(p.id) === id) || {}).kind === 'input')) { toast(RQ_BL_MIXED, 'err'); return; }
  if (ids.length > 1 && !confirm(`${b.verb} ${ids.length} ${plural(ids.length, 'запрос', 'запроса', 'запросов')}?`)) return;
  RQ.busy = true; rqRender();
  try {
    const r = await post('/api/prompts/decide', Object.assign({ ids: ids.map(Number) }, b.body));
    toast(rqDoneText(r, b), asList(r.done).length || !asList(r.errors).length ? 'ok' : 'err');
    const gone = new Set(asList(r.done).map(d => String(d.prompt)));
    for (const id of gone) RQ.sel.delete(id);
    RQ.prompts = asList(RQ.prompts).filter(p => !gone.has(String(p.id)));
  } finally { RQ.busy = false; rqRender(); }
  await Promise.all([refreshStatus(), S.sec === 'requests' ? SEC.requests.refresh() : null]);
}
ACT['dec-del'] = async el => { if (await verdictDel(el.dataset.id)) await SEC.requests.refresh(); };

/* =====================================================================
   Раздел «Чёрный список»
   ===================================================================== */
const BL = { view: 'addr', q: '', items: null, ports: [], apps: [], sites: [], bad: false, msg: '' };
const isNet = v => /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(v) || (/^[0-9a-f:]+(\/\d{1,3})?$/i.test(v) && v.includes(':'));
const BL_TABS = [['addr', 'Адреса'], ['ports', 'Порты'], ['apps', 'Приложения'], ['sites', 'Сайты']];
const BL_SCOPE = { path: 'программа', package: 'пакет', folder: 'папка' };
const BL_ADMIN_TIP = VERDICT_ADMIN_TIP;
const BL_UNDO = 'Запрет будет снят везде: в чёрном списке, правилах и разделах. Следующее подключение снова пойдёт по правилам и режиму работы.';

SEC.blacklist = {
  title: 'Чёрный список',
  sub: () => 'Всё, что запрещено: адреса, порты, программы, сайты',
  mount(root) {
    const off = !can('ops');
    root.innerHTML = `<div class="stack-sm">
      <div class="row"><div id="bl-views" class="seg" role="radiogroup" aria-label="Что запрещено"></div></div>
      <div id="bl-p-addr" class="stack-sm">
      <form class="card card-col" data-submit="bl-add" aria-labelledby="bl-add-h" novalidate>
        <div class="card-head"><h2 id="bl-add-h" class="h2">Добавить в чёрный список</h2></div>
        <div class="form-grid">
          <label class="field w2">Адрес или подсеть (IPv4 или IPv6)<input id="bl-net" class="inp mono" type="text" placeholder="192.0.2.0/24 или 2001:db8::/32" autocomplete="off"${off ? ' disabled' : ''}></label>
          <label class="field">Срок<select id="bl-ttl" class="sel"${off ? ' disabled' : ''}><option value="3600">1 час</option><option value="86400" selected>24 часа</option><option value="604800">7 дней</option><option value="0">бессрочно</option></select></label>
          <label class="field w2">Причина<input id="bl-reason" class="inp" type="text" maxlength="200" placeholder="Например: перебор паролей SSH"${off ? ' disabled' : ''}></label>
          <button type="submit" class="btn btn-drop-solid" style="min-height:44px"${off ? ' disabled title="' + esc(denied()) + '"' : ''}><span aria-hidden="true">■</span> Заблокировать</button>
        </div>
        <p id="bl-msg" role="status" class="muted sm" hidden></p>
      </form>
      <div class="row">
        <label class="search"><span class="vh">Поиск по адресу</span>${SVG_SEARCH}<input type="search" id="bl-q" data-f="bl-q" placeholder="Адрес или подсеть" value="${esc(BL.q)}" autocomplete="off"></label>
        <span class="row-end muted sm">Набор <span class="mono" style="color:#E7ECF2">@blacklist</span> · <span id="bl-total">0</span> записей</span>
        <button type="button" class="btn" data-act="bl-export">Экспорт CSV</button>
      </div>
      <p class="muted sm">Весь трафик с адреса или подсети отбрасывается на любой порт (XDP/tc). Запрет попадает и в правила — снять его можно здесь, в «Запросах» и в «Правилах».</p>
      <div class="card" style="padding:0"><div id="bl-table" class="tbl-wrap"></div></div></div>
      <div id="bl-p-ports" class="stack-sm" hidden>
        <p class="muted sm">Устройству запрещено подключаться к указанному порту; остальные порты ему доступны. Чтобы закрыть всё — внесите адрес во вкладку «Адреса».</p>
        <div class="card" style="padding:0"><div id="bl-ports" class="tbl-wrap"></div></div></div>
      <div id="bl-p-apps" class="stack-sm" hidden>
        <p class="muted sm">Программе запрещён выход в сеть. Решения по пакету и папке снимает администратор.</p>
        <div class="card" style="padding:0"><div id="bl-apps" class="tbl-wrap"></div></div></div>
      <div id="bl-p-sites" class="stack-sm" hidden>
        <p class="muted sm">Соединения с сайтом и его поддоменами сбрасываются.</p>
        <div class="card" style="padding:0"><div id="bl-sites" class="tbl-wrap"></div></div></div></div>`;
    blRender();
  },
  async refresh() {
    const r = await api('GET', '/api/blacklist');
    BL.items = asList(r.items); BL.ports = asList(r.ports); BL.apps = asList(r.apps); BL.sites = asList(r.sites);
    blRender();
  }
};
FLD['bl-q'] = el => { BL.q = el.value; blRender(); };
ACT['bl-view'] = el => { BL.view = el.dataset.v; blRender(); };
function blMsg(text, bad) { const p = $('#bl-msg'); if (!p) return; p.hidden = !text; p.textContent = text; p.style.color = bad ? '#FF8A3D' : ''; $('#bl-net').setAttribute('aria-invalid', bad ? 'true' : 'false'); }
SUB['bl-add'] = async () => {
  const net = $('#bl-net').value.trim();
  if (!isNet(net)) { blMsg('■ Укажите адрес IPv4/IPv6 или подсеть, например 192.0.2.0/24.', true); $('#bl-net').focus(); return; }
  await post('/api/blacklist', { net, ttl: +$('#bl-ttl').value, reason: $('#bl-reason').value.trim() });
  $('#bl-net').value = ''; $('#bl-reason').value = '';
  blMsg('● ' + net + ' добавлен в чёрный список.', false);
  toast(net + ' заблокирован', 'ok');
  await SEC.blacklist.refresh();
};
/* строка таблицы запретов: общие столбцы «Кто», «Когда», «Действует до» */
const blWhen = d => `<td class="m">${esc(d.who || '—')}</td><td class="m muted nowrap">${esc(fmtDT(d.created))}</td><td class="nowrap">${esc(decUntil(d))}</td>`;
/* кнопка снятия запрета: запрет по пакету или папке снимает только администратор */
function blDelBtn(kind, d, text) {
  const block = verdictBlock({ kind, scope: d.scope, action: 'deny' });
  return `<button type="button" class="btn btn-sm" data-act="bl-vdel" data-kind="${kind}" data-id="${esc(d.id)}"${block ? ` disabled title="${esc(block)}"` : ''}>${text}</button>`;
}
function blRender() {
  if (!$('#bl-table')) return;
  const all = BL.items || [], q = BL.q.trim().toLowerCase();
  const rows = all.filter(i => !q || String(i.net).toLowerCase().includes(q));
  $('#bl-total').textContent = all.length;
  const cnt = { addr: all.length, ports: BL.ports.length, apps: BL.apps.length, sites: BL.sites.length };
  setHtml($('#bl-views'), BL_TABS.map(([k, l]) => `<button type="button" role="radio" class="seg-btn" aria-checked="${BL.view === k}" data-act="bl-view" data-v="${k}">${l}<span class="n">${cnt[k]}</span></button>`).join(''));
  for (const [k] of BL_TABS) $('#bl-p-' + k).hidden = BL.view !== k;
  if (!BL.items) { setHtml($('#bl-table'), '<p class="empty">Загрузка…</p>'); return; }
  const off = dis('ops');
  setHtml($('#bl-table'), `<table class="tbl t-min-1000"><thead><tr><th scope="col">Адрес / подсеть</th><th scope="col">Откуда</th><th scope="col">Причина</th><th scope="col">Кто</th><th scope="col">Добавлен</th><th scope="col">Действует до</th><th scope="col" class="right">Отброшено пакетов</th><th scope="col" class="right">Действие</th></tr></thead>
    <tbody>${rows.map(i => `<tr><td class="m nowrap" style="font-size:13px">${esc(i.net)}</td>
      <td>${i.source ? esc(i.source) : '<span class="muted">правила / командная строка</span>'}</td><td class="sm wrap-any">${esc(i.reason || '')}</td>
      <td class="m${i.who ? '' : ' muted'}">${esc(i.who || '—')}</td><td class="m muted nowrap">${esc(fmtDT(i.created))}</td>
      <td class="nowrap">${i.expires ? esc(fmtDT(i.expires)) + ' <span class="muted xs">(ещё ' + esc(fmtDur(i.expires - now())) + ')</span>' : 'бессрочно'}</td>
      <td class="num c-drop">${fmtNum(i.hits)}</td>
      <td><div class="act"><button type="button" class="btn btn-sm" data-act="bl-del" data-net="${esc(i.net)}" data-id="${i.id == null ? '' : esc(i.id)}"${off}>Снять блокировку</button></div></td></tr>`).join('') || '<tr><td colspan="8" class="empty">Записей нет.</td></tr>'}</tbody></table>`);
  setHtml($('#bl-ports'), `<table class="tbl t-min-1000"><thead><tr><th scope="col">Адрес устройства</th><th scope="col">Порт</th><th scope="col">Узел</th><th scope="col">Кто</th><th scope="col">Когда</th><th scope="col">Действует до</th><th scope="col">Источник</th><th scope="col" class="right">Действие</th></tr></thead>
    <tbody>${BL.ports.map(d => `<tr><td class="m nowrap">${esc(d.device || '—')}</td><td class="m nowrap">${esc(d.port)}/${esc(d.proto || 'tcp')}</td><td class="m nowrap">${esc(d.hook === 'forward' ? 'транзит → ' + (d.target || '—') : (d.target || '—'))}</td>${blWhen(d)}
      <td class="sm">${esc(d.origin_text || (d.prompt ? 'по запросу №' + d.prompt : '—'))}</td>
      <td><div class="act">${blDelBtn('port', d, 'Снять запрет')}</div></td></tr>`).join('') || '<tr><td colspan="8" class="empty">Запретов по портам нет.</td></tr>'}</tbody></table>`);
  setHtml($('#bl-apps'), `<table class="tbl t-min-1000"><thead><tr><th scope="col">Программа</th><th scope="col">Область</th><th scope="col">Пользователь</th><th scope="col">Источник</th><th scope="col">Кто</th><th scope="col">Когда</th><th scope="col">Действует до</th><th scope="col" class="right">Действие</th></tr></thead>
    <tbody>${BL.apps.map(d => `<tr><td class="m wrap-any" title="${esc(d.path || '')}">${esc(d.name || d.label || d.path || '—')}</td><td>${esc(BL_SCOPE[d.scope] || d.scope || '—')}</td><td class="m${d.user ? '' : ' muted'}">${esc(d.user || '—')}</td><td class="sm">${esc(d.origin_text || '—')}</td>${blWhen(d)}
      <td><div class="act">${blDelBtn('app', d, 'Снять запрет')}</div></td></tr>`).join('') || '<tr><td colspan="8" class="empty">Запретов для программ нет.</td></tr>'}</tbody></table>`);
  setHtml($('#bl-sites'), `<table class="tbl t-min-820"><thead><tr><th scope="col">Сайт</th><th scope="col">Источник</th><th scope="col">Кто</th><th scope="col">Когда</th><th scope="col">Действует до</th><th scope="col" class="right">Действие</th></tr></thead>
    <tbody>${BL.sites.map(d => `<tr><td class="m wrap-any">${esc(d.label || d.object || '—')}</td><td class="sm">${esc(d.origin_text || '—')}</td>${blWhen(d)}
      <td><div class="act">${blDelBtn('site', d, 'Снять запрет')}</div></td></tr>`).join('') || '<tr><td colspan="6" class="empty">Запретов для сайтов нет.</td></tr>'}</tbody></table>`);
}
/* адрес: решение (id) снимается через /api/verdicts, адрес из правил или командной строки — через /api/blacklist */
ACT['bl-del'] = async el => {
  if (!confirm(`Снять блокировку с ${el.dataset.net}? ` + (el.dataset.id ? BL_UNDO : 'Трафик с этого адреса снова будет обрабатываться правилами.'))) return;
  if (el.dataset.id) await api('DELETE', '/api/verdicts/' + encodeURIComponent(el.dataset.id));
  else await api('DELETE', '/api/blacklist?net=' + encodeURIComponent(el.dataset.net));
  toast('Блокировка ' + el.dataset.net + ' снята', 'ok');
  await SEC.blacklist.refresh();
};
/* порт, программа, сайт: запрет — решение; снятие удаляет его везде */
ACT['bl-vdel'] = async el => {
  const list = { port: BL.ports, app: BL.apps, site: BL.sites }[el.dataset.kind] || [], d = list.find(x => String(x.id) === String(el.dataset.id));
  if (!d) return;
  const what = el.dataset.kind === 'port' ? `${d.device} → порт ${d.port}/${d.proto || 'tcp'}` : (d.name || d.label || d.object || d.path);
  if (await verdictDel(d.id, `Снять запрет: ${what}? ${BL_UNDO}`, 'Запрет снят')) await SEC.blacklist.refresh();
};
ACT['bl-export'] = () => {
  const rows = asList(BL.items).map(i => ({ net: i.net, source: i.source || '', reason: i.reason || '', who: i.who || '', created: i.created ? new Date(i.created * 1000).toISOString() : '', expires: i.expires ? new Date(i.expires * 1000).toISOString() : 'never', hits: i.hits }));
  downloadText('rubezh-blacklist-' + stamp() + '.csv', toCsv(rows, ['net', 'source', 'reason', 'who', 'created', 'expires', 'hits']));
};

/* =====================================================================
   Раздел «Журнал»
   ===================================================================== */
const JR = { tab: 'log', kind: 'log', hook: '', verdict: '', q: '', open: new Set(), events: null, audit: null, timer: null };
const JR_COLS = ['id', 'time', 'ts', 'kind', 'hook', 'verdict', 'prefix', 'family', 'proto', 'src', 'sport', 'dst', 'dport', 'ifname', 'pid', 'uid', 'comm', 'path', 'domain'];

SEC.journal = {
  title: 'Журнал событий',
  sub: () => 'Вердикты фаервола и действия операторов',
  mount(root) {
    root.innerHTML = `<div class="stack-sm">
      <div class="tabs" role="tablist" aria-label="Журнал" id="jr-tabs"></div>
      <div id="jr-events" class="stack-sm">
        <div class="card form-grid filters" style="align-items:end">
          <label class="field">Тип записей<select class="sel" data-f="jr-kind"><option value="log">журнал вердиктов</option><option value="ask">запросы оператору</option><option value="domain">сайты: блокировки и учёт</option></select></label>
          <label class="field">Направление<select class="sel" data-f="jr-hook"><option value="">все</option><option value="input">входящий</option><option value="output">исходящий</option><option value="forward">транзитный</option><option value="connect">исходящий (connect)</option><option value="xdp">ранний отсев</option></select></label>
          <label class="field">Вердикт<select class="sel" data-f="jr-verdict"><option value="">все</option><option value="accept">● разрешено</option><option value="drop">■ отброшено</option><option value="reject">▲ отклонено</option><option value="ask">◆ спросить</option></select></label>
          <label class="field">Поиск<input class="inp mono" type="search" data-f="jr-q" placeholder="адрес, порт, программа" value="${esc(JR.q)}" autocomplete="off"></label>
        </div>
        <div class="row"><span id="jr-count" class="muted sm"></span><div class="row-end"><button type="button" class="btn" data-act="jr-export">Экспорт CSV</button></div></div>
        <div class="card" style="padding:0"><div id="jr-table" class="tbl-wrap"></div></div>
      </div>
      <div id="jr-audit" hidden><div class="card" style="padding:0"><div id="jr-audit-table" class="tbl-wrap"></div></div></div></div>`;
    const sels = $$('#jr-events select');
    sels[0].value = JR.kind; sels[1].value = JR.hook; sels[2].value = JR.verdict;
    jrRender();
  },
  async refresh() {
    if (JR.tab === 'audit') { const r = await api('GET', '/api/audit?limit=100'); JR.audit = asList(r.audit); }
    else {
      const p = new URLSearchParams({ kind: JR.kind, limit: '200' });
      if (JR.verdict) p.set('verdict', JR.verdict);
      if (JR.q.trim()) p.set('q', JR.q.trim());
      const r = await api('GET', '/api/journal?' + p.toString());
      JR.events = asList(r.events);
    }
    jrRender();
  }
};
const jrReload = () => SEC.journal.refresh().catch(onErr);
FLD['jr-kind'] = el => { JR.kind = el.value; jrReload(); };
FLD['jr-hook'] = el => { JR.hook = el.value; jrRender(); };
FLD['jr-verdict'] = el => { JR.verdict = el.value; jrReload(); };
FLD['jr-q'] = el => { JR.q = el.value; clearTimeout(JR.timer); JR.timer = setTimeout(jrReload, 300); };
ACT['jr-tab'] = el => { JR.tab = el.dataset.tab; jrRender(); jrReload(); };
ACT['jr-toggle'] = el => { const id = el.dataset.id; if (JR.open.has(id)) JR.open.delete(id); else JR.open.add(id); jrRender(); };
ACT['jr-export'] = () => {
  const rows = jrVisible().map(e => Object.assign({}, e, { time: new Date(e.ts * 1000).toISOString() }));
  downloadText('rubezh-journal-' + stamp() + '.csv', toCsv(rows, JR_COLS));
};
function jrVisible() { return sortedEvents(JR.events).filter(e => !JR.hook || e.hook === JR.hook); }

function jrRender() {
  if (!$('#jr-tabs')) return;
  setHtml($('#jr-tabs'), [['log', 'События'], ['audit', 'Аудит']].map(([id, l]) => `<button type="button" role="tab" class="tab" aria-selected="${JR.tab === id}" data-act="jr-tab" data-tab="${id}">${l}</button>`).join(''));
  $('#jr-events').hidden = JR.tab !== 'log';
  $('#jr-audit').hidden = JR.tab !== 'audit';
  if (JR.tab === 'audit') {
    if (!JR.audit) { setHtml($('#jr-audit-table'), '<p class="empty">Загрузка…</p>'); return; }
    setHtml($('#jr-audit-table'), `<table class="tbl t-min-820"><thead><tr><th scope="col">Время</th><th scope="col">Кто</th><th scope="col">Действие</th><th scope="col">Подробности</th></tr></thead>
      <tbody>${sortedEvents(JR.audit).map(a => `<tr><td class="m muted nowrap">${esc(fmtDT(a.ts))}</td><td class="m">${esc(a.who)}</td><td>${esc(a.action)}</td><td class="m wrap-any">${esc(typeof a.details === 'object' && a.details ? JSON.stringify(a.details) : a.details)}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">Записей аудита нет.</td></tr>'}</tbody></table>`);
    return;
  }
  if (!JR.events) { setHtml($('#jr-table'), '<p class="empty">Загрузка…</p>'); return; }
  const ev = jrVisible();
  $('#jr-count').textContent = 'Показано событий: ' + ev.length + (JR.events.length >= 200 ? ' (последние 200)' : '');
  const body = ev.map(e => {
    const id = String(e.id), open = JR.open.has(id);
    const row = `<tr class="${open ? 'open' : ''}"><td style="padding:0 0 0 6px;width:52px"><button type="button" class="exp-btn" aria-expanded="${open}" aria-label="Подробности события" data-act="jr-toggle" data-id="${esc(id)}">${SVG_CHEV}</button></td>
      <td class="m muted nowrap">${esc(fmtTime(e.ts))}</td><td class="nowrap">${esc(hookL(e.hook))}</td><td>${vBadge(e.verdict)}</td>
      <td class="m nowrap">${esc(addr(e.src, e.sport))} <span class="muted">→</span> ${evDst(e)}</td><td class="m nowrap">${progCell(e)}</td><td class="m muted">${esc(e.prefix || '—')}</td></tr>`;
    if (!open) return row;
    const det = [['Идентификатор', e.id], ['Дата и время', fmtDT(e.ts)], ['Тип записи', e.kind], ['Интерфейс', e.ifname], ['Протокол', e.proto], ['Семейство', e.family], ['PID', e.pid], ['UID', e.uid], ['Путь к файлу', e.path], ['Сайт', e.domain]].filter(([, v]) => v != null && v !== '');
    return row + `<tr class="detail"><td></td><td colspan="6"><dl class="det-dl">${det.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl><pre class="json">${esc(JSON.stringify(e, null, 1))}</pre></td></tr>`;
  }).join('');
  setHtml($('#jr-table'), `<table class="tbl t-min-1000"><thead><tr><th scope="col"><span class="vh">Подробности</span></th><th scope="col">Время</th><th scope="col">Направление</th><th scope="col">Вердикт</th><th scope="col">Откуда → куда</th><th scope="col">Программа</th><th scope="col">Правило</th></tr></thead>
    <tbody>${body || '<tr><td colspan="7" class="empty">Событий не найдено. Измените фильтры.</td></tr>'}</tbody></table>`);
}

/* =====================================================================
   Раздел «Настройки»
   ===================================================================== */
const ST = { users: null, tm: null, busy: false };
SEC.settings = {
  title: 'Настройки',
  sub: () => 'Режим работы, интерфейсы, узел и пользователи',
  mount(root) {
    const adm = can('users');
    root.innerHTML = `<div class="grid g-2" style="align-items:start">
      <section class="card card-col" aria-labelledby="st-mode-h"><h2 id="st-mode-h" class="h2">Режим работы</h2><div id="st-mode" role="radiogroup" aria-labelledby="st-mode-h" class="mode-rows"></div>
        ${can('mode') ? '' : '<p class="muted xs">Менять режим может только администратор.</p>'}</section>
      <section class="card card-col" aria-labelledby="st-node-h"><h2 id="st-node-h" class="h2">Узел</h2><div id="st-node"></div></section>
      <section class="card card-col" style="grid-column:1/-1" aria-labelledby="st-tm-h"><h2 id="st-tm-h" class="h2">Нет решения за 120 с</h2>
        <p class="muted sm" style="max-width:900px">Запрос ждёт решения оператора 120 секунд. Если решения нет, действует то, что выбрано здесь: входящее соединение — адрес источника в чёрный список или только порт, программа — запрет. Адреса из списка «Никогда не блокировать автоматически» блокируются только по порту.</p>
        <div id="st-tm"></div>
        ${can('users') ? '' : '<p class="muted xs">Менять эти настройки может только администратор.</p>'}</section>
      <section class="card card-col" style="grid-column:1/-1" aria-labelledby="st-exp-h"><h2 id="st-exp-h" class="h2">Экспорт в SIEM</h2>
        <p class="muted sm" style="max-width:900px">SIEM — внешняя система, которая собирает события безопасности со многих компьютеров (у нас — Wazuh). Если экспорт включён, каждое событие журнала (правила с «log», запросы) и каждое действие из аудита дополнительно записываются в файл для агента SIEM и отправляются по syslog. Если SIEM у вас не используется — оставьте выключенным: файл растёт на сотни записей в минуту.</p>
        <div id="st-exp"></div>
        <p class="muted xs">Куда отправлять, задаёт администратор в <span class="mono">/etc/rubezh/rubezhd.toml</span>, раздел <span class="mono">[export]</span>: файл JSON для агента Wazuh, syslog RFC 5424 (UDP / TCP / TLS), формат JSON или CEF.</p></section>
      <section class="card card-flush" style="grid-column:1/-1" aria-labelledby="st-if-h"><div class="card-head"><h2 id="st-if-h" class="h2">Сетевые интерфейсы</h2></div>
        <p class="muted sm" style="margin:0 20px 12px">Где работают программы eBPF. Фильтрация (tc) — правила, таблица соединений, журнал. Ранний отсев (XDP) — первый рубеж: ещё до обработки пакета ядром отбрасывает адреса из чёрного списка, битые пакеты и SYN-флуд. Режим «в драйвере» — быстрый (серверные и виртуальные карты), «общий» — Wi-Fi и простые карты: защищает так же, но без выигрыша в скорости. Обычно ранний отсев включают на интерфейсе, который смотрит в интернет.</p><div id="st-ifs" class="tbl-wrap"></div></section>
      <section class="card card-col" style="grid-column:1/-1" aria-labelledby="st-cg-h"><h2 id="st-cg-h" class="h2">Фильтр программ (cgroup)</h2>
        <p class="muted sm" style="max-width:900px">Перехватывает каждую попытку программы этого компьютера подключиться к сети (connect / sendmsg) — ещё до того, как создан первый пакет. Нужен для правил «app …», доверия к пакетам и точного учёта в разделе «Приложения». Выключен — правила по программам не действуют, а учёт ведётся опросом сокетов раз в 5 с. Выбор сохраняется и действует после перезапуска службы.</p>
        <div id="st-cg"></div></section>
      <section class="card card-flush" style="grid-column:1/-1" aria-labelledby="st-users-h">
        <div class="card-head"><h2 id="st-users-h" class="h2">Пользователи и роли</h2></div>
        ${adm ? `<form data-submit="user-add" class="form-grid" style="padding:0 20px 14px" novalidate>
          <label class="field">Имя пользователя<input id="us-login" class="inp mono" type="text" autocomplete="off" spellcheck="false" required></label>
          <label class="field">Пароль<input id="us-pass" class="inp" type="password" autocomplete="new-password" required></label>
          <label class="field">Роль<select id="us-role" class="sel"><option value="admin">администратор</option><option value="operator">оператор</option><option value="viewer" selected>наблюдатель</option></select></label>
          <button type="submit" class="btn">+ Добавить</button></form>
        <div id="st-users"></div>`
          : '<p class="muted sm" style="padding:0 20px 14px">Управление пользователями доступно только администратору.</p>'}
        <p class="muted xs" style="padding:10px 20px 14px;border-top:1px solid var(--rowline)">Администратор — всё; оператор — решает запросы, ведёт чёрный список и разрывает соединения; наблюдатель — только просмотр.</p>
      </section></div>`;
    stRender();
  },
  async refresh() {
    const [u, tm] = await Promise.all([can('users') ? api('GET', '/api/users') : null, api('GET', '/api/settings/timeout').catch(() => null)]);
    if (u) ST.users = asList(u.users);
    ST.tm = tm;
    stRender();
  },
  status() { stRender(); }
};
function stRender() {
  if (!$('#st-mode')) return;
  const st = S.status;
  setHtml($('#st-mode'), modeCardsHtml('rows'));
  if (!st) return;
  setHtml($('#st-node'), `<dl class="app-dl"><dt>Имя узла</dt><dd class="mono">${esc(st.host || '—')}</dd><dt>Адреса</dt><dd class="mono wrap-any">${asList(st.addrs).map(esc).join('<br>') || '—'}</dd><dt>Версия правил</dt><dd class="mono">v${esc(st.version)}</dd><dt>Ждущих запросов</dt><dd>${fmtNum(st.prompts)}</dd></dl>`);
  stTimeout();
  const ex = st.export;
  const exOn = !!(ex && ex.enabled !== false);
  setHtml($('#st-exp'), ex ? `<div class="st-exp-row"><span class="st-exp-state ${exOn ? 'c-accept' : 'muted'}">${exOn ? '● Экспорт включён' : '○ Экспорт выключен'}</span>
    <button class="btn ${exOn ? 'btn-drop' : 'btn-primary'} st-exp-btn" data-act="st-export" data-on="${exOn ? 1 : 0}" aria-pressed="${exOn}"${dis('mode')}>${exOn ? 'Выключить экспорт в SIEM' : 'Включить экспорт в SIEM'}</button></div>
    <dl class="app-dl"><dt>Приёмники</dt><dd class="mono wrap-any">${asList(ex.sinks).map(esc).join('<br>')}</dd>
    <dt>Отправлено</dt><dd>${fmtNum(ex.sent)}</dd><dt>В очереди</dt><dd>${fmtNum(ex.queued)}</dd>
    <dt>Отброшено</dt><dd>${ex.dropped ? '<span class="c-drop">' + fmtNum(ex.dropped) + '</span>' : '0'}</dd>
    <dt>Ошибки</dt><dd>${ex.errors ? '<span class="c-drop">' + fmtNum(ex.errors) + '</span> <span class="muted sm">' + esc(ex.last_error) + '</span>' : '0'}</dd></dl>`
    : '<p class="muted sm">Приёмники не настроены — включать нечего.</p>');
  const xdp = asList(st.xdp).map(itemName), tc = asList(st.tc).map(itemName), cg = asList(st.cgroup).map(itemName);
  const early = st.early || null;
  const rows = {};
  asList(early && early.ifaces).forEach(i => { rows[i.name] = i; });
  xdp.concat(tc).forEach(n => { if (!rows[n]) rows[n] = { name: n, on: xdp.includes(n), mode: null }; });
  const names = Object.keys(rows);
  const on = b => b ? '<span class="vd v-accept"><span aria-hidden="true">●</span> включено</span>' : '<span class="muted"><span aria-hidden="true">○</span> выключено</span>';
  const MODE_RU = { driver: 'в драйвере', generic: 'общий', offload: 'в карте' };
  const xcell = i => {
    const st_ = i.on ? `<span class="vd v-accept"><span aria-hidden="true">●</span> включено${MODE_RU[i.mode] ? ' · ' + MODE_RU[i.mode] : ''}</span>` : on(false);
    const btn = early ? `<button class="btn btn-sm ${i.on ? 'btn-drop-soft' : 'btn-primary'}" data-act="st-xdp" data-if="${esc(i.name)}" data-on="${i.on ? 1 : 0}"${dis('mode')}>${i.on ? 'Выключить' : 'Включить'}</button>` : '';
    return `<div class="st-xdp-cell">${st_}${btn}</div>`;
  };
  const rate = early && early.syn_rate, burst = early && early.syn_burst;
  const earlyTxt = early ? `<p class="muted sm" style="padding:12px 20px 0">Ранний отсев отбрасывает: адреса из чёрного списка — всегда; битые пакеты — ${early.drop_bad === false ? 'нет' : 'да'}; SYN-флуд — ${rate ? `больше ${fmtNum(rate)} SYN/с с одного адреса (запас ${fmtNum(burst)})` : 'предел не задан (задаётся в правилах, цепочка с hook ingress)'}.</p>` : '';
  setHtml($('#st-ifs'), `<table class="tbl t-min-820"><thead><tr><th scope="col">Интерфейс</th><th scope="col">Фильтрация (tc)</th><th scope="col">Ранний отсев (XDP)</th></tr></thead>
    <tbody>${names.map(n => `<tr><td class="m">${esc(n)}</td><td>${on(tc.includes(n))}</td><td>${xcell(rows[n])}</td></tr>`).join('') || '<tr><td colspan="3" class="empty">Программы eBPF не подключены к интерфейсам.</td></tr>'}</tbody></table>
    ${earlyTxt}`);
  const cgOn = cg.length > 0;
  setHtml($('#st-cg'), `<div class="st-exp-row"><span class="st-exp-state ${cgOn ? 'c-accept' : 'muted'}">${cgOn ? '● Фильтр программ включён' : '○ Фильтр программ выключен'}</span>
    <button class="btn ${cgOn ? 'btn-drop' : 'btn-primary'} st-exp-btn" data-act="st-cgroup" data-on="${cgOn ? 1 : 0}" aria-pressed="${cgOn}"${dis('mode')}>${cgOn ? 'Выключить фильтр программ' : 'Включить фильтр программ'}</button></div>`);
  if (can('users') && $('#st-users')) {
    if (!ST.users) { setHtml($('#st-users'), '<p class="muted sm" style="padding:0 20px 12px">Загрузка…</p>'); return; }
    setHtml($('#st-users'), ST.users.map(u => {
      const locked = u.locked_until && u.locked_until > now();
      const self = S.me && u.login === S.me.login;
      return `<div class="user-row"><div style="display:flex;flex-direction:column;min-width:0"><span class="mono wrap-any" style="font-size:13px">${esc(u.login)}${self ? ' <span class="muted xs">(это вы)</span>' : ''}</span>
        <span class="sub">${esc(ROLE[u.role] || u.role)} · создан ${esc(fmtDT(u.created))}${locked ? ' · <span class="c-drop"><span aria-hidden="true">■</span> заблокирован до ' + esc(fmtDT(u.locked_until)) + '</span>' : ''}</span></div>
        <span></span><button type="button" class="btn btn-sm" data-act="user-del" data-login="${esc(u.login)}"${self ? ' disabled title="Нельзя удалить собственную учётную запись"' : ''}>Удалить</button></div>`;
    }).join('') || '<p class="muted sm" style="padding:0 20px 12px">Пользователей нет.</p>');
  }
}
/* карточка «Нет решения за 120 с»: изменения сразу уходят в службу (только администратор) */
const TM_TTL = [[86400, '24 часа'], [604800, '7 дней'], [0, 'бессрочно']];
function stTimeout() {
  const tm = ST.tm, adm = can('users'), d = adm && !ST.busy ? '' : ` disabled${adm ? '' : ` title="${esc(denied())}"`}`;
  if (!tm) { setHtml($('#st-tm'), '<p class="muted sm">Загрузка…</p>'); return; }
  const ttls = TM_TTL.some(([s]) => s === tm.ttl) ? TM_TTL : TM_TTL.concat([[tm.ttl, ttlText(tm.ttl).replace(/^на /, '')]]);
  const prot = asList(tm.protect), auto = asList(tm.auto);
  setHtml($('#st-tm'), `<div class="form-grid">
      <label class="field w2">Входящее соединение без решения<select class="sel" data-f="tm-input"${d}><option value="blacklist"${tm.input === 'blacklist' ? ' selected' : ''}>адрес источника — в чёрный список</option><option value="port"${tm.input === 'port' ? ' selected' : ''}>только порт</option></select></label>
      <label class="field">Срок автоблокировки<select class="sel" data-f="tm-ttl"${d}>${ttls.map(([s, l]) => `<option value="${s}"${tm.ttl === s ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></label></div>
    <h3 class="h3" style="margin-top:6px">Никогда не блокировать автоматически</h3>
    <p class="muted sm">Адреса и подсети, которые при истечении срока блокируются только по порту. Добавьте сюда свои узлы управления.</p>
    <div class="tbl-wrap"><table class="tbl t-min-820"><thead><tr><th scope="col">Адрес или подсеть</th><th scope="col"><span class="vh">Действия</span></th></tr></thead>
      <tbody>${prot.map(n => `<tr><td class="m">${esc(n)}</td><td><div class="act"><button type="button" class="btn btn-sm" data-act="tm-del" data-net="${esc(n)}"${d}>Удалить</button></div></td></tr>`).join('') || '<tr><td colspan="2" class="empty">Своих адресов нет.</td></tr>'}</tbody></table></div>
    <form class="actions-row" data-submit="tm-add" novalidate><label class="field">Адрес или подсеть<input id="tm-net" class="inp mono" type="text" placeholder="10.10.0.5 или 192.0.2.0/24" autocomplete="off" spellcheck="false"${d}></label>
      <button type="submit" class="btn btn-primary"${d}>Добавить</button></form>
    <label class="check"><input type="checkbox" data-f="tm-auto"${tm.protect_auto ? ' checked' : ''}${d}> Автоматически: адреса входа администраторов и своя подсеть (LAN)</label>
    <ul class="muted sm" style="margin:0 0 0 30px;padding:0;list-style:none">${auto.map(a => `<li><span class="mono">${esc(a.net)}</span> — ${esc(a.why)}</li>`).join('') || '<li>Автоматических адресов нет.</li>'}</ul>`);
}
async function tmSave(fields, msg) {
  ST.busy = true; stTimeout();
  try { ST.tm = await post('/api/settings/timeout', fields); toast(msg || 'Настройка сохранена', 'ok'); }
  finally { ST.busy = false; stTimeout(); }
}
FLD['tm-input'] = el => tmSave({ input: el.value }, el.value === 'port' ? 'Без решения: только порт' : 'Без решения: адрес — в чёрный список').catch(e => { onErr(e); SEC.settings.refresh().catch(onErr); });
FLD['tm-ttl'] = el => tmSave({ ttl: +el.value }, 'Срок автоблокировки: ' + ttlText(+el.value).replace(/^на /, '')).catch(e => { onErr(e); SEC.settings.refresh().catch(onErr); });
FLD['tm-auto'] = el => tmSave({ protect_auto: el.checked }, el.checked ? 'Автоматические адреса включены' : 'Автоматические адреса выключены').catch(e => { onErr(e); SEC.settings.refresh().catch(onErr); });
SUB['tm-add'] = async () => {
  const net = $('#tm-net').value.trim();
  if (!isNet(net)) { toast('Укажите адрес IPv4/IPv6 или подсеть, например 192.0.2.0/24', 'err'); $('#tm-net').focus(); return; }
  await tmSave({ protect: asList(ST.tm && ST.tm.protect).concat(net) }, net + ' — только по порту');
};
ACT['tm-del'] = async el => {
  if (!confirm(`Убрать ${el.dataset.net} из списка «Никогда не блокировать автоматически»?`)) return;
  await tmSave({ protect: asList(ST.tm && ST.tm.protect).filter(n => n !== el.dataset.net) }, 'Адрес убран из списка');
};
SUB['user-add'] = async () => {
  const login = $('#us-login').value.trim(), password = $('#us-pass').value, role = $('#us-role').value;
  if (!login || !password) { toast('Укажите имя пользователя и пароль', 'err'); return; }
  await post('/api/users', { login, password, role });
  $('#us-login').value = ''; $('#us-pass').value = '';
  toast('Пользователь «' + login + '» создан', 'ok');
  await SEC.settings.refresh();
};
ACT['user-del'] = async el => {
  if (!confirm('Удалить пользователя «' + el.dataset.login + '»?')) return;
  await api('DELETE', '/api/users/' + encodeURIComponent(el.dataset.login));
  toast('Пользователь удалён', 'ok');
  await SEC.settings.refresh();
};

/* =====================================================================
   Демо-режим: встроенные данные-примеры (адрес с ?demo)
   ===================================================================== */
function demoApi(method, path, body) {
  const [p, qs] = path.split('?'), q = new URLSearchParams(qs || '');
  return new Promise((resolve, reject) => setTimeout(() => { try { resolve(demoHandle(method, p, q, body)); } catch (e) { reject(e); } }, 15));
}
/* демо: строка правила без службы (упрощённо — без DNS, диапазонов и имён служб) */
function demoBuild(b) {
  if ((b.spec || {}).hook === 'ingress') {
    const s = b.spec, line = s.early_kind === 'synlimit' ? `tcp flags syn limit rate over ${s.syn_rate}/second burst ${s.syn_burst} packets per saddr drop`
      : (s.saddr ? `ip saddr ${s.saddr.split(/[\s,]+/).filter(Boolean).length > 1 ? '{ ' + s.saddr.split(/[\s,]+/).filter(Boolean).join(', ') + ' }' : s.saddr.trim()} drop` : '');
    if (!line) return { errors: { saddr: 'укажите адреса источника, которые отбрасывать' }, lines: [], notes: [] };
    const rows = String(b.text || '').split('\n'), at = rows.findIndex(r => /hook\s+ingress\b/.test(r));
    if (at >= 0) rows.splice(at + 1, 0, '\t\t' + line);
    return { errors: {}, lines: [line], notes: ['демо'], text: rows.join('\n'), line: at + 2 };
  }
  const s = b.spec || {}, ip = /:/.test(s.saddr + s.daddr) ? 'ip6' : 'ip', set = v => { const a = String(v || '').split(/[\s,]+/).filter(Boolean); return a.length > 1 ? '{ ' + a.join(', ') + ' }' : a[0]; };
  const p = [];
  if (s.iif) p.push(`iif "${s.iif}"`);
  if (s.oif) p.push(`oif "${s.oif}"`);
  if (s.saddr) p.push(ip + ' saddr ' + set(s.saddr));
  if (s.daddr) p.push(ip + ' daddr ' + set(s.daddr));
  const l4 = s.proto === 'tcp+udp' ? 'tcp' : s.proto;
  if (['tcp', 'udp', 'tcp+udp'].includes(s.proto)) { if (s.sport) p.push(l4 + ' sport ' + set(s.sport)); if (s.dport) p.push(l4 + ' dport ' + set(s.dport)); if (!s.sport && !s.dport) p.push('meta l4proto ' + l4); }
  if (s.proto === 'icmp') p.push('ip protocol icmp');
  if (s.new_only) p.push('ct state new');
  if (s.log) p.push(s.log_prefix ? `log prefix "${s.log_prefix}"` : 'log');
  p.push(s.verdict);
  const line = p.join(' ') + (s.comment ? '   # ' + s.comment : '');
  if (!p.slice(0, -1).length && s.proto === 'any') return { errors: { proto: 'укажите хотя бы одно условие' }, lines: [], notes: [] };
  const text = String(b.text || ''), rows = text.split('\n'), at = rows.findIndex(r => new RegExp('hook\\s+' + s.hook + '\\b').test(r));
  if (at < 0) return { errors: {}, lines: [line], notes: ['демо'], text: text + '\n' + line, line: rows.length + 1 };
  rows.splice(at + 1, 0, '\t\t' + line);
  return { errors: {}, lines: [line], notes: ['демо: адреса, диапазоны и службы разбирает служба'], text: rows.join('\n'), line: at + 2 };
}
const DEMO_EXPORT = { on: false };
const DEMO_XDP = ['enp0s3'];
const DEMO_APPS = { cgroup: true, rules: [] };
/* демо «Сайтов»: данные в памяти — исключения, защищаемые имена, списки и решения меняются */
const demoNow = Date.now() / 1000;
const DEMO_SITES = {
  on: true, noquic: true, nodoh: false, upd: 0,
  prot: [{ id: 1, name: 'zavod-rubezh.ru', who: 'dorlov', created: demoNow - 86400 * 3 }],
  src: [
    { id: 1, name: 'OpenPhish (бесплатная лента)', url: 'https://openphish.com/feed.txt', fmt: 'urls', enabled: 1, builtin: 1, license: 'OpenPhish Community', updated: demoNow - 3 * 3600, count: 1840, status: 'ok' },
    { id: 2, name: 'Phishing.Database (активные)', url: 'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt', fmt: 'domains', enabled: 1, builtin: 1, license: 'MIT', updated: demoNow - 3 * 3600, count: 94312, status: 'ok' },
    { id: 3, name: 'URLhaus — вредоносные сайты', url: 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt', fmt: 'hosts', enabled: 1, builtin: 1, license: 'CC0 / MIT', updated: demoNow - 3 * 3600, count: 12604, status: 'ok' },
    { id: 4, name: 'Phishing Army', url: 'https://phishing.army/download/phishing_army_blocklist.txt', fmt: 'domains', enabled: 0, builtin: 1, license: 'CC BY-NC 4.0', updated: null, count: 0, status: '' }]
};
/* демо «единых решений»: одна таблица решений, очередь запросов и настройки живут в памяти — ответ оператора виден во всех разделах */
const DEMO_TTL = 120;                                      // сколько запрос ждёт решения, с
const DEMO_APP_LIST = [
  // название, описание, команда, путь, пользователь, подключений, происхождение, пакет, версия, адреса [адрес, порт, протокол, раз, сайт]
  ['Firefox', 'Веб-браузер Mozilla Firefox', 'firefox', '/snap/firefox/6738/usr/lib/firefox/firefox', 'danila', 6104, 'snap', 'firefox', '6738', [['142.250.74.110', 443, 'tcp', 2810, 'www.google.com'], ['77.88.55.88', 443, 'tcp', 1220, 'yandex.ru']]],
  ['Терминал', 'Эмулятор терминала GNOME', 'gnome-terminal-', '/usr/libexec/gnome-terminal-server', 'danila', 41, 'verified', 'gnome-terminal', '3.52.0-1ubuntu2', [['91.189.91.81', 80, 'tcp', 41, 'archive.ubuntu.com']]],
  ['curl', 'Передача данных по URL', 'curl', '/usr/bin/curl', 'danila', 14, 'verified', 'curl', '8.5.0-2ubuntu10.6', [['93.184.216.34', 443, 'tcp', 9, 'www.gogle.com'], ['1.1.1.1', 443, 'tcp', 5, '']]],
  ['python3.12', 'Интерпретатор Python 3.12', 'python3.12', '/usr/bin/python3.12', 'danila', 27, 'verified', 'python3.12', '3.12.3-1ubuntu0.8', [['10.20.0.2', 8081, 'tcp', 21, ''], ['151.101.0.223', 443, 'tcp', 6, '']]],
  ['wazuh-modulesd', 'Агент Wazuh: модули', 'wazuh-modulesd', '/var/ossec/bin/wazuh-modulesd', 'root', 433, 'foreign', '', '', [['10.97.1.100', 1514, 'tcp', 433, '']]],
  ['tool', 'Неизвестная программа из домашней папки', 'tool', '/home/danila/tool', 'danila', 3, 'foreign', '', '', [['203.0.113.90', 8080, 'tcp', 3, '']]],
  ['netcat', 'Сетевая утилита netcat (OpenBSD)', 'nc', '/usr/bin/nc.openbsd', 'danila', 12, 'verified', 'netcat-openbsd', '1.226-1ubuntu2', [['203.0.113.9', 4444, 'tcp', 12, '']]],
  ['apt (http)', 'Менеджер пакетов APT: загрузка по HTTP', 'http', '/usr/lib/apt/methods/http', '_apt', 340, 'verified', 'apt', '2.8.3', [['91.189.91.81', 80, 'tcp', 300, 'archive.ubuntu.com'], ['185.125.190.36', 80, 'tcp', 40, '']]],
  ['systemd-resolved', 'Служба разрешения имён', 'systemd-resolve', '/usr/lib/systemd/systemd-resolved', 'systemd-resolve', 2200, 'verified', 'systemd-resolved', '255.4-1ubuntu8.6', [['192.168.0.1', 53, 'udp', 2150, ''], ['8.8.8.8', 53, 'udp', 50, 'dns.google']]],
  ['chronyd', 'Синхронизация времени', 'chronyd', '/usr/sbin/chronyd', '_chrony', 900, 'verified', 'chrony', '4.5-1ubuntu4.1', [['185.125.190.57', 123, 'udp', 900, '']]],
  ['Агент мониторинга', 'Агент сбора метрик (из /opt/monitor)', 'agent', '/opt/monitor/bin/agent', 'root', 433, 'foreign', '', '', [['10.97.1.100', 1514, 'tcp', 433, '']]],
  ['sshd', 'Сервер OpenSSH', 'sshd', '/usr/sbin/sshd', 'root', 3, 'modified', 'openssh-server', '1:9.6p1-3ubuntu13.5', [['198.51.100.23', 8443, 'tcp', 3, '']]],
  ['miner', 'Неизвестная программа из скрытой папки', 'miner', '/home/danila/.cache/x/miner', 'danila', 57, 'foreign', '', '', [['203.0.113.66', 3333, 'tcp', 57, '']]]
];
const DEMO_APP_NAME = Object.fromEntries(DEMO_APP_LIST.map(a => [a[3], a[0]]));
const DEMO_INSTALLED = [
  ['Firefox', '/snap/firefox/6738/usr/lib/firefox/firefox', 'firefox', 'Веб-браузер Mozilla Firefox'], ['Thunderbird', '/snap/thunderbird/412/thunderbird', 'thunderbird', 'Почтовый клиент'],
  ['LibreOffice Writer', '/usr/lib/libreoffice/program/soffice.bin', 'libreoffice-core', 'Текстовый процессор'], ['Telegram', '/snap/telegram-desktop/6001/telegram-desktop', 'telegram-desktop', 'Мессенджер'],
  ['Transmission', '/usr/bin/transmission-gtk', 'transmission-gtk', 'Торрент-клиент'], ['VLC', '/usr/bin/vlc', 'vlc', 'Медиаплеер'], ['Remmina', '/usr/bin/remmina', 'remmina', 'Клиент удалённого рабочего стола'],
  ['Терминал', '/usr/libexec/gnome-terminal-server', 'gnome-terminal', 'Эмулятор терминала GNOME'], ['curl', '/usr/bin/curl', 'curl', 'Передача данных по URL'], ['wget', '/usr/bin/wget', 'wget', 'Загрузка файлов по HTTP и FTP'],
  ['python3.12', '/usr/bin/python3.12', 'python3.12', 'Интерпретатор Python 3.12'], ['Midnight Commander', '/usr/bin/mc', 'mc', 'Файловый менеджер']];
const DEMO_ORIGIN_RU = { verified: 'из пакета (проверена)', modified: 'из пакета, но изменена', foreign: 'не из пакета', snap: 'snap-пакет' };
const DEMO_ORIGIN_TEXT = { manual: 'вручную', kill: 'разрыв соединения' };
const DEMO_WHERE = { 'address deny': 'Чёрный список → Адреса · Правила', 'port deny': 'Чёрный список → Порты · Правила', 'app deny': 'Приложения · Чёрный список → Приложения · Правила', 'site deny': 'Сайты · Чёрный список → Сайты · Правила', 'port allow': 'Соединения', 'app allow': 'Приложения', 'app ask': 'Приложения', 'site allow': 'Сайты' };
const DEMO_AUTO_PROTECT = [{ net: '192.168.56.1/32', why: 'адрес входа администратора dorlov' }, { net: '192.168.56.0/24', why: 'своя подсеть (enp0s8)' }];
const ipv4n = a => /^\d+\.\d+\.\d+\.\d+$/.test(a) ? a.split('.').reduce((s, x) => s * 256 + (+x), 0) : null;
function demoInNet(ip, net) {
  const [base, bits] = String(net).split('/'), a = ipv4n(ip), b = ipv4n(base), m = bits == null ? 32 : +bits;
  if (a == null || b == null) return ip === base;
  const sh = 2 ** (32 - m);
  return Math.floor(a / sh) === Math.floor(b / sh);
}
const demoNeedOps = () => { if (S.me && S.me.role === 'viewer') throw new ApiError('недостаточно прав: нужна роль operator', 403); };
const demoNeedAdmin = () => { if (S.me && S.me.role !== 'admin') throw new ApiError('недостаточно прав: нужна роль admin', 403); };
/* адрес: «x.x.x.x» → «x.x.x.x/32», IPv6 без маски → «/128» */
const demoBlNorm = n => { n = String(n || '').trim(); return n.includes('/') ? n : n + (n.includes(':') ? '/128' : '/32'); };
function demoLabel(kind, scope, obj) {
  if (kind === 'port') { const [a, proto, port] = obj.split('|'); return `${a} → порт ${port}/${proto}`; }
  if (kind === 'app') return scope === 'folder' ? 'папка ' + obj : scope === 'package' ? 'пакет ' + obj : (DEMO_APP_NAME[obj] || obj.split('/').pop());
  return obj;
}
const demoOriginText = (origin, prompt) => origin === 'prompt' ? (prompt ? `по запросу №${prompt}` : 'по запросу') : origin === 'auto' ? 'нет решения за 120 с' + (prompt ? `, запрос №${prompt}` : '') : (DEMO_ORIGIN_TEXT[origin] || origin);
const DV = {
  list: [], next: 1, nextPrompt: 16, lastRefill: 0, raw: [],
  timeout: { input: 'blacklist', ttl: 86400, protect: ['10.10.0.5/32'], protect_auto: true },
  prompts: []
};
function demoFind(kind, scope, obj) {
  if (kind === 'address') obj = demoBlNorm(obj);
  return DV.list.find(v => v.kind === kind && v.scope === scope && v.object === obj) || null;
}
/* записать решение; прежнее решение по тому же объекту заменяется */
function demoPut(kind, scope, obj, action, origin, who, prompt, o = {}) {
  const t = o.created || Date.now() / 1000;
  if (kind === 'address') obj = demoBlNorm(obj);
  const old = demoFind(kind, scope, obj);
  if (old) DV.list = DV.list.filter(v => v !== old);
  const label = demoLabel(kind, scope, obj);
  const v = { id: DV.next++, kind, scope, object: obj, action, origin, origin_text: demoOriginText(origin, prompt), prompt: prompt || null, who, created: t,
    expires: o.ttl ? t + o.ttl : (o.expires || null), title: { address: 'Адрес', port: 'Порт', app: 'Программа', site: 'Сайт' }[kind] + ' ' + label, info: {}, reason: o.reason || '', label,
    where: DEMO_WHERE[kind + ' ' + action] || '', hits: o.hits || 0 };
  DV.list.push(v);
  return v;
}
const demoVout = v => { const o = Object.assign({}, v); delete o.hits; return o; };
function demoProtected(ip) {
  const nets = DV.timeout.protect.concat(DV.timeout.protect_auto ? DEMO_AUTO_PROTECT.map(a => a.net) : []);
  return nets.some(n => demoInNet(ip, n));
}
/* истёк срок запроса: действие по умолчанию (от имени rubezhd) */
function demoAutoDecide(p) {
  const i = p.info;
  if (p.kind === 'app') demoPut('app', 'path', i.path, 'deny', 'auto', 'rubezhd', p.id);
  else if (DV.timeout.input === 'port' || demoProtected(i.src)) demoPut('port', i.hook || 'input', `${i.src}|${i.proto || 'tcp'}|${i.dport}`, 'deny', 'auto', 'rubezhd', p.id, { ttl: DV.timeout.ttl });
  else demoPut('address', '', i.src, 'deny', 'auto', 'rubezhd', p.id, { ttl: DV.timeout.ttl, reason: `нет решения за 120 с, запрос №${p.id}` });
  DV.prompts = DV.prompts.filter(x => x !== p);
}
/* порядок работы демо: истекшие запросы и решения убираются, очередь изредка пополняется */
function demoTick() {
  const t = Date.now() / 1000;
  for (const p of DV.prompts.filter(x => x.deadline <= t)) demoAutoDecide(p);
  DV.list = DV.list.filter(v => !v.expires || v.expires > t);
  DV.raw = DV.raw.filter(i => !i.expires || i.expires > t);
  if (demoMode() === 'interactive' && DV.prompts.length < 4 && t - DV.lastRefill > 20) {
    const n = DV.nextPrompt++;
    DV.lastRefill = t;
    DV.prompts.push({ id: n, created: t, last: t, hits: 1, kind: 'input', title: 'Пустить клиента к службе SSH?', deadline: t + DEMO_TTL, info: { src: `198.51.100.${100 + n % 100}`, sport: 40000 + n, dst: '192.168.56.102', dport: 22, proto: 'tcp', hook: 'input', comm: 'sshd', pid: 812, ifname: 'enp0s3', rule: 'input №6' } });
  }
}
function demoInit() {
  const t = Date.now() / 1000;
  const ssh = (id, ip, hits, age, last) => ({ id, created: t - age, last: t - last, hits, kind: 'input', title: 'Пустить клиента к службе SSH?', deadline: t - age + DEMO_TTL, info: { src: ip, sport: 40000 + id * 713, dst: '192.168.56.102', dport: 22, proto: 'tcp', hook: 'input', comm: 'sshd', pid: 812, ifname: 'enp0s3', rule: 'input №6' } });
  DV.prompts = [
    ssh(1, '203.0.113.55', 9, 95, 6),
    { id: 2, created: t - 24, last: t - 9, hits: 1, kind: 'app', title: 'curl (danila) выходит в сеть', deadline: t - 24 + DEMO_TTL, info: { path: '/usr/bin/curl', comm: 'curl', user: 'danila', pid: 5127, dst: '93.184.216.34', dport: 443, proto: 'tcp', sha256: '9c1e7b…d2a04f', rule: 'output №5' } },
    { id: 3, created: t - 60, last: t - 41, hits: 2, kind: 'input', title: 'Пустить клиента к PostgreSQL?', deadline: t - 60 + DEMO_TTL, info: { src: '10.10.0.31', sport: 60114, dst: '192.168.56.102', dport: 5432, proto: 'tcp', hook: 'input', comm: 'postgres', ifname: 'enp0s9' } },
    ssh(4, '198.51.100.14', 5, 105, 25), ssh(5, '198.51.100.77', 3, 76, 60), ssh(6, '203.0.113.101', 12, 115, 12), ssh(7, '203.0.113.102', 2, 30, 20),
    ssh(8, '192.0.2.19', 7, 88, 33), ssh(9, '192.0.2.64', 1, 14, 14), ssh(10, '198.18.0.5', 4, 48, 40), ssh(11, '198.18.0.6', 4, 47, 40), ssh(12, '203.0.113.230', 15, 100, 18),
    { id: 13, created: t - 42, last: t - 20, hits: 3, kind: 'app', title: 'tool (danila) выходит в сеть', deadline: t - 42 + DEMO_TTL, info: { path: '/home/danila/tool', comm: 'tool', user: 'danila', pid: 6044, dst: '203.0.113.90', dport: 8080, proto: 'tcp', rule: 'output №5' } }];
  DV.lastRefill = t;
  const seed = [
    ['app', 'path', '/snap/firefox/6738/usr/lib/firefox/firefox', 'allow', 'prompt', 'dorlov', 31, 3600, null],
    ['app', 'path', '/usr/bin/nc.openbsd', 'deny', 'prompt', 'kmarina', 33, 5400, null],
    ['app', 'folder', '/opt/monitor/', 'allow', 'manual', 'dorlov', null, 7200, null],
    ['app', 'path', '/usr/bin/python3.12', 'ask', 'manual', 'dorlov', null, 4000, null],
    ['app', 'path', '/home/danila/.cache/x/miner', 'deny', 'auto', 'rubezhd', 27, 3000, null],
    ['app', 'folder', '/tmp/', 'deny', 'manual', 'dorlov', null, 50000, null],
    ['address', '', '203.0.113.47', 'deny', 'prompt', 'dorlov', 12, 2000, t + 80000],
    ['address', '', '192.0.2.88', 'deny', 'kill', 'kmarina', null, 36000, null],
    ['address', '', '203.0.113.9', 'deny', 'manual', 'dorlov', null, 90000, t + 540000],
    ['address', '', '2001:db8:4f::/48', 'deny', 'manual', 'kmarina', null, 172800, null],
    ['address', '', '203.0.113.128/25', 'deny', 'manual', 'kmarina', null, 4100, t + 400000],
    ['address', '', '203.0.113.231', 'deny', 'auto', 'rubezhd', 11, 1500, t + 84900],
    ['port', 'forward', '10.10.0.77|tcp|5432', 'deny', 'prompt', 'kmarina', 16, 3100, t + 7200],
    ['port', 'input', '198.51.100.140|tcp|443', 'allow', 'prompt', 'dorlov', 8, 1700, null],
    ['port', 'input', '192.168.56.1|tcp|22', 'allow', 'prompt', 'kmarina', 15, 2600, t + 3000],
    ['port', 'input', '10.10.0.5|tcp|22', 'deny', 'auto', 'rubezhd', 9, 600, t + 85000],
    ['site', '', 'sberbank-online.xyz', 'deny', 'prompt', 'kmarina', 14, 7000, null],
    ['site', '', 'vk.com', 'allow', 'manual', 'dorlov', null, 5000, null],
    ['site', '', 'casino-bonus.top', 'deny', 'manual', 'dorlov', null, 30000, null]];
  for (const [kind, scope, obj, action, origin, who, prompt, ago, expires] of seed) demoPut(kind, scope, obj, action, origin, who, prompt, { created: t - ago, expires });
  const upd = (ip, reason, hits) => { const v = demoFind('address', '', ip); if (v) { if (reason) v.reason = reason; v.hits = hits; } };
  upd('203.0.113.47', 'перебор паролей SSH', 18422); upd('203.0.113.9', 'сервер управления майнера (цель nc)', 412);
  upd('2001:db8:4f::/48', 'сканирование портов', 1077); upd('203.0.113.128/25', 'источник спама на 25/tcp', 5903);
  upd('192.0.2.88', 'tcp 192.0.2.88:61002 → 10.10.0.20:3389', 3210); upd('203.0.113.231', 'нет решения за 120 с, запрос №11', 0);
  DV.raw = [{ net: '198.51.100.0/24', expires: t + 5400, hits: 2186644 }, { net: '198.51.100.71', expires: t + 6000, hits: 902114 }, { net: '192.0.2.0/26', expires: null, hits: 644 }];
}
function demoVerdicts(q) {
  demoTick();
  const kind = q.get('kind') || '', action = q.get('action') || '';
  return { verdicts: DV.list.filter(v => (!kind || v.kind === kind) && (!action || v.action === action)).sort((a, b) => b.created - a.created).map(demoVout) };
}
/* проверка запроса на решение: область и объект в нормальном виде */
function demoCheck(kind, scope, obj, action) {
  if (!['address', 'port', 'app', 'site'].includes(kind)) throw new ApiError('вид решения: address, port, app или site', 400);
  if (!['allow', 'deny', 'ask', 'mode'].includes(action)) throw new ApiError('действие: allow, deny, ask или mode', 400);
  obj = String(obj || '').trim();
  if (!obj) throw new ApiError('укажите объект решения', 400);
  if (kind === 'address') {
    if (action !== 'deny') throw new ApiError('для адреса возможен только запрет', 400);
    if (!isNet(obj)) throw new ApiError('не адрес и не подсеть: ' + obj, 400);
    return ['', demoBlNorm(obj)];
  }
  if (kind === 'site') {
    if (action === 'ask') throw new ApiError('по сайтам оператору не задают вопросов', 400);
    return ['', siNorm(obj)];
  }
  if (kind === 'app') {
    scope = scope || 'path';
    if (!['path', 'package', 'folder'].includes(scope)) throw new ApiError('область программы: path, package или folder', 400);
    if ((scope !== 'path' || action === 'ask') && S.me && S.me.role !== 'admin') throw new ApiError('решения по пакету, папке и «спросить» принимает только администратор', 403);
    return [scope, scope === 'folder' ? obj.replace(/\/*$/, '/') : obj];
  }
  return [scope || 'input', obj];
}
/* программы, запрет которых задевает больше, чем кажется (как apptrust.critical службы) */
const DEMO_INTERP = /^(python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*|lua[0-9.]*|java|bash|sh|dash|zsh|ksh|fish|pwsh|tclsh[0-9.]*|wish[0-9.]*)$/;
const DEMO_SYSTEM = { 'systemd-resolved': 'DNS всего компьютера — перестанут открываться сайты по именам', NetworkManager: 'управление сетью — Wi-Fi и проводные подключения', 'systemd-networkd': 'управление сетью', 'systemd-timesyncd': 'синхронизация времени', chronyd: 'синхронизация времени', dhclient: 'получение адреса по DHCP', sshd: 'удалённый доступ по SSH', snapd: 'установка и обновление snap-программ', rubezhd: 'сам межсетевой экран «Рубеж»' };
function demoCritical(path) {
  const base = String(path || '').split('/').pop();
  if (DEMO_INTERP.test(base)) return `${base} — интерпретатор: запрет коснётся всех программ, написанных на нём${base.startsWith('python') ? ' — в том числе служебные программы Ubuntu и rubezh-gui' : ''}. Запретить конкретный скрипт по программе нельзя — используйте правило по пользователю или адресу`;
  if (Object.prototype.hasOwnProperty.call(DEMO_SYSTEM, base)) return `${base} — системный компонент: ${DEMO_SYSTEM[base]}`;
  if (String(path).startsWith('/usr/lib/apt/methods/')) return `${base} — загрузка пакетов apt: перестанут работать установка и обновления`;
  return '';
}
function demoVerdictPut(b) {
  demoNeedOps();
  const [scope, obj] = demoCheck(b.kind, b.scope, b.object, b.action);
  if (b.kind === 'app' && b.action === 'deny' && scope === 'path' && !b.confirm && demoCritical(obj)) {   // как служба: без confirm — 409
    const why = demoCritical(obj);
    throw new ApiError('нужно подтверждение: ' + why, 409, { error: 'нужно подтверждение: ' + why, confirm: why });
  }
  const old = demoFind(b.kind, scope, obj);
  if (b.action === 'mode') { if (old) DV.list = DV.list.filter(v => v !== old); return { removed: old ? old.id : null }; }
  const v = demoPut(b.kind, scope, obj, b.action, 'manual', 'dorlov', null, { ttl: +b.ttl || 0, reason: String(b.reason || '').slice(0, 200) });
  if (b.kind === 'app' && scope === 'path') DV.prompts = DV.prompts.filter(p => !(p.kind === 'app' && p.info.path === obj));
  return { id: v.id, verdict: demoVout(v) };
}
function demoVerdictMany(b) {
  demoNeedOps();
  const done = [], errors = [];
  for (const it of asList(b.items)) {
    try { done.push(demoVerdictPut({ kind: it.kind, scope: it.scope, object: it.object, action: b.action, ttl: b.ttl, confirm: b.confirm })); }
    catch (e) { if (!(e instanceof ApiError)) throw e; errors.push({ object: it.object || '', error: e.message }); }
  }
  return { done, errors };
}
function demoVerdictDel(id) {
  demoNeedOps();
  const v = DV.list.find(x => x.id === id);
  if (!v) throw new ApiError('нет решения ' + id, 400);
  if ((['package', 'folder'].includes(v.scope) || v.action === 'ask') && S.me && S.me.role !== 'admin') throw new ApiError('решения по пакету, папке и «спросить» удаляет только администратор', 403);
  DV.list = DV.list.filter(x => x !== v);
  return { deleted: id };
}
function demoDecide(id, b) {
  demoNeedOps();
  demoTick();
  const pr = DV.prompts.find(x => String(x.id) === String(id));
  if (!pr) throw new ApiError(`запрос ${id} уже решён`, 400);
  if (!['allow', 'deny'].includes(b.action)) throw new ApiError('решение: allow или deny', 400);
  if (b.blacklist && (b.action !== 'deny' || pr.kind !== 'input')) throw new ApiError('в чёрный список вносится только адрес источника запрещённого входящего запроса', 400);
  const dur = b.duration == null ? (b.action === 'allow' ? 60 : 0) : +b.duration, once = b.action === 'allow' && dur === 60, i = pr.info;
  const res = { prompt: pr.id, verdict: b.action === 'allow' ? 'accept' : 'drop', expires: null, blacklisted: null };
  let v;
  if (pr.kind === 'app') v = demoPut('app', once ? 'file' : 'path', i.path, b.action, 'prompt', 'dorlov', pr.id, { ttl: dur });
  else if (b.blacklist) { v = demoPut('address', '', i.src, 'deny', 'prompt', 'dorlov', pr.id, { ttl: dur, reason: pr.title }); res.blacklisted = v.object; }
  else v = demoPut('port', i.hook || 'input', `${i.src}|${i.proto || 'tcp'}|${i.dport}`, b.action, 'prompt', 'dorlov', pr.id, { ttl: dur });
  res.expires = v.expires; res.kind = v.kind; res.where = v.where; res.id = v.id;
  DV.prompts = DV.prompts.filter(x => x !== pr);
  return res;
}
/* одно решение для нескольких запросов; ошибка по одному не мешает остальным (поле errors) */
function demoDecideMany(b) {
  demoNeedOps();
  if (!Array.isArray(b.ids) || !b.ids.length) throw new ApiError('ids — список номеров запросов', 400);
  if (!['allow', 'deny'].includes(b.action)) throw new ApiError('решение: allow или deny', 400);
  const done = [], errors = [];
  for (const id of new Set(b.ids.map(Number))) {
    try { done.push(demoDecide(id, b)); } catch (e) { if (!(e instanceof ApiError)) throw e; errors.push({ id, error: e.message }); }
  }
  return { done, errors };
}
function demoPrompts(t) {
  demoTick();
  return DV.prompts.slice().sort((a, b) => (a.deadline - b.deadline) || (a.id - b.id));
}
/* чёрный список по видам: адреса (в том числе из правил — без id), порты, программы и сайты */
function demoBlacklist() {
  demoTick();
  const deny = DV.list.filter(v => v.action === 'deny').sort((a, b) => b.created - a.created);
  const items = deny.filter(v => v.kind === 'address').map(v => ({ net: v.object, expires: v.expires, hits: v.hits, who: v.who, created: v.created, source: v.origin_text, reason: v.reason, id: v.id }))
    .concat(DV.raw.map(i => ({ net: i.net, expires: i.expires, hits: i.hits, who: '', created: null, source: '', reason: '', id: null })));
  const ports = deny.filter(v => v.kind === 'port').map(v => { const [a, proto, port] = v.object.split('|'); return { id: v.id, device: a, port: +port, proto, target: v.scope === 'input' ? '192.168.56.102' : '10.10.0.20', hook: v.scope, label: v.label, origin_text: v.origin_text, prompt: v.prompt, who: v.who, created: v.created, expires: v.expires, reason: v.reason }; });
  const apps = deny.filter(v => v.kind === 'app').map(v => { const a = DEMO_APP_LIST.find(x => x[3] === v.object); return { id: v.id, name: v.label, path: v.object, scope: v.scope, label: v.label, user: a ? a[4] : '', src: v.scope === 'path' ? 'operator' : 'admin', origin_text: v.origin_text, who: v.who, created: v.created, expires: v.expires }; });
  const sites = deny.filter(v => v.kind === 'site').map(v => ({ id: v.id, object: v.object, label: v.label, origin_text: v.origin_text, who: v.who, created: v.created, expires: v.expires }));
  return { items, ports, apps, sites, denied: deny.map(demoVout) };
}
const demoBlPut = (net, ttl, reason, origin) => demoPut('address', '', net, 'deny', origin === 'kill' ? 'kill' : 'manual', 'dorlov', null, { ttl: +ttl || 0, reason: String(reason || '').slice(0, 200) }).object;
function demoTimeoutGet() {
  const tm = DV.timeout;
  return { input: tm.input, ttl: tm.ttl, protect: tm.protect.slice(), protect_auto: tm.protect_auto, auto: DEMO_AUTO_PROTECT.map(a => Object.assign({}, a)), prompt_ttl: DEMO_TTL };
}
function demoTimeoutSet(b) {
  demoNeedAdmin();
  const tm = DV.timeout;
  if ('input' in b) { if (!['blacklist', 'port'].includes(b.input)) throw new ApiError('действие для входящих: blacklist или port', 400); tm.input = b.input; }
  if ('ttl' in b) { const n = Math.floor(+b.ttl); if (!(n >= 0)) throw new ApiError('срок — число секунд, не меньше нуля', 400); tm.ttl = n; }
  if ('protect' in b) {
    tm.protect = asList(b.protect).map(n => { n = String(n).trim(); if (!isNet(n)) throw new ApiError('не адрес и не подсеть: ' + n, 400); return demoBlNorm(n); });
  }
  if ('protect_auto' in b) tm.protect_auto = !!b.protect_auto;
  return demoTimeoutGet();
}
/* блок «управляется Рубежом»: правила из запретов (только чтение) и список решений */
function demoManaged() {
  demoTick();
  const deny = DV.list.filter(v => v.action === 'deny');
  const addr = deny.filter(v => v.kind === 'address').map(v => v.object), sites = deny.filter(v => v.kind === 'site').map(v => v.object);
  const inp = deny.filter(v => v.kind === 'port').map(v => { const [a, proto, port] = v.object.split('|'); return `ip saddr ${a} ${proto} dport ${port} drop`; });
  const apps = deny.filter(v => v.kind === 'app').map(v => v.scope === 'path' ? `app path "${v.object}" reject` : `# app ${v.scope} "${v.object}"`);
  const out = ['# управляется Рубежом — правится в «Запросах», «Чёрном списке», «Приложениях» и «Сайтах»', 'table inet rubezh {'];
  const a4 = addr.filter(a => !a.includes(':'));
  if (addr.length) out.push('\tset rzd_addr4 {', '\t\ttype ipv4_addr', '\t\tflags interval,timeout', '\t\telements = { ' + a4.join(', ') + ' }', '\t}');
  if (sites.length) out.push('\tset rzd_sites {', '\t\ttype domain', '\t\telements = { ' + sites.join(', ') + ' }', '\t}');
  const chains = { input: (addr.length ? ['ip saddr @rzd_addr4 drop'] : []).concat(inp), output: apps.concat(sites.length ? ['domain @rzd_sites reject'] : []), forward: addr.length ? ['ip saddr @rzd_addr4 drop'] : [] };
  for (const [name, rules] of Object.entries(chains)) if (rules.length) out.push(`\tchain ${name} {`, ...rules.map(r => `\t\t${r}`), '\t}');
  out.push('}');
  return { text: out.join('\n') + '\n', error: null, verdicts: deny.map(v => ({ id: v.id, kind: v.kind, scope: v.scope, label: v.label, origin_text: v.origin_text, who: v.who, created: v.created, expires: v.expires })) };
}
/* решение, действующее на программу: по пути, затем по пакету, затем по папке (самой глубокой) */
function demoAppVerdict(path, pkg) {
  const v = demoFind('app', 'path', path) || demoFind('app', 'file', path) || (pkg ? demoFind('app', 'package', pkg) : null);
  if (v) return v;
  return DV.list.filter(x => x.kind === 'app' && x.scope === 'folder' && path.startsWith(x.object)).sort((a, b) => b.object.length - a.object.length)[0] || null;
}
const demoInitDone = (() => { demoInit(); return true; })();
const demoMode = () => QS.get('mode') || 'interactive';
const FF = '/snap/firefox/6738/usr/lib/firefox/firefox';
/* имя, основной домен, категория, причина, откуда имя, впервые (с назад), последнее (с назад), обращений, отказов, ECH, клиенты, решение, id решения */
const DEMO_SITE_LIST = [
  ['yandex.ru', 'yandex.ru', 'normal', '', 'tls,dns', 86400 * 5, 40, 1820, 0, false, [[FF, 1500], ['этот компьютер (DNS)', 320]], null, null],
  ['www.google.com', 'google.com', 'normal', '', 'tls,dns', 86400 * 5, 95, 940, 0, false, [[FF, 610], ['10.10.0.15', 330]], null, null],
  ['login.evil-bank.xyz', 'evil-bank.xyz', 'listed', 'в списке «Phishing.Database (активные)»', 'tls', 3600, 6, 7, 7, false, [['10.10.0.22', 7]], null, null],
  ['www.gogle.com', 'gogle.com', 'suspicious', 'похож на google.com (пропущена буква)', 'tls,dns', 900, 18, 3, 0, false, [[FF, 3]], null, null],
  ['sberbank-online.xyz', 'sberbank-online.xyz', 'suspicious', 'содержит название sberbank.ru', 'tls', 7200, 33, 2, 2, false, [['10.10.0.31', 2]], 'drop', 51],
  ['dns.google', 'dns.google', 'doh', 'известный сервер DNS-over-HTTPS', 'tls', 86400, 47, 12, 12, false, [[FF, 12]], null, null],
  ['portal.zavod-rubezh.ru', 'zavod-rubezh.ru', 'normal', 'защищаемое имя организации', 'tls,dns', 86400 * 4, 120, 410, 0, false, [['10.10.0.2', 300], ['10.10.0.15', 90], ['10.10.0.22', 20]], null, null],
  ['vk.com', 'vk.com', 'normal', '', 'tls', 86400 * 2, 260, 85, 0, false, [['10.10.0.2', 85]], null, null],
  ['www.cloudflare.com', 'cloudflare.com', 'normal', '', 'tls', 86400 * 3, 400, 156, 0, true, [[FF, 156]], null, null],
  ['archive.ubuntu.com', 'ubuntu.com', 'normal', '', 'http,dns', 86400 * 6, 1500, 340, 0, false, [['/usr/lib/apt/methods/http', 340]], null, null]
];
const DEMO_SITE_BY_IP = { '93.184.216.34': 'www.gogle.com', '142.250.74.46': 'www.google.com', '151.101.130.132': 'archive.ubuntu.com', '140.82.121.4': 'github.com', '185.199.108.153': 'raw.githubusercontent.com' };
const DEMO_SITE_CAT = { listed: 'опасный', suspicious: 'подозрительный', doh: 'сервер DoH', exception: 'исключение', normal: 'обычный' };
const DEMO_SITE_TEXT = { block: 'соединение будет сброшено', allow: 'разрешён', 'allow+log': 'режим «Обучение»: пропускается и записывается в журнал' };
const siParents = n => { const p = n.split('.'); return p.slice(0, -1).map((_, i) => p.slice(i).join('.')); };
const siRegistrable = n => { const p = n.split('.'), k = p.length >= 3 && p[p.length - 1].length === 2 && ['co', 'com', 'org', 'net', 'gov'].includes(p[p.length - 2]) ? 3 : 2; return p.slice(-k).join('.'); };
function siNorm(name) {
  const n = String(name || '').trim().toLowerCase().replace(/^[a-z]+:\/\//, '').split('/')[0].replace(/\.$/, '');
  if (!/^(?!-)[\p{L}\p{N}_-]{1,63}(\.[\p{L}\p{N}_-]{1,63})+$/u.test(n)) throw new ApiError('недопустимое имя сайта', 400);
  return n;
}
function siClassify(n) {
  const reg = siRegistrable(n);
  if (reg === 'gogle.com') return ['suspicious', 'похож на google.com (пропущена буква)', 'google.com'];
  if (reg === 'evil-bank.xyz') return ['listed', 'в списке «Phishing.Database (активные)»', ''];
  if (reg === 'sberbank-online.xyz') return ['suspicious', 'содержит название sberbank.ru', 'sberbank.ru'];
  return ['normal', '', ''];
}
const demoSiteException = n => { const ex = Object.fromEntries(DV.list.filter(v => v.kind === 'site').map(v => [v.object, v])); const p = siParents(n).find(x => ex[x]); return p ? ex[p] : null; };
/* итог для сайта: решение важнее списков; без решения в «Интерактивном» режиме подозрительный сайт сразу запрещается */
function demoSiteVerdict(cat, ex) {
  const byMode = { learning: 'allow+log', interactive: 'block', strict: 'block' }[demoMode()];
  if (ex) return ex.action === 'allow' ? 'allow' : 'block';
  if (cat === 'listed' || cat === 'doh') return 'block';
  if (cat === 'suspicious') return byMode;
  return 'allow';
}
function demoSites(t) {
  if (DEMO_SITES.upd && Date.now() / 1000 >= DEMO_SITES.upd) {
    DEMO_SITES.upd = 0;
    DEMO_SITES.src.forEach(s => { if (s.enabled) { s.updated = Date.now() / 1000; s.status = 'ok'; } });
  }
  const upd = DEMO_SITES.src.map(s => s.updated).filter(Boolean);
  return {
    enabled: DEMO_SITES.on, mode: demoMode(), noquic: DEMO_SITES.noquic, nodoh: DEMO_SITES.nodoh,
    lists: { total: DEMO_SITES.src.filter(s => s.enabled).reduce((a, s) => a + s.count, 0), updating: !!DEMO_SITES.upd, updated: upd.length ? Math.max(...upd) : null, sources: DEMO_SITES.src.map(s => Object.assign({}, s)) },
    psl: true, refs: 10000, ref_list: { source: 'Tranco', list_id: 'N4J7W', date: '2026-12-17', count: 10000, url: 'https://tranco-list.eu/list/N4J7W/10000' }, doh_hosts: 37, protect: DEMO_SITES.prot.slice(),
    exceptions: DV.list.filter(v => v.kind === 'site').map(v => ({ id: v.id, name: v.object, action: v.action, who: v.who, created: v.created, expires: v.expires, origin_text: v.origin_text })),
    domains: DEMO_SITE_LIST.map(([name, reg, cat, reason, via, first, last, n, denied, ech, clients]) => {
      const ex = demoSiteException(name), shown = ex ? 'exception' : cat;
      return { name, registrable: reg, cat: shown, cat_text: DEMO_SITE_CAT[shown], reason, via, first: t - first, last: t - last, n, denied, ech,
        clients: clients.map(([client, k], i) => ({ client, n: k, last: t - last - i * 60 })), verdict: demoSiteVerdict(cat, ex),
        exception: ex ? { id: ex.id, name: ex.name, action: ex.action } : null };
    }),
    counters: { seen: 2814, blocked: 41, quic: 17 }, blocked24h: 36
  };
}
function demoSiteCheck(name) {
  const n = siNorm(name), [cat, reason, ref] = siClassify(n), ex = demoSiteException(n);
  const verdict = demoSiteVerdict(cat, ex), shown = ex ? 'exception' : cat;
  return { name: n, registrable: siRegistrable(n), cat: shown, cat_text: DEMO_SITE_CAT[shown], reason, ref, verdict, verdict_text: DEMO_SITE_TEXT[verdict] + (DEMO_SITES.on ? '' : ' (сейчас фильтр выключен)'),
    hash: Array.from(n).reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7).toString(16).padStart(8, '0').repeat(2) };
}
function demoSitePost(p, b) {
  const D = DEMO_SITES, me = 'dorlov', id = list => Math.max(0, ...list.map(x => x.id)) + 1;
  if (S.me && S.me.role !== 'admin') throw new ApiError('недостаточно прав: нужна роль admin', 403);
  switch (p) {
    case '/api/domains/filter': D.on = !!b.enabled; return { enabled: D.on };
    case '/api/domains/options': if ('noquic' in b) D.noquic = !!b.noquic; if ('nodoh' in b) D.nodoh = !!b.nodoh; return { noquic: D.noquic, nodoh: D.nodoh };
    case '/api/domains/protect': {
      const n = siNorm(b.name);
      if (D.prot.some(x => x.name === n)) throw new ApiError(n + ' уже в списке защищаемых имён', 400);
      D.prot.push({ id: id(D.prot), name: n, who: me, created: Date.now() / 1000 });
      return { name: n };
    }
    case '/api/domains/protect/delete': D.prot = D.prot.filter(x => x.id !== b.id); return { deleted: b.id };
    case '/api/domains/sources': {
      if (!String(b.name || '').trim()) throw new ApiError('укажите название списка', 400);
      if (!/^https?:\/\/\S+$/.test(b.url || '')) throw new ApiError('адрес списка должен начинаться с http:// или https://', 400);
      if (!['domains', 'hosts', 'urls'].includes(b.fmt)) throw new ApiError('формат: domains, hosts или urls', 400);
      const s = { id: id(D.src), name: String(b.name).trim().slice(0, 100), url: b.url, fmt: b.fmt, enabled: 1, builtin: 0, license: '', updated: null, count: 0, status: '' };
      D.src.push(s);
      return { id: s.id };
    }
    case '/api/domains/sources/toggle': { const s = D.src.find(x => x.id === b.id); if (!s) throw new ApiError('нет списка ' + b.id, 400); s.enabled = b.enabled ? 1 : 0; return { id: s.id, enabled: s.enabled }; }
    case '/api/domains/sources/delete': {
      const s = D.src.find(x => x.id === b.id);
      if (!s) throw new ApiError('нет списка ' + b.id, 400);
      if (s.builtin) throw new ApiError('встроенный список удалить нельзя — только выключить', 400);
      D.src = D.src.filter(x => x !== s);
      return { deleted: b.id };
    }
    case '/api/domains/update': { const started = !D.upd; if (started) D.upd = Date.now() / 1000 + 4; return { started, updating: true }; }
    case '/api/domains/import': {
      const names = String(b.text || '').split(/\r?\n/).map(x => x.trim()).filter(x => x && !x.startsWith('#'));
      if (!names.length) throw new ApiError('в списке нет ни одного имени', 400);
      const s = { id: id(D.src), name: String(b.name || 'Свой список').slice(0, 100), url: '', fmt: 'domains', enabled: 1, builtin: 0, license: 'свой список', updated: Date.now() / 1000, count: names.length, status: 'ok' };
      D.src.push(s);
      return { id: s.id, count: names.length };
    }
    default: throw new ApiError('Демо: нет данных для ' + p, 404);
  }
}
const demoEarly = () => ({ ifaces: ['enp0s3', 'enp0s8', 'enp0s9'].map(n => ({ name: n, on: DEMO_XDP.includes(n), mode: DEMO_XDP.includes(n) ? 'driver' : null })), syn_rate: 200, syn_burst: 400, drop_bad: true, drop_syn: 2241905, drop_bl: 2186644, drop_bad_n: 86 });
function demoHandle(method, p, q, body) {
  if (method !== 'GET') {
    if (p === '/api/rules/check') { toast('демо', 'info'); return { rules: DEMO_RULES_N(), warnings: DEMO_WARN }; }
    if (p === '/api/rules/build') return demoBuild(body);
    if (p === '/api/export') { DEMO_EXPORT.on = !!body.enabled; return { enabled: DEMO_EXPORT.on }; }
    if (p === '/api/cgroup') { DEMO_APPS.cgroup = !!body.enabled; return { cgroup: DEMO_APPS.cgroup }; }
    if (p === '/api/apps/rules') { asList(body.items).forEach(i => { if (i.path) DEMO_APPS.rules.push(i.path); }); toast('демо: правила не применяются', 'info'); return { status: 'pending' }; }
    if (p.startsWith('/api/domains')) return demoSitePost(p, body || {});
    if (method === 'POST' && p === '/api/prompts/decide') return demoDecideMany(body || {});
    const mp = /^\/api\/prompts\/(.+)$/.exec(p);
    if (method === 'POST' && mp) return demoDecide(decodeURIComponent(mp[1]), body || {});
    const mv = /^\/api\/verdicts\/(\d+)$/.exec(p);
    if (method === 'DELETE' && mv) return demoVerdictDel(+mv[1]);   // удалить решение везде
    if (method === 'POST' && p === '/api/verdicts') return demoVerdictPut(body || {});
    if (method === 'POST' && p === '/api/verdicts/many') return demoVerdictMany(body || {});
    if (method === 'POST' && p === '/api/settings/timeout') return demoTimeoutSet(body || {});
    if (p === '/api/blacklist' && method === 'POST') {
      demoNeedOps();
      return { net: demoBlPut(body.net, +body.ttl || 0, body.reason, 'manual') };
    }
    if (p === '/api/blacklist' && method === 'DELETE') {
      demoNeedOps();
      const n = demoBlNorm(q.get('net')), left = DV.raw.filter(i => demoBlNorm(i.net) !== n), v = demoFind('address', '', n);
      if (left.length === DV.raw.length && !v) throw new ApiError(n + ' нет в чёрном списке', 400);
      DV.raw = left;
      if (v) DV.list = DV.list.filter(x => x !== v);
      return { net: n };
    }
    if (p === '/api/connections/kill') {
      demoNeedOps();
      const victim = body.block ? demoBlPut(body.block_addr || cnHost(body.dst)[0], 0, `${body.proto} ${body.src} → ${body.dst}`, 'kill') : null;
      return { killed: 1, blocked: victim };
    }
    if (p === '/api/xdp') { const i = DEMO_XDP.indexOf(body.iface); if (body.enabled && i < 0) DEMO_XDP.push(body.iface); if (!body.enabled && i >= 0) DEMO_XDP.splice(i, 1); return demoEarly(); }
    toast('демо', 'info');
    return {};
  }
  const t = Date.now() / 1000;
  switch (p) {
    case '/api/me': return { login: 'dorlov', role: QS.get('role') || 'admin' };
    case '/api/status': return {
      version: 42, status: QS.has('pending') ? 'pending' : 'active', deadline: QS.has('pending') ? t + 47 : null, mode: QS.get('mode') || 'interactive',
      xdp: DEMO_XDP.slice(), early: demoEarly(), tc: ['enp0s3', 'enp0s8', 'enp0s9'], cgroup: DEMO_APPS.cgroup ? ['/sys/fs/cgroup'] : [], prompts: QS.get('mode') === 'strict' ? 0 : demoPrompts(t).length, host: 'rubezh-fw', addrs: ['192.168.56.102', '10.10.0.1', '203.0.113.2'],
      export: { enabled: DEMO_EXPORT.on, sinks: ['файл /var/log/rubezh/events.json', 'syslog udp://192.0.2.10:514 (json)'], sent: 18233, queued: 0, dropped: 0, errors: 0, last_error: '' }
    };
    case '/api/overview': return demoOverview(t);
    case '/api/rules': return demoRules(t);
    case '/api/connections': return demoConns();
    case '/api/apps': return demoApps(t);
    case '/api/domains': return demoSites(t);
    case '/api/domains/check': return demoSiteCheck(q.get('name'));
    case '/api/prompts': return { ttl: DEMO_TTL, prompts: QS.get('mode') === 'strict' ? [] : demoPrompts(t) };
    case '/api/verdicts': return demoVerdicts(q);
    case '/api/apps/installed': return demoInstalled(q);
    case '/api/settings/timeout': return demoTimeoutGet();
    case '/api/blacklist': return demoBlacklist();
    case '/api/journal': return demoJournal(t, q);
    case '/api/audit': return { audit: [
      { id: 6, ts: t - 120, who: 'dorlov', action: 'rules.apply', details: 'v42, подтверждение 60 с' },
      { id: 5, ts: t - 900, who: 'dorlov', action: 'prompt.allow', details: 'ssh 203.0.113.47 → :22 (один раз)' },
      { id: 4, ts: t - 4100, who: 'kmarina', action: 'blacklist.add', details: '203.0.113.128/25, 7 дней, источник спама на 25/tcp' },
      { id: 3, ts: t - 9000, who: 'dorlov', action: 'mode.set', details: 'interactive' },
      { id: 2, ts: t - 20000, who: 'kmarina', action: 'login', details: '10.10.0.5' },
      { id: 1, ts: t - 86400, who: 'audit', action: 'login.fail', details: 'неверный пароль, 10.10.0.9' }] };
    case '/api/users': return { users: [
      { login: 'dorlov', role: 'admin', created: t - 86400 * 40, locked_until: null }, { login: 'kmarina', role: 'operator', created: t - 86400 * 30, locked_until: null },
      { login: 'night-shift', role: 'operator', created: t - 86400 * 12, locked_until: null }, { login: 'audit', role: 'viewer', created: t - 86400 * 5, locked_until: t + 540 }] };
    default: throw new ApiError('Демо: нет данных для ' + p, 404);
  }
}
function demoOverview(t) {
  const series = [], spike = [3200, 18500, 33600, 41800, 39100, 27600, 12400, 2900, 600];
  for (let i = 0; i < 60; i++) {
    const a = 1320 + 170 * Math.sin(i / 5) + 80 * Math.sin(i * 1.7);
    let d = 70 + 40 * Math.abs(Math.sin(i * 2.3));
    if (i >= 22 && i < 22 + spike.length) d = spike[i - 22];
    series.push({ t: Math.floor(t - (59 - i) * 30), accept: Math.round(a * 30), drop: Math.round(d * 30) });
  }
  const k = Math.floor(t % 100000) * 7;
  return {
    hooks: {
      input: { accept: 1284112 + k, drop: 18734 + Math.floor(k / 40), reject: 312 },
      forward: { accept: 4296000 + k * 2, drop: 3210, reject: 0 },
      output: { accept: 3040000 + k, drop: 412, reject: 3 },
      connect: { accept: 61093, drop: 3, reject: 0 }
    },
    xdp: { pass: 91330218 + k * 9, drop_bl: 2186644, drop_bad: 86, drop_syn: 2241905 },
    ct: { total: 230, by_hook: { input: 27, output: 64, forward: 139 } }, blacklist: 214, series,
    domains: { enabled: DEMO_SITES.on, seen: 2814, blocked: 41, quic: 17 },
    top: [{ ip: '198.51.100.23', n: 1284530, why: 'SYN-флуд, ранний отсев' }, { ip: '198.51.100.71', n: 902114, why: 'SYN-флуд, ранний отсев' },
      { ip: '203.0.113.47', n: 18422, why: '@blacklist — перебор паролей SSH' }, { ip: '192.0.2.88', n: 3210, why: 'RDP снаружи, forward #3' }, { ip: '203.0.113.9', n: 412, why: 'исходящие от nc, output #4' }],
    events: demoJournal(t, new URLSearchParams({ kind: 'all' })).events.slice(0, 10)
  };
}
function demoJournal(t, q) {
  const E = [
    [8, 'input', 'drop', '203.0.113.47', 51822, '192.168.56.102', 22, 'enp0s3', '', null, 'input #4 @blacklist', 'tcp'],
    [10, 'connect', 'accept', '192.168.56.102', 48211, '151.101.2.132', 443, 'enp0s3', 'firefox', '/usr/lib/firefox/firefox', 'output #3', 'tcp'],
    [13, 'input', 'ask', '203.0.113.47', 51822, '192.168.56.102', 22, 'enp0s3', 'sshd', '/usr/sbin/sshd', 'input #6', 'tcp'],
    [16, 'connect', 'ask', '192.168.56.102', 51630, '93.184.216.34', 443, 'enp0s3', 'curl', '/usr/bin/curl', 'output #5', 'tcp'],
    [20, 'forward', 'accept', '10.10.0.15', 53344, '142.250.74.46', 443, 'enp0s9', '', null, 'forward #2', 'tcp'],
    [22, 'xdp', 'drop', '198.51.100.23', 40112, '192.168.56.102', 443, 'enp0s3', '', null, 'xdp #2 SYN-флуд', 'tcp'],
    [29, 'forward', 'drop', '192.0.2.88', 61002, '10.10.0.20', 3389, 'enp0s3', '', null, 'forward #3', 'tcp'],
    [31, 'connect', 'reject', '192.168.56.102', 39118, '203.0.113.9', 4444, 'enp0s3', 'nc', '/usr/bin/nc', 'output #4', 'tcp'],
    [38, 'input', 'accept', '192.168.56.1', 50214, '192.168.56.102', 22, 'enp0s8', 'sshd', '/usr/sbin/sshd', 'input #5', 'tcp'],
    [45, 'input', 'accept', '10.10.0.31', 5353, '192.168.56.102', 53, 'enp0s9', 'systemd-resolved', '/usr/lib/systemd/systemd-resolved', 'input #10', 'udp'],
    [62, 'xdp', 'drop', '192.0.2.14', 0, '192.168.56.102', 0, 'enp0s3', '', null, 'xdp #3 фрагменты', 'tcp'],
    [79, 'forward', 'accept', '10.10.0.22', 40110, '185.199.108.153', 443, 'enp0s9', '', null, 'forward #2', 'tcp']
  ];
  /* события фильтра сайтов: с назад, kind, направление, вердикт, src, sport, dst, dport, интерфейс, программа, префикс, протокол, имя сайта */
  const DE = [
    [6, 'domain', 'forward', 'reject', '10.10.0.22', 52114, '203.0.113.77', 443, 'enp0s9', '', 'сайт: опасный', 'tcp', 'login.evil-bank.xyz'],
    [18, 'domain', 'connect', 'reject', '192.168.56.102', 51744, '93.184.216.34', 443, 'enp0s3', 'firefox', 'сайт: подозр.', 'tcp', 'www.gogle.com'],
    [33, 'domain', 'forward', 'reject', '10.10.0.31', 40021, '203.0.113.78', 443, 'enp0s9', '', 'сайт: подозр.', 'tcp', 'sberbank-online.xyz'],
    [47, 'domain', 'connect', 'reject', '192.168.56.102', 49002, '8.8.8.8', 443, 'enp0s3', 'firefox', 'сайт: DoH', 'tcp', 'dns.google'],
    [140, 'domain', 'forward', 'accept', '10.10.0.15', 53870, '142.250.74.46', 443, 'enp0s9', '', 'сайт: обучение', 'tcp', 'www.google.com']];
  const kind = q.get('kind') || 'log', vq = q.get('verdict'), text = (q.get('q') || '').toLowerCase();
  let ev = E.map((r, i) => ({ id: 0, ts: t - r[0], kind: r[2] === 'ask' ? 'ask' : 'log', hook: r[1], verdict: r[2], prefix: r[10], family: r[3].includes(':') ? 'ip6' : 'ip', proto: r[11], src: r[3], sport: r[4], dst: r[5], dport: r[6], ifname: r[7], pid: r[8] ? 800 + i * 7 : null, uid: r[8] ? (r[8] === 'sshd' ? 0 : 1000) : null, comm: r[8] || '', path: r[9] || '', domain: '' }))
    .concat(DE.map(r => ({ id: 0, ts: t - r[0], kind: r[1], hook: r[2], verdict: r[3], prefix: r[10], family: 'ip', proto: r[11], src: r[4], sport: r[5], dst: r[6], dport: r[7], ifname: r[8], pid: r[9] ? 3381 : null, uid: r[9] ? 1000 : null, comm: r[9], path: r[9] ? '/usr/lib/firefox/firefox' : '', domain: r[12] })));
  ev.sort((a, b) => b.ts - a.ts).forEach((e, i) => { e.id = 1000 - i; });
  if (kind === 'domain') ev = ev.filter(e => e.kind === kind);
  else if (kind !== 'all') ev = ev.filter(e => e.kind !== 'domain');       // «log» и «ask» не содержат событий фильтра сайтов
  if (kind === 'ask') ev = ev.filter(e => e.kind === 'ask');
  if (vq) ev = ev.filter(e => e.verdict === vq);
  if (text) ev = ev.filter(e => [e.src, e.dst, e.sport, e.dport, e.comm, e.domain].join(' ').toLowerCase().includes(text));
  return { events: ev };
}
const DEMO_RULE_SRC = {
  early: ['type filter hook ingress priority -100;', [
    ['tcp flags syn limit rate over 200/second burst 400 packets per saddr', 'drop', 2241905, 'Защита от SYN-флуда']]],
  input: ['type filter hook input priority filter; policy drop;', [
    ['ct state established,related', 'accept', 1284112, 'Ответы на наши соединения'], ['ct state invalid', 'drop', 312, 'Битые пакеты'],
    ['iifname "lo"', 'accept', 88540, 'Локальная петля'], ['ip saddr @blacklist', 'drop', 18422, 'Чёрный список'],
    ['iifname "enp0s8" tcp dport { 22, 8443 }', 'accept', 9731, 'Управление: SSH и панель'],
    ['iifname "enp0s3" tcp dport 22 ct state new limit rate 10/minute', 'ask', 47, 'SSH из интернета — спросить'],
    ['icmp type echo-request limit rate 5/second', 'accept', 2018, 'Ping с ограничением'],
    ['iifname "enp0s8" ip saddr 192.168.56.0/24 tcp dport 22', 'accept', 0, 'SSH из сети управления'],
    ['tcp dport { 80, 443 }', 'accept', 51207, 'Веб-сервер'], ['iifname "enp0s9" ip saddr 10.10.0.0/24 udp dport 53', 'accept', 14880, 'DNS для ЛВС'],
    ['ct state new', 'ask', 5, 'Прочие новые — спросить']]],
  output: ['type filter hook output priority filter; policy accept;', [
    ['ct state established,related', 'accept', 2941006, 'Ответы'], ['app path "/usr/bin/apt" app user "_apt" tcp dport { 80, 443 }', 'accept', 3412, 'Обновления системы'],
    ['app path "/usr/lib/firefox/firefox" app user "danila"', 'accept', 61093, 'Браузер'], ['app path "/usr/bin/nc"', 'reject with tcp reset', 412, 'Запрет netcat'],
    ['app path "/usr/bin/curl"', 'ask', 3, 'curl — по запросу'], ['udp dport 53 ip daddr 10.10.0.1', 'accept', 22760, 'DNS только через шлюз'],
    ['app unknown', 'ask', 9, 'Новые программы — спросить']]],
  forward: ['type filter hook forward priority filter; policy drop;', [
    ['ct state established,related', 'accept', 4107553, 'Ответы'], ['iifname "enp0s9" oifname "enp0s3" ip saddr 10.10.0.0/24', 'accept', 188204, 'ЛВС → интернет'],
    ['iifname "enp0s3" oifname "enp0s9" tcp dport 3389', 'drop', 3210, 'RDP снаружи'], ['iifname "enp0s3" ip daddr 10.10.0.20 tcp dport 443', 'accept', 7115, 'Проброс на веб-сервер ЛВС'],
    ['ip saddr @lan ip daddr @trusted', 'jump lan_out', 1022, 'Переход в lan_out']]],
  lan_out: [null, [['tcp dport { 80, 443 }', 'accept', 900, 'Веб из ЛВС'], ['', 'drop', 12, 'Остальное']]]
};
const DEMO_WARN = ['Правило input №8 никогда не сработает: его перекрывает правило №5 (tcp dport { 22, 8443 } на enp0s8 для любого источника).'];
/* анализатор: ошибка — правило перекрыто правилом (handle 10); к сведению — правило «спросить» (handle 8) перекрыто решением
   из чёрного списка, пока оно есть: после «Снять запрет» пункт исчезает */
const DEMO_ASK_RULE = 'iifname "enp0s3" tcp dport 22 ct state new limit rate 10/minute ask', DEMO_ASK_ADDR = '203.0.113.231';
function demoAnalysis() {
  demoTick();
  const out = [{ level: 'error', title: 'Правило input №8 никогда не сработает', chain: 'input', handle: 10, line: 0, rule: 'iifname "enp0s8" ip saddr 192.168.56.0/24 tcp dport 22 accept', actions: [],
    text: 'Его перекрывает правило №5 (tcp dport { 22, 8443 } на enp0s8 для любого источника): оно пропускает те же пакеты раньше. Удалите правило №8 или поставьте его выше.' }];
  const v = demoFind('address', '', DEMO_ASK_ADDR);
  if (v && v.action === 'deny') {
    const d = v.expires ? new Date(v.expires * 1000) : null, p2 = n => String(n).padStart(2, '0');
    const until = d ? `до ${p2(d.getDate())}.${p2(d.getMonth() + 1)} ${p2(d.getHours())}:${p2(d.getMinutes())}` : 'бессрочно';
    out.push({ level: 'info', title: `Правило «спросить» не срабатывает для адреса ${DEMO_ASK_ADDR}`, chain: 'input', handle: 8, line: 0, rule: DEMO_ASK_RULE,
      text: `Адрес ${DEMO_ASK_ADDR} в чёрном списке ${until} (${v.origin_text}), поэтому правило «${DEMO_ASK_RULE}» для него сейчас не срабатывает.`,
      actions: [{ action: 'verdict_del', id: v.id, label: 'Снять запрет' }, { action: 'open', section: 'blacklist', label: 'Открыть в чёрном списке' }] });
  }
  return out;
}
const DEMO_RULES_N = () => Object.values(DEMO_RULE_SRC).reduce((s, c) => s + c[1].length, 0);
function demoRules(t) {
  let list = 'table inet rubezh {\n\tset blacklist {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n\t\telements = { 203.0.113.47 timeout 1d, 198.51.100.0/24 }\n\t}\n', text = list, h = 2;
  for (const [name, [head, rules]] of Object.entries(DEMO_RULE_SRC)) {
    list += `\tchain ${name} {\n`; text += `\tchain ${name} {\n`;
    if (head) { list += `\t\t${head}\n`; text += `\t\t${head}\n`; }
    for (const [c, v, n, cm] of rules) {
      list += `\t\t${c ? c + ' ' : ''}counter packets ${n} bytes ${n * 83} ${v} comment "${cm}" # handle ${h++}\n`;
      text += `\t\t${c ? c + ' ' : ''}counter ${v} comment "${cm}"\n`;
    }
    list += '\t}\n'; text += '\t}\n';
  }
  list += '}\n'; text += '}\n';
  return { text, listing: list, version: 42, status: QS.has('pending') ? 'pending' : 'active', deadline: QS.has('pending') ? t + 47 : null, warnings: DEMO_WARN, analysis: demoAnalysis(), managed: demoManaged(),
    history: [
      { id: 42, created: t - 2600, author: 'dorlov', source: 'панель', comment: '+ input №6 SSH из интернета — спросить', status: 'active' },
      { id: 41, created: t - 11000, author: 'dorlov', source: 'панель', comment: 'output: запрет /usr/bin/nc', status: 'superseded' },
      { id: 40, created: t - 90000, author: 'kmarina', source: 'панель', comment: 'откат: не подтверждено за 60 с', status: 'rolled_back' },
      { id: 39, created: t - 90500, author: 'kmarina', source: 'панель', comment: 'forward: проброс 443 на 10.10.0.20', status: 'superseded' }] };
}
/* соединение пропущено по разрешению оператора («адрес и порт»): {id, who, expires, object} или null */
function demoConnDecision(hook, src, dst) {
  if (hook !== 'input') return null;
  const t = Date.now() / 1000, v = DV.list.find(x => x.kind === 'port' && x.action === 'allow' && (!x.expires || x.expires > t) && x.object.split('|')[0] === cnHost(src)[0] && x.object.split('|')[2] === cnHost(dst)[1]);
  return v ? { id: v.id, who: v.who, expires: v.expires, object: v.label } : null;
}
function demoConns() {
  const R = [
    ['sshd', 812, 'input', '192.168.56.1:50214', '192.168.56.102:22', 'tcp', 'ESTABLISHED', 4.2e6, 1.1e6], ['rubezhd', 644, 'input', '127.0.0.1:41522', '127.0.0.1:8443', 'tcp', 'ESTABLISHED', 2.8e5, 3.9e6],
    ['nginx', 1203, 'input', '198.51.100.140:52011', '192.168.56.102:443', 'tcp', 'ESTABLISHED', 1.9e5, 8.4e6], ['nginx', 1203, 'input', '203.0.113.15:61800', '192.168.56.102:443', 'tcp', 'SYN_RECV', 0, 640],
    ['firefox', 3381, 'output', '192.168.56.102:48211', '151.101.2.132:443', 'tcp', 'ESTABLISHED', 2.31e7, 4.1e5], ['firefox', 3381, 'output', '192.168.56.102:48230', '140.82.121.4:443', 'tcp', 'ESTABLISHED', 6.2e6, 1.4e5],
    ['apt', 4410, 'output', '192.168.56.102:39902', '151.101.130.132:80', 'tcp', 'FIN_WAIT', 4.4e7, 2.1e5], ['systemd-resolved', 522, 'output', '192.168.56.102:41012', '10.10.0.1:53', 'udp', 'ESTABLISHED', 1.2e4, 6.8e3],
    ['curl', 5127, 'output', '192.168.56.102:51630', '93.184.216.34:443', 'tcp', 'SYN_SENT', 0, 74], ['', 0, 'forward', '10.10.0.15:53344', '142.250.74.46:443', 'tcp', 'ESTABLISHED', 3.2e7, 9.1e5],
    ['', 0, 'forward', '10.10.0.22:40110', '185.199.108.153:443', 'tcp', 'ESTABLISHED', 5.4e6, 2.2e5], ['', 0, 'forward', '10.10.0.31:50888', '91.189.91.81:123', 'udp', 'ESTABLISHED', 980, 980],
    ['', 0, 'forward', '203.0.113.200:44012', '10.10.0.20:443', 'tcp', 'TIME_WAIT', 2.2e5, 1.7e6], ['chronyd', 701, 'output', '192.168.56.102:123', '10.10.0.1:123', 'udp', 'ESTABLISHED', 1960, 1960]
  ];
  return { conns: R.map((r, i) => ({ proto: r[5], hook: r[2], src: r[3], dst: r[4], state: r[5] === 'tcp' ? 'ESTABLISHED' : 'ESTABLISHED', tcp: r[5] === 'tcp' ? r[6] : null, pkts: Math.round((r[7] + r[8]) / 900), bytes: r[7] + r[8], age: 30 + i * 411, idle: i * 3 % 17, pid: r[1] || null, prog: r[0] || null, site: r[2] !== 'input' ? (DEMO_SITE_BY_IP[r[4].split(':')[0]] || '') : '', decision: demoConnDecision(r[2], r[3], r[4]) })) };
}
function demoApps(t) {
  demoTick();
  const waiting = {};
  DV.prompts.filter(p => p.kind === 'app').forEach(p => { waiting[p.info.path] = p; });
  const counts = { allow: 0, deny: 0, ask: 0, mode: 0, pending: 0 };
  const apps = DEMO_APP_LIST.map((a, i) => {
    const [name, desc, comm, path, user, conns, origin, pkg, ver, dests] = a;
    const v = demoAppVerdict(path, origin === 'verified' ? pkg : '');
    let state, auto = false;
    if (v) state = v.action;
    else if (origin === 'modified') { state = 'deny'; auto = true; }
    else if (waiting[path]) state = 'pending';
    else if (origin === 'verified' || origin === 'snap') { state = 'allow'; auto = true; }
    else state = 'mode';
    counts[state]++;
    return { name, desc, path, comm, users: [user], first: t - 86400 * 3 - i * 5000, last: t - 60 - i * 900, conns, denied: origin === 'modified' ? conns : 0,
      origin, origin_text: DEMO_ORIGIN_RU[origin], pkg, ver, state, state_auto: auto,
      dests: dests.map(([dst, dport, proto, n, site]) => ({ dst, dport, proto, n, site })),
      verdict: v ? { id: v.id, scope: v.scope, object: v.object, action: v.action, origin: v.origin, who: v.who, created: v.created, expires: v.expires } : null,
      prompt: waiting[path] ? { id: waiting[path].id, created: waiting[path].created } : null, critical: demoCritical(path) };
  });
  return { apps, cgroup: DEMO_APPS.cgroup, mode: QS.get('mode') || 'interactive', source: DEMO_APPS.cgroup ? 'connect' : 'ss', counts,
    exceptions: DV.list.filter(v => v.kind === 'app' && ['package', 'folder'].includes(v.scope)).map(demoVout), modified: DEMO_APP_LIST.filter(a => a[6] === 'modified').length };
}
function demoInstalled(q) {
  const s = String(q.get('q') || '').trim().toLowerCase();
  return { items: DEMO_INSTALLED.filter(([n, p, pkg]) => !s || `${n} ${p} ${pkg}`.toLowerCase().includes(s)).map(([name, path, pkg, desc]) => ({ name, path, pkg, desc, critical: demoCritical(path) })) };
}

/* =====================================================================
   Запуск
   ===================================================================== */
boot();

})();
