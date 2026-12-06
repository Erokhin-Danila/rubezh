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
  if (S.sec === 'requests' && /^[1-4]$/.test(e.key) && !e.ctrlKey && !e.altKey && !e.metaKey
      && !/^(INPUT|TEXTAREA|SELECT)$/.test((document.activeElement || {}).tagName || '')) {
    const first = RQ.sorted()[0];
    if (first) { e.preventDefault(); prAct(first.id, +e.key); }
  }
});

/* Секундные часы: обратные отсчёты не пересоздают разметку */
function tickClock() {
  const t = now();
  for (const el of $$('.js-left')) {
    const left = Math.max(0, Math.ceil(+el.dataset.end - t));
    const txt = el.dataset.fmt === 'mmss' ? fmtMMSS(left) : String(left);
    if (el.textContent !== txt) el.textContent = txt;
  }
  for (const el of $$('.js-ring')) {
    const total = +el.dataset.total || 1, left = Math.max(0, +el.dataset.end - t);
    el.setAttribute('stroke-dashoffset', (207.3 * (1 - Math.min(1, left / total))).toFixed(1));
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
  const list = asList(OV.prompts && OV.prompts.prompts).slice().sort((a, b) => a.last - b.last);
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
function evRow(e) {
  return `<tr><td class="m muted nowrap">${esc(fmtTime(e.ts))}</td><td class="nowrap">${esc(hookL(e.hook))}</td><td>${vBadge(e.verdict)}</td>
    <td class="m nowrap">${esc(addr(e.src, e.sport))} <span class="muted">→</span> ${esc(addr(e.dst, e.dport))}</td><td class="m nowrap">${progCell(e)}</td><td class="m muted">${esc(e.prefix || '—')}</td></tr>`;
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
const RL = { view: 'struct', chain: null, data: null, dirty: false, draft: '', loadedVer: null, hist: false, check: null, err: null, goto: null };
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
      </div></div>`;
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
  setHtml($('#rl-views'), [['struct', 'Структура'], ['text', 'Текст']].map(([id, l]) =>
    `<button type="button" role="radio" class="seg-btn" aria-checked="${RL.view === id}" data-act="rl-view" data-view="${id}">${l}</button>`).join(''));
  $('#rl-struct').hidden = RL.view !== 'struct';
  $('#rl-text').hidden = RL.view !== 'text';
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
  const W = asList(d.warnings);
  setHtml($('#rl-warn'), W.length ? `<div class="notice" role="status">${SVG_WARN}<div class="body"><strong>Анализатор правил: предупреждений — ${W.length}</strong><ul>${W.map(w => `<li>${esc(w)}</li>`).join('')}</ul></div></div>` : '');
  setHtml($('#rl-struct'), rlStruct(d));
  setHtml($('#rl-histbox'), rlHistory(d));
}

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
  const tabs = chains.map(c => `<button type="button" role="tab" class="tab" aria-selected="${c.name === RL.chain}" data-act="rl-chain" data-chain="${esc(c.name)}"><span>${esc(HOOK[c.name] ? HOOK[c.name] + ' · ' : '')}<span class="mono">${esc(c.name)}</span></span><span class="n">${c.rules.length}</span></button>`).join('');
  const pol = vNorm(ch.policy);
  const delOff = dis('rules');
  const rows = ch.rules.map((r, i) => `<tr>
      <td class="num muted" style="text-align:left">${esc(r.handle != null ? r.handle : i + 1)}</td>
      <td><div class="chips">${r.chips.map(c => `<span class="chip">${esc(c)}</span>`).join('') || '<span class="muted">любой пакет</span>'}</div></td>
      <td>${ruleVerdict(r)}</td>
      <td class="num" style="color:${r.pkts === 0 ? '#E7ECF2' : '#9AA7B6'}" ${r.pkts === 0 ? 'title="Правило ещё не срабатывало"' : ''}>${r.pkts == null ? '—' : fmtNum(r.pkts)}</td>
      <td class="muted">${esc(r.comment)}</td>
      <td class="right">${r.handle != null ? `<button type="button" class="btn btn-sm btn-drop-soft" data-act="rl-del" data-chain="${esc(ch.name)}" data-handle="${esc(r.handle)}" data-what="${esc(r.chips.join('  ') + (r.verb ? '  → ' + r.verb : ''))}" title="Удалить правило handle ${esc(r.handle)}"${delOff}>Удалить</button>` : ''}</td></tr>`).join('');
  return `<div class="stack-sm"><div class="tabs" role="tablist" aria-label="Цепочки">${tabs}</div>
    <div class="chain-info" role="tabpanel">
      <span class="k">Таблица<span class="mono">${esc(ch.table || '—')}</span></span>
      <span class="k">Точка перехвата<span class="mono">${esc(ch.hook || 'нет (цепочка-приёмник)')}</span></span>
      ${ch.prio ? `<span class="k">Приоритет<span class="mono">${esc(ch.prio)}</span></span>` : ''}
      ${ch.hook ? `<span class="k">Политика по умолчанию${pol ? vBadge(pol, true) : `<span class="mono">${esc(ch.policy || '—')}</span>`}</span>` : ''}
    </div>
    <div class="card card-flush" style="padding:0"><div class="tbl-wrap"><table class="tbl t-min-900">
      <thead><tr><th scope="col" style="width:70px">Handle</th><th scope="col">Условия</th><th scope="col">Вердикт</th><th scope="col" class="right">Пакетов</th><th scope="col">Комментарий</th><th scope="col"><span class="vh">Действия</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="6" class="empty">В цепочке нет правил, действует политика по умолчанию.</td></tr>'}</tbody></table></div></div></div>`;
}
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
ACT['rl-chain'] = el => { RL.chain = el.dataset.chain; rlRender(true); setHtml($('#rl-struct'), rlStruct(RL.data)); };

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

const RB_HOOKS = [['input', 'Входящий (input) — к этому узлу'], ['forward', 'Транзитный (forward) — через этот узел'], ['output', 'Исходящий (output) — от этого узла']];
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
const RB_DEF = { hook: 'input', proto: 'any', saddr: '', daddr: '', sport: '', dport: '', iif: '', oif: '', new_only: false, verdict: 'drop', log: false, log_prefix: '', comment: '', where: 'top' };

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
      ${rbFld('proto', 'Протокол', rbSel('proto', RB_PROTOS, s.proto))}
      <div class="field"><span>Состояние соединения</span><label class="rb-chk"><input type="checkbox" id="rb-new_only" data-f="rb"${s.new_only ? ' checked' : ''}> Только новые соединения</label></div>
      ${rbFld('saddr', RB_LABEL.saddr, rbInp('saddr', s.saddr))}
      ${rbFld('daddr', RB_LABEL.daddr, rbInp('daddr', s.daddr))}
      ${rbFld('sport', RB_LABEL.sport, rbInp('sport', s.sport))}
      ${rbFld('dport', RB_LABEL.dport, rbInp('dport', s.dport))}
      ${rbFld('iif', RB_LABEL.iif, rbInp('iif', s.iif, ' maxlength="15"'))}
      ${rbFld('oif', RB_LABEL.oif, rbInp('oif', s.oif, ' maxlength="15"'))}
      <div class="field"><span>Журнал</span><label class="rb-chk"><input type="checkbox" id="rb-log" data-f="rb"${s.log ? ' checked' : ''}> Записывать в журнал</label></div>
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
  return { hook, proto, saddr: v('saddr'), daddr: v('daddr'), sport: ports ? v('sport') : '', dport: ports ? v('dport') : '',
    iif: hook !== 'output' ? v('iif') : '', oif: hook !== 'input' ? v('oif') : '', new_only: c('new_only'), verdict: v('verdict'),
    log: c('log'), log_prefix: v('log_prefix').trim(), comment: v('comment'), where: v('where') };
}
function rbView() {
  const s = rbSpec(), ports = ['tcp', 'udp', 'tcp+udp'].includes(s.proto);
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
    const k = el.id.slice(4), m = E[k] || (k === 'proto' && E.duplicate) || '';
    el.textContent = m; el.hidden = !m;
    const inp = $('#rb-' + k);
    if (inp) inp.setAttribute('aria-invalid', m ? 'true' : 'false');
  }
  const bad = Object.keys(E).length > 0;
  const vc = { accept: 'var(--ok)', drop: 'var(--drop)', reject: 'var(--reject)', ask: 'var(--ask)' }[rbSpec().verdict];
  const hook = rbSpec().hook;
  $('#rb-lines').innerHTML = bad ? `<span class="muted">${E.duplicate ? esc(E.duplicate) : 'исправьте поля, отмеченные красным'}</span>`
    : asList(r.lines).map(l => `<div><span class="muted">chain ${esc(hook)} › </span><span style="color:${vc}">${esc(l)}</span></div>`).join('');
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
const rlCurHook = () => { const ch = RL.data && parseListing(RL.data.listing).find(c => c.name === RL.chain); return ch && ['input', 'forward', 'output'].includes(ch.hook) ? ch.hook : 'input'; };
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
        <label class="search"><span class="vh">Поиск по адресу, порту или программе</span>${SVG_SEARCH}<input type="search" id="cn-q" data-f="cn-q" placeholder="Адрес, порт или программа" value="${esc(CN.q)}" autocomplete="off"></label>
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
  const rows = all.filter(c => (CN.hook === 'all' || c.hook === CN.hook) && (!q || [c.prog, c.pid, c.src, c.dst, c.proto].join(' ').toLowerCase().includes(q)));
  $('#cn-count').textContent = rows.length + ' из ' + all.length + ' · conntrack';
  if (!CN.conns) { setHtml($('#cn-table'), '<p class="empty">Загрузка…</p>'); return; }
  if (CN.sel && !all.some(c => cnKey(c) === CN.sel)) CN.sel = null;          // соединение закрылось
  const sel = all.find(c => cnKey(c) === CN.sel);
  const noSel = sel ? '' : ' disabled title="Выберите соединение в таблице"';
  const opOff = can('ops') ? noSel : dis('ops'), rlOff = can('rules') ? noSel : dis('rules');
  setHtml($('#cn-acts'), `<span class="muted sm">${sel ? `Выбрано: <span class="mono">${esc(sel.src)} → ${esc(sel.dst)}</span> · ${esc(sel.proto)}` : 'Выберите соединение в таблице:'}</span>
    <div class="row row-end">
      <button type="button" class="btn" data-act="cn-kill" data-block="0" title="Оборвать сейчас; новые соединения пройдут по правилам"${opOff}>Разорвать</button>
      <button type="button" class="btn btn-drop" data-act="cn-kill" data-block="1" title="Оборвать и внести адрес в чёрный список: новые соединения с ним не пройдут"${opOff}>Разорвать и заблокировать</button>
      <button type="button" class="btn" data-act="cn-rule" title="Создать правило по этому соединению"${rlOff}>Правило…</button></div>`);
  setHtml($('#cn-table'), `<table class="tbl t-min-900 tbl-sel"><thead><tr><th scope="col">Программа</th><th scope="col">Направление</th><th scope="col">Источник</th><th scope="col">Назначение</th><th scope="col">Протокол</th><th scope="col">Состояние</th><th scope="col" class="right">Пакеты / байты</th><th scope="col">Возраст / простой</th></tr></thead>
    <tbody>${rows.map(c => {
      const on = cnKey(c) === CN.sel;
      return `<tr data-act="cn-sel" data-key="${esc(cnKey(c))}" tabindex="0" aria-selected="${on}"><td><div style="display:flex;flex-direction:column;line-height:1.3"><span class="mono" style="font-size:13px;font-weight:500">${esc(c.prog || '—')}</span>${c.pid ? `<span class="muted xs">PID ${esc(c.pid)}</span>` : ''}</div></td>
        <td>${esc(hookL(c.hook))}</td><td class="m nowrap">${esc(c.src)}</td><td class="m nowrap">${esc(c.dst)}</td><td class="m">${esc(c.proto)}</td>
        <td><span class="tag ${/estab/i.test(c.tcp || c.state) ? 'tag-solid' : /new/i.test(c.tcp || c.state) ? 'tag-dash' : 'tag-dot'}">${esc(stateL(c.tcp || c.state))}</span></td>
        <td class="num">${fmtNum(c.pkts)} / ${fmtBytes(c.bytes)}</td><td class="muted nowrap">${esc(fmtDur(c.age))} / ${esc(fmtDur(c.idle))}</td></tr>`;
    }).join('') || '<tr><td colspan="8" class="empty">Ничего не найдено. Измените фильтр или запрос.</td></tr>'}</tbody></table>`);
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

ACT['st-export'] = async el => {
  const on = el.dataset.on !== '1';
  el.disabled = true;
  try {
    await post('/api/export', { enabled: on });
    toast(on ? 'Экспорт в SIEM включён' : 'Экспорт в SIEM выключен', 'ok');
  } finally { await refreshStatus(); }
};

/* =====================================================================
   Раздел «Приложения»
   ===================================================================== */
const AP = { f: 'all', apps: null };
SEC.apps = {
  title: 'Приложения',
  sub: () => 'Программы этого компьютера, которые выходили в сеть',
  mount(root) {
    root.innerHTML = `<div class="stack-sm">
      <div class="row" style="justify-content:space-between"><p class="lead" style="flex:1 1 400px">Решения по программам привязаны к контрольной сумме файла (SHA-256). Если файл подменят или обновят, фаервол снова спросит оператора. Решения принимаются через раздел «Запросы»; здесь их можно только забыть.</p>
      <div id="ap-filters" class="seg" role="radiogroup" aria-label="Показать"></div></div>
      <div id="ap-list" class="grid g-cards"></div></div>`;
    apRender();
  },
  async refresh() { const r = await api('GET', '/api/apps'); AP.apps = asList(r.apps); apRender(); }
};
ACT['ap-filter'] = el => { AP.f = el.dataset.f; apRender(); };
function apRender() {
  if (!$('#ap-list')) return;
  const all = AP.apps || [];
  const F = [['all', 'Все', all.length], ['accept', 'Разрешённые', all.filter(a => a.decision === 'accept').length], ['drop', 'Запрещённые', all.filter(a => a.decision === 'drop').length], ['none', 'Без решения', all.filter(a => !a.decision).length]];
  setHtml($('#ap-filters'), F.map(([id, l, n]) => `<button type="button" role="radio" class="seg-btn" aria-checked="${AP.f === id}" data-act="ap-filter" data-f="${id}">${l}<span class="n">${n}</span></button>`).join(''));
  if (!AP.apps) { setHtml($('#ap-list'), '<p class="muted">Загрузка…</p>'); return; }
  const list = all.filter(a => AP.f === 'all' || (AP.f === 'none' ? !a.decision : a.decision === AP.f));
  const P = [['accept', '●', 'Разрешить'], ['ask', '◆', 'Спросить'], ['drop', '■', 'Запретить']];
  setHtml($('#ap-list'), list.map(a => {
    const name = a.comm || String(a.path || '?').split('/').pop();
    const cur = a.decision || 'ask';
    return `<article class="app-card"><div class="app-head"><span class="app-ini" aria-hidden="true">${esc(name.slice(0, 2))}</span>
      <div style="flex:1;min-width:0"><h3>${esc(name)}</h3><div class="path">${esc(a.path)}</div></div></div>
      <dl class="app-dl"><dt>Пользователи</dt><dd class="mono xs">${esc(asList(a.users).join(', ') || '—')}</dd>
        <dt>Последний выход</dt><dd>${esc(a.last ? fmtDT(a.last) : '—')}</dd>
        <dt>Соединений</dt><dd>${fmtNum(a.conns)} · <span class="c-accept"><span aria-hidden="true">●</span> ${fmtNum(a.allowed)}</span> · <span class="c-drop"><span aria-hidden="true">■</span> ${fmtNum(a.blocked)}</span></dd></dl>
      <div role="radiogroup" aria-label="Политика для ${esc(name)}" class="pol">${P.map(([k, m, l]) => `<button type="button" role="radio" class="p-${k}" aria-checked="${cur === k}" disabled title="Решения принимаются через раздел «Запросы»"><span aria-hidden="true">${m}</span> ${l}</button>`).join('')}</div>
      <button type="button" class="btn btn-sm" data-act="ap-forget" data-id="${esc(a.decision_id ?? '')}"${a.decision_id != null ? dis('ops') : ' disabled title="Решения для этой программы нет"'}>Забыть решение</button></article>`;
  }).join('') || '<p class="muted">Подходящих программ нет.</p>');
}
ACT['ap-forget'] = async el => { await forgetDecision(el.dataset.id); await SEC.apps.refresh(); };
async function forgetDecision(id) {
  if (!confirm('Забыть это решение? Следующее соединение снова вызовет запрос.')) return;
  await api('DELETE', '/api/decisions/' + encodeURIComponent(id));
  toast('Решение забыто', 'ok');
}

/* =====================================================================
   Раздел «Запросы»
   ===================================================================== */
const RQ = {
  prompts: null, ttl: 120, decisions: null, busy: new Set(),
  sorted() { return asList(this.prompts).slice().sort((a, b) => a.last - b.last); }
};
const RQ_BTN = {
  1: { body: { action: 'allow' }, text: 'Разрешить один раз', done: 'Разрешено один раз' },
  2: { body: { action: 'allow', duration: 0 }, text: 'Разрешить всегда', done: 'Разрешено всегда' },
  3: { body: { action: 'deny' }, text: 'Запретить', done: 'Запрещено' },
  4: { body: { action: 'deny', duration: 3600 }, text: 'Запретить на час', done: 'Запрещено на час' }
};

SEC.requests = {
  title: 'Запросы',
  sub: () => 'Соединения, ожидающие решения оператора',
  mount(root) {
    root.innerHTML = `<div class="stack">
      <div id="rq-strict"></div>
      <p class="lead">Первый пакет соединения задержан. Клиент сам повторит попытку через 1, 3 и 7 секунд — за это время нужно принять решение. Если не ответить, сработает политика цепочки. Клавиши 1–4 действуют на первый запрос в списке.</p>
      <section aria-labelledby="rq-ph"><h2 id="rq-ph" class="h2" style="margin-bottom:12px">Ожидают решения · <span id="rq-cnt">0</span></h2><div id="rq-list" class="grid g-pcards"></div></section>
      <section id="rq-dec" class="card card-flush" aria-labelledby="rq-dh"></section></div>`;
    rqRender();
  },
  async refresh() {
    const [p, d] = await Promise.all([api('GET', '/api/prompts'), api('GET', '/api/decisions')]);
    RQ.prompts = asList(p.prompts); RQ.ttl = +p.ttl || 120; RQ.decisions = asList(d.decisions);
    rqRender();
  },
  status() { rqRender(); }
};
function infoDl(info) {
  const rows = Object.entries(info || {}).filter(([, v]) => v != null && v !== '');
  if (!rows.length) return '';
  return `<dl class="info-dl">${rows.map(([k, v]) => `<dt>${esc(INFO_L[k] || k)}</dt><dd>${esc(Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v)}</dd>`).join('')}</dl>`;
}
function rqRender() {
  if (!$('#rq-list')) return;
  const strict = S.status && S.status.mode === 'strict';
  setHtml($('#rq-strict'), strict ? '<div role="status" class="notice notice-ok"><span style="color:#FF8A3D" aria-hidden="true">■</span><span>Строгий режим: правила с действием «спросить» работают как «запретить». Новые запросы не создаются.</span></div>' : '');
  if (!RQ.prompts) { setHtml($('#rq-list'), '<p class="muted">Загрузка…</p>'); return; }
  const list = RQ.sorted(), off = dis('ops');
  $('#rq-cnt').textContent = list.length;
  setHtml($('#rq-list'), list.map((p, idx) => {
    const end = p.last + RQ.ttl;
    const btn = (n, cls) => `<button type="button" class="btn btn-lg ${cls}" data-act="pr-act" data-id="${esc(p.id)}" data-n="${n}"${off}><span aria-hidden="true">${n < 3 ? '●' : '■'}</span> ${RQ_BTN[n].text}${idx === 0 ? ` <span class="kbd" aria-hidden="true">${n}</span>` : ''}</button>`;
    return `<article class="pcard" aria-label="Запрос: ${esc(p.title)}"><div class="pc-head">
      <div class="ring" role="timer" aria-label="Осталось секунд до срабатывания политики"><svg width="60" height="60" viewBox="0 0 76 76" aria-hidden="true"><circle cx="38" cy="38" r="33" fill="none" stroke="#263140" stroke-width="5"></circle><circle class="js-ring" data-end="${end}" data-total="${RQ.ttl}" cx="38" cy="38" r="33" fill="none" stroke="#B69CFF" stroke-width="5" stroke-linecap="round" stroke-dasharray="207.3" stroke-dashoffset="0"></circle></svg><span class="ring-n"><span class="js-left" data-end="${end}"></span><small>сек</small></span></div>
      <div class="pc-title"><span class="kind"><span aria-hidden="true">◆</span> ${esc(KIND_L[p.kind] || p.kind)} · ${esc(ago(p.last))}${p.hits > 1 ? ' · повторов: ' + esc(p.hits) : ''}</span><h3>${esc(p.title)}</h3></div></div>
      ${infoDl(p.info)}
      <div class="pc-btns">${btn(1, 'btn-ok')}${btn(2, 'btn-ok-solid')}${btn(3, 'btn-drop')}${btn(4, 'btn-drop-solid')}</div></article>`;
  }).join('') || `<p class="muted sm">${strict ? 'Запросы не создаются.' : 'Очередь пуста.'}</p>`);
  const dec = asList(RQ.decisions);
  setHtml($('#rq-dec'), `<div class="card-head"><h2 id="rq-dh" class="h2">Принятые решения · ${dec.length}</h2></div>
    <div class="tbl-wrap"><table class="tbl t-min-820"><thead><tr><th scope="col">Время</th><th scope="col">Кто</th><th scope="col">Решение</th><th scope="col">Вердикт</th><th scope="col">Действует до</th><th scope="col"><span class="vh">Действия</span></th></tr></thead>
    <tbody>${dec.map(d => `<tr><td class="m muted nowrap">${esc(fmtDT(d.created))}</td><td class="m">${esc(d.who)}</td><td class="m wrap-any">${esc(d.title)}</td><td>${vBadge(d.verdict)}</td><td class="nowrap">${d.expires ? esc(fmtDT(d.expires)) : 'бессрочно'}</td>
      <td><div class="act"><button type="button" class="btn btn-sm" data-act="dec-forget" data-id="${esc(d.id)}"${off}>Забыть решение</button></div></td></tr>`).join('') || '<tr><td colspan="6" class="empty">Принятых решений нет.</td></tr>'}</tbody></table></div>`);
}
async function prAct(id, n) {
  const b = RQ_BTN[n];
  if (!b || RQ.busy.has(id) || !can('ops')) { if (!can('ops')) toast(denied(), 'err'); return; }
  RQ.busy.add(id);
  try {
    await post('/api/prompts/' + encodeURIComponent(id), b.body);
    toast(b.done, 'ok');
    RQ.prompts = asList(RQ.prompts).filter(p => String(p.id) !== String(id));
    rqRender();
    await Promise.all([refreshStatus(), S.sec === 'requests' ? SEC.requests.refresh() : null]);
  } finally { RQ.busy.delete(id); }
}
ACT['pr-act'] = el => prAct(el.dataset.id, +el.dataset.n);
ACT['dec-forget'] = async el => { await forgetDecision(el.dataset.id); await SEC.requests.refresh(); };

/* =====================================================================
   Раздел «Чёрный список»
   ===================================================================== */
const BL = { q: '', items: null, bad: false, msg: '' };
const isNet = v => /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(v) || (/^[0-9a-f:]+(\/\d{1,3})?$/i.test(v) && v.includes(':'));

SEC.blacklist = {
  title: 'Чёрный список',
  sub: () => 'Набор @blacklist — отсев на уровне XDP и цепочки input',
  mount(root) {
    const off = !can('ops');
    root.innerHTML = `<div class="stack-sm">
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
      <div class="card" style="padding:0"><div id="bl-table" class="tbl-wrap"></div></div></div>`;
    blRender();
  },
  async refresh() { const r = await api('GET', '/api/blacklist'); BL.items = asList(r.items); blRender(); }
};
FLD['bl-q'] = el => { BL.q = el.value; blRender(); };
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
function blRender() {
  if (!$('#bl-table')) return;
  const all = BL.items || [], q = BL.q.trim().toLowerCase();
  const rows = all.filter(i => !q || String(i.net).toLowerCase().includes(q));
  $('#bl-total').textContent = all.length;
  if (!BL.items) { setHtml($('#bl-table'), '<p class="empty">Загрузка…</p>'); return; }
  const off = dis('ops');
  setHtml($('#bl-table'), `<table class="tbl t-min-820"><thead><tr><th scope="col">Адрес / подсеть</th><th scope="col">Действует до</th><th scope="col" class="right">Отброшено пакетов</th><th scope="col" class="right">Действие</th></tr></thead>
    <tbody>${rows.map(i => `<tr><td class="m nowrap" style="font-size:13px">${esc(i.net)}</td>
      <td class="nowrap">${i.expires ? esc(fmtDT(i.expires)) + ' <span class="muted xs">(ещё ' + esc(fmtDur(i.expires - now())) + ')</span>' : 'бессрочно'}</td>
      <td class="num c-drop">${fmtNum(i.hits)}</td>
      <td><div class="act"><button type="button" class="btn btn-sm" data-act="bl-del" data-net="${esc(i.net)}"${off}>Снять блокировку</button></div></td></tr>`).join('') || '<tr><td colspan="4" class="empty">Записей нет.</td></tr>'}</tbody></table>`);
}
ACT['bl-del'] = async el => {
  await api('DELETE', '/api/blacklist?net=' + encodeURIComponent(el.dataset.net));
  toast('Блокировка ' + el.dataset.net + ' снята', 'ok');
  await SEC.blacklist.refresh();
};
ACT['bl-export'] = () => {
  const rows = asList(BL.items).map(i => ({ net: i.net, expires: i.expires ? new Date(i.expires * 1000).toISOString() : 'never', hits: i.hits }));
  downloadText('rubezh-blacklist-' + stamp() + '.csv', toCsv(rows, ['net', 'expires', 'hits']));
};

/* =====================================================================
   Раздел «Журнал»
   ===================================================================== */
const JR = { tab: 'log', kind: 'log', hook: '', verdict: '', q: '', open: new Set(), events: null, audit: null, timer: null };
const JR_COLS = ['id', 'time', 'ts', 'kind', 'hook', 'verdict', 'prefix', 'family', 'proto', 'src', 'sport', 'dst', 'dport', 'ifname', 'pid', 'uid', 'comm', 'path'];

SEC.journal = {
  title: 'Журнал событий',
  sub: () => 'Вердикты фаервола и действия операторов',
  mount(root) {
    root.innerHTML = `<div class="stack-sm">
      <div class="tabs" role="tablist" aria-label="Журнал" id="jr-tabs"></div>
      <div id="jr-events" class="stack-sm">
        <div class="card form-grid filters" style="align-items:end">
          <label class="field">Тип записей<select class="sel" data-f="jr-kind"><option value="log">журнал вердиктов</option><option value="ask">запросы оператору</option></select></label>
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
      <td class="m nowrap">${esc(addr(e.src, e.sport))} <span class="muted">→</span> ${esc(addr(e.dst, e.dport))}</td><td class="m nowrap">${progCell(e)}</td><td class="m muted">${esc(e.prefix || '—')}</td></tr>`;
    if (!open) return row;
    const det = [['Идентификатор', e.id], ['Дата и время', fmtDT(e.ts)], ['Тип записи', e.kind], ['Интерфейс', e.ifname], ['Протокол', e.proto], ['Семейство', e.family], ['PID', e.pid], ['UID', e.uid], ['Путь к файлу', e.path]].filter(([, v]) => v != null && v !== '');
    return row + `<tr class="detail"><td></td><td colspan="6"><dl class="det-dl">${det.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl><pre class="json">${esc(JSON.stringify(e, null, 1))}</pre></td></tr>`;
  }).join('');
  setHtml($('#jr-table'), `<table class="tbl t-min-1000"><thead><tr><th scope="col"><span class="vh">Подробности</span></th><th scope="col">Время</th><th scope="col">Направление</th><th scope="col">Вердикт</th><th scope="col">Откуда → куда</th><th scope="col">Программа</th><th scope="col">Правило</th></tr></thead>
    <tbody>${body || '<tr><td colspan="7" class="empty">Событий не найдено. Измените фильтры.</td></tr>'}</tbody></table>`);
}

/* =====================================================================
   Раздел «Настройки»
   ===================================================================== */
const ST = { users: null };
SEC.settings = {
  title: 'Настройки',
  sub: () => 'Режим работы, интерфейсы, узел и пользователи',
  mount(root) {
    const adm = can('users');
    root.innerHTML = `<div class="grid g-2" style="align-items:start">
      <section class="card card-col" aria-labelledby="st-mode-h"><h2 id="st-mode-h" class="h2">Режим работы</h2><div id="st-mode" role="radiogroup" aria-labelledby="st-mode-h" class="mode-rows"></div>
        ${can('mode') ? '' : '<p class="muted xs">Менять режим может только администратор.</p>'}</section>
      <section class="card card-col" aria-labelledby="st-node-h"><h2 id="st-node-h" class="h2">Узел</h2><div id="st-node"></div></section>
      <section class="card card-col" style="grid-column:1/-1" aria-labelledby="st-exp-h"><h2 id="st-exp-h" class="h2">Экспорт в SIEM</h2>
        <p class="muted sm" style="max-width:900px">SIEM — внешняя система, которая собирает события безопасности со многих компьютеров (у нас — Wazuh). Если экспорт включён, каждое событие журнала (правила с «log», запросы) и каждое действие из аудита дополнительно записываются в файл для агента SIEM и отправляются по syslog. Если SIEM у вас не используется — оставьте выключенным: файл растёт на сотни записей в минуту.</p>
        <div id="st-exp"></div>
        <p class="muted xs">Куда отправлять, задаёт администратор в <span class="mono">/etc/rubezh/rubezhd.toml</span>, раздел <span class="mono">[export]</span>: файл JSON для агента Wazuh, syslog RFC 5424 (UDP / TCP / TLS), формат JSON или CEF.</p></section>
      <section class="card card-flush" style="grid-column:1/-1" aria-labelledby="st-if-h"><div class="card-head"><h2 id="st-if-h" class="h2">Сетевые интерфейсы</h2></div>
        <p class="muted sm" style="margin:0 20px 12px">Где работают программы eBPF: фильтрация (tc) и ранний отсев в драйвере (XDP). Только просмотр.</p><div id="st-ifs" class="tbl-wrap"></div></section>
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
    if (can('users')) { const r = await api('GET', '/api/users'); ST.users = asList(r.users); }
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
  const names = Array.from(new Set(xdp.concat(tc)));
  const on = b => b ? '<span class="vd v-accept"><span aria-hidden="true">●</span> включено</span>' : '<span class="muted"><span aria-hidden="true">○</span> выключено</span>';
  setHtml($('#st-ifs'), `<table class="tbl t-min-820"><thead><tr><th scope="col">Интерфейс</th><th scope="col">Фильтрация (tc)</th><th scope="col">Ранний отсев (XDP)</th></tr></thead>
    <tbody>${names.map(n => `<tr><td class="m">${esc(n)}</td><td>${on(tc.includes(n))}</td><td>${on(xdp.includes(n))}</td></tr>`).join('') || '<tr><td colspan="3" class="empty">Программы eBPF не подключены к интерфейсам.</td></tr>'}</tbody></table>
    <p class="muted sm" style="padding:12px 20px 12px">Программы cgroup (фильтр исходящих соединений по программам): ${cg.length ? cg.map(c => `<span class="chip">${esc(c)}</span>`).join(' ') : 'не подключены'}</p>`);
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
  return new Promise(resolve => setTimeout(() => resolve(demoHandle(method, p, q, body)), 15));
}
/* демо: строка правила без службы (упрощённо — без DNS, диапазонов и имён служб) */
function demoBuild(b) {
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
function demoHandle(method, p, q, body) {
  if (method !== 'GET') {
    if (p === '/api/rules/check') { toast('демо', 'info'); return { rules: DEMO_RULES_N(), warnings: DEMO_WARN }; }
    if (p === '/api/rules/build') return demoBuild(body);
    if (p === '/api/export') { DEMO_EXPORT.on = !!body.enabled; return { enabled: DEMO_EXPORT.on }; }
    toast('демо', 'info');
    return {};
  }
  const t = Date.now() / 1000;
  switch (p) {
    case '/api/me': return { login: 'dorlov', role: QS.get('role') || 'admin' };
    case '/api/status': return {
      version: 42, status: QS.has('pending') ? 'pending' : 'active', deadline: QS.has('pending') ? t + 47 : null, mode: QS.get('mode') || 'interactive',
      xdp: ['enp0s3'], tc: ['enp0s3', 'enp0s8', 'enp0s9'], cgroup: ['/sys/fs/cgroup'], prompts: QS.get('mode') === 'strict' ? 0 : 3, host: 'rubezh-fw', addrs: ['192.168.56.102', '10.10.0.1', '203.0.113.2'],
      export: { enabled: DEMO_EXPORT.on, sinks: ['файл /var/log/rubezh/events.json', 'syslog udp://192.0.2.10:514 (json)'], sent: 18233, queued: 0, dropped: 0, errors: 0, last_error: '' }
    };
    case '/api/overview': return demoOverview(t);
    case '/api/rules': return demoRules(t);
    case '/api/connections': return demoConns();
    case '/api/apps': return demoApps(t);
    case '/api/prompts': return { ttl: 120, prompts: QS.get('mode') === 'strict' ? [] : demoPrompts(t) };
    case '/api/decisions': return { decisions: [
      { id: 11, created: t - 1700, who: 'dorlov', title: '10.10.0.15 → :8080/tcp', verdict: 'accept', expires: null },
      { id: 12, created: t - 2000, who: 'dorlov', title: '198.51.100.23 → :443/tcp', verdict: 'drop', expires: t + 86400 - 2000 },
      { id: 13, created: t - 3400, who: 'kmarina', title: '/usr/bin/apt → deb.debian.org:80', verdict: 'accept', expires: null },
      { id: 14, created: t - 4800, who: 'dorlov', title: '/usr/bin/nc → 203.0.113.9:4444', verdict: 'drop', expires: t + 3600 }] };
    case '/api/blacklist': return { items: [
      { net: '198.51.100.0/24', expires: t + 5400, hits: 2186644 }, { net: '203.0.113.47', expires: t + 80000, hits: 18422 },
      { net: '192.0.2.88', expires: null, hits: 3210 }, { net: '203.0.113.9', expires: t + 540000, hits: 412 },
      { net: '198.51.100.71', expires: t + 6000, hits: 902114 }, { net: '2001:db8:4f::/48', expires: null, hits: 1077 },
      { net: '192.0.2.0/26', expires: null, hits: 644 }, { net: '203.0.113.128/25', expires: t + 400000, hits: 5903 }] };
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
    top: [{ ip: '198.51.100.23', n: 1284530, why: 'SYN-флуд, ранний отсев' }, { ip: '198.51.100.71', n: 902114, why: 'SYN-флуд, ранний отсев' },
      { ip: '203.0.113.47', n: 18422, why: '@blacklist — перебор паролей SSH' }, { ip: '192.0.2.88', n: 3210, why: 'RDP снаружи, forward #3' }, { ip: '203.0.113.9', n: 412, why: 'исходящие от nc, output #4' }],
    events: demoJournal(t, new URLSearchParams()).events.slice(0, 10)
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
  const kind = q.get('kind') || 'log', vq = q.get('verdict'), text = (q.get('q') || '').toLowerCase();
  let ev = E.map((r, i) => ({ id: 1000 - i, ts: t - r[0], kind: r[2] === 'ask' ? 'ask' : 'log', hook: r[1], verdict: r[2], prefix: r[10], family: r[3].includes(':') ? 'ip6' : 'ip', proto: r[11], src: r[3], sport: r[4], dst: r[5], dport: r[6], ifname: r[7], pid: r[8] ? 800 + i * 7 : null, uid: r[8] ? (r[8] === 'sshd' ? 0 : 1000) : null, comm: r[8] || '', path: r[9] || '' }));
  if (kind === 'ask') ev = ev.filter(e => e.kind === 'ask');
  if (vq) ev = ev.filter(e => e.verdict === vq);
  if (text) ev = ev.filter(e => [e.src, e.dst, e.sport, e.dport, e.comm].join(' ').toLowerCase().includes(text));
  return { events: ev };
}
const DEMO_RULE_SRC = {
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
  return { text, listing: list, version: 42, status: QS.has('pending') ? 'pending' : 'active', deadline: QS.has('pending') ? t + 47 : null, warnings: DEMO_WARN,
    history: [
      { id: 42, created: t - 2600, author: 'dorlov', source: 'панель', comment: '+ input №6 SSH из интернета — спросить', status: 'active' },
      { id: 41, created: t - 11000, author: 'dorlov', source: 'панель', comment: 'output: запрет /usr/bin/nc', status: 'superseded' },
      { id: 40, created: t - 90000, author: 'kmarina', source: 'панель', comment: 'откат: не подтверждено за 60 с', status: 'rolled_back' },
      { id: 39, created: t - 90500, author: 'kmarina', source: 'панель', comment: 'forward: проброс 443 на 10.10.0.20', status: 'superseded' }] };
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
  return { conns: R.map((r, i) => ({ proto: r[5], hook: r[2], src: r[3], dst: r[4], state: r[5] === 'tcp' ? 'ESTABLISHED' : 'ESTABLISHED', tcp: r[5] === 'tcp' ? r[6] : null, pkts: Math.round((r[7] + r[8]) / 900), bytes: r[7] + r[8], age: 30 + i * 411, idle: i * 3 % 17, pid: r[1] || null, prog: r[0] || null })) };
}
function demoApps(t) {
  const A = [['curl', '/usr/bin/curl', 'danila', 1, null, null, 2, 0], ['python3.12', '/usr/bin/python3.12', 'danila', 2, null, null, 5, 0], ['firefox', '/usr/lib/firefox/firefox', 'danila', 18, 'accept', 31, 6100, 4],
    ['apt', '/usr/bin/apt', '_apt', 4, 'accept', 32, 340, 0], ['nc', '/usr/bin/nc', 'danila', 0, 'drop', 33, 0, 12], ['systemd-resolved', '/usr/lib/systemd/systemd-resolved', 'systemd-resolve', 3, 'accept', 34, 2200, 0],
    ['chronyd', '/usr/sbin/chronyd', '_chrony', 1, 'accept', 35, 900, 0], ['code', '/usr/share/code/code', 'danila', 5, 'accept', 36, 120, 1], ['wget', '/usr/bin/wget', 'root', 0, 'drop', 37, 0, 3]];
  return { apps: A.map((a, i) => ({ path: a[1], comm: a[0], users: [a[2]], last: t - 60 - i * 900, conns: a[3], allowed: a[6], blocked: a[7], decision: a[4], decision_id: a[5] })) };
}
function demoPrompts(t) {
  return [
    { id: 'p1', created: t - 6, last: t - 6, hits: 3, kind: 'input', title: 'Пустить клиента к службе SSH?', info: { src: '203.0.113.47', sport: 51822, dst: '192.168.56.102', dport: 22, proto: 'tcp', comm: 'sshd', pid: 812, ifname: 'enp0s3', rule: 'input №6' } },
    { id: 'p2', created: t - 9, last: t - 9, hits: 1, kind: 'app', title: '/usr/bin/curl (danila) выходит в сеть', info: { path: '/usr/bin/curl', user: 'danila', pid: 5127, dst: '93.184.216.34', dport: 443, proto: 'tcp', sha256: '9c1e7b…d2a04f', rule: 'output №5' } },
    { id: 'p3', created: t - 41, last: t - 41, hits: 2, kind: 'input', title: 'Пустить клиента к PostgreSQL?', info: { src: '10.10.0.31', sport: 60114, dst: '192.168.56.102', dport: 5432, proto: 'tcp', comm: 'postgres', ifname: 'enp0s9' } }
  ];
}

/* =====================================================================
   Запуск
   ===================================================================== */
boot();

})();
