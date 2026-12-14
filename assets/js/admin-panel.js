/* Панель управления «Делаем фары» — интерфейс.
   Никаких секретов в localStorage/куках браузера: сессия живёт в HttpOnly-куке,
   доступ к данным — только через API с серверными проверками прав. */
'use strict';

(function () {
  const $ = (s, root) => (root || document).querySelector(s);
  const $$ = (s, root) => Array.from((root || document).querySelectorAll(s));

  const state = { user: null, csrf: null, elevated: false, config: null, editable: [] };

  /* ---------------- API ---------------- */
  async function api(path, opts) {
    opts = opts || {};
    const method = opts.method || 'GET';
    const headers = { 'Content-Type': 'application/json' };
    if (method !== 'GET') headers['X-CSRF-Token'] = state.csrf || '';
    const res = await fetch(path, {
      method,
      headers,
      credentials: 'same-origin',
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    let data = {};
    try { data = await res.json(); } catch (e) { /* пусто */ }
    if (res.status === 401 && path !== '/api/login') { showLogin(); }
    return { status: res.status, data };
  }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  /* ---------------- модальное окно ---------------- */
  function showModal(title, bodyHtml, actions) {
    $('#modal-title').textContent = title;
    $('#modal-body').innerHTML = bodyHtml;
    const box = $('#modal-actions');
    box.innerHTML = '';
    (actions || [{ label: 'Закрыть' }]).forEach(a => {
      const b = document.createElement('button');
      b.className = 'btn ' + (a.cls || 'btn-ghost');
      b.textContent = a.label;
      b.onclick = () => { if (a.onClick) a.onClick(() => $('#modal-wrap').hidden = true); else $('#modal-wrap').hidden = true; };
      box.appendChild(b);
    });
    $('#modal-wrap').hidden = false;
  }
  const closeModal = () => { $('#modal-wrap').hidden = true; };

  function showTotp(info) {
    showModal('Двухфакторная защита', `
      <p>${esc(info.warning || 'Добавьте аккаунт в Google Authenticator по QR-коду или ключу.')}</p>
      <div class="totp-box">
        <img src="${info.totp.qr}" alt="QR">
        <div><p class="muted">Ключ для ручного ввода:</p><code class="secret">${esc(info.totp.secret)}</code></div>
      </div>
      <h4>Резервные коды (сохраните):</h4>
      <div class="codes">${info.backupCodes.map(c => `<code class="code">${esc(c)}</code>`).join('')}</div>
    `, [{ label: 'Я сохранил', cls: 'btn-red' }]);
  }

  /* ---------------- повышение доступа ---------------- */
  function elevate(action) {
    if (state.elevated) return action();
    showModal('Подтверждение действия', `
      <p class="muted">Это важное действие. Введите пароль ещё раз.</p>
      <label>Пароль <input type="password" id="reauth-pass" autocomplete="current-password"></label>
      <label>Код 2FA (если просят) <input type="text" id="reauth-code" inputmode="numeric" autocomplete="one-time-code"></label>
      <p class="err" id="reauth-err"></p>
    `, [
      {
        label: 'Подтвердить', cls: 'btn-red', onClick: async (close) => {
          const r = await api('/api/reauth', { method: 'POST', body: { password: $('#reauth-pass').value, code: $('#reauth-code').value } });
          if (r.status === 200) { state.elevated = true; close(); action(); }
          else $('#reauth-err').textContent = r.data.error || 'Не удалось подтвердить.';
        }
      },
      { label: 'Отмена' },
    ]);
    setTimeout(() => { const el = $('#reauth-pass'); if (el) el.focus(); }, 50);
  }

  /* ---------------- виды ---------------- */
  function showView(id) {
    ['view-login', 'view-setup', 'view-panel'].forEach(v => { $('#' + v).hidden = v !== id; });
    $('#modal-wrap').hidden = true;
  }

  function showLogin() {
    state.user = null; state.csrf = null; state.elevated = false;
    $('#form-login').hidden = false;
    $('#form-2fa').hidden = true;
    showView('view-login');
  }

  /* ---------------- вход ---------------- */
  let tempToken = null;

  $('#form-login').addEventListener('submit', async (e) => {
    e.preventDefault();
    const r = await api('/api/login', { method: 'POST', body: { login: $('#login-name').value.trim(), password: $('#login-pass').value } });
    if (r.data.need2fa) {
      tempToken = r.data.temp;
      $('#form-login').hidden = true;
      $('#form-2fa').hidden = false;
      $('#login-code').value = '';
      $('#login-code').focus();
    } else if (r.status === 200) {
      await enterPanel();
    } else {
      alert(r.data.error || 'Не удалось войти.');
    }
  });

  $('#form-2fa').addEventListener('submit', async (e) => {
    e.preventDefault();
    const r = await api('/api/login', { method: 'POST', body: { temp: tempToken, code: $('#login-code').value.trim() } });
    if (r.status === 200) { tempToken = null; await enterPanel(); }
    else alert(r.data.error || 'Неверный код.');
  });

  $('#btn-2fa-back').addEventListener('click', showLogin);

  /* ---------------- первичная настройка ---------------- */
  $('#link-setup').addEventListener('click', (e) => {
    e.preventDefault();
    $('#form-setup').hidden = false;
    $('#setup-result').hidden = true;
    showView('view-setup');
  });
  $('#btn-setup-back').addEventListener('click', showLogin);
  $('#btn-setup-done').addEventListener('click', showLogin);

  $('#form-setup').addEventListener('submit', async (e) => {
    e.preventDefault();
    const p1 = $('#setup-pass').value, p2 = $('#setup-pass2').value;
    if (p1 !== p2) { alert('Пароли не совпадают.'); return; }
    const body = { login: $('#setup-login').value.trim(), password: p1 };
    if (!$('#wrap-setup-key').hidden) body.setupKey = $('#setup-key').value.trim();
    const r = await api('/api/setup', { method: 'POST', body });
    if (r.status !== 201) { alert(r.data.error || 'Не удалось создать.'); return; }
    $('#form-setup').hidden = true;
    const box = $('#setup-result');
    box.hidden = false;
    $('#setup-qr').src = r.data.totp.qr;
    $('#setup-secret').textContent = r.data.totp.secret;
    $('#setup-codes').innerHTML = r.data.backupCodes.map(c => `<code class="code">${esc(c)}</code>`).join('');
  });

  /* ---------------- панель: вкладки ---------------- */
  const TABS = {
    content: { title: 'Тексты и отзывы', roles: ['owner', 'admin', 'editor'] },
    cases: { title: 'Кейсы', roles: ['owner', 'admin', 'editor'] },
    contacts: { title: 'Контакты и ссылки', roles: ['owner', 'admin'] },
    prices: { title: 'Цены', roles: ['owner', 'admin'] },
    users: { title: 'Пользователи', roles: ['owner'] },
    security: { title: 'Безопасность', roles: ['owner'] },
  };

  function buildTabs() {
    const nav = $('#tabs');
    nav.innerHTML = '';
    Object.keys(TABS).forEach((key, i) => {
      if (!TABS[key].roles.includes(state.user.role)) return;
      const b = document.createElement('button');
      b.className = 'tab-btn' + (i === 0 ? ' active' : '');
      b.textContent = TABS[key].title;
      b.onclick = () => openTab(key);
      b.dataset.tab = key;
      nav.appendChild(b);
    });
    const first = Object.keys(TABS).find(k => TABS[k].roles.includes(state.user.role));
    if (first) openTab(first);
  }

  function openTab(key) {
    $$('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === key));
    $$('.tab').forEach(s => { s.hidden = s.id !== 'tab-' + key; });
    if (key === 'users') loadUsers();
    if (key === 'security') { loadSecurity(); markSeen(); }
    if (key === 'content' || key === 'cases' || key === 'contacts' || key === 'prices') fillConfigForms();
  }

  /* ---------------- конфиг: заполнение и сохранение ---------------- */
  function getPath(obj, path) {
    return path.split('.').reduce((o, k) => (o == null ? o : o[k]), obj);
  }
  function setPath(obj, path, val) {
    const ks = path.split('.');
    let o = obj;
    for (let i = 0; i < ks.length - 1; i++) {
      const k = ks[i];
      if (o[k] == null) o[k] = /^\d+$/.test(ks[i + 1]) ? [] : {};
      o = o[k];
    }
    o[ks[ks.length - 1]] = val;
  }

  function fillConfigForms() {
    if (!state.config) return;
    $$('[data-cfg]').forEach(el => {
      const v = getPath(state.config, el.dataset.cfg);
      el.value = v == null ? '' : v;
    });
    renderReviews();
    renderCases();
  }

  function renderReviews() {
    const box = $('#reviews-box');
    box.innerHTML = '';
    (state.config.reviews || []).forEach((r, i) => {
      const d = document.createElement('div');
      d.className = 'item';
      d.innerHTML = `
        <div class="row-form">
          <input type="text" data-rev="${i}.name" placeholder="Имя" value="${esc(r.name)}">
          <input type="text" data-rev="${i}.car" placeholder="Автомобиль" value="${esc(r.car)}">
          <input type="number" data-rev="${i}.rating" placeholder="Оценка" min="1" max="5" value="${esc(r.rating)}">
          <input type="text" data-rev="${i}.source" placeholder="Источник" value="${esc(r.source)}">
          <button class="btn btn-ghost btn-sm" data-rev-del="${i}">Убрать</button>
        </div>
        <textarea data-rev="${i}.text" rows="3" placeholder="Текст отзыва">${esc(r.text)}</textarea>`;
      box.appendChild(d);
    });
    const add = document.createElement('button');
    add.className = 'btn btn-ghost btn-sm';
    add.textContent = '+ Добавить отзыв';
    add.onclick = () => {
      state.config.reviews = state.config.reviews || [];
      state.config.reviews.push({ name: '', car: '', text: '', rating: 5, source: 'Яндекс Карты' });
      renderReviews();
    };
    box.appendChild(add);
    $$('[data-rev-del]', box).forEach(b => b.onclick = () => {
      state.config.reviews.splice(parseInt(b.dataset.revDel, 10), 1);
      renderReviews();
    });
  }

  function renderCases() {
    const box = $('#cases-box');
    box.innerHTML = '';
    (state.config.portfolio || []).forEach((c, i) => {
      const d = document.createElement('div');
      d.className = 'card';
      d.innerHTML = `
        <h3>Кейс ${i + 1}</h3>
        <label>Заголовок <input type="text" data-case="${i}.title" value="${esc(c.title)}"></label>
        <div class="row-form">
          <input type="text" data-case="${i}.brand" placeholder="Марка (brand)" value="${esc(c.brand)}">
          <input type="text" data-case="${i}.type" placeholder="Тип работ (type)" value="${esc(c.type)}">
          <input type="text" data-case="${i}.price" placeholder="Цена" value="${esc(c.price)}">
        </div>
        <label>Жалоба (complaint) <textarea data-case="${i}.complaint" rows="2">${esc(c.complaint)}</textarea></label>
        <label>Было сделано (done) <textarea data-case="${i}.done" rows="3">${esc(c.done)}</textarea></label>
        <label>Результат (result) <textarea data-case="${i}.result" rows="2">${esc(c.result)}</textarea></label>`;
      box.appendChild(d);
    });
  }

  const TAB_GROUPS = {
    content: ['about', 'reviews'],
    cases: ['portfolio'],
    contacts: ['phones', 'address', 'schedule', 'map', 'socials', 'max'],
    prices: ['prices'],
  };

  async function saveTab(key) {
    const payload = {};
    // поля по data-cfg
    $$(`#tab-${key} [data-cfg]`).forEach(el => setPath(payload, el.dataset.cfg, el.value));
    // отзывы
    if (key === 'content') {
      const revs = {};
      $$('[data-rev]').forEach(el => setPath(revs, el.dataset.rev, el.value));
      const arr = [];
      Object.keys(revs).forEach(k => {
        const i = parseInt(k.split('.')[0], 10);
        arr[i] = Object.assign(arr[i] || {}, { [k.split('.')[1]]: revs[k] });
      });
      payload.reviews = arr.filter(Boolean).map(r => ({ ...r, rating: parseInt(r.rating, 10) || 5 }));
    }
    // кейсы: сохраняем и неизменяемые поля
    if (key === 'cases') {
      const arr = (state.config.portfolio || []).map(c => ({ ...c }));
      $$('[data-case]').forEach(el => setPath(arr, el.dataset.case, el.value));
      payload.portfolio = arr;
    }
    const r = await api('/api/config', { method: 'PUT', body: payload });
    const note = $('#note-' + key);
    if (r.status === 200) {
      state.config = r.data.config;
      note.textContent = 'Сохранено ✓';
      note.className = 'save-note ok';
    } else {
      note.textContent = r.data.error || 'Ошибка сохранения.';
      note.className = 'save-note err';
    }
    setTimeout(() => { note.textContent = ''; }, 4000);
  }

  $$('[data-save]').forEach(b => b.addEventListener('click', () => saveTab(b.dataset.save)));

  /* ---------------- пользователи ---------------- */
  async function loadUsers() {
    const r = await api('/api/users');
    if (r.status !== 200) return;
    const tb = $('#users-table tbody');
    tb.innerHTML = '';
    const roleNames = { owner: 'Владелец', admin: 'Администратор', editor: 'Редактор' };
    r.data.users.forEach(u => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${esc(u.login)}</td>
        <td><select data-role-for="${u.id}">
          ${['owner', 'admin', 'editor'].map(x => `<option value="${x}" ${x === u.role ? 'selected' : ''}>${roleNames[x]}</option>`).join('')}
        </select></td>
        <td>${u.totp_enabled ? 'вкл' : 'выкл'}</td>
        <td>${u.blocked ? '<span class="bad">заблокирован</span>' : '<span class="ok">активен</span>'}</td>
        <td>${u.last_login_at ? new Date(u.last_login_at).toLocaleString('ru-RU') : '—'}</td>
        <td>
          <button class="btn btn-ghost btn-sm" data-block="${u.id}" data-blocked="${u.blocked ? 1 : 0}">${u.blocked ? 'Разблокировать' : 'Заблокировать'}</button>
          <button class="btn btn-ghost btn-sm" data-del="${u.id}">Удалить</button>
        </td>`;
      tb.appendChild(tr);
    });

    $$('[data-role-for]', tb).forEach(sel => sel.onchange = () => {
      elevate(async () => {
        const r2 = await api('/api/users', { method: 'PATCH', body: { id: sel.dataset.roleFor, action: 'role', role: sel.value } });
        if (r2.status !== 200) alert(r2.data.error || 'Ошибка');
        loadUsers();
      });
    });
    $$('[data-block]', tb).forEach(b => b.onclick = () => {
      const block = b.dataset.blocked === '0';
      elevate(async () => {
        const r2 = await api('/api/users', { method: 'PATCH', body: { id: b.dataset.block, action: block ? 'block' : 'unblock' } });
        if (r2.status !== 200) alert(r2.data.error || 'Ошибка');
        loadUsers();
      });
    });
    $$('[data-del]', tb).forEach(b => b.onclick = () => {
      elevate(async () => {
        if (!confirm('Удалить пользователя? Все его сессии будут закрыты.')) return;
        const r2 = await api('/api/users', { method: 'DELETE', body: { id: b.dataset.del } });
        if (r2.status !== 200) alert(r2.data.error || 'Ошибка');
        loadUsers();
      });
    });
  }

  $('#btn-user-create').addEventListener('click', () => {
    elevate(async () => {
      const r = await api('/api/users', {
        method: 'POST',
        body: { login: $('#new-login').value.trim(), password: $('#new-pass').value, role: $('#new-role').value },
      });
      if (r.status !== 201) { alert(r.data.error || 'Ошибка'); return; }
      $('#new-login').value = ''; $('#new-pass').value = '';
      showTotp(r.data);
      loadUsers();
    });
  });

  /* ---------------- безопасность ---------------- */
  async function loadSecurity() {
    const [sess, logins, audit, settings] = await Promise.all([
      api('/api/security?type=sessions'),
      api('/api/security?type=logins'),
      api('/api/security?type=audit'),
      api('/api/security?type=settings'),
    ]);

    const userMap = {};
    const uR = await api('/api/users');
    if (uR.status === 200) uR.data.users.forEach(u => { userMap[u.id] = u.login; });

    const stb = $('#sessions-table tbody');
    stb.innerHTML = '';
    (sess.data.sessions || []).forEach(s => {
      const tr = document.createElement('tr');
      if (s.id === sess.data.current) tr.className = 'current-row';
      tr.innerHTML = `
        <td>${esc(userMap[s.user_id] || s.user_id)}${s.id === sess.data.current ? ' <span class="chip-mini">текущая</span>' : ''}</td>
        <td>${esc(s.ip)}</td>
        <td class="ua">${esc((s.ua || '').slice(0, 60))}</td>
        <td>${new Date(s.created_at).toLocaleString('ru-RU')}</td>
        <td>${new Date(s.last_seen_at).toLocaleString('ru-RU')}</td>
        <td>${s.revoked_at ? '<span class="muted">отозвана</span>' : (s.id === sess.data.current ? '' : `<button class="btn btn-ghost btn-sm" data-revoke="${esc(s.id)}">Отозвать</button>`)}</td>`;
      stb.appendChild(tr);
    });
    $$('[data-revoke]', stb).forEach(b => b.onclick = () => elevate(async () => {
      await api('/api/security', { method: 'POST', body: { action: 'revoke_session', id: b.dataset.revoke } });
      loadSecurity();
    }));

    const ltb = $('#logins-table tbody');
    ltb.innerHTML = '';
    (logins.data.attempts || []).slice(0, 60).forEach(a => {
      const tr = document.createElement('tr');
      const reasons = { bad_credentials: 'неверный пароль', '2fa': 'неверный 2FA-код', locked: 'блокировка', blocked: 'заблокирован', reauth: 'повторная проверка', password_change: 'смена пароля', totp: 'резервный код', backup: 'резервный код', '': '' };
      tr.innerHTML = `
        <td>${new Date(a.created_at).toLocaleString('ru-RU')}</td>
        <td>${esc(a.login)}</td>
        <td>${esc(a.ip)}</td>
        <td>${a.success ? '<span class="ok">успешно</span>' : '<span class="bad">отказ</span>'} <span class="muted">${esc(reasons[a.reason] || a.reason || '')}</span></td>`;
      ltb.appendChild(tr);
    });

    const atb = $('#audit-table tbody');
    atb.innerHTML = '';
    (audit.data.audit || []).slice(0, 60).forEach(a => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${new Date(a.created_at).toLocaleString('ru-RU')}</td>
        <td>${esc(userMap[a.user_id] || '—')}</td>
        <td>${esc(a.action)}</td>
        <td class="ua">${esc(JSON.stringify(a.details))}</td>
        <td>${esc(a.ip)}</td>`;
      atb.appendChild(tr);
    });

    if (settings.data.settings) $('#notify-webhook').value = settings.data.settings.notify_webhook || '';
  }

  async function markSeen() {
    await api('/api/security', { method: 'POST', body: { action: 'mark_seen' } });
    $('#alert-dot').hidden = true;
  }

  $('#btn-revoke-others').addEventListener('click', () => {
    elevate(async () => {
      await api('/api/security', { method: 'POST', body: { action: 'revoke_all_others' } });
      loadSecurity();
    });
  });

  $('#btn-save-webhook').addEventListener('click', () => {
    elevate(async () => {
      const r = await api('/api/security', { method: 'POST', body: { action: 'settings', notify_webhook: $('#notify-webhook').value.trim() } });
      if (r.status === 200) alert('Сохранено.');
      else alert(r.data.error || 'Ошибка');
    });
  });

  /* ---------------- кнопки шапки ---------------- */
  $('#btn-logout').addEventListener('click', async () => {
    await api('/api/logout', { method: 'POST', body: {} });
    showLogin();
  });

  $('#btn-password').addEventListener('click', () => {
    showModal('Смена пароля', `
      <label>Текущий пароль <input type="password" id="pw-old" autocomplete="current-password"></label>
      <label>Новый пароль (от 10 символов) <input type="password" id="pw-new" autocomplete="new-password"></label>
      <label>Повторите новый <input type="password" id="pw-new2" autocomplete="new-password"></label>
      <p class="err" id="pw-err"></p>
    `, [
      {
        label: 'Сменить', cls: 'btn-red', onClick: async (close) => {
          const n = $('#pw-new').value;
          if (n !== $('#pw-new2').value) { $('#pw-err').textContent = 'Пароли не совпадают.'; return; }
          const r = await api('/api/password', { method: 'POST', body: { oldPassword: $('#pw-old').value, newPassword: n } });
          if (r.status === 200) { close(); alert('Пароль изменён. Остальные сессии завершены.'); }
          else $('#pw-err').textContent = r.data.error || 'Ошибка';
        }
      },
      { label: 'Отмена' },
    ]);
  });

  $('#btn-totp').addEventListener('click', () => {
    elevate(async () => {
      const r = await api('/api/totp', { method: 'POST', body: {} });
      if (r.status === 200) showTotp(r.data);
      else alert(r.data.error || 'Ошибка');
    });
  });

  /* экспорт config.js (для статичного хостинга без бэкенда) */
  $('#btn-export').addEventListener('click', () => {
    const body = 'window.SITE_CONFIG = ' + JSON.stringify(state.config, null, 2) + ';\n';
    const blob = new Blob([body], { type: 'text/javascript;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'config.js';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(a.href);
  });

  /* ---------------- старт ---------------- */
  async function enterPanel() {
    const r = await api('/api/session');
    if (!r.data.user) { showLogin(); return; }
    state.user = r.data.user;
    state.csrf = r.data.csrf;
    state.elevated = !!r.data.elevated;
    $('#user-chip').textContent = `${state.user.login} · ${({ owner: 'владелец', admin: 'администратор', editor: 'редактор' })[state.user.role]}`;
    $('#btn-export').hidden = state.user.role === 'editor';
    showView('view-panel');
    buildTabs();
    const cR = await api('/api/config');
    if (cR.status === 200) { state.config = cR.data.config; state.editable = cR.data.editable; fillConfigForms(); }
    if (state.user.role === 'owner') {
      const lR = await api('/api/security?type=logins');
      if (lR.status === 200 && lR.data.unseen > 0) $('#alert-dot').hidden = false;
    }
  }

  async function init() {
    const s = await api('/api/setup');
    if (s.data && s.data.needsSetup) {
      $('#link-setup').hidden = false;
      if (s.data.setupKeyRequired) $('#wrap-setup-key').hidden = false;
    }
    const r = await api('/api/session');
    if (r.data.user) await enterPanel();
    else showLogin();
  }

  init();
})();
