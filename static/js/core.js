'use strict';
const $ = (id) => document.getElementById(id);

async function api(path, opts) {
  const r = await fetch(path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || `Request failed (${r.status})`);
  return body;
}

const jsonPost = (data) => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(data),
});

// ─── Sign-in ────────────────────────────────────────────

function showLogin(pending) {
  $('app').hidden = true;
  $('login-screen').hidden = false;
  // When the visitor was bounced here by another app, name it — signing in to
  // an identity provider you did not deliberately visit is otherwise
  // disorienting.
  const target = $('login-target');
  if (pending) {
    target.innerHTML = 'Continue to <b></b>';
    target.querySelector('b').textContent = pending;
    target.hidden = false;
  } else {
    target.hidden = true;
  }
  $('login-user').focus();
}

async function doLogin(e) {
  e.preventDefault();
  const err = $('login-err');
  err.hidden = true;
  try {
    await api('/api/login', jsonPost({
      username: $('login-user').value.trim(),
      password: $('login-pass').value,
    }));
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
    $('login-pass').value = '';
    return;
  }
  // A sign-in that began at /sso/authorize resumes straight back to the app
  // that sent the visitor here.
  try {
    const r = await api('/api/sso/resume');
    if (r.redirect) { location.href = r.redirect; return; }
  } catch (ex) { /* nothing pending — fall through to the console */ }
  start();
}

async function doLogout() {
  try { await api('/api/logout', { method: 'POST' }); } catch (ex) {}
  location.href = '/';
}

// ─── Applications ───────────────────────────────────────

function renderAudiences(items) {
  const rows = $('aud-rows');
  rows.textContent = '';
  $('aud-empty').hidden = items.length > 0;
  for (const a of items) {
    const tr = document.createElement('tr');

    const id = document.createElement('td');
    id.className = 'mono';
    id.textContent = a.id;

    const name = document.createElement('td');
    name.textContent = a.name || a.id;

    const cb = document.createElement('td');
    cb.className = 'mono';
    cb.textContent = a.callback;

    const state = document.createElement('td');
    const span = document.createElement('span');
    span.className = 'state ' + (a.enabled === false ? 'off' : 'on');
    span.textContent = a.enabled === false ? 'disabled' : 'enabled';
    state.appendChild(span);

    const actions = document.createElement('td');
    actions.className = 'actions';
    const toggle = document.createElement('button');
    toggle.className = 'btn';
    toggle.type = 'button';
    toggle.textContent = a.enabled === false ? 'Enable' : 'Disable';
    toggle.addEventListener('click', () => setEnabled(a.id, a.enabled === false));
    const del = document.createElement('button');
    del.className = 'btn danger';
    del.type = 'button';
    del.textContent = 'Remove';
    del.addEventListener('click', () => removeAudience(a.id));
    actions.append(toggle, del);

    tr.append(id, name, cb, state, actions);
    rows.appendChild(tr);
  }
}

async function loadAudiences() {
  const r = await api('/api/audiences');
  renderAudiences(r.audiences || []);
}

async function setEnabled(id, enabled) {
  await api('/api/audiences/' + encodeURIComponent(id), jsonPost({ enabled }));
  loadAudiences();
}

async function removeAudience(id) {
  if (!confirm(`Remove "${id}"? It will no longer be able to receive a sign-in.`)) return;
  await api('/api/audiences/' + encodeURIComponent(id), { method: 'DELETE' });
  loadAudiences();
}

function openModal() {
  $('form-err').hidden = true;
  $('aud-form').reset();
  $('modal-backdrop').hidden = false;
  $('f-id').focus();
}

function closeModal() { $('modal-backdrop').hidden = true; }

async function submitAudience(e) {
  e.preventDefault();
  const err = $('form-err');
  err.hidden = true;
  try {
    await api('/api/audiences', jsonPost({
      id: $('f-id').value.trim(),
      name: $('f-name').value.trim(),
      callback: $('f-callback').value.trim(),
    }));
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
    return;
  }
  closeModal();
  loadAudiences();
}

// ─── Enrollment codes ───────────────────────────────────

async function loadCodes() {
  const r = await api('/api/enroll-codes');
  const rows = $('code-rows');
  rows.textContent = '';
  $('codes-panel').hidden = (r.codes || []).length === 0;
  for (const c of r.codes || []) {
    const tr = document.createElement('tr');
    const who = document.createElement('td');
    who.className = 'mono';
    who.textContent = c.audience_id;
    const exp = document.createElement('td');
    exp.className = 'mono';
    const mins = Math.max(0, Math.round(c.expires_in / 60));
    exp.textContent = mins + (mins === 1 ? ' minute' : ' minutes');
    const act = document.createElement('td');
    act.className = 'actions';
    const rev = document.createElement('button');
    rev.className = 'btn danger';
    rev.type = 'button';
    rev.textContent = 'Revoke';
    rev.addEventListener('click', async () => {
      await api('/api/enroll-codes/' + encodeURIComponent(c.id), { method: 'DELETE' });
      loadCodes();
    });
    act.appendChild(rev);
    tr.append(who, exp, act);
    rows.appendChild(tr);
  }
}

function openEnroll() {
  $('enroll-err').hidden = true;
  $('enroll-result').hidden = true;
  $('enroll-form').hidden = false;
  $('enroll-form').reset();
  $('enroll-backdrop').hidden = false;
  $('e-id').focus();
}

function closeEnroll() {
  $('enroll-backdrop').hidden = true;
  loadCodes();
  loadAudiences();
}

async function submitEnroll(e) {
  e.preventDefault();
  const err = $('enroll-err');
  err.hidden = true;
  let r;
  try {
    r = await api('/api/enroll-codes', jsonPost({
      audience_id: $('e-id').value.trim(),
      name: $('e-name').value.trim(),
    }));
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
    return;
  }
  const mins = Math.round(r.expires_in / 60);
  $('enroll-code').textContent =
    `${r.code}\n\nissuer: ${location.origin}\nvalid for: ${mins} minutes`;
  $('enroll-form').hidden = true;
  $('enroll-result').hidden = false;
}

// ─── People ─────────────────────────────────────────────

async function loadUsers() {
  const r = await api('/api/users');
  const rows = $('user-rows');
  rows.textContent = '';
  for (const name of r.users || []) {
    const tr = document.createElement('tr');
    const n = document.createElement('td');
    n.className = 'mono';
    n.textContent = name;
    const act = document.createElement('td');
    act.className = 'actions';
    if ((r.users || []).length > 1) {
      const del = document.createElement('button');
      del.className = 'btn danger';
      del.type = 'button';
      del.textContent = 'Remove';
      del.addEventListener('click', async () => {
        if (!confirm(`Remove "${name}"? They will no longer be able to sign in here.`)) return;
        await api('/api/users/' + encodeURIComponent(name), { method: 'DELETE' });
        loadUsers();
      });
      act.appendChild(del);
    }
    tr.append(n, act);
    rows.appendChild(tr);
  }
}

function openUser() {
  $('user-err').hidden = true;
  $('user-form').reset();
  $('user-backdrop').hidden = false;
  $('u-name').focus();
}

const closeUser = () => { $('user-backdrop').hidden = true; };

async function submitUser(e) {
  e.preventDefault();
  const err = $('user-err');
  err.hidden = true;
  try {
    await api('/api/users', jsonPost({
      username: $('u-name').value.trim(),
      password: $('u-pass').value,
    }));
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
    return;
  }
  closeUser();
  loadUsers();
}

// ─── Signing key ────────────────────────────────────────

async function loadKey() {
  const k = await api('/sso/jwks');
  $('keyblock').textContent =
    `<PREFIX>_SSO_ISSUER=${k.issuer}\n` +
    `<PREFIX>_SSO_PUBKEY=${k.key}\n` +
    `<PREFIX>_SSO_KID=${k.kid}\n` +
    `<PREFIX>_SSO_AUDIENCE=<the id registered above>`;
}

// ─── Theme ──────────────────────────────────────────────

function applyTheme() {
  const light = localStorage.getItem('theme') === 'light';
  document.documentElement.classList.toggle('theme-light', light);
  $('theme-btn').textContent = light ? 'Dark' : 'Light';
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', light ? '#f9f7f3' : '#1b1c1e');
}

function toggleTheme() {
  localStorage.setItem('theme',
    localStorage.getItem('theme') === 'light' ? 'dark' : 'light');
  applyTheme();
}

// ─── Boot ───────────────────────────────────────────────

async function start() {
  const me = await api('/api/me');
  $('login-screen').hidden = true;
  $('app').hidden = false;
  $('brand-sub').textContent = `${me.user} · ${me.fqdn} · v${me.version}`;
  await Promise.all([loadAudiences(), loadCodes(), loadUsers(), loadKey()]);
}

async function boot() {
  applyTheme();
  $('login-form').addEventListener('submit', doLogin);
  $('logout-btn').addEventListener('click', doLogout);
  $('theme-btn').addEventListener('click', toggleTheme);
  $('add-btn').addEventListener('click', openModal);
  $('enroll-btn').addEventListener('click', openEnroll);
  $('enroll-cancel').addEventListener('click', closeEnroll);
  $('enroll-close').addEventListener('click', closeEnroll);
  $('enroll-done').addEventListener('click', closeEnroll);
  $('enroll-form').addEventListener('submit', submitEnroll);
  $('user-btn').addEventListener('click', openUser);
  $('user-cancel').addEventListener('click', closeUser);
  $('user-close').addEventListener('click', closeUser);
  $('user-form').addEventListener('submit', submitUser);
  $('cancel-btn').addEventListener('click', closeModal);
  $('modal-close').addEventListener('click', closeModal);
  $('aud-form').addEventListener('submit', submitAudience);
  $('modal-backdrop').addEventListener('click', (e) => {
    if (e.target === $('modal-backdrop')) closeModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (!$('modal-backdrop').hidden) closeModal();
    if (!$('enroll-backdrop').hidden) closeEnroll();
    if (!$('user-backdrop').hidden) closeUser();
  });

  try {
    await start();
  } catch (ex) {
    // /sso/authorize renders this page for a signed-out visitor; the audience
    // it was heading for is in the query string.
    const aud = new URLSearchParams(location.search).get('aud');
    showLogin(aud);
  }
}

document.addEventListener('DOMContentLoaded', boot);
