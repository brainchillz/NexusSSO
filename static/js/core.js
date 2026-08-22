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

// ─── Passkeys ───────────────────────────────────────────
// Only ever reached when /api/me advertises `passkeys`. With the feature off
// the issuer has no such routes and none of this runs.

const b64urlToBytes = (s) => {
  const pad = s.replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(pad + '='.repeat((4 - pad.length % 4) % 4));
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
};

const bytesToB64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// The browser wants ArrayBuffers where the server sent base64url strings.
function decodeRequestOptions(o) {
  o.challenge = b64urlToBytes(o.challenge);
  (o.allowCredentials || []).forEach((c) => { c.id = b64urlToBytes(c.id); });
  return o;
}

function decodeCreationOptions(o) {
  o.challenge = b64urlToBytes(o.challenge);
  o.user.id = b64urlToBytes(o.user.id);
  (o.excludeCredentials || []).forEach((c) => { c.id = b64urlToBytes(c.id); });
  return o;
}

const encodeCredential = (cred) => ({
  id: cred.id,
  rawId: bytesToB64url(cred.rawId),
  type: cred.type,
  clientExtensionResults: cred.getClientExtensionResults(),
  response: Object.fromEntries(
    ['clientDataJSON', 'attestationObject', 'authenticatorData',
     'signature', 'userHandle']
      .filter((k) => cred.response[k])
      .map((k) => [k, bytesToB64url(cred.response[k])])),
});

async function doPasskeyLogin() {
  const err = $('login-err');
  err.hidden = true;
  try {
    const options = decodeRequestOptions(
      await api('/api/passkeys/login/options', { method: 'POST' }));
    const assertion = await navigator.credentials.get({ publicKey: options });
    await api('/api/passkeys/login/verify',
              jsonPost({ credential: encodeCredential(assertion) }));
  } catch (ex) {
    // An abort is the visitor dismissing the platform prompt, not a failure.
    if (ex.name === 'NotAllowedError' || ex.name === 'AbortError') return;
    err.textContent = ex.message;
    err.hidden = false;
    return;
  }
  // Same handoff the password path takes.
  try {
    const r = await api('/api/sso/resume');
    if (r.redirect) { location.href = r.redirect; return; }
  } catch (ex) { /* nothing pending */ }
  start();
}

async function addPasskey() {
  try {
    const options = decodeCreationOptions(
      await api('/api/passkeys/register/options', { method: 'POST' }));
    const created = await navigator.credentials.create({ publicKey: options });
    const name = (prompt('Name this passkey', 'my device') || '').trim();
    await api('/api/passkeys/register/verify',
              jsonPost({ credential: encodeCredential(created), name }));
  } catch (ex) {
    if (ex.name === 'NotAllowedError' || ex.name === 'AbortError') return;
    alert(ex.message);
    return;
  }
  loadPasskeys();
}

async function removePasskey(id, name) {
  if (!confirm(`Remove the passkey "${name}"? That device will no longer sign you in.`)) return;
  await api('/api/passkeys/' + encodeURIComponent(id), { method: 'DELETE' });
  loadPasskeys();
}

function renderPasskeys(items) {
  const rows = $('passkey-rows');
  rows.textContent = '';
  $('passkey-empty').hidden = items.length > 0;
  for (const k of items) {
    const tr = document.createElement('tr');
    const name = document.createElement('td');
    name.textContent = k.name;
    const created = document.createElement('td');
    created.textContent = k.created
      ? new Date(k.created * 1000).toLocaleDateString() : '';
    const actions = document.createElement('td');
    actions.className = 'actions';
    const del = document.createElement('button');
    del.className = 'btn danger';
    del.type = 'button';
    del.textContent = 'Remove';
    del.addEventListener('click', () => removePasskey(k.id, k.name));
    actions.appendChild(del);
    tr.append(name, created, actions);
    rows.appendChild(tr);
  }
}

async function loadPasskeys() {
  const r = await api('/api/passkeys');
  renderPasskeys(r.passkeys || []);
}

// ─── Invitations ────────────────────────────────────────

async function loadInvites() {
  const r = await api('/api/invites');
  const rows = $('invite-rows');
  rows.textContent = '';
  const items = r.invites || [];
  $('invite-empty').hidden = items.length > 0;
  for (const i of items) {
    const tr = document.createElement('tr');
    const name = document.createElement('td');
    name.className = 'mono';
    name.textContent = i.username;
    const role = document.createElement('td');
    role.textContent = i.role === 'admin' ? 'administrator' : 'person';
    const exp = document.createElement('td');
    exp.textContent = Math.max(0, Math.round(i.expires_in / 60)) + ' min';
    const act = document.createElement('td');
    act.className = 'actions';
    const del = document.createElement('button');
    del.className = 'btn danger';
    del.type = 'button';
    del.textContent = 'Revoke';
    del.addEventListener('click', async () => {
      await api('/api/invites/' + encodeURIComponent(i.id), { method: 'DELETE' });
      loadInvites();
    });
    act.appendChild(del);
    tr.append(name, role, exp, act);
    rows.appendChild(tr);
  }
}

function openInvite() {
  $('invite-err').hidden = true;
  $('invite-form').hidden = false;
  $('invite-result').hidden = true;
  $('invite-form').reset();
  $('invite-backdrop').hidden = false;
  $('i-name').focus();
}

const closeInvite = () => { $('invite-backdrop').hidden = true; loadInvites(); };

async function submitInvite(e) {
  e.preventDefault();
  const err = $('invite-err');
  err.hidden = true;
  let r;
  try {
    r = await api('/api/invites', jsonPost({
      username: $('i-name').value.trim(),
      role: $('i-role').value,
    }));
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
    return;
  }
  // Shown once and never again — the server keeps only a hash.
  $('invite-link').textContent =
    `${location.origin}/?join=${encodeURIComponent(r.code)}`;
  $('invite-form').hidden = true;
  $('invite-result').hidden = false;
}

// ─── Redeeming an invitation ────────────────────────────

async function showJoin(code) {
  $('login-screen').hidden = true;
  $('app').hidden = true;
  $('join-screen').hidden = false;
  const err = $('join-err');
  try {
    // Opens the invitation and puts it in the session. Nothing is consumed,
    // so a reload or a mistyped password costs nothing.
    const info = await api('/api/join/begin', jsonPost({ code }));
    $('join-who').innerHTML = 'Setting up <b></b>';
    $('join-who').querySelector('b').textContent = info.username;
    // Only offer a passkey where the browser can actually make one.
    $('join-passkey-block').hidden = !window.PublicKeyCredential;
    $('join-pass').focus();
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
    $('join-form').querySelector('button').disabled = true;
  }
}

async function doJoin(e) {
  e.preventDefault();
  const err = $('join-err');
  err.hidden = true;
  const pw = $('join-pass').value;
  if (pw !== $('join-pass2').value) {
    err.textContent = 'Those two passwords do not match';
    err.hidden = false;
    return;
  }

  const body = { password: pw };
  const wantPasskey = !$('join-passkey-block').hidden && $('join-want-passkey').checked;
  if (wantPasskey) {
    try {
      const options = decodeCreationOptions(await api('/api/join/options',
                                                      { method: 'POST' }));
      const created = await navigator.credentials.create({ publicKey: options });
      body.credential = encodeCredential(created);
      body.name = 'this device';
    } catch (ex) {
      // Declining the platform prompt should not cost them the account —
      // fall through and set up with the password alone.
      if (ex.name !== 'NotAllowedError' && ex.name !== 'AbortError') {
        err.textContent = ex.message;
        err.hidden = false;
        return;
      }
    }
  }

  try {
    await api('/api/join/verify', jsonPost(body));
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
    return;
  }
  // Signed in already — drop the code from the address bar before anything
  // else can see it, then continue exactly like any other sign-in.
  history.replaceState(null, '', location.pathname);
  $('join-screen').hidden = true;
  try {
    const r = await api('/api/sso/resume');
    if (r.redirect) { location.href = r.redirect; return; }
  } catch (ex) { /* nothing pending */ }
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
      role: $('u-role').value,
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
  $('brand-sub').textContent =
    `${me.user}${me.is_admin ? '' : ' (person)'} · ${me.fqdn} · v${me.version}`;

  // Administration is hidden from an ordinary account. This is presentation
  // only — the server refuses these routes with a 403 regardless of what the
  // page chooses to draw.
  const jobs = [];
  for (const id of ['apps-panel', 'codes-panel', 'people-panel', 'key-panel']) {
    $(id).hidden = !me.is_admin;
  }
  $('invite-panel').hidden = !(me.is_admin && me.passkeys);
  if (me.is_admin) jobs.push(loadAudiences(), loadCodes(), loadUsers(), loadKey());
  if (!$('invite-panel').hidden) jobs.push(loadInvites());

  // Passkeys need a secure context; without one the button would only ever
  // throw, so do not offer it.
  $('passkey-panel').hidden = !(me.passkeys && window.PublicKeyCredential);
  if (!$('passkey-panel').hidden) jobs.push(loadPasskeys());
  await Promise.all(jobs);
}

async function boot() {
  applyTheme();
  $('login-form').addEventListener('submit', doLogin);
  $('passkey-btn').addEventListener('click', doPasskeyLogin);
  $('passkey-add').addEventListener('click', addPasskey);
  $('invite-btn').addEventListener('click', openInvite);
  $('invite-cancel').addEventListener('click', closeInvite);
  $('invite-close').addEventListener('click', closeInvite);
  $('invite-done').addEventListener('click', closeInvite);
  $('invite-form').addEventListener('submit', submitInvite);
  $('join-form').addEventListener('submit', doJoin);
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

  // An invitation link is a distinct entry point: the visitor has no account
  // yet, so there is nothing for start() to load.
  const join = new URLSearchParams(location.search).get('join');
  if (join) { showJoin(join); return; }

  try {
    await start();
  } catch (ex) {
    // /sso/authorize renders this page for a signed-out visitor; the audience
    // it was heading for is in the query string.
    const aud = new URLSearchParams(location.search).get('aud');
    showLogin(aud);
    // api() throws away the body of a non-2xx, and the passkey flag rides on
    // the signed-out 401. Read it directly.
    try {
      const body = await fetch('/api/me').then((r) => r.json());
      $('passkey-login').hidden = !(body.passkeys && window.PublicKeyCredential);
    } catch (e) { /* leave the button hidden */ }
  }
}

document.addEventListener('DOMContentLoaded', boot);
