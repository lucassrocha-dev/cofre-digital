// Cofre Digital — interface web. Sem dependências. Todo texto vindo do servidor entra via textContent
// (nunca innerHTML), e o token de sessão fica só no cookie HttpOnly: este script nunca o vê.
'use strict';

const API = '/api/v1';
const MAX_UPLOAD = 5 * 1024 * 1024;
const $ = (id) => document.getElementById(id);

// ---------- chamadas à API ----------
async function api(method, path, { json, body, headers = {} } = {}) {
  const h = { 'x-cofre-web': '1', ...headers };
  if (json !== undefined) { h['content-type'] = 'application/json'; body = JSON.stringify(json); }
  let res;
  try {
    res = await fetch(API + path, { method, headers: h, body, credentials: 'same-origin', cache: 'no-store' });
  } catch {
    return { status: 0, data: { message: 'Sem conexão com o servidor.' } };
  }
  const type = res.headers.get('content-type') || '';
  const data = type.includes('application/json') ? await res.json().catch(() => ({})) : null;
  if (res.status === 429) {
    const s = res.headers.get('retry-after');
    return { status: 429, data: { message: `Muitas tentativas. Aguarde ${s ? s + ' s' : 'um pouco'} e tente de novo.` } };
  }
  return { status: res.status, data, res };
}

// ---------- mensagens ----------
function say(el, text, kind = 'error', details = null) {
  el.className = `msg ${kind}`;
  el.textContent = text || '';
  if (Array.isArray(details) && details.length) {
    const ul = document.createElement('ul');
    for (const d of details) { const li = document.createElement('li'); li.textContent = String(d); ul.append(li); }
    el.append(ul);
  }
}
const busy = (form, on) => form.querySelectorAll('button, input').forEach((e) => { e.disabled = on; });

// ---------- telas ----------
function clearFiles() {
  $('rows').replaceChildren();
  $('table').hidden = true;
  $('empty').hidden = true;
  $('count').textContent = '';
  say($('files-msg'), '');
}

function showAuth(message) {
  clearFiles(); // nada do usuário anterior fica no DOM
  $('totp-field').hidden = true;
  $('files-view').hidden = true;
  $('session').hidden = true;
  $('auth-view').hidden = false;
  selectTab('login');
  if (message) say($('auth-msg'), message);
  $('login-form').elements.email.focus();
}

async function showFiles(me) {
  $('auth-view').hidden = true;
  $('session-email').textContent = me.email;
  $('session').hidden = false;
  $('files-view').hidden = false;
  say($('files-msg'), '');
  $('files-title').focus();
  await loadFiles();
}

function selectTab(which) {
  const login = which === 'login';
  $('tab-login').setAttribute('aria-selected', String(login));
  $('tab-register').setAttribute('aria-selected', String(!login));
  $('login-form').hidden = !login;
  $('register-form').hidden = login;
  say($('auth-msg'), '');
}

const sessionLost = () => showAuth('Sua sessão terminou. Entre novamente.');

// ---------- entrar / cadastrar / sair ----------
async function onLogin(ev) {
  ev.preventDefault();
  const f = ev.target;
  const payload = { email: f.elements.email.value.trim(), password: f.elements.password.value };
  const code = f.elements.totp.value.trim();
  // 6 dígitos = autenticador; qualquer outra coisa = código de recuperação.
  if (!$('totp-field').hidden && code) {
    if (/^[0-9]{6}$/.test(code)) payload.totp = code; else payload.recoveryCode = code;
  }
  if (!payload.email || !payload.password) return say($('auth-msg'), 'Informe e-mail e senha.');

  busy(f, true);
  const r = await api('POST', '/auth/login', { json: payload });
  busy(f, false);

  if (r.status === 200) {
    f.reset();
    $('totp-field').hidden = true;
    return boot(true);
  }
  if (r.data?.error === 'mfa_required') {
    $('totp-field').hidden = false;
    f.elements.totp.focus();
    return say($('auth-msg'), 'Digite o código de 6 dígitos do seu app autenticador (ou um código de recuperação).', 'ok');
  }
  f.elements.password.value = '';
  f.elements.totp.value = '';
  say($('auth-msg'), r.data?.message || 'Não foi possível entrar.');
}

async function onRegister(ev) {
  ev.preventDefault();
  const f = ev.target;
  const email = f.elements.email.value.trim();
  const password = f.elements.password.value;
  if (!email || !password) return say($('auth-msg'), 'Informe e-mail e senha.');

  busy(f, true);
  const r = await api('POST', '/auth/register', { json: { email, password } });
  busy(f, false);

  if (r.status === 202) {
    f.reset();
    selectTab('login');
    $('login-form').elements.email.value = email;
    $('login-form').elements.password.focus();
    return say($('auth-msg'), 'Pronto. Agora entre com seu e-mail e senha.', 'ok');
  }
  say($('auth-msg'), r.data?.message || 'Não foi possível criar a conta.', 'error', r.data?.details);
}

async function onLogout() {
  const btn = $('logout');
  btn.disabled = true;
  const r = await api('POST', '/auth/logout');
  btn.disabled = false;
  // Só diz "saiu" se o servidor encerrou a sessão (204) ou ela já não existia (401).
  if (r.status !== 204 && r.status !== 401) {
    return say($('files-msg'), r.data?.message || 'Não foi possível sair. Tente de novo.');
  }
  showAuth();
  say($('auth-msg'), 'Você saiu.', 'ok');
}

// ---------- arquivos ----------
const TYPES = { 'application/pdf': 'PDF', 'image/png': 'PNG', 'image/jpeg': 'JPEG', 'text/plain': 'Texto' };
const fmtSize = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const fmtDate = (iso) => new Date(iso).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' });

function cell(text, cls) {
  const td = document.createElement('td');
  if (cls) td.className = cls;
  td.textContent = text;
  return td;
}
function button(text, cls, onClick, label) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = `btn btn-small ${cls}`;
  b.textContent = text;
  b.setAttribute('aria-label', label);
  // Trava o botão durante a ação: sem DELETE/download duplicado por clique duplo.
  b.addEventListener('click', async () => {
    if (b.disabled) return;
    b.disabled = true;
    try { await onClick(); } finally { b.disabled = false; }
  });
  return b;
}

async function loadFiles() {
  const r = await api('GET', '/files');
  if (r.status === 401) return sessionLost();
  if (r.status !== 200 || !Array.isArray(r.data)) {
    clearFiles();
    return say($('files-msg'), r.data?.message || 'Não foi possível listar os arquivos.');
  }

  const rows = $('rows');
  rows.replaceChildren();
  for (const f of r.data) {
    const tr = document.createElement('tr');
    const name = cell(f.name, 'name');
    if (!f.owned) {
      const b = document.createElement('span');
      b.className = 'badge';
      b.textContent = 'compartilhado comigo';
      name.append(b);
    }
    const actions = document.createElement('td');
    const box = document.createElement('div');
    box.className = 'actions';
    box.append(button('Baixar', 'btn-ghost', () => download(f), `Baixar ${f.name}`));
    if (f.owned) box.append(button('Excluir', 'btn-danger', () => remove(f), `Excluir ${f.name}`));
    actions.append(box);
    tr.append(name, cell(TYPES[f.mime] || f.mime, 'muted'), cell(fmtSize(f.size), 'muted'), cell(fmtDate(f.createdAt), 'muted'), actions);
    rows.append(tr);
  }
  const n = r.data.length;
  $('table').hidden = n === 0;
  $('empty').hidden = n !== 0;
  $('count').textContent = n === 1 ? '1 arquivo' : `${n} arquivos`;
}

let uploading = false;

async function upload(file) {
  const msg = $('files-msg');
  if (!file || uploading) return;
  if (file.size === 0) return say(msg, 'O arquivo está vazio.');
  if (file.size > MAX_UPLOAD) return say(msg, 'O arquivo passa de 5 MB.');

  const input = $('file-input');
  uploading = true;
  input.disabled = true;
  say(msg, `Criptografando e guardando "${file.name}"…`, 'ok');
  const r = await api('POST', '/files', {
    body: file,
    headers: { 'content-type': 'application/octet-stream', 'x-file-name': encodeURIComponent(file.name) },
  });
  uploading = false;
  input.disabled = false;
  input.value = '';
  if (r.status === 401) return sessionLost();
  if (r.status === 201) {
    say(msg, `"${r.data.name}" guardado com segurança.`, 'ok');
    return loadFiles();
  }
  say(msg, r.data?.message || 'Não foi possível guardar o arquivo.');
}

async function download(f) {
  const r = await api('GET', `/files/${encodeURIComponent(f.id)}/content`);
  if (r.status === 401) return sessionLost();
  if (r.status !== 200) return say($('files-msg'), r.data?.message || 'Não foi possível baixar.');
  const url = URL.createObjectURL(await r.res.blob());
  const a = document.createElement('a');
  a.href = url;
  a.download = f.name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

async function remove(f) {
  if (!window.confirm(`Excluir "${f.name}"? Isso não pode ser desfeito.`)) return;
  const r = await api('DELETE', `/files/${encodeURIComponent(f.id)}`);
  if (r.status === 401) return sessionLost();
  if (r.status !== 204) return say($('files-msg'), r.data?.message || 'Não foi possível excluir.');
  say($('files-msg'), `"${f.name}" foi excluído.`, 'ok');
  loadFiles();
}

// ---------- arrastar e soltar ----------
function setupDrop() {
  const zone = $('drop');
  const on = (e) => { e.preventDefault(); zone.classList.add('dragging'); };
  const off = (e) => { e.preventDefault(); zone.classList.remove('dragging'); };
  zone.addEventListener('dragenter', on);
  zone.addEventListener('dragover', on);
  zone.addEventListener('dragleave', off);
  zone.addEventListener('drop', (e) => { off(e); upload(e.dataTransfer.files[0]); });
  // Soltar fora da área não deve fazer o navegador abrir o arquivo.
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => e.preventDefault());
}

// ---------- início ----------
async function boot(afterLogin = false) {
  const r = await api('GET', '/me');
  if (r.status === 200) return showFiles(r.data);
  if (r.status === 401 && afterLogin) {
    // Login aceito, mas o navegador não devolveu o cookie (ex.: cookie Secure acessado por http://).
    return showAuth('O navegador não guardou a sessão. Acesse o Cofre pelo endereço HTTPS configurado.');
  }
  showAuth(r.status === 401 ? '' : (r.data?.message || 'Não foi possível falar com o servidor.'));
}

document.addEventListener('DOMContentLoaded', () => {
  $('tab-login').addEventListener('click', () => selectTab('login'));
  $('tab-register').addEventListener('click', () => selectTab('register'));
  $('login-form').addEventListener('submit', onLogin);
  // Trocar o e-mail esconde o campo de código pedido para a conta anterior.
  $('login-form').elements.email.addEventListener('input', () => { $('totp-field').hidden = true; $('login-form').elements.totp.value = ''; });
  $('register-form').addEventListener('submit', onRegister);
  $('logout').addEventListener('click', onLogout);
  $('file-input').addEventListener('change', (e) => upload(e.target.files[0]));
  setupDrop();
  boot();
});
