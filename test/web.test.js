// Interface web: páginas com CSP própria, sessão por cookie HttpOnly e proteção contra CSRF.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeApp, register, login, PW } from './helpers.js';
import { WEB_CSP } from '../src/routes/web.js';
import { readCookie, serializeSessionCookie, sessionCookieName } from '../src/http.js';

const WEB = { 'x-cofre-web': '1' };

async function webLogin(app, email) {
  await register(app, email);
  const r = await app.inject({ method: 'POST', url: '/api/v1/auth/login', headers: WEB, payload: { email, password: PW } });
  assert.equal(r.statusCode, 200, r.body);
  const set = r.headers['set-cookie'];
  const value = readCookie(String(set).split(';')[0], 'cofre_sid');
  return { r, set: String(set), cookie: `cofre_sid=${value}` };
}

test('páginas servidas com CSP só-própria-origem; API continua com CSP fechada', async () => {
  const { app } = await makeApp();
  for (const [url, type] of [['/', 'text/html'], ['/app.js', 'text/javascript'], ['/app.css', 'text/css']]) {
    const r = await app.inject({ url });
    assert.equal(r.statusCode, 200, url);
    assert.ok(r.headers['content-type'].startsWith(type), url);
    assert.equal(r.headers['content-security-policy'], WEB_CSP, url);
    assert.equal(r.headers['x-frame-options'], 'DENY');
  }
  assert.doesNotMatch(WEB_CSP, /unsafe-inline|unsafe-eval|\*/);
  const api = await app.inject({ url: '/api/v1/me' });
  assert.match(api.headers['content-security-policy'], /^default-src 'none'/);
  const html = (await app.inject({ url: '/' })).body;
  assert.doesNotMatch(html, /<script>|\sstyle=|\son[a-z]+=/i, 'nada inline que a CSP bloquearia');
});

test('login web grava cookie HttpOnly/SameSite=Strict e não devolve o token no corpo', async () => {
  const { app } = await makeApp();
  const { r, set, cookie } = await webLogin(app, 'web@ex.com');
  assert.equal(r.json().token, undefined);
  assert.ok(r.json().expiresAt);
  assert.match(set, /HttpOnly/);
  assert.match(set, /SameSite=Strict/);
  assert.match(set, /Path=\//);
  const me = await app.inject({ url: '/api/v1/me', headers: { cookie } });
  assert.equal(me.statusCode, 200);
  assert.equal(me.json().email, 'web@ex.com');
});

test('login por API (sem header web) continua devolvendo token e não grava cookie', async () => {
  const { app } = await makeApp();
  await register(app, 'api@ex.com');
  const r = await login(app, 'api@ex.com');
  assert.equal(r.statusCode, 200);
  assert.match(r.json().token, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(r.headers['set-cookie'], undefined);
});

test('CSRF: com cookie, POST/DELETE sem o header web ou de outro site são recusados', async () => {
  const { app } = await makeApp();
  const { cookie } = await webLogin(app, 'csrf@ex.com');
  const up = (headers) => app.inject({
    method: 'POST', url: '/api/v1/files', payload: Buffer.from('ola'),
    headers: { cookie, 'content-type': 'application/octet-stream', 'x-file-name': 'a.txt', ...headers },
  });
  const sem = await up({});
  assert.equal(sem.statusCode, 403);
  assert.equal(sem.json().error, 'csrf_rejected');
  assert.equal((await up({ ...WEB, 'sec-fetch-site': 'cross-site' })).statusCode, 403);
  assert.equal((await up({ ...WEB, 'sec-fetch-site': 'same-site' })).statusCode, 403);
  assert.equal((await up({ 'x-cofre-web': 'true' })).statusCode, 403);
  const ok = await up({ ...WEB, 'sec-fetch-site': 'same-origin' });
  assert.equal(ok.statusCode, 201, ok.body);
  // logout é POST: também protegido
  const out = await app.inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie } });
  assert.equal(out.statusCode, 403);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: { cookie } })).statusCode, 200, 'sessão segue viva');
});

test('login web vindo de outro site é recusado (anti login-CSRF)', async () => {
  const { app } = await makeApp();
  await register(app, 'lc@ex.com');
  const r = await app.inject({ method: 'POST', url: '/api/v1/auth/login', headers: { ...WEB, 'sec-fetch-site': 'cross-site' }, payload: { email: 'lc@ex.com', password: PW } });
  assert.equal(r.statusCode, 403);
  assert.equal(r.headers['set-cookie'], undefined);
});

test('logout web revoga a sessão e apaga o cookie', async () => {
  const { app } = await makeApp();
  const { cookie } = await webLogin(app, 'out@ex.com');
  const r = await app.inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie, ...WEB, 'sec-fetch-site': 'same-origin' } });
  assert.equal(r.statusCode, 204);
  assert.match(String(r.headers['set-cookie']), /^cofre_sid=; .*Max-Age=0/);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: { cookie } })).statusCode, 401);
});

test('Authorization presente e inválido não cai para o cookie', async () => {
  const { app } = await makeApp();
  const { cookie } = await webLogin(app, 'mix@ex.com');
  const r = await app.inject({ url: '/api/v1/me', headers: { cookie, authorization: 'Bearer lixo' } });
  assert.equal(r.statusCode, 401);
  const bad = await app.inject({ url: '/api/v1/me', headers: { cookie: 'cofre_sid=nao-e-um-token' } });
  assert.equal(bad.statusCode, 401);
});

test('troca de senha invalida também as sessões web', async () => {
  const { app } = await makeApp();
  const a = await webLogin(app, 'ep@ex.com');
  const b = await app.inject({ method: 'POST', url: '/api/v1/auth/login', headers: WEB, payload: { email: 'ep@ex.com', password: PW } });
  const cookieB = `cofre_sid=${readCookie(String(b.headers['set-cookie']).split(';')[0], 'cofre_sid')}`;
  const r = await app.inject({
    method: 'POST', url: '/api/v1/auth/password', headers: { cookie: a.cookie, ...WEB },
    payload: { currentPassword: PW, newPassword: 'outra frase bem comprida aqui' },
  });
  assert.equal(r.statusCode, 204, r.body);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: { cookie: cookieB } })).statusCode, 401);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: { cookie: a.cookie } })).statusCode, 200);
});

test('preflight CORS de origem não listada não libera o header web', async () => {
  const { app } = await makeApp();
  const r = await app.inject({
    method: 'OPTIONS', url: '/api/v1/files',
    headers: { origin: 'https://malicioso.example', 'access-control-request-method': 'POST', 'access-control-request-headers': 'x-cofre-web' },
  });
  assert.equal(r.headers['access-control-allow-origin'], undefined);
  assert.doesNotMatch(String(r.headers['access-control-allow-headers'] ?? ''), /x-cofre-web/i);
});

test('cookie com TLS/produção usa Secure e prefixo __Host-', () => {
  assert.equal(sessionCookieName(true), '__Host-cofre_sid');
  assert.equal(sessionCookieName(false), 'cofre_sid');
  assert.match(serializeSessionCookie('__Host-cofre_sid', 'x', 10, true), /; Secure$/);
  assert.doesNotMatch(serializeSessionCookie('cofre_sid', 'x', 10, false), /Secure/);
  assert.equal(readCookie('a=1; cofre_sid=abc; b=2', 'cofre_sid'), 'abc');
  assert.equal(readCookie('xcofre_sid=abc', 'cofre_sid'), null);
  assert.equal(readCookie(undefined, 'cofre_sid'), null);
});

test('cookie de sessão repetido (cookie tossing) é recusado em vez de escolher um', async () => {
  const { app } = await makeApp();
  const a = await webLogin(app, 'vitima@ex.com');
  const b = await webLogin(app, 'atacante@ex.com');
  const r = await app.inject({ url: '/api/v1/me', headers: { cookie: `${b.cookie}; ${a.cookie}` } });
  assert.equal(r.statusCode, 401);
  assert.equal(readCookie('cofre_sid=a; x=1; cofre_sid=b', 'cofre_sid'), null);
});

test('atrás de proxy reverso (TRUST_PROXY) o cookie já sai com __Host- e Secure', async () => {
  const { app } = await makeApp({ env: { TRUST_PROXY: '127.0.0.1' } });
  await register(app, 'px@ex.com');
  const r = await app.inject({ method: 'POST', url: '/api/v1/auth/login', headers: WEB, payload: { email: 'px@ex.com', password: PW } });
  assert.match(String(r.headers['set-cookie']), /^__Host-cofre_sid=[A-Za-z0-9_-]{43}; .*; Secure$/);
});

test('nome de arquivo com 200 caracteres não latinos é aceito', async () => {
  const { app } = await makeApp();
  const { cookie } = await webLogin(app, 'cjk@ex.com');
  for (const ch of ['文', '😀']) {
    const name = ch.repeat(196) + '.txt';
    const r = await app.inject({
      method: 'POST', url: '/api/v1/files', payload: Buffer.from('ola'),
      headers: { cookie, ...WEB, 'content-type': 'application/octet-stream', 'x-file-name': encodeURIComponent(name) },
    });
    assert.equal(r.statusCode, 201, r.body);
    assert.equal(r.json().name, name);
  }
});
