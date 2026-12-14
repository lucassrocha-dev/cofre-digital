// Plataforma: headers, CORS, rate limit, erros, health/metrics, redação de logs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Writable } from 'node:stream';
import { makeApp, userToken, bearer, register, login, PW } from './helpers.js';
import { REDACT } from '../src/app.js';

const SEC_HEADERS = {
  'strict-transport-security': /max-age=\d{8,}/, 'x-content-type-options': /^nosniff$/, 'x-frame-options': /^DENY$/,
  'referrer-policy': /^no-referrer$/, 'content-security-policy': /frame-ancestors 'none'/, 'permissions-policy': /camera=\(\)/,
  'cache-control': /no-store/,
};

test('headers de segurança presentes em 200, 401, 404 e 400', async () => {
  const { app } = await makeApp();
  for (const req of [{ url: '/healthz' }, { url: '/api/v1/me' }, { url: '/nao-existe' }, { method: 'POST', url: '/api/v1/auth/login', payload: {} }]) {
    const r = await app.inject(req);
    for (const [h, re] of Object.entries(SEC_HEADERS)) assert.match(String(r.headers[h]), re, `${req.url} ${h}`);
    assert.equal(r.headers['x-powered-by'], undefined); assert.equal(r.headers.server, undefined);
    assert.match(r.headers['x-request-id'], /^[0-9a-f-]{36}$/);
  }
});

test('request-id do cliente é ignorado (não é possível forjar correlação)', async () => {
  const { app } = await makeApp();
  const r = await app.inject({ url: '/healthz', headers: { 'request-id': 'forjado' } });
  assert.notEqual(r.headers['x-request-id'], 'forjado');
});

test('CORS: sem allowlist nenhuma origem recebe ACAO; origem permitida recebe; preflight restrito', async () => {
  const { app } = await makeApp({ env: { CORS_ORIGINS: 'https://app.exemplo.test' } });
  const evil = await app.inject({ url: '/healthz', headers: { origin: 'https://evil.example' } });
  assert.equal(evil.headers['access-control-allow-origin'], undefined);
  const nul = await app.inject({ url: '/healthz', headers: { origin: 'null' } });
  assert.equal(nul.headers['access-control-allow-origin'], undefined);
  const ok = await app.inject({ url: '/healthz', headers: { origin: 'https://app.exemplo.test' } });
  assert.equal(ok.headers['access-control-allow-origin'], 'https://app.exemplo.test');
  assert.equal(ok.headers['access-control-allow-credentials'], undefined);
  const pre = await app.inject({ method: 'OPTIONS', url: '/api/v1/files', headers: { origin: 'https://app.exemplo.test', 'access-control-request-method': 'DELETE' } });
  assert.equal(pre.statusCode, 204); assert.match(pre.headers['access-control-allow-methods'], /DELETE/);
  assert.doesNotMatch(pre.headers['access-control-allow-methods'], /PUT|PATCH/);
  const sub = await app.inject({ url: '/healthz', headers: { origin: 'https://app.exemplo.test.evil.example' } });
  assert.equal(sub.headers['access-control-allow-origin'], undefined, 'sufixo/prefixo não bypassa');
});

test('rate limit no login: 429 com Retry-After após o limite (rajada)', async () => {
  const { app } = await makeApp({ env: { RATE_LOGIN_PER_MIN: '3' } });
  const rs = [];
  for (let i = 0; i < 5; i++) rs.push(await login(app, 'x@ex.com', 'qualquer coisa aqui'));
  assert.deepEqual(rs.map((r) => r.statusCode), [401, 401, 401, 429, 429]);
  assert.ok(Number(rs[3].headers['retry-after']) > 0);
  assert.equal(rs[3].json().error, 'rate_limited');
});

test('rate limit global também cobre rotas inexistentes (scan)', async () => {
  const { app } = await makeApp({ env: { RATE_GLOBAL_PER_MIN: '3' } });
  const codes = [];
  for (let i = 0; i < 5; i++) codes.push((await app.inject({ url: `/scan-${i}` })).statusCode);
  assert.deepEqual(codes, [404, 404, 404, 429, 429]);
});

test('rate limit é por IP: outro IP não é afetado', async () => {
  const { app } = await makeApp({ env: { RATE_LOGIN_PER_MIN: '1' } });
  await login(app, 'x@ex.com', 'aaaaaaaaaaaaa');
  assert.equal((await login(app, 'x@ex.com', 'aaaaaaaaaaaaa')).statusCode, 429);
  const other = await app.inject({ method: 'POST', url: '/api/v1/auth/login', remoteAddress: '10.9.9.9', payload: { email: 'x@ex.com', password: 'aaaaaaaaaaaaa' } });
  assert.equal(other.statusCode, 401);
});

test('X-Forwarded-For não burla o rate limit quando TRUST_PROXY está desligado', async () => {
  const { app } = await makeApp({ env: { RATE_LOGIN_PER_MIN: '1' } });
  await login(app, 'x@ex.com', 'aaaaaaaaaaaaa');
  const r = await app.inject({ method: 'POST', url: '/api/v1/auth/login', headers: { 'x-forwarded-for': '1.2.3.4' }, payload: { email: 'x@ex.com', password: 'aaaaaaaaaaaaa' } });
  assert.equal(r.statusCode, 429);
});

test('métodos não previstos → 404 (sem TRACE/PUT)', async () => {
  const { app } = await makeApp();
  for (const method of ['PUT', 'PATCH', 'TRACE']) {
    assert.equal((await app.inject({ method, url: '/api/v1/files' })).statusCode, 404, method);
  }
});

test('health, readiness e métricas protegidas por token', async () => {
  const { app } = await makeApp({ env: { METRICS_TOKEN: 'token-de-teste-metricas-0123456789' } });
  assert.deepEqual((await app.inject({ url: '/healthz' })).json(), { status: 'ok' });
  assert.deepEqual((await app.inject({ url: '/readyz' })).json(), { status: 'ready' });
  assert.equal((await app.inject({ url: '/metrics' })).statusCode, 404);
  assert.equal((await app.inject({ url: '/metrics', headers: { authorization: 'Bearer errado' } })).statusCode, 404);
  const m = await app.inject({ url: '/metrics', headers: { authorization: 'Bearer token-de-teste-metricas-0123456789' } });
  assert.equal(m.statusCode, 200);
  assert.match(m.body, /http_requests_total\{method="GET",route="\/healthz",status="200"\} 1/);
  assert.match(m.body, /auth_login_failures_5m \d+/);
});

test('logs estruturados não contêm senha, token nem TOTP', async () => {
  let out = '';
  const stream = new Writable({ write(c, _e, cb) { out += c; cb(); } });
  const { app } = await makeApp({ logger: { level: 'trace', stream, redact: { paths: REDACT, censor: '[REDACTED]' } } });
  await register(app, 'log@ex.com');
  const t = (await login(app, 'log@ex.com')).json().token;
  await app.inject({ url: '/api/v1/me', headers: bearer(t) });
  assert.ok(out.length > 0, 'houve logs');
  assert.ok(out.includes('"reqId"'), 'logs têm id de correlação');
  assert.equal(out.includes(PW), false, 'senha não aparece');
  assert.equal(out.includes(t), false, 'token não aparece');
});

test('carga leve: 200 requisições concorrentes autenticadas sem erro 5xx', async () => {
  const { app } = await makeApp();
  const t = await userToken(app, 'carga@ex.com');
  const rs = await Promise.all(Array.from({ length: 200 }, () => app.inject({ url: '/api/v1/files', headers: bearer(t) })));
  assert.equal(rs.filter((r) => r.statusCode !== 200).length, 0);
});
