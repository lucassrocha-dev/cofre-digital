// Integração + segurança: cadastro, login, enumeração, bloqueio, MFA, sessões.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeApp, register, login, userToken, bearer, enableMfa, nextTotp, PW } from './helpers.js';
import { totpNow } from '../src/security.js';

test('cadastro: mesma resposta para e-mail novo e existente (anti-enumeração)', async () => {
  const { app } = await makeApp();
  const a = await register(app, 'ana@ex.com'); const b = await register(app, 'ANA@ex.com');
  assert.equal(a.statusCode, 202); assert.equal(b.statusCode, 202); assert.equal(a.body, b.body);
});

test('cadastro: senha fraca recusada com motivos; campos extras (mass assignment) recusados', async () => {
  const { app, db } = await makeApp();
  const r = await register(app, 'b@ex.com', 'curta');
  assert.equal(r.statusCode, 400); assert.equal(r.json().error, 'weak_password');
  const m = await app.inject({ method: 'POST', url: '/api/v1/auth/register', payload: { email: 'c@ex.com', password: PW, role: 'admin' } });
  assert.equal(m.statusCode, 400);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM users WHERE role='admin'").get().n, 0);
});

test('cadastro/login: tipos errados, e-mail malformado e payload gigante → 400/413 sem 500', async () => {
  const { app } = await makeApp();
  for (const payload of [{ email: 123, password: PW }, { email: 'sem-arroba', password: PW }, { email: ['a@b.c'], password: PW },
    { email: "x' OR 1=1 --@ex.com", password: PW }, {}, { email: 'a@b.co', password: { $ne: null } }]) {
    const r = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload });
    assert.ok([400, 401].includes(r.statusCode), `${JSON.stringify(payload)} → ${r.statusCode}`);
  }
  const big = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { email: 'a@b.co', password: 'x'.repeat(70_000) } });
  assert.equal(big.statusCode, 413);
  const xml = await app.inject({ method: 'POST', url: '/api/v1/auth/login', headers: { 'content-type': 'application/xml' }, payload: '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>' });
  assert.equal(xml.statusCode, 415, 'XML não é aceito (sem superfície para XXE)');
});

test('login: usuário inexistente e senha errada são indistinguíveis', async () => {
  const { app } = await makeApp();
  await register(app, 'd@ex.com');
  const a = await login(app, 'naoexiste@ex.com', PW); const b = await login(app, 'd@ex.com', 'senha errada qualquer');
  assert.equal(a.statusCode, 401); assert.equal(b.statusCode, 401);
  assert.equal(a.json().message, b.json().message); assert.equal(a.json().error, b.json().error);
});

test('login: 5 falhas bloqueiam o par (conta, IP); a vítima em outro IP continua entrando (anti-DoS)', async () => {
  const { app, db } = await makeApp();
  await register(app, 'e@ex.com');
  for (let i = 0; i < 5; i++) assert.equal((await login(app, 'e@ex.com', 'errada errada errada')).statusCode, 401);
  const locked = await login(app, 'e@ex.com', PW);
  assert.equal(locked.statusCode, 401); assert.equal(locked.json().error, 'invalid_credentials');
  const victim = await app.inject({ method: 'POST', url: '/api/v1/auth/login', remoteAddress: '10.0.0.7', payload: { email: 'e@ex.com', password: PW } });
  assert.equal(victim.statusCode, 200, 'outro IP não é afetado');
  db.prepare('UPDATE login_failures SET locked_until = 0').run(); // simula passagem do tempo
  assert.equal((await login(app, 'e@ex.com', PW)).statusCode, 200);
});

test('login: bloqueio da CONTA sob ataque distribuído (muitos IPs)', async () => {
  const { app } = await makeApp({ env: { ACCOUNT_LOCKOUT_THRESHOLD: '6' } });
  await register(app, 'dist@ex.com');
  for (let i = 0; i < 6; i++) {
    await app.inject({ method: 'POST', url: '/api/v1/auth/login', remoteAddress: `10.1.0.${i}`, payload: { email: 'dist@ex.com', password: 'errada errada errada' } });
  }
  const r = await app.inject({ method: 'POST', url: '/api/v1/auth/login', remoteAddress: '10.2.0.1', payload: { email: 'dist@ex.com', password: PW } });
  assert.equal(r.statusCode, 401);
});

test('login: tentativas PARALELAS não escapam do bloqueio (contador atômico)', async () => {
  const { app, db } = await makeApp();
  await register(app, 'par@ex.com');
  const rs = await Promise.all(Array.from({ length: 30 }, () => login(app, 'par@ex.com', 'errada errada errada')));
  assert.ok(rs.every((r) => r.statusCode === 401));
  assert.ok(db.prepare('SELECT locked_until FROM login_failures').get().locked_until > Date.now(), 'par bloqueado');
  assert.equal((await login(app, 'par@ex.com', PW)).statusCode, 401, 'senha certa depois da rajada ainda bloqueada');
});

test('login: senha correta misturada numa rajada paralela não passa se o bloqueio disparou durante o Argon2', async () => {
  const { app } = await makeApp();
  await register(app, 'mix@ex.com');
  const reqs = Array.from({ length: 12 }, (_, i) => login(app, 'mix@ex.com', i === 11 ? PW : 'errada errada errada'));
  const rs = await Promise.all(reqs);
  assert.equal(rs[11].statusCode, 401);
});

test('anti-enumeração por TEMPO: usuário inexistente, conta bloqueada e senha errada levam tempo semelhante', async () => {
  const { app } = await makeApp();
  await register(app, 'tempo@ex.com');
  const median = async (fn) => { const ts = []; for (let i = 0; i < 7; i++) { const t = performance.now(); await fn(); ts.push(performance.now() - t); } return ts.sort((a, b) => a - b)[3]; };
  await login(app, 'aquecimento@ex.com', 'x'); // primeiro dummyVerify calcula o hash fictício
  const unknown = await median(() => login(app, 'naoexiste@ex.com', 'senha errada qualquer'));
  const known = await median(() => app.inject({ method: 'POST', url: '/api/v1/auth/login', remoteAddress: `10.3.${Math.random() * 200 | 0}.1`, payload: { email: 'tempo@ex.com', password: 'senha errada qualquer' } }));
  const ratio = unknown / known;
  assert.ok(ratio > 0.5 && ratio < 2, `inexistente ${unknown.toFixed(1)}ms vs existente ${known.toFixed(1)}ms`);
  const regNew = await median(() => register(app, `novo${Math.random()}@ex.com`));
  const regDup = await median(() => register(app, 'tempo@ex.com'));
  assert.ok(regNew / regDup > 0.5 && regNew / regDup < 2, `cadastro novo ${regNew.toFixed(1)}ms vs duplicado ${regDup.toFixed(1)}ms`);
});

test('sessão: token opaco, só hash no banco; logout revoga; token malformado → 401', async () => {
  const { app, db } = await makeApp();
  const t = await userToken(app, 'f@ex.com');
  assert.match(t, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM sessions WHERE token_hash = ?').get(t).n, 0, 'token não é gravado em claro');
  assert.equal((await app.inject({ url: '/api/v1/me', headers: bearer(t) })).statusCode, 200);
  assert.equal((await app.inject({ method: 'POST', url: '/api/v1/auth/logout', headers: bearer(t) })).statusCode, 204);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: bearer(t) })).statusCode, 401);
  for (const h of ['Bearer ', 'Bearer x', `Basic ${t}`, `Bearer ${t}x`, `bearer ${t}`]) {
    assert.equal((await app.inject({ url: '/api/v1/me', headers: { authorization: h } })).statusCode, 401, h);
  }
});

test('sessão: expiração por inatividade e expiração absoluta', async () => {
  const { app, db, config } = await makeApp();
  const t1 = await userToken(app, 'g@ex.com');
  db.prepare('UPDATE sessions SET last_seen = ?').run(Date.now() - config.session.idleMs - 1);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: bearer(t1) })).statusCode, 401);
  const t2 = (await login(app, 'g@ex.com')).json().token;
  db.prepare('UPDATE sessions SET expires_at = ? WHERE revoked = 0').run(Date.now() - 1);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: bearer(t2) })).statusCode, 401);
});

test('sessões: listar e revogar só as próprias (IDOR em sessões)', async () => {
  const { app } = await makeApp();
  const a = await userToken(app, 'h1@ex.com'); const b = await userToken(app, 'h2@ex.com');
  const bSessions = (await app.inject({ url: '/api/v1/auth/sessions', headers: bearer(b) })).json();
  const r = await app.inject({ method: 'DELETE', url: `/api/v1/auth/sessions/${bSessions[0].id}`, headers: bearer(a) });
  assert.equal(r.statusCode, 404);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: bearer(b) })).statusCode, 200);
});

test('troca de senha: exige senha atual e revoga as outras sessões', async () => {
  const { app } = await makeApp();
  const t1 = await userToken(app, 'i@ex.com'); const t2 = (await login(app, 'i@ex.com')).json().token;
  const bad = await app.inject({ method: 'POST', url: '/api/v1/auth/password', headers: bearer(t1), payload: { currentPassword: 'errada errada errada', newPassword: 'nova senha bem longa 1' } });
  assert.equal(bad.statusCode, 403);
  const ok = await app.inject({ method: 'POST', url: '/api/v1/auth/password', headers: bearer(t1), payload: { currentPassword: PW, newPassword: 'nova senha bem longa 1' } });
  assert.equal(ok.statusCode, 204);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: bearer(t1) })).statusCode, 200);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: bearer(t2) })).statusCode, 401);
  assert.equal((await login(app, 'i@ex.com', PW)).statusCode, 401);
  assert.equal((await login(app, 'i@ex.com', 'nova senha bem longa 1')).statusCode, 200);
});

test('MFA: setup exige senha; segredo cifrado no banco; login exige TOTP; replay recusado', async () => {
  const { app, db } = await makeApp();
  const t = await userToken(app, 'j@ex.com');
  assert.equal((await app.inject({ method: 'POST', url: '/api/v1/auth/mfa/setup', headers: bearer(t), payload: { password: 'errada errada errada' } })).statusCode, 403);
  const { secret, recoveryCodes } = await enableMfa(app, t);
  assert.equal(recoveryCodes.length, 10);
  const row = db.prepare("SELECT mfa_secret FROM users WHERE email='j@ex.com'").get();
  assert.ok(!row.mfa_secret.includes(secret), 'segredo TOTP não fica em claro');

  const noCode = await login(app, 'j@ex.com');
  assert.equal(noCode.statusCode, 401); assert.equal(noCode.json().error, 'mfa_required'); assert.equal(noCode.json().token, undefined);
  assert.equal((await login(app, 'j@ex.com', PW, { totp: '000000' })).statusCode, 401);
  const code = nextTotp(secret);
  assert.equal((await login(app, 'j@ex.com', PW, { totp: code })).statusCode, 200);
  assert.equal((await login(app, 'j@ex.com', PW, { totp: code })).statusCode, 401, 'mesmo código não pode ser reutilizado');
  assert.equal((await login(app, 'j@ex.com', 'errada errada errada', { totp: nextTotp(secret, 2) })).statusCode, 401, 'TOTP não substitui senha');
});

test('MFA: corrida com o mesmo código em paralelo → só uma sessão', async () => {
  const { app } = await makeApp();
  const t = await userToken(app, 'k@ex.com');
  const { secret } = await enableMfa(app, t);
  const code = nextTotp(secret);
  const rs = await Promise.all(Array.from({ length: 8 }, () => login(app, 'k@ex.com', PW, { totp: code })));
  assert.equal(rs.filter((r) => r.statusCode === 200).length, 1);
});

test('MFA: código de recuperação funciona uma única vez', async () => {
  const { app, db } = await makeApp();
  const t = await userToken(app, 'l@ex.com');
  const { recoveryCodes } = await enableMfa(app, t);
  const stored = db.prepare('SELECT code_hash FROM recovery_codes').all().map((r) => r.code_hash);
  assert.equal(stored.length, 10);
  for (const c of recoveryCodes) {
    const norm = c.replace(/-/g, '');
    assert.ok(stored.every((h) => /^[0-9a-f]{64}$/.test(h) && !h.includes(norm) && !h.includes(c)), 'códigos só como hash');
  }
  assert.equal((await login(app, 'l@ex.com', PW, { recoveryCode: recoveryCodes[0].toLowerCase() })).statusCode, 200);
  assert.equal((await login(app, 'l@ex.com', PW, { recoveryCode: recoveryCodes[0] })).statusCode, 401);
});

test('MFA: desativar exige senha + TOTP; ativar MFA revoga outras sessões', async () => {
  const { app } = await makeApp();
  const t = await userToken(app, 'm@ex.com'); const other = (await login(app, 'm@ex.com')).json().token;
  const { secret } = await enableMfa(app, t);
  assert.equal((await app.inject({ url: '/api/v1/me', headers: bearer(other) })).statusCode, 401);
  const noTotp = await app.inject({ method: 'POST', url: '/api/v1/auth/mfa/disable', headers: bearer(t), payload: { password: PW, totp: '123456' } });
  assert.equal(noTotp.statusCode, 403);
  const badPw = await app.inject({ method: 'POST', url: '/api/v1/auth/mfa/disable', headers: bearer(t), payload: { password: 'errada errada errada', totp: nextTotp(secret) } });
  assert.equal(badPw.statusCode, 403, 'TOTP certo não substitui a senha');
  const ok = await app.inject({ method: 'POST', url: '/api/v1/auth/mfa/disable', headers: bearer(t), payload: { password: PW, totp: nextTotp(secret) } });
  assert.equal(ok.statusCode, 204);
  assert.equal((await login(app, 'm@ex.com')).statusCode, 200);
});

test('MFA: enable sem setup e setup com MFA já ativo → 409', async () => {
  const { app } = await makeApp();
  const t = await userToken(app, 'n@ex.com');
  assert.equal((await app.inject({ method: 'POST', url: '/api/v1/auth/mfa/enable', headers: bearer(t), payload: { totp: totpNow('JBSWY3DPEHPK3PXP') } })).statusCode, 409);
  await enableMfa(app, t);
  assert.equal((await app.inject({ method: 'POST', url: '/api/v1/auth/mfa/setup', headers: bearer(t), payload: { password: PW } })).statusCode, 409);
});
