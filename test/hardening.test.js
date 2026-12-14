// Testes criados a partir dos achados da revisão adversarial (rodada 1). Cada um reproduz um cenário relatado.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { Writable } from 'node:stream';
import { hash } from '@node-rs/argon2';
import { makeApp, register, login, userToken, bearer, upload, enableMfa, nextTotp, testEnv, PW } from './helpers.js';
import { buildApp, REDACT } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { openDb, migrateUp } from '../src/db.js';
import { createBackup, restoreBackup, parseRetention } from '../src/ops.js';
import { totpNow } from '../src/security.js';

const me = (app, t) => app.inject({ url: '/api/v1/me', headers: bearer(t) });
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'cofre-h-'));

test('[C2] login concorrente com troca de senha: a sessão criada com a senha antiga não sobrevive', async () => {
  const { app } = await makeApp();
  for (let round = 0; round < 6; round++) {
    const email = `race${round}@ex.com`;
    const t = await userToken(app, email);
    const [chg, lg] = await Promise.all([
      app.inject({ method: 'POST', url: '/api/v1/auth/password', headers: bearer(t), payload: { currentPassword: PW, newPassword: 'outra senha bem longa 9' } }),
      new Promise((r) => setTimeout(r, round * 3)).then(() => login(app, email, PW)),
    ]);
    assert.equal(chg.statusCode, 204);
    if (lg.statusCode === 200) assert.equal((await me(app, lg.json().token)).statusCode, 401, `rodada ${round}: sessão da senha antiga continuou válida`);
  }
});

test('[C3] login só com senha concorrente com ativação de MFA: a sessão não sobrevive', async () => {
  const { app } = await makeApp();
  const t = await userToken(app, 'racemfa@ex.com');
  const s = await app.inject({ method: 'POST', url: '/api/v1/auth/mfa/setup', headers: bearer(t), payload: { password: PW } });
  const [en, lg] = await Promise.all([
    app.inject({ method: 'POST', url: '/api/v1/auth/mfa/enable', headers: bearer(t), payload: { totp: totpNow(s.json().secret) } }),
    login(app, 'racemfa@ex.com'),
  ]);
  assert.equal(en.statusCode, 200);
  if (lg.statusCode === 200) assert.equal((await me(app, lg.json().token)).statusCode, 401);
});

test('[C5] limite de sessões por usuário: as mais antigas são revogadas', async () => {
  const { app } = await makeApp({ env: { MAX_SESSIONS_PER_USER: '3' } });
  await register(app, 'many@ex.com');
  const toks = [];
  for (let i = 0; i < 5; i++) toks.push((await login(app, 'many@ex.com')).json().token);
  assert.equal((await me(app, toks[0])).statusCode, 401);
  assert.equal((await me(app, toks[1])).statusCode, 401);
  assert.equal((await me(app, toks[4])).statusCode, 200);
  assert.equal((await app.inject({ url: '/api/v1/auth/sessions', headers: bearer(toks[4]) })).json().length, 3);
});

test('revogar outra sessão própria (caminho de sucesso) e não revogar duas vezes', async () => {
  const { app } = await makeApp();
  const a = await userToken(app, 'rv@ex.com'); const b = (await login(app, 'rv@ex.com')).json().token;
  const list = (await app.inject({ url: '/api/v1/auth/sessions', headers: bearer(a) })).json();
  const other = list.find((s) => !s.current);
  assert.equal((await app.inject({ method: 'DELETE', url: `/api/v1/auth/sessions/${other.id}`, headers: bearer(a) })).statusCode, 204);
  assert.equal((await me(app, b)).statusCode, 401);
  assert.equal((await app.inject({ method: 'DELETE', url: `/api/v1/auth/sessions/${other.id}`, headers: bearer(a) })).statusCode, 404);
});

test('[C6] troca de senha com MFA ativo exige TOTP válido e não reutilizado', async () => {
  const { app } = await makeApp();
  const t = await userToken(app, 'pwmfa@ex.com');
  const { secret } = await enableMfa(app, t); // consome o passo atual
  const body = (totp) => ({ currentPassword: PW, newPassword: 'nova senha bem longa 1', ...(totp ? { totp } : {}) });
  assert.equal((await app.inject({ method: 'POST', url: '/api/v1/auth/password', headers: bearer(t), payload: body() })).statusCode, 403);
  assert.equal((await app.inject({ method: 'POST', url: '/api/v1/auth/password', headers: bearer(t), payload: body(totpNow(secret)) })).statusCode, 403, 'replay');
  assert.equal((await app.inject({ method: 'POST', url: '/api/v1/auth/password', headers: bearer(t), payload: body(nextTotp(secret)) })).statusCode, 204);
});

test('[C6b] desativar MFA com sucesso revoga as outras sessões', async () => {
  const { app, db } = await makeApp();
  const t = await userToken(app, 'dis@ex.com');
  const { secret } = await enableMfa(app, t);
  db.prepare("UPDATE users SET mfa_last_step = mfa_last_step - 5 WHERE email = 'dis@ex.com'").run(); // libera passos para o teste
  const other = (await login(app, 'dis@ex.com', PW, { totp: nextTotp(secret, -1) })).json().token;
  assert.ok(other);
  const ok = await app.inject({ method: 'POST', url: '/api/v1/auth/mfa/disable', headers: bearer(t), payload: { password: PW, totp: nextTotp(secret) } });
  assert.equal(ok.statusCode, 204);
  assert.equal((await me(app, other)).statusCode, 401);
  assert.equal((await me(app, t)).statusCode, 200);
});

test('rehash: hash com parâmetros antigos é atualizado no login', async () => {
  const { app, db } = await makeApp();
  await register(app, 'old@ex.com');
  db.prepare("UPDATE users SET password_hash = ? WHERE email = 'old@ex.com'").run(await hash(PW, { algorithm: 2, memoryCost: 4096, timeCost: 1, parallelism: 1 }));
  assert.equal((await login(app, 'old@ex.com')).statusCode, 200);
  assert.match(db.prepare("SELECT password_hash h FROM users WHERE email = 'old@ex.com'").get().h, /m=19456,t=2,p=1/);
});

test('listagem GET /files: terceiro não vê arquivos compartilhados entre outros', async () => {
  const { app } = await makeApp();
  const a = await userToken(app, 'la@ex.com'); const b = await userToken(app, 'lb@ex.com'); const c = await userToken(app, 'lc@ex.com');
  const id = (await upload(app, a, 'só a e b')).json().id;
  await app.inject({ method: 'POST', url: `/api/v1/files/${id}/shares`, headers: bearer(a), payload: { email: 'lb@ex.com' } });
  await upload(app, c, 'do c');
  const lb = (await app.inject({ url: '/api/v1/files', headers: bearer(b) })).json();
  const lc = (await app.inject({ url: '/api/v1/files', headers: bearer(c) })).json();
  assert.deepEqual(lb.map((f) => [f.id, f.owned]), [[id, false]]);
  assert.equal(lc.length, 1); assert.notEqual(lc[0].id, id);
});

test('[C7] cota em bytes por usuário', async () => {
  const { app } = await makeApp({ env: { MAX_BYTES_PER_USER: '100' } });
  const t = await userToken(app, 'q@ex.com');
  assert.equal((await upload(app, t, 'a'.repeat(60))).statusCode, 201);
  assert.equal((await upload(app, t, 'b'.repeat(60))).statusCode, 403);
});

async function adminT(app, db) {
  const t = await userToken(app, 'adm@ex.com');
  db.prepare("UPDATE users SET role = 'admin' WHERE email = 'adm@ex.com'").run();
  await enableMfa(app, t);
  return t;
}

test('admin: desbloqueio manual e reset de MFA (recuperação de conta) com auditoria', async () => {
  const { app, db } = await makeApp();
  const t = await adminT(app, db);
  const u = await userToken(app, 'lost@ex.com');
  await enableMfa(app, u);
  for (let i = 0; i < 5; i++) await login(app, 'lost@ex.com', 'errada errada errada');
  const id = db.prepare("SELECT id FROM users WHERE email = 'lost@ex.com'").get().id;
  assert.equal((await app.inject({ method: 'POST', url: `/api/v1/admin/users/${id}/unlock`, headers: bearer(t) })).statusCode, 204);
  assert.equal((await app.inject({ method: 'POST', url: `/api/v1/admin/users/${id}/mfa-reset`, headers: bearer(t) })).statusCode, 204);
  assert.equal((await me(app, u)).statusCode, 401, 'sessões derrubadas');
  assert.equal((await login(app, 'lost@ex.com')).statusCode, 200, 'entra só com senha após o reset');
  const actions = db.prepare("SELECT action FROM audit_log WHERE action LIKE 'admin.%'").all().map((r) => r.action);
  assert.ok(actions.includes('admin.user_unlock') && actions.includes('admin.mfa_reset'));
  const selfId = db.prepare("SELECT id FROM users WHERE email = 'adm@ex.com'").get().id;
  assert.equal((await app.inject({ method: 'POST', url: `/api/v1/admin/users/${selfId}/mfa-reset`, headers: bearer(t) })).statusCode, 400);
});

test('época de sessão é uma camada independente do status do usuário', async () => {
  const { app, db } = await makeApp();
  const u = await userToken(app, 'ep@ex.com');
  db.prepare("UPDATE users SET session_epoch = session_epoch + 1 WHERE email = 'ep@ex.com'").run();
  assert.equal((await me(app, u)).statusCode, 401);
});

test('[auditoria] /admin/audit/verify detecta remoção do final da cadeia; target gigante é truncado', async () => {
  const { app, db } = await makeApp();
  const t = await adminT(app, db);
  const u = await userToken(app, 'big@ex.com');
  await app.inject({ url: `/api/v1/admin/users?${'a'.repeat(8000)}`, headers: bearer(u) });
  assert.ok(db.prepare('SELECT MAX(length(target)) n FROM audit_log').get().n <= 256);
  assert.equal((await app.inject({ url: '/api/v1/admin/audit/verify', headers: bearer(t) })).json().ok, true);
  db.exec('DROP TRIGGER audit_no_delete');
  db.exec('DELETE FROM audit_log WHERE seq = (SELECT MAX(seq) FROM audit_log)');
  const v = (await app.inject({ url: '/api/v1/admin/audit/verify', headers: bearer(t) })).json();
  assert.equal(v.ok, false);
});

test('[logs] a redação de produção (REDACT) realmente mascara cabeçalhos e campos sensíveis', async () => {
  let out = '';
  const stream = new Writable({ write(c, _e, cb) { out += c; cb(); } });
  const { app } = await makeApp({ logger: { level: 'info', stream, redact: { paths: REDACT, censor: '[REDACTED]' } } });
  app.log.info({ req: { headers: { authorization: 'Bearer SEGREDO-TOKEN', cookie: 'sid=SEGREDO-COOKIE' } },
    body: { password: 'SEGREDO-SENHA', newPassword: 'SEGREDO-NOVA', totp: '123456', recoveryCode: 'SEGREDO-REC' } }, 'teste de redação');
  assert.ok(out.includes('[REDACTED]'));
  for (const s of ['SEGREDO-TOKEN', 'SEGREDO-COOKIE', 'SEGREDO-SENHA', 'SEGREDO-NOVA', 'SEGREDO-REC', '123456']) assert.equal(out.includes(s), false, s);
});

test('[C2 red team 2] TRUST_PROXY por CIDR: XFF só é aceito vindo do proxy listado', async () => {
  const { app } = await makeApp({ env: { TRUST_PROXY: '10.9.0.1', RATE_REGISTER_PER_MIN: '2' } });
  const codes = [];
  for (let i = 0; i < 4; i++) {
    codes.push((await app.inject({ method: 'POST', url: '/api/v1/auth/register', remoteAddress: '203.0.113.5', headers: { 'x-forwarded-for': `198.51.100.${i}` }, payload: { email: `p${i}@ex.com`, password: PW } })).statusCode);
  }
  assert.deepEqual(codes, [202, 202, 429, 429], 'cliente direto não consegue forjar XFF');
  const viaProxy = await app.inject({ method: 'POST', url: '/api/v1/auth/register', remoteAddress: '10.9.0.1', headers: { 'x-forwarded-for': '198.51.100.77' }, payload: { email: 'px@ex.com', password: PW } });
  assert.equal(viaProxy.statusCode, 202, 'atrás do proxy, cada cliente real tem seu próprio balde');
});

test('rate limit do cadastro e limite global em rota real', async () => {
  const { app } = await makeApp({ env: { RATE_REGISTER_PER_MIN: '2' } });
  const r = [];
  for (let i = 0; i < 3; i++) r.push((await register(app, `rl${i}@ex.com`)).statusCode);
  assert.deepEqual(r, [202, 202, 429]);
  const g = await makeApp({ env: { RATE_GLOBAL_PER_MIN: '2' } });
  const c = [];
  for (let i = 0; i < 3; i++) c.push((await g.app.inject({ url: '/healthz' })).statusCode);
  assert.deepEqual(c, [200, 200, 429]);
});

test('[C1 red team 2] retenção de backup: 0/negativo/lixo recusados; o backup novo nunca é apagado', () => {
  for (const v of ['0', '-1', 'abc', '1.5']) assert.throws(() => parseRetention(v), /BACKUP_RETENTION/);
  const dir = tmp(); const db = openDb(':memory:'); migrateUp(db);
  const k = crypto.randomBytes(32);
  let last;
  for (let i = 0; i < 3; i++) last = createBackup(db, dir, k, { retention: 1 }).file;
  const left = fs.readdirSync(dir).filter((f) => f.endsWith('.db.enc'));
  assert.deepEqual(left, [path.basename(last)]);
  assert.equal(fs.readdirSync(dir).some((f) => f.startsWith('.tmp-')), false, 'sem snapshot em claro deixado para trás');
  assert.throws(() => createBackup(db, dir, k, { retention: 0 }));
});

test('[C5 red team 2] restauração invalida sessões anteriores', async () => {
  const dir = tmp(); const dbFile = path.join(dir, 'r.db'); const k = crypto.randomBytes(32);
  const config = loadConfig(testEnv());
  let db = openDb(dbFile); migrateUp(db);
  let app = await buildApp({ config, db, logger: false });
  const t = await userToken(app, 'rs@ex.com');
  const { file } = createBackup(db, path.join(dir, 'b'), k);
  await app.close(); db.close();
  restoreBackup(file, k, dbFile);
  db = openDb(dbFile); app = await buildApp({ config, db, logger: false });
  assert.equal((await me(app, t)).statusCode, 401, 'token anterior ao restore não vale');
  assert.equal((await login(app, 'rs@ex.com')).statusCode, 200);
  await app.close(); db.close();
});
