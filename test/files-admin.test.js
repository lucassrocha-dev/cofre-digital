// Integração + segurança: arquivos (IDOR/BOLA, uploads, XSS), compartilhamento, administração.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeApp, userToken, bearer, upload, enableMfa, login, nextTotp, PW } from './helpers.js';

const get = (app, t, url) => app.inject({ url, headers: bearer(t) });

test('upload: ciphertext no banco não contém o texto claro; download devolve o original', async () => {
  const { app, db } = await makeApp();
  const t = await userToken(app, 'a@ex.com');
  const secretText = 'CPF fictício 000.000.000-00 — dado sensível sintético';
  const r = await upload(app, t, secretText, 'relatório.txt');
  assert.equal(r.statusCode, 201);
  const row = db.prepare('SELECT ciphertext FROM files WHERE id = ?').get(r.json().id);
  assert.equal(Buffer.from(row.ciphertext).includes(Buffer.from('000.000.000-00')), false);
  const d = await get(app, t, `/api/v1/files/${r.json().id}/content`);
  assert.equal(d.statusCode, 200); assert.equal(d.body, secretText);
  assert.match(d.headers['content-disposition'], /^attachment;/);
  assert.match(d.headers['content-disposition'], /filename\*=UTF-8''relat%C3%B3rio\.txt/);
  assert.equal(d.headers['x-content-type-options'], 'nosniff');
  assert.match(d.headers['content-security-policy'], /sandbox/);
});

test('upload: HTML/SVG/executável recusados; vazio, sem nome, tipo errado e acima do limite', async () => {
  const { app } = await makeApp({ env: { MAX_UPLOAD_BYTES: '1024' } });
  const t = await userToken(app, 'b@ex.com');
  assert.equal((await upload(app, t, '<html><script>alert(document.cookie)</script>', 'x.txt')).statusCode, 415);
  assert.equal((await upload(app, t, '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>', 'x.png')).statusCode, 415);
  assert.equal((await upload(app, t, Buffer.from([0x4d, 0x5a, 0x90, 0, 3, 0]), 'x.pdf')).statusCode, 415);
  assert.equal((await upload(app, t, Buffer.alloc(2048, 0x41), 'grande.txt')).statusCode, 413);
  assert.equal((await upload(app, t, Buffer.alloc(0), 'vazio.txt')).statusCode, 400);
  const noName = await app.inject({ method: 'POST', url: '/api/v1/files', headers: { ...bearer(t), 'content-type': 'application/octet-stream' }, payload: Buffer.from('oi') });
  assert.equal(noName.statusCode, 400);
  const json = await app.inject({ method: 'POST', url: '/api/v1/files', headers: { ...bearer(t), 'x-file-name': 'a.txt' }, payload: { a: 1 } });
  assert.equal(json.statusCode, 415);
});

test('upload: nome com path traversal é guardado só como texto sanitizado', async () => {
  const { app } = await makeApp();
  const t = await userToken(app, 'c@ex.com');
  const r = await upload(app, t, 'conteúdo', '../../../../etc/passwd');
  assert.equal(r.statusCode, 201);
  assert.equal(r.json().name.includes('/'), false);
});

test('IDOR/BOLA: outro usuário não lê, não baixa, não apaga, não compartilha (sempre 404)', async () => {
  const { app } = await makeApp();
  const a = await userToken(app, 'dono@ex.com'); const b = await userToken(app, 'intruso@ex.com');
  const id = (await upload(app, a, 'privado')).json().id;
  assert.equal((await get(app, b, `/api/v1/files/${id}`)).statusCode, 404);
  assert.equal((await get(app, b, `/api/v1/files/${id}/content`)).statusCode, 404);
  assert.equal((await app.inject({ method: 'DELETE', url: `/api/v1/files/${id}`, headers: bearer(b) })).statusCode, 404);
  assert.equal((await app.inject({ method: 'POST', url: `/api/v1/files/${id}/shares`, headers: bearer(b), payload: { email: 'intruso@ex.com' } })).statusCode, 404);
  assert.deepEqual((await get(app, b, '/api/v1/files')).json(), []);
  // inexistente e alheio respondem igual (não revela existência)
  const ghost = await get(app, b, '/api/v1/files/00000000-0000-4000-8000-000000000000');
  assert.equal(ghost.body, (await get(app, b, `/api/v1/files/${id}`)).body);
  assert.equal((await get(app, a, `/api/v1/files/${id}/content`)).body, 'privado');
});

test('parâmetros de rota maliciosos (SQLi, traversal, não-UUID) → 400/404, nunca 500', async () => {
  const { app } = await makeApp();
  const t = await userToken(app, 'd@ex.com');
  for (const p of ["1' OR '1'='1", '1;DROP TABLE files', '..%2F..%2Fetc', '%00', 'x'.repeat(90)]) {
    const r = await get(app, t, `/api/v1/files/${p}`);
    assert.ok([400, 404].includes(r.statusCode), `${p} → ${r.statusCode}`);
  }
});

test('compartilhamento: leitura concedida; destinatário não apaga nem recompartilha; revogação funciona', async () => {
  const { app, db } = await makeApp();
  const a = await userToken(app, 'e1@ex.com'); const b = await userToken(app, 'e2@ex.com'); const c = await userToken(app, 'e3@ex.com');
  const id = (await upload(app, a, 'compartilhado')).json().id;
  const s1 = await app.inject({ method: 'POST', url: `/api/v1/files/${id}/shares`, headers: bearer(a), payload: { email: 'E2@ex.com' } });
  const s2 = await app.inject({ method: 'POST', url: `/api/v1/files/${id}/shares`, headers: bearer(a), payload: { email: 'naoexiste@ex.com' } });
  assert.equal(s1.statusCode, 202); assert.equal(s1.body, s2.body, 'não enumera e-mails');
  assert.equal((await get(app, b, `/api/v1/files/${id}/content`)).body, 'compartilhado');
  assert.equal((await get(app, b, `/api/v1/files/${id}`)).json().sharedWith, undefined, 'destinatário não vê a lista de compartilhamento');
  assert.equal((await app.inject({ method: 'DELETE', url: `/api/v1/files/${id}`, headers: bearer(b) })).statusCode, 404);
  assert.equal((await app.inject({ method: 'POST', url: `/api/v1/files/${id}/shares`, headers: bearer(b), payload: { email: 'e3@ex.com' } })).statusCode, 404);
  assert.equal((await get(app, c, `/api/v1/files/${id}`)).statusCode, 404);
  const bId = db.prepare("SELECT id FROM users WHERE email='e2@ex.com'").get().id;
  assert.equal((await app.inject({ method: 'DELETE', url: `/api/v1/files/${id}/shares/${bId}`, headers: bearer(a) })).statusCode, 204);
  assert.equal((await get(app, b, `/api/v1/files/${id}/content`)).statusCode, 404);
  assert.equal((await app.inject({ method: 'POST', url: `/api/v1/files/${id}/shares`, headers: bearer(a), payload: { email: 'e1@ex.com' } })).statusCode, 400);
});

test('exclusão do dono remove compartilhamentos (integridade referencial)', async () => {
  const { app, db } = await makeApp();
  const a = await userToken(app, 'f1@ex.com'); await userToken(app, 'f2@ex.com');
  const id = (await upload(app, a, 'x')).json().id;
  await app.inject({ method: 'POST', url: `/api/v1/files/${id}/shares`, headers: bearer(a), payload: { email: 'f2@ex.com' } });
  assert.equal((await app.inject({ method: 'DELETE', url: `/api/v1/files/${id}`, headers: bearer(a) })).statusCode, 204);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM shares').get().n, 0);
});

test('cota de arquivos por usuário', async () => {
  const { app } = await makeApp({ env: { MAX_FILES_PER_USER: '2' } });
  const t = await userToken(app, 'g@ex.com');
  await upload(app, t, '1'); await upload(app, t, '2');
  assert.equal((await upload(app, t, '3')).statusCode, 403);
});

test('arquivo corrompido no banco → 500 genérico, sem stack trace nem detalhes', async () => {
  const { app, db } = await makeApp();
  const t = await userToken(app, 'h@ex.com');
  const id = (await upload(app, t, 'íntegro')).json().id;
  db.prepare('UPDATE files SET tag = ? WHERE id = ?').run(Buffer.alloc(16), id);
  const r = await get(app, t, `/api/v1/files/${id}/content`);
  assert.equal(r.statusCode, 500);
  assert.deepEqual(r.json(), { error: 'internal_error', message: 'Erro interno' });
});

async function adminWithMfa(app, db, email = 'admin@ex.com') {
  const t = await userToken(app, email);
  db.prepare("UPDATE users SET role = 'admin' WHERE email = ?").run(email);
  const { secret } = await enableMfa(app, t);
  return { t, secret };
}

test('admin: usuário comum e admin SEM MFA recebem 403 (escalada vertical bloqueada)', async () => {
  const { app, db } = await makeApp();
  const u = await userToken(app, 'comum@ex.com');
  assert.equal((await get(app, u, '/api/v1/admin/users')).statusCode, 403);
  const adm = await userToken(app, 'semmfa@ex.com');
  db.prepare("UPDATE users SET role = 'admin' WHERE email = 'semmfa@ex.com'").run();
  assert.equal((await get(app, adm, '/api/v1/admin/users')).statusCode, 403);
  assert.equal((await app.inject({ url: '/api/v1/admin/users' })).statusCode, 401);
});

test('admin com MFA: lista usuários sem hashes; desativar usuário revoga sessões e bloqueia login', async () => {
  const { app, db } = await makeApp();
  const { t } = await adminWithMfa(app, db);
  const victim = await userToken(app, 'alvo@ex.com');
  const users = (await get(app, t, '/api/v1/admin/users')).json();
  assert.ok(users.length >= 2);
  assert.equal(JSON.stringify(users).includes('argon2'), false);
  const id = users.find((u) => u.email === 'alvo@ex.com').id;
  assert.equal((await app.inject({ method: 'POST', url: `/api/v1/admin/users/${id}/status`, headers: bearer(t), payload: { status: 'disabled' } })).statusCode, 204);
  assert.equal((await get(app, victim, '/api/v1/me')).statusCode, 401);
  assert.equal((await login(app, 'alvo@ex.com')).statusCode, 401);
  const selfId = users.find((u) => u.email === 'admin@ex.com').id;
  assert.equal((await app.inject({ method: 'POST', url: `/api/v1/admin/users/${selfId}/status`, headers: bearer(t), payload: { status: 'disabled' } })).statusCode, 400);
  assert.equal((await app.inject({ method: 'POST', url: `/api/v1/admin/users/${id}/status`, headers: bearer(t), payload: { status: 'admin' } })).statusCode, 400);
});

test('auditoria: eventos registrados sem senhas/tokens; cadeia verificável', async () => {
  const { app, db } = await makeApp();
  const { t } = await adminWithMfa(app, db);
  await login(app, 'admin@ex.com', 'senha errada errada');
  const log = (await get(app, t, '/api/v1/admin/audit?limit=50')).json();
  const actions = log.map((e) => `${e.action}:${e.outcome}`);
  assert.ok(actions.includes('auth.login:mfa_required') || actions.includes('auth.login:bad_password'));
  assert.ok(actions.includes('auth.mfa_enable:success'));
  const dump = JSON.stringify(db.prepare('SELECT * FROM audit_log').all());
  assert.equal(dump.includes(PW), false); assert.equal(dump.includes(t), false);
  assert.deepEqual((await get(app, t, '/api/v1/admin/audit/verify')).json().ok, true);
  assert.equal((await get(app, t, '/api/v1/admin/audit?limit=abc')).statusCode, 400);
  void nextTotp;
});
