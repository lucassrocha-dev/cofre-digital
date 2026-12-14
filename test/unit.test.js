// Testes unitários: criptografia, senhas, TOTP, validação de uploads, auditoria.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseKeyring, envelopeEncrypt, envelopeDecrypt, rewrapDek, sealWithKeyring, openWithKeyring } from '../src/crypto.js';
import { passwordProblems, hashPassword, verifyPassword, needsRehash, checkTotp, totpNow, newTotpSecret, audit, verifyAudit, hashRecoveryCode, createAnchor } from '../src/security.js';
import { detectMime, sanitizeName } from '../src/routes/files.js';
import { openDb, migrateUp } from '../src/db.js';
import { loadConfig } from '../src/config.js';
import { key, testEnv } from './helpers.js';

const kr = () => parseKeyring(`k1:${key()},k2:${key()}`, 'k2');

test('envelope: ida e volta, DEK única por arquivo, ciphertext ≠ texto claro', () => {
  const k = kr(); const msg = Buffer.from('segredo de teste');
  const a = envelopeEncrypt(k, msg, 'f1'); const b = envelopeEncrypt(k, msg, 'f1');
  assert.notDeepEqual(a.ciphertext, b.ciphertext);
  assert.equal(a.ciphertext.includes(msg), false);
  assert.deepEqual(envelopeDecrypt(k, { id: 'f1', key_id: a.keyId, wrapped_dek: a.wrappedDek, iv: a.iv, tag: a.tag, ciphertext: a.ciphertext }), msg);
});

test('envelope: adulteração do ciphertext, troca de id (AAD) ou chave errada → erro', () => {
  const k = kr(); const e = envelopeEncrypt(k, Buffer.from('x'.repeat(50)), 'f1');
  const row = { id: 'f1', key_id: e.keyId, wrapped_dek: e.wrappedDek, iv: e.iv, tag: e.tag, ciphertext: Buffer.from(e.ciphertext) };
  row.ciphertext[0] ^= 1;
  assert.throws(() => envelopeDecrypt(k, row));
  assert.throws(() => envelopeDecrypt(k, { ...row, ciphertext: e.ciphertext, id: 'f2' }), 'mover ciphertext para outro id deve falhar');
  assert.throws(() => envelopeDecrypt(kr(), { ...row, ciphertext: e.ciphertext }));
});

test('rotação: DEK re-embrulhada com a chave nova continua decifrando', () => {
  const k1 = parseKeyring(`old:${key()}`); const e = envelopeEncrypt(k1, Buffer.from('abc'), 'f');
  const both = parseKeyring(`old:${k1.keys.get('old').toString('base64')},new:${key()}`, 'new');
  const w = rewrapDek(both, { id: 'f', key_id: 'old', wrapped_dek: e.wrappedDek });
  assert.equal(w.keyId, 'new');
  const onlyNew = parseKeyring(`new:${both.keys.get('new').toString('base64')}`);
  assert.equal(envelopeDecrypt(onlyNew, { id: 'f', key_id: 'new', wrapped_dek: w.wrappedDek, iv: e.iv, tag: e.tag, ciphertext: e.ciphertext }).toString(), 'abc');
});

test('seal/open de segredos pequenos com AAD', () => {
  const k = kr(); const s = sealWithKeyring(k, 'JBSWY3DP', 'totp:u1');
  assert.equal(openWithKeyring(k, s, 'totp:u1'), 'JBSWY3DP');
  assert.throws(() => openWithKeyring(k, s, 'totp:u2'));
});

test('keyring e config recusam chaves fracas, curinga de CORS e segredos ausentes', () => {
  assert.throws(() => parseKeyring('k1:' + Buffer.alloc(16).toString('base64')));
  assert.throws(() => parseKeyring(undefined));
  assert.throws(() => parseKeyring(`k1:${key()}`, 'k9'));
  assert.throws(() => loadConfig(testEnv({ CORS_ORIGINS: '*' })));
  assert.throws(() => loadConfig(testEnv({ NODE_ENV: 'production', CORS_ORIGINS: 'http://inseguro.example' })));
  assert.throws(() => loadConfig({ COFRE_KEYS: `k1:${key()}` }), /AUDIT_HMAC_KEY/);
  assert.throws(() => loadConfig(testEnv({ TRUST_PROXY: 'true' })), /TRUST_PROXY/);
  assert.throws(() => loadConfig(testEnv({ TRUST_PROXY: '2' })), /TRUST_PROXY/);
  assert.deepEqual(loadConfig(testEnv({ TRUST_PROXY: '127.0.0.1, 10.0.0.0/8' })).trustProxy, ['127.0.0.1', '10.0.0.0/8']);
  assert.throws(() => loadConfig(testEnv({ METRICS_TOKEN: 'a' })), /METRICS_TOKEN/);
  assert.throws(() => loadConfig(testEnv({ PORT: '80abc' })), /PORT/);
  assert.throws(() => loadConfig(testEnv({ LOCKOUT_THRESHOLD: '0' })), /LOCKOUT_THRESHOLD/);
  const k = key();
  assert.throws(() => parseKeyring(`k1:${k},k1:${key()}`), /duplicado/);
  assert.throws(() => loadConfig(testEnv({ COFRE_KEYS: `k1:${k}`, AUDIT_HMAC_KEY: k })), /igual/);
});

test('política de senha (NIST 800-63B)', () => {
  assert.ok(passwordProblems('curta').length);
  assert.ok(passwordProblems('password123').length);
  assert.ok(passwordProblems('aaaaaaaaaaaaaaa').length);
  assert.ok(passwordProblems('maria.silva-2024-xx', 'maria.silva@ex.com').length);
  assert.ok(passwordProblems('x'.repeat(129)).length);
  assert.deepEqual(passwordProblems('cavalo correto bateria grampo', 'a@b.com'), []);
  assert.deepEqual(passwordProblems('ação-çãõ-ü-emoji-🔐🔐', 'a@b.com'), []);
});

test('Argon2id: salt único, verificação, parâmetros e rehash', async () => {
  const h1 = await hashPassword('cavalo correto bateria'); const h2 = await hashPassword('cavalo correto bateria');
  assert.match(h1, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
  assert.notEqual(h1, h2);
  assert.equal(await verifyPassword(h1, 'cavalo correto bateria'), true);
  assert.equal(await verifyPassword(h1, 'cavalo correto bateriA'), false);
  assert.equal(await verifyPassword('lixo', 'x'), false);
  assert.equal(needsRehash(h1), false);
  assert.equal(needsRehash('$argon2id$v=19$m=4096,t=1,p=1$abc$def'), true);
  assert.equal(needsRehash('$2b$10$bcrypt'), true);
});

test('Unicode: senha em NFC e NFD é a mesma (normalização NFKC)', async () => {
  const h = await hashPassword('senha-com-acentuação-é');
  assert.equal(await verifyPassword(h, 'senha-com-acentuação-é'.normalize('NFD')), true);
});

test('TOTP: aceita código válido, recusa replay e códigos antigos', () => {
  const s = newTotpSecret(); const now = Date.now();
  const step = checkTotp(s, totpNow(s, now), 0, now);
  assert.ok(step);
  assert.equal(checkTotp(s, totpNow(s, now), step, now), null, 'replay');
  assert.equal(checkTotp(s, totpNow(s, now - 5 * 60_000), 0, now), null, 'código de 5 min atrás');
  assert.equal(checkTotp(s, 'abcdef', 0, now), null);
  assert.equal(checkTotp(s, '1234567', 0, now), null);
});

test('códigos de recuperação: normalização de formato', () => {
  assert.equal(hashRecoveryCode('abcde-fghjk'), hashRecoveryCode('ABCDEFGHJK'));
});

test('detecção de tipo por conteúdo (não pela extensão)', () => {
  const IEND = [0, 0, 0, 0, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82];
  assert.equal(detectMime(Buffer.from('%PDF-1.7\n...\n%%EOF\n')), 'application/pdf');
  assert.equal(detectMime(Buffer.from('%PDF-1.7\n<html><script>alert(1)</script>')), null, 'PDF sem %%EOF');
  assert.equal(detectMime(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, ...IEND])), 'image/png');
  assert.equal(detectMime(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0])), null, 'PNG sem IEND');
  assert.equal(detectMime(Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0xff, 0xd9])), 'image/jpeg');
  assert.equal(detectMime(Buffer.concat([Buffer.from([0xff, 0xd8, 0xff]), Buffer.from('MZ\x90\x00 executável')])), null, 'JPEG falso');
  assert.equal(detectMime(Buffer.from('x'.repeat(5000) + '<img src=x onerror=alert(1)>')), null, 'marcação depois de 4 KiB');
  assert.equal(detectMime(Buffer.from('<!DOCTYPE html><p>oi')), null);
  assert.equal(detectMime(Buffer.from('+ADw-script+AD4-alert(1)')), null, 'UTF-7');
  assert.equal(detectMime(Buffer.from('se a<b e c>d então ok')), 'text/plain', 'texto comum com < continua aceito');
  assert.equal(detectMime(Buffer.from('texto simples çã')), 'text/plain');
  assert.equal(detectMime(Buffer.from('<html><script>alert(1)</script>')), null);
  assert.equal(detectMime(Buffer.from('<svg onload=alert(1)>')), null);
  assert.equal(detectMime(Buffer.from('MZ\x90\x00\x03')), null, 'executável PE');
  assert.equal(detectMime(Buffer.from([0xc3, 0x28])), null, 'UTF-8 inválido');
});

test('nome de arquivo: path traversal, controle e bidi removidos', () => {
  assert.equal(sanitizeName('..%2F..%2Fetc%2Fpasswd'), '_.._etc_passwd');
  assert.equal(sanitizeName('a\\b/c.txt'), 'a_b_c.txt');
  assert.equal(sanitizeName('fatura‮txt.exe'), 'faturatxt.exe');
  assert.equal(sanitizeName('nul\u0000byte.txt'), 'nulbyte.txt');
  assert.equal(sanitizeName('%E0%A4%A'), null, 'percent-encoding inválido');
  assert.equal(sanitizeName(''), null);
  assert.equal(sanitizeName('x'.repeat(201)), null);
});

test('auditoria: cadeia HMAC válida, trigger impede UPDATE/DELETE, adulteração detectada', () => {
  const db = openDb(':memory:'); migrateUp(db);
  const k = crypto.randomBytes(32);
  for (let i = 0; i < 5; i++) audit(db, k, { action: 'x', outcome: 'ok', actor: `u${i}` });
  assert.deepEqual(verifyAudit(db, k), { ok: true, checked: 5 });
  assert.throws(() => db.exec("UPDATE audit_log SET outcome = 'fake' WHERE seq = 2"), /somente inserção/);
  assert.throws(() => db.exec('DELETE FROM audit_log WHERE seq = 2'), /somente inserção/);
  // Atacante com acesso total ao arquivo remove o trigger e altera uma linha:
  db.exec('DROP TRIGGER audit_no_update');
  db.exec("UPDATE audit_log SET actor_id = 'atacante' WHERE seq = 3");
  assert.deepEqual(verifyAudit(db, k), { ok: false, brokenAt: 3, checked: 2 });
  assert.equal(verifyAudit(db, crypto.randomBytes(32)).ok, false, 'chave errada não valida');
});

test('auditoria: remoção das ÚLTIMAS linhas é detectada pela âncora externa', () => {
  const db = openDb(':memory:'); migrateUp(db);
  const k = crypto.randomBytes(32); const anchor = createAnchor(null);
  for (let i = 0; i < 5; i++) audit(db, k, { action: 'x', outcome: 'ok' }, anchor);
  assert.equal(verifyAudit(db, k, anchor).ok, true);
  db.exec('DROP TRIGGER audit_no_delete');
  db.exec('DELETE FROM audit_log WHERE seq >= 4');
  assert.equal(verifyAudit(db, k).ok, true, 'sem âncora a remoção do fim passaria (motivo da âncora)');
  const r = verifyAudit(db, k, anchor);
  assert.equal(r.ok, false); assert.equal(r.reason, 'truncated_or_rolled_back');
});

test('âncora em arquivo sobrevive a reinício do processo', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'anc-')), 'a.json');
  createAnchor(file).set(7, 'abc');
  assert.deepEqual(createAnchor(file).get(), { seq: 7, hash: 'abc' });
});
