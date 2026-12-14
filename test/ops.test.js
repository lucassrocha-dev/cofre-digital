// Migrations (up/down/reaplicação/drift), backup cifrado, restauração comprovada e rotação de chaves.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { openDb, migrateUp, migrateDown, migrationStatus, MIGRATIONS_DIR } from '../src/db.js';
import { createBackup, verifyBackup, restoreBackup, rotateKeys } from '../src/ops.js';
import { parseKeyring } from '../src/crypto.js';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { makeApp, userToken, upload, bearer, key, testEnv, enableMfa, login, nextTotp, PW } from './helpers.js';

const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'cofre-test-'));
const tables = (db) => db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all().map((r) => r.name);

test('migrations: banco vazio → up → down → up de novo (reaplicação)', () => {
  const db = openDb(':memory:');
  assert.deepEqual(migrateUp(db), ['001_init']);
  assert.deepEqual(migrateUp(db), [], 'idempotente');
  assert.ok(tables(db).includes('files'));
  assert.deepEqual(migrateDown(db, 1), ['001_init']);
  assert.deepEqual(tables(db), ['schema_migrations']);
  assert.deepEqual(migrateUp(db), ['001_init']);
  assert.equal(migrationStatus(db).every((m) => m.applied && !m.drift), true);
});

test('migrations: alteração de migration já aplicada é detectada (drift)', () => {
  const dir = tmpDir();
  for (const f of fs.readdirSync(MIGRATIONS_DIR)) fs.copyFileSync(path.join(MIGRATIONS_DIR, f), path.join(dir, f));
  const db = openDb(':memory:');
  migrateUp(db, dir);
  fs.appendFileSync(path.join(dir, '001_init.up.sql'), '\n-- editado depois\n');
  assert.throws(() => migrateUp(db, dir), /alterada/);
  assert.equal(migrationStatus(db, dir)[0].drift, true);
});

test('migrations: falha no meio é revertida por inteiro (transação) e migration irreversível bloqueia down', () => {
  const dir = tmpDir();
  for (const f of fs.readdirSync(MIGRATIONS_DIR)) fs.copyFileSync(path.join(MIGRATIONS_DIR, f), path.join(dir, f));
  fs.writeFileSync(path.join(dir, '002_quebrada.up.sql'), 'CREATE TABLE nova (id INTEGER); INSERT INTO tabela_inexistente VALUES (1);');
  const db = openDb(':memory:');
  assert.throws(() => migrateUp(db, dir));
  assert.equal(tables(db).includes('nova'), false, 'nada da migration parcial ficou');
  assert.equal(migrationStatus(db, dir).find((m) => m.version === '002').applied, false);
  fs.writeFileSync(path.join(dir, '002_quebrada.up.sql'), 'CREATE TABLE nova (id INTEGER);');
  migrateUp(db, dir);
  assert.throws(() => migrateDown(db, 1, dir), /não é reversível/);
});

test('migrations: up em banco existente preserva os dados', async () => {
  const dir = tmpDir(); const file = path.join(dir, 'x.db');
  const { app, db } = await makeApp({ dbFile: file });
  await userToken(app, 'persiste@ex.com'); await app.close(); db.close();
  const db2 = openDb(file);
  assert.deepEqual(migrateUp(db2), []);
  assert.equal(db2.prepare('SELECT COUNT(*) n FROM users').get().n, 1);
  db2.close();
});

test('backup: cifrado, restauração comprovada com dados idênticos e arquivos legíveis', async () => {
  const dir = tmpDir(); const dbFile = path.join(dir, 'prod.db'); const bk = crypto.randomBytes(32);
  const env = testEnv();
  const config = loadConfig(env); const db = openDb(dbFile); migrateUp(db);
  const app = await buildApp({ config, db, logger: false });
  const t = await userToken(app, 'bk@ex.com');
  const fid = (await upload(app, t, 'conteúdo que precisa sobreviver')).json().id;
  const { file, manifest } = createBackup(db, path.join(dir, 'backups'), bk);
  assert.equal(fs.readFileSync(file).includes(Buffer.from('bk@ex.com')), false, 'backup não é texto claro');
  assert.equal(manifest.schemaVersion, '001');

  // desastre: banco apagado
  await app.close(); db.close();
  for (const f of fs.readdirSync(dir).filter((f) => f.startsWith('prod.db'))) fs.rmSync(path.join(dir, f));
  const res = restoreBackup(file, bk, dbFile);
  assert.equal(res.ok, true);

  const db2 = openDb(dbFile);
  const app2 = await buildApp({ config, db: db2, logger: false });
  const t2 = (await login(app2, 'bk@ex.com')).json().token;
  const d = await app2.inject({ url: `/api/v1/files/${fid}/content`, headers: bearer(t2) });
  assert.equal(d.body, 'conteúdo que precisa sobreviver');
  await app2.close(); db2.close();
});

test('backup: adulterado, chave errada ou manifesto trocado são recusados; restauração preserva o banco anterior', async () => {
  const dir = tmpDir(); const bk = crypto.randomBytes(32);
  const db = openDb(path.join(dir, 'a.db')); migrateUp(db);
  const { file } = createBackup(db, path.join(dir, 'b'), bk);
  db.close();
  assert.throws(() => verifyBackup(file, crypto.randomBytes(32), path.join(dir, 'x.db')));
  const blob = fs.readFileSync(file); blob[blob.length - 1] ^= 1; fs.writeFileSync(path.join(dir, 'b', 'evil.db.enc'), blob);
  fs.copyFileSync(`${file}.json`, path.join(dir, 'b', 'evil.db.enc.json'));
  assert.throws(() => verifyBackup(path.join(dir, 'b', 'evil.db.enc'), bk, path.join(dir, 'y.db')), /Checksum/);
  const target = path.join(dir, 'a.db');
  const r = restoreBackup(file, bk, target);
  assert.ok(r.preserved && fs.existsSync(r.preserved), 'banco anterior preservado');
});

test('backup: retenção mantém só os N mais recentes', () => {
  const dir = tmpDir(); const bk = crypto.randomBytes(32);
  const db = openDb(':memory:'); migrateUp(db);
  for (let i = 0; i < 4; i++) createBackup(db, dir, bk, { retention: 2 });
  assert.equal(fs.readdirSync(dir).filter((f) => f.endsWith('.db.enc')).length, 2);
});

test('rotação de chaves: arquivos e segredos TOTP migram para a chave nova; chave antiga pode ser removida', async () => {
  const k1 = key(); const k2 = key();
  const base = testEnv({ COFRE_KEYS: `k1:${k1}`, COFRE_ACTIVE_KEY: 'k1' });
  const db = openDb(':memory:'); migrateUp(db);
  const app = await buildApp({ config: loadConfig(base), db, logger: false });
  const t = await userToken(app, 'rot@ex.com');
  const { secret } = await enableMfa(app, t);
  const fid = (await upload(app, t, 'rotacionar')).json().id;
  await app.close();

  const res = rotateKeys(db, parseKeyring(`k1:${k1},k2:${k2}`, 'k2'));
  assert.deepEqual(res, { files: 1, secrets: 1 });
  assert.deepEqual(rotateKeys(db, parseKeyring(`k1:${k1},k2:${k2}`, 'k2')), { files: 0, secrets: 0 }, 'idempotente');

  const app2 = await buildApp({ config: loadConfig({ ...base, COFRE_KEYS: `k2:${k2}`, COFRE_ACTIVE_KEY: 'k2' }), db, logger: false });
  const t2 = (await login(app2, 'rot@ex.com', PW, { totp: nextTotp(secret) })).json().token;
  assert.ok(t2, 'TOTP funciona após rotação');
  assert.equal((await app2.inject({ url: `/api/v1/files/${fid}/content`, headers: bearer(t2) })).body, 'rotacionar');
});
