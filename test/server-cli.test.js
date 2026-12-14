// Processo real: server.js (TLS, recusa de iniciar inseguro) e scripts de linha de comando.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import https from 'node:https';
import { fileURLToPath } from 'node:url';
import { key } from './helpers.js';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'cofre-cli-'));
const baseEnv = (dir) => ({
  PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, NODE_ENV: 'test',
  COFRE_KEYS: `k1:${key()}`, AUDIT_HMAC_KEY: key(), DB_PATH: path.join(dir, 'c.db'), AUDIT_ANCHOR_FILE: path.join(dir, 'anchor.json'),
});
const run = (script, env, args = []) => spawnSync(process.execPath, [path.join(ROOT, script), ...args], { cwd: ROOT, env, encoding: 'utf8' });

function hasOpenssl() {
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); return true; } catch { return false; }
}

test('server.js recusa iniciar em produção exposto sem TLS nem proxy confiável', () => {
  const dir = tmp();
  const r = run('src/server.js', { ...baseEnv(dir), NODE_ENV: 'production', HOST: '0.0.0.0', PORT: '3999' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /Recusando iniciar/);
});

test('server.js com TLS: negocia TLS 1.2+, recusa TLS 1.1 e envia HSTS', { skip: !hasOpenssl() && 'openssl ausente' }, async () => {
  const dir = tmp();
  const cert = path.join(dir, 'cert.pem'); const keyFile = path.join(dir, 'key.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost', '-days', '1', '-keyout', keyFile, '-out', cert], { stdio: 'ignore' });
  const port = String(20000 + Math.floor(Math.random() * 20000));
  const child = spawn(process.execPath, [path.join(ROOT, 'src/server.js')], {
    cwd: ROOT, env: { ...baseEnv(dir), NODE_ENV: 'production', HOST: '127.0.0.1', PORT: port, TLS_CERT_FILE: cert, TLS_KEY_FILE: keyFile },
  });
  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('servidor não subiu')), 15000);
      child.stdout.on('data', (d) => { if (String(d).includes('listening')) { clearTimeout(t); resolve(); } });
      child.on('exit', (c) => reject(new Error(`saiu com ${c}`)));
    });
    const ca = fs.readFileSync(cert);
    const proto = await new Promise((resolve, reject) => {
      const s = tls.connect({ host: '127.0.0.1', port: Number(port), ca, servername: 'localhost' }, () => { resolve(s.getProtocol()); s.end(); });
      s.on('error', reject);
    });
    assert.ok(['TLSv1.2', 'TLSv1.3'].includes(proto), proto);
    const old = await new Promise((resolve) => {
      const s = tls.connect({ host: '127.0.0.1', port: Number(port), ca, servername: 'localhost', minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' },
        () => { resolve('conectou'); s.end(); });
      s.on('error', (e) => resolve(e.code ?? 'erro'));
    });
    assert.notEqual(old, 'conectou', 'TLS 1.0/1.1 não pode ser aceito');
    const headers = await new Promise((resolve, reject) => {
      https.get({ host: '127.0.0.1', port: Number(port), path: '/healthz', ca, servername: 'localhost' }, (res) => { res.resume(); resolve(res.headers); }).on('error', reject);
    });
    assert.match(headers['strict-transport-security'], /max-age=63072000/);
  } finally { child.kill(); }
});

test('scripts: migrate up/status, backup (com teste de restauração), restore exige confirmação', () => {
  const dir = tmp(); const env = { ...baseEnv(dir), BACKUP_KEY: key() };
  const up = run('scripts/migrate.mjs', env, ['up']);
  assert.equal(up.status, 0, up.stderr); assert.match(up.stdout, /002_session_epoch/);
  const down = run('scripts/migrate.mjs', env, ['down']);
  assert.equal(down.status, 1, 'rollback sem CONFIRM_DOWN é recusado');
  const bk = run('scripts/backup.mjs', env, [path.join(dir, 'bk')]);
  assert.equal(bk.status, 0, bk.stderr); assert.match(bk.stdout, /restauração testada: \{\s+ok: true/);
  const bad = run('scripts/backup.mjs', { ...env, BACKUP_RETENTION: '0' }, [path.join(dir, 'bk')]);
  assert.notEqual(bad.status, 0);
  assert.equal(fs.readdirSync(path.join(dir, 'bk')).filter((f) => f.endsWith('.enc')).length, 1, 'retenção inválida não apagou nada');
  const file = path.join(dir, 'bk', fs.readdirSync(path.join(dir, 'bk')).find((f) => f.endsWith('.enc')));
  assert.equal(run('scripts/restore.mjs', env, [file]).status, 1, 'restore sem CONFIRM_RESTORE é recusado');
  const rs = run('scripts/restore.mjs', { ...env, CONFIRM_RESTORE: 'yes' }, [file]);
  assert.equal(rs.status, 0, rs.stderr); assert.match(rs.stdout, /preserved/);
  const noKey = run('scripts/backup.mjs', { ...env, BACKUP_KEY: '' }, [path.join(dir, 'bk')]);
  assert.notEqual(noKey.status, 0);
});
