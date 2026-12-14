// Operações: backup cifrado, verificação, restauração com teste de integridade e rotação de chaves.
import fs from 'node:fs';
import path from 'node:path';
import { openDb } from './db.js';
import { encrypt, decrypt, sha256, rewrapDek, sealWithKeyring, openWithKeyring } from './crypto.js';

const MAGIC = Buffer.from('COFREBK1');

export function backupKeyFrom(env = process.env) {
  const k = Buffer.from(env.BACKUP_KEY ?? '', 'base64');
  if (k.length !== 32) throw new Error('BACKUP_KEY ausente ou não tem 32 bytes (base64)');
  return k;
}

function checkDb(file) {
  const db = openDb(file);
  try {
    const ic = db.prepare('PRAGMA integrity_check').get();
    const fk = db.prepare('PRAGMA foreign_key_check').all();
    const version = db.prepare('SELECT MAX(version) AS v FROM schema_migrations').get()?.v ?? null;
    return { ok: Object.values(ic)[0] === 'ok' && fk.length === 0, version };
  } finally { db.close(); }
}

/** Snapshot consistente (VACUUM INTO) → AES-256-GCM → arquivo + manifesto com SHA-256. */
export function createBackup(db, outDir, key, { retention = 14 } = {}) {
  fs.mkdirSync(outDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const tmp = path.join(outDir, `.tmp-${stamp}.db`);
  db.exec(`VACUUM INTO '${tmp.replace(/'/g, "''")}'`);
  try {
    const { ok, version } = checkDb(tmp);
    if (!ok) throw new Error('Snapshot falhou na verificação de integridade');
    const plain = fs.readFileSync(tmp);
    const { iv, ct, tag } = encrypt(key, plain, MAGIC);
    const file = path.join(outDir, `cofre-${stamp}.db.enc`);
    const blob = Buffer.concat([MAGIC, iv, tag, ct]);
    fs.writeFileSync(file, blob, { mode: 0o600 });
    const manifest = { file: path.basename(file), createdAt: new Date().toISOString(), schemaVersion: version,
      plainSha256: sha256(plain), encSha256: sha256(blob), bytes: blob.length };
    fs.writeFileSync(`${file}.json`, JSON.stringify(manifest, null, 2), { mode: 0o600 });
    // Retenção: mantém os N mais recentes gerados por este script.
    const all = fs.readdirSync(outDir).filter((f) => /^cofre-.*\.db\.enc$/.test(f)).sort();
    for (const old of all.slice(0, Math.max(0, all.length - retention))) {
      fs.rmSync(path.join(outDir, old)); fs.rmSync(path.join(outDir, `${old}.json`), { force: true });
    }
    return { file, manifest };
  } finally { fs.rmSync(tmp, { force: true }); }
}

/** Decifra para `outFile` e prova que é restaurável (integridade + FKs + checksum). */
export function verifyBackup(file, key, outFile) {
  const blob = fs.readFileSync(file);
  const manifest = JSON.parse(fs.readFileSync(`${file}.json`, 'utf8'));
  if (sha256(blob) !== manifest.encSha256) throw new Error('Checksum do backup cifrado não confere');
  if (!blob.subarray(0, 8).equals(MAGIC)) throw new Error('Arquivo não é um backup do Cofre');
  const plain = decrypt(key, { iv: blob.subarray(8, 20), tag: blob.subarray(20, 36), ct: blob.subarray(36) }, MAGIC);
  if (sha256(plain) !== manifest.plainSha256) throw new Error('Checksum do conteúdo não confere');
  fs.writeFileSync(outFile, plain, { mode: 0o600 });
  const { ok, version } = checkDb(outFile);
  if (!ok) { fs.rmSync(outFile, { force: true }); throw new Error('Backup decifrado falhou no integrity_check'); }
  return { ok: true, schemaVersion: version };
}

/** Restaura sobre `target`, preservando o banco anterior como .pre-restore-<data> (nunca sobrescreve sem cópia). */
export function restoreBackup(file, key, target) {
  const tmp = `${target}.restoring`;
  const res = verifyBackup(file, key, tmp);
  let preserved = null;
  if (fs.existsSync(target)) {
    preserved = `${target}.pre-restore-${new Date().toISOString().replace(/[:.]/g, '-')}`;
    fs.renameSync(target, preserved);
    for (const ext of ['-wal', '-shm']) if (fs.existsSync(target + ext)) fs.renameSync(target + ext, preserved + ext);
  }
  fs.renameSync(tmp, target);
  return { ...res, preserved };
}

/** Rotação de KEK: re-embrulha DEKs e re-sela segredos TOTP com a chave ativa. Idempotente. */
export function rotateKeys(db, keyring) {
  let files = 0; let secrets = 0;
  db.exec('BEGIN IMMEDIATE');
  try {
    const upd = db.prepare('UPDATE files SET key_id = ?, wrapped_dek = ? WHERE id = ?');
    for (const row of db.prepare('SELECT id, key_id, wrapped_dek FROM files WHERE key_id != ?').all(keyring.activeId)) {
      const w = rewrapDek(keyring, row); upd.run(w.keyId, w.wrappedDek, row.id); files++;
    }
    for (const u of db.prepare('SELECT id, mfa_secret, mfa_pending FROM users WHERE mfa_secret IS NOT NULL OR mfa_pending IS NOT NULL').all()) {
      for (const col of ['mfa_secret', 'mfa_pending']) {
        const v = u[col];
        if (!v || v.startsWith(`${keyring.activeId}.`)) continue;
        const aad = `totp:${u.id}`;
        db.prepare(`UPDATE users SET ${col} = ? WHERE id = ?`).run(sealWithKeyring(keyring, openWithKeyring(keyring, v, aad), aad), u.id);
        secrets++;
      }
    }
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  return { files, secrets };
}
