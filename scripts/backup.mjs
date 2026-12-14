// Uso: BACKUP_KEY=... node scripts/backup.mjs [pasta]   — cria e já testa a restauração do backup.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openDb } from '../src/db.js';
import { createBackup, verifyBackup, backupKeyFrom, parseRetention } from '../src/ops.js';
const key = backupKeyFrom();
const retention = parseRetention(process.env.BACKUP_RETENTION);
const outDir = process.argv[2] || 'backups';
// Remove sobras de execuções interrompidas (podem conter o banco em claro).
if (fs.existsSync(outDir)) for (const d of fs.readdirSync(outDir)) if (d.startsWith('.tmp-')) fs.rmSync(path.join(outDir, d), { recursive: true, force: true });
const db = openDb(process.env.DB_PATH || 'data/cofre.db');
const { file, manifest } = createBackup(db, outDir, key, { retention });
db.close();
const probeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cofre-verify-'));
try { console.log('Backup:', file, '| restauração testada:', verifyBackup(file, key, path.join(probeDir, 'probe.db'))); }
finally { fs.rmSync(probeDir, { recursive: true, force: true }); }
console.log(manifest);
