// Uso: BACKUP_KEY=... node scripts/backup.mjs [pasta]   — cria e já testa a restauração do backup.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openDb } from '../src/db.js';
import { createBackup, verifyBackup, backupKeyFrom } from '../src/ops.js';
const key = backupKeyFrom();
const db = openDb(process.env.DB_PATH || 'data/cofre.db');
const { file, manifest } = createBackup(db, process.argv[2] || 'backups', key, { retention: Number(process.env.BACKUP_RETENTION || 14) });
db.close();
const probe = path.join(os.tmpdir(), `cofre-verify-${process.pid}.db`);
try { console.log('Backup:', file, '| restauração testada:', verifyBackup(file, key, probe)); }
finally { fs.rmSync(probe, { force: true }); }
console.log(manifest);
