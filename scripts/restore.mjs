// Uso: BACKUP_KEY=... CONFIRM_RESTORE=yes node scripts/restore.mjs <arquivo.db.enc>
// Pare o servidor antes. O banco atual é preservado como .pre-restore-<data>.
import { restoreBackup, backupKeyFrom } from '../src/ops.js';
const file = process.argv[2];
if (!file) { console.error('Informe o arquivo de backup'); process.exit(1); }
if (process.env.CONFIRM_RESTORE !== 'yes') { console.error('Rode com CONFIRM_RESTORE=yes após parar o servidor.'); process.exit(1); }
console.log(restoreBackup(file, backupKeyFrom(), process.env.DB_PATH || 'data/cofre.db'));
