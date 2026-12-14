// Uso: BACKUP_KEY=... CONFIRM_RESTORE=yes node scripts/restore.mjs <arquivo.db.enc>
// Pare o servidor antes. O banco atual é preservado como .pre-restore-<data>.
// Após restaurar: todas as sessões são invalidadas; arquivos apagados depois do backup reaparecem.
import { restoreBackup, backupKeyFrom } from '../src/ops.js';
import { createAnchor } from '../src/security.js';
const file = process.argv[2];
if (!file) { console.error('Informe o arquivo de backup'); process.exit(1); }
if (process.env.CONFIRM_RESTORE !== 'yes') { console.error('Rode com CONFIRM_RESTORE=yes após parar o servidor.'); process.exit(1); }
const anchorFile = process.env.AUDIT_ANCHOR_FILE ?? 'data/audit.anchor.json';
const res = restoreBackup(file, backupKeyFrom(), process.env.DB_PATH || 'data/cofre.db', { anchor: createAnchor(anchorFile) });
console.log(res);
console.warn('ATENÇÃO: eventos de auditoria posteriores ao backup foram perdidos; registre no relatório do incidente.');
