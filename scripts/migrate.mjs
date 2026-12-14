// Uso: node scripts/migrate.mjs up | down [n] | status
import { openDb, migrateUp, migrateDown, migrationStatus } from '../src/db.js';
const [cmd = 'status', n] = process.argv.slice(2);
const db = openDb(process.env.DB_PATH || 'data/cofre.db');
if (cmd === 'up') console.log('Aplicadas:', migrateUp(db));
else if (cmd === 'down') {
  if (process.env.CONFIRM_DOWN !== 'yes') { console.error('Rollback é destrutivo. Faça backup e rode com CONFIRM_DOWN=yes.'); process.exit(1); }
  console.log('Revertidas:', migrateDown(db, Number(n ?? 1)));
} else console.table(migrationStatus(db));
db.close();
