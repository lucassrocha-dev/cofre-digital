// Remove sessões expiradas/revogadas e contadores de falha antigos (o servidor também faz isso de hora em hora).
import { openDb } from '../src/db.js';
import { loadConfig } from '../src/config.js';
import { purgeStale } from '../src/app.js';
const config = loadConfig();
const db = openDb(config.dbPath);
console.log(purgeStale(db, config));
db.close();
