// Uso: adicione a nova chave em COFRE_KEYS, defina COFRE_ACTIVE_KEY para ela e rode este script.
// Depois de concluído (e de um backup novo), a chave antiga pode sair de COFRE_KEYS.
import { openDb } from '../src/db.js';
import { parseKeyring } from '../src/crypto.js';
import { rotateKeys } from '../src/ops.js';
const kr = parseKeyring(process.env.COFRE_KEYS, process.env.COFRE_ACTIVE_KEY);
const db = openDb(process.env.DB_PATH || 'data/cofre.db');
console.log('Re-embrulhados:', rotateKeys(db, kr), 'chave ativa:', kr.activeId);
db.close();
