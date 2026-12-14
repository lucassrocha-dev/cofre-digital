// Uso: node scripts/promote-admin.mjs email@exemplo.com  — acesso local ao servidor é o controle aqui.
import { openDb } from '../src/db.js';
const email = (process.argv[2] || '').trim().toLowerCase();
const db = openDb(process.env.DB_PATH || 'data/cofre.db');
const r = db.prepare("UPDATE users SET role = 'admin' WHERE email = ?").run(email);
console.log(r.changes ? `${email} agora é admin (precisa ativar MFA para usar /admin).` : 'Usuário não encontrado.');
db.close();
