// Gera uma chave aleatória de 32 bytes em base64 (para COFRE_KEYS, AUDIT_HMAC_KEY, BACKUP_KEY).
import crypto from 'node:crypto';
console.log(crypto.randomBytes(32).toString('base64'));
