// Primitivas criptográficas — apenas algoritmos padronizados do node:crypto.
// Nada de algoritmos próprios: AES-256-GCM (AEAD), SHA-256, HMAC-SHA256, CSPRNG.
import crypto from 'node:crypto';

const ALG = 'aes-256-gcm';
const IV_LEN = 12;

/**
 * COFRE_KEYS="k1:<base64 32 bytes>,k2:<base64 32 bytes>"  COFRE_ACTIVE_KEY="k2"
 * Várias chaves permitem rotação: dados antigos continuam legíveis pela chave antiga.
 */
export function parseKeyring(spec, activeId) {
  if (!spec) throw new Error('Variável obrigatória ausente: COFRE_KEYS');
  const keys = new Map();
  for (const part of spec.split(',')) {
    const idx = part.indexOf(':');
    const id = part.slice(0, idx).trim();
    const key = Buffer.from(part.slice(idx + 1).trim(), 'base64');
    if (!/^[a-zA-Z0-9_-]{1,32}$/.test(id)) throw new Error('ID de chave inválido em COFRE_KEYS');
    if (key.length !== 32) throw new Error(`Chave ${id} deve ter exatamente 32 bytes`);
    if (keys.has(id)) throw new Error(`ID de chave duplicado em COFRE_KEYS: ${id}`);
    keys.set(id, key);
  }
  const active = activeId || [...keys.keys()].at(-1);
  if (!keys.has(active)) throw new Error('COFRE_ACTIVE_KEY não existe em COFRE_KEYS');
  return { keys, activeId: active };
}

export function encrypt(key, plaintext, aad = Buffer.alloc(0)) {
  const iv = crypto.randomBytes(IV_LEN);
  const c = crypto.createCipheriv(ALG, key, iv);
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { iv, ct, tag: c.getAuthTag() };
}

export function decrypt(key, { iv, ct, tag }, aad = Buffer.alloc(0)) {
  const d = crypto.createDecipheriv(ALG, key, iv);
  d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]); // lança se tag inválida
}

/** Serializa iv|tag|ct num único Buffer (para campos pequenos como o segredo TOTP). */
export function sealWithKeyring(keyring, plaintext, aadStr) {
  const key = keyring.keys.get(keyring.activeId);
  const { iv, ct, tag } = encrypt(key, Buffer.from(plaintext), Buffer.from(aadStr));
  return `${keyring.activeId}.${Buffer.concat([iv, tag, ct]).toString('base64')}`;
}

export function openWithKeyring(keyring, sealed, aadStr) {
  const [id, b64] = sealed.split('.');
  const key = keyring.keys.get(id);
  if (!key) throw new Error('Chave de criptografia não encontrada');
  const raw = Buffer.from(b64, 'base64');
  return decrypt(key, {
    iv: raw.subarray(0, IV_LEN), tag: raw.subarray(IV_LEN, IV_LEN + 16), ct: raw.subarray(IV_LEN + 16),
  }, Buffer.from(aadStr)).toString();
}

/** Criptografia envelope: DEK aleatória por arquivo; a DEK é embrulhada pela KEK ativa. */
export function envelopeEncrypt(keyring, plaintext, fileId) {
  const dek = crypto.randomBytes(32);
  const aad = Buffer.from(`file:${fileId}`);
  const body = encrypt(dek, plaintext, aad);
  const wrapped = encrypt(keyring.keys.get(keyring.activeId), dek, aad);
  dek.fill(0);
  return {
    keyId: keyring.activeId,
    wrappedDek: Buffer.concat([wrapped.iv, wrapped.tag, wrapped.ct]),
    iv: body.iv, tag: body.tag, ciphertext: body.ct,
  };
}

function unwrapDek(keyring, keyId, wrappedDek, aad) {
  const kek = keyring.keys.get(keyId);
  if (!kek) throw new Error('Chave de criptografia não encontrada');
  return decrypt(kek, {
    iv: wrappedDek.subarray(0, IV_LEN), tag: wrappedDek.subarray(IV_LEN, IV_LEN + 16),
    ct: wrappedDek.subarray(IV_LEN + 16),
  }, aad);
}

export function envelopeDecrypt(keyring, row) {
  const aad = Buffer.from(`file:${row.id}`);
  const dek = unwrapDek(keyring, row.key_id, Buffer.from(row.wrapped_dek), aad);
  try {
    return decrypt(dek, { iv: Buffer.from(row.iv), tag: Buffer.from(row.tag), ct: Buffer.from(row.ciphertext) }, aad);
  } finally { dek.fill(0); }
}

/** Rotação: re-embrulha só a DEK (o conteúdo não precisa ser recifrado). */
export function rewrapDek(keyring, row) {
  const aad = Buffer.from(`file:${row.id}`);
  const dek = unwrapDek(keyring, row.key_id, Buffer.from(row.wrapped_dek), aad);
  const w = encrypt(keyring.keys.get(keyring.activeId), dek, aad);
  dek.fill(0);
  return { keyId: keyring.activeId, wrappedDek: Buffer.concat([w.iv, w.tag, w.ct]) };
}

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
export const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
export const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest('hex');

export function safeEqual(a, b) {
  const ba = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
