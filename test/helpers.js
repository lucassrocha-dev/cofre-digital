// Utilitários de teste: banco em memória, chaves sintéticas, usuários de teste.
import crypto from 'node:crypto';
import { loadConfig } from '../src/config.js';
import { openDb, migrateUp } from '../src/db.js';
import { buildApp } from '../src/app.js';
import { totpNow } from '../src/security.js';

export const key = () => crypto.randomBytes(32).toString('base64');
export const PW = 'cavalo correto bateria grampo';

export function testEnv(extra = {}) {
  return {
    NODE_ENV: 'test', COFRE_KEYS: `k1:${key()}`, COFRE_ACTIVE_KEY: 'k1', AUDIT_HMAC_KEY: key(),
    RATE_GLOBAL_PER_MIN: '100000', RATE_LOGIN_PER_MIN: '100000', RATE_REGISTER_PER_MIN: '100000',
    ...extra,
  };
}

export async function makeApp({ env = {}, logger = false, dbFile = ':memory:' } = {}) {
  const config = loadConfig(testEnv(env));
  const db = openDb(dbFile);
  migrateUp(db);
  const app = await buildApp({ config, db, logger });
  return { app, db, config };
}

export async function register(app, email, password = PW) {
  return app.inject({ method: 'POST', url: '/api/v1/auth/register', payload: { email, password } });
}
export async function login(app, email, password = PW, extra = {}) {
  return app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { email, password, ...extra } });
}
export async function userToken(app, email, password = PW) {
  await register(app, email, password);
  const r = await login(app, email, password);
  if (r.statusCode !== 200) throw new Error(`login falhou: ${r.body}`);
  return r.json().token;
}
export const bearer = (t) => ({ authorization: `Bearer ${t}` });

export function upload(app, token, content, name = 'doc.txt') {
  return app.inject({
    method: 'POST', url: '/api/v1/files', payload: Buffer.isBuffer(content) ? content : Buffer.from(content),
    headers: { ...bearer(token), 'content-type': 'application/octet-stream', 'x-file-name': encodeURIComponent(name) },
  });
}

/** Ativa MFA e devolve { secret, recoveryCodes }. */
export async function enableMfa(app, token, password = PW) {
  const s = await app.inject({ method: 'POST', url: '/api/v1/auth/mfa/setup', headers: bearer(token), payload: { password } });
  const { secret } = s.json();
  const e = await app.inject({ method: 'POST', url: '/api/v1/auth/mfa/enable', headers: bearer(token), payload: { totp: totpNow(secret) } });
  if (e.statusCode !== 200) throw new Error(`enable falhou: ${e.body}`);
  return { secret, recoveryCodes: e.json().recoveryCodes };
}
/** Código do próximo passo de 30s (o atual já foi consumido no enable → anti-replay). */
export const nextTotp = (secret, steps = 1) => totpNow(secret, Date.now() + steps * 30_000);
