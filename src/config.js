// Configuração lida exclusivamente de variáveis de ambiente. Nenhum segredo no código.
import { parseKeyring } from './crypto.js';

function int(name, def, env) {
  const v = env[name];
  if (v === undefined || v === '') return def;
  const n = Number.parseInt(v, 10);
  if (!Number.isFinite(n) || n < 0) throw new Error(`Variável ${name} inválida`);
  return n;
}

function requireSecret(env, name, minBytes = 32) {
  const v = env[name];
  if (!v) throw new Error(`Variável obrigatória ausente: ${name}`);
  const buf = Buffer.from(v, 'base64');
  if (buf.length < minBytes) throw new Error(`${name} precisa ter ao menos ${minBytes} bytes (base64)`);
  return buf;
}

export function loadConfig(env = process.env) {
  const keyring = parseKeyring(env.COFRE_KEYS, env.COFRE_ACTIVE_KEY);
  const corsOrigins = (env.CORS_ORIGINS || '')
    .split(',').map((s) => s.trim()).filter(Boolean);
  for (const o of corsOrigins) {
    if (o === '*') throw new Error('CORS_ORIGINS não aceita curinga');
    const u = new URL(o);
    if (env.NODE_ENV === 'production' && u.protocol !== 'https:') {
      throw new Error(`Origem CORS sem HTTPS em produção: ${o}`);
    }
  }
  return {
    env: env.NODE_ENV || 'development',
    host: env.HOST || '127.0.0.1',
    port: int('PORT', 3000, env),
    dbPath: env.DB_PATH || 'data/cofre.db',
    trustProxy: env.TRUST_PROXY === 'true',
    tls: env.TLS_CERT_FILE && env.TLS_KEY_FILE
      ? { certFile: env.TLS_CERT_FILE, keyFile: env.TLS_KEY_FILE }
      : null,
    keyring,
    auditKey: requireSecret(env, 'AUDIT_HMAC_KEY'),
    metricsToken: env.METRICS_TOKEN || null,
    corsOrigins,
    logLevel: env.LOG_LEVEL || 'info',
    limits: {
      uploadBytes: int('MAX_UPLOAD_BYTES', 5 * 1024 * 1024, env),
      jsonBytes: 64 * 1024,
      globalPerMin: int('RATE_GLOBAL_PER_MIN', 300, env),
      loginPerMin: int('RATE_LOGIN_PER_MIN', 10, env),
      registerPerMin: int('RATE_REGISTER_PER_MIN', 5, env),
      maxFilesPerUser: int('MAX_FILES_PER_USER', 500, env),
    },
    session: {
      idleMs: int('SESSION_IDLE_MIN', 30, env) * 60_000,
      absoluteMs: int('SESSION_ABSOLUTE_HOURS', 12, env) * 3_600_000,
    },
    lockout: {
      threshold: int('LOCKOUT_THRESHOLD', 5, env),
      durationMs: int('LOCKOUT_MINUTES', 15, env) * 60_000,
    },
  };
}
