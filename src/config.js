// Configuração lida exclusivamente de variáveis de ambiente. Nenhum segredo no código.
import net from 'node:net';
import { parseKeyring } from './crypto.js';

function int(name, def, env, { min = 0 } = {}) {
  const v = env[name];
  if (v === undefined || v === '') return def;
  if (!/^\d+$/.test(v)) throw new Error(`Variável ${name} inválida (inteiro esperado)`);
  const n = Number(v);
  if (n < min) throw new Error(`Variável ${name} deve ser >= ${min}`);
  return n;
}

function requireSecret(env, name, minBytes = 32) {
  const v = env[name];
  if (!v) throw new Error(`Variável obrigatória ausente: ${name}`);
  const buf = Buffer.from(v, 'base64');
  if (buf.length < minBytes) throw new Error(`${name} precisa ter ao menos ${minBytes} bytes (base64)`);
  return buf;
}

/**
 * TRUST_PROXY aceita SOMENTE lista de IPs/CIDRs do(s) proxy(s) reverso(s), ex.: "127.0.0.1,10.0.0.0/8".
 * "true" ou número de saltos são recusados: permitiriam forjar X-Forwarded-For e burlar o rate limit.
 */
function parseTrustProxy(v) {
  if (!v) return false;
  const list = v.split(',').map((s) => s.trim()).filter(Boolean);
  for (const item of list) {
    const [ip, bits] = item.split('/');
    if (!net.isIP(ip) || (bits !== undefined && !/^\d{1,3}$/.test(bits))) {
      throw new Error(`TRUST_PROXY deve listar IPs/CIDRs do proxy (recebido: ${item})`);
    }
  }
  return list;
}

export function loadConfig(env = process.env) {
  const keyring = parseKeyring(env.COFRE_KEYS, env.COFRE_ACTIVE_KEY);
  const auditKey = requireSecret(env, 'AUDIT_HMAC_KEY');
  for (const k of keyring.keys.values()) {
    if (k.equals(auditKey)) throw new Error('AUDIT_HMAC_KEY não pode ser igual a uma chave de COFRE_KEYS');
  }
  const corsOrigins = (env.CORS_ORIGINS || '')
    .split(',').map((s) => s.trim()).filter(Boolean);
  for (const o of corsOrigins) {
    if (o === '*') throw new Error('CORS_ORIGINS não aceita curinga');
    const u = new URL(o);
    if (env.NODE_ENV === 'production' && u.protocol !== 'https:') {
      throw new Error(`Origem CORS sem HTTPS em produção: ${o}`);
    }
  }
  const metricsToken = env.METRICS_TOKEN || null;
  if (metricsToken && metricsToken.length < 24) throw new Error('METRICS_TOKEN deve ter ao menos 24 caracteres');
  return {
    env: env.NODE_ENV || 'development',
    host: env.HOST || '127.0.0.1',
    port: int('PORT', 3000, env, { min: 1 }),
    dbPath: env.DB_PATH || 'data/cofre.db',
    auditAnchorFile: env.AUDIT_ANCHOR_FILE ?? (env.NODE_ENV === 'test' ? null : 'data/audit.anchor.json'),
    trustProxy: parseTrustProxy(env.TRUST_PROXY),
    tls: env.TLS_CERT_FILE && env.TLS_KEY_FILE
      ? { certFile: env.TLS_CERT_FILE, keyFile: env.TLS_KEY_FILE }
      : null,
    keyring,
    auditKey,
    metricsToken,
    corsOrigins,
    logLevel: env.LOG_LEVEL || 'info',
    limits: {
      uploadBytes: int('MAX_UPLOAD_BYTES', 5 * 1024 * 1024, env, { min: 1 }),
      jsonBytes: 64 * 1024,
      globalPerMin: int('RATE_GLOBAL_PER_MIN', 300, env),
      loginPerMin: int('RATE_LOGIN_PER_MIN', 10, env),
      registerPerMin: int('RATE_REGISTER_PER_MIN', 5, env),
      maxFilesPerUser: int('MAX_FILES_PER_USER', 500, env, { min: 1 }),
      maxBytesPerUser: int('MAX_BYTES_PER_USER', 200 * 1024 * 1024, env, { min: 1 }),
      maxSessionsPerUser: int('MAX_SESSIONS_PER_USER', 10, env, { min: 1 }),
    },
    session: {
      idleMs: int('SESSION_IDLE_MIN', 30, env, { min: 1 }) * 60_000,
      absoluteMs: int('SESSION_ABSOLUTE_HOURS', 12, env, { min: 1 }) * 3_600_000,
    },
    lockout: {
      // Bloqueio por par (conta, IP): um atacante não consegue trancar a vítima que entra de outro IP.
      threshold: int('LOCKOUT_THRESHOLD', 5, env, { min: 1 }),
      // Bloqueio da conta inteira só sob ataque distribuído (muitos IPs).
      accountThreshold: int('ACCOUNT_LOCKOUT_THRESHOLD', 50, env, { min: 1 }),
      durationMs: int('LOCKOUT_MINUTES', 15, env, { min: 1 }) * 60_000,
    },
  };
}
