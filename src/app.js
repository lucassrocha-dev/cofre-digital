// Montagem da aplicação: hooks de segurança, rate limit, CORS, erros, métricas e rotas.
import Fastify from 'fastify';
import rateLimit from '@fastify/rate-limit';
import cors from '@fastify/cors';
import { randomUUID } from 'node:crypto';
import { sha256 } from './crypto.js';
import { audit, createAnchor } from './security.js';

export function purgeStale(db, config, now = Date.now()) {
  const s = db.prepare('DELETE FROM sessions WHERE revoked = 1 OR expires_at <= ? OR last_seen + ? <= ?').run(now, config.session.idleMs, now).changes;
  const f = db.prepare('DELETE FROM login_failures WHERE locked_until <= ? AND updated_at <= ?').run(now, now - config.lockout.durationMs).changes;
  return { sessions: s, loginFailures: f };
}
import authRoutes from './routes/auth.js';
import fileRoutes from './routes/files.js';
import adminRoutes from './routes/admin.js';
import healthRoutes from './routes/health.js';

import webRoutes from './routes/web.js';
import { HttpError, WEB_HEADER, SAFE_METHODS, sessionCookieName, readCookie } from './http.js';

const GENERIC = { 400: 'Requisição inválida', 401: 'Não autenticado', 403: 'Acesso negado', 404: 'Não encontrado',
  405: 'Método não permitido', 413: 'Conteúdo grande demais', 415: 'Tipo de conteúdo não suportado', 429: 'Muitas requisições' };

export const REDACT = [
  'req.headers.authorization', 'req.headers.cookie', 'req.headers["x-file-name"]',
  'body.password', 'body.currentPassword', 'body.newPassword', 'body.totp', 'body.recoveryCode',
];

export async function buildApp({ config, db, logger = true, https = null }) {
  const app = Fastify({
    ...(https ? { https } : {}),
    logger: logger === true ? { level: config.logLevel, redact: { paths: REDACT, censor: '[REDACTED]' } } : logger,
    trustProxy: config.trustProxy,
    bodyLimit: config.limits.jsonBytes,
    genReqId: () => randomUUID(),
    requestIdHeader: false, // não confiar em IDs enviados pelo cliente
    routerOptions: { maxParamLength: 100 },
    ajv: { customOptions: { removeAdditional: false, coerceTypes: false, allErrors: false } },
  });

  app.decorate('db', db);
  app.decorate('config', config);
  // Cookie com Secure (e prefixo __Host-) sempre que houver TLS, proxy reverso (que termina o TLS) ou produção.
  const cookieSecure = config.env === 'production' || Boolean(https) || Boolean(config.trustProxy);
  app.decorate('sessionCookie', { name: sessionCookieName(cookieSecure), secure: cookieSecure });
  const anchor = createAnchor(config.auditAnchorFile);
  app.decorate('auditAnchor', anchor);
  app.decorate('audit', (req, evt) => audit(db, config.auditKey, {
    ip: req.ip, requestId: req.id, ...evt,
    target: evt.target == null ? null : String(evt.target).slice(0, 256), // evita linhas gigantes no log append-only
  }, anchor));

  // Época de sessão: incrementá-la invalida, no mesmo instante, toda sessão do usuário (exceto `keepSessionId`).
  app.decorate('bumpSessionEpoch', (userId, keepSessionId = null) => {
    const { session_epoch: epoch } = db.prepare('UPDATE users SET session_epoch = session_epoch + 1 WHERE id = ? RETURNING session_epoch').get(userId);
    db.prepare('UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id IS NOT ?').run(userId, keepSessionId);
    if (keepSessionId) db.prepare('UPDATE sessions SET epoch = ? WHERE id = ?').run(epoch, keepSessionId);
  });

  // Limpeza periódica: sessões expiradas/revogadas e contadores de falha antigos.
  const purge = () => purgeStale(db, config);
  purge();
  const timer = setInterval(purge, 3_600_000).unref();
  app.addHook('onClose', async () => clearInterval(timer));

  // ---------- métricas simples (formato Prometheus) ----------
  const metrics = { requests: new Map(), latencyBuckets: [0.01, 0.05, 0.1, 0.5, 1, 5], latency: new Array(7).fill(0), latencySum: 0, latencyCount: 0 };
  app.decorate('metrics', metrics);
  app.addHook('onResponse', async (req, reply) => {
    const route = req.routeOptions?.url ?? 'unmatched';
    const k = `${req.method} ${route} ${reply.statusCode}`;
    metrics.requests.set(k, (metrics.requests.get(k) ?? 0) + 1);
    const s = reply.elapsedTime / 1000;
    const i = metrics.latencyBuckets.findIndex((b) => s <= b);
    metrics.latency[i === -1 ? 6 : i]++;
    metrics.latencySum += s; metrics.latencyCount++;
  });

  // ---------- headers de segurança ----------
  app.addHook('onSend', async (req, reply, payload) => {
    reply.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
    if (!reply.getHeader('Content-Security-Policy')) {
      reply.header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    }
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    reply.header('Cross-Origin-Opener-Policy', 'same-origin');
    reply.header('Cross-Origin-Resource-Policy', 'same-origin');
    reply.header('Cache-Control', 'no-store');
    reply.header('X-Request-Id', req.id);
    return payload;
  });

  // ---------- CORS: nenhuma origem cruzada, exceto allowlist explícita ----------
  await app.register(cors, {
    origin: (origin, cb) => cb(null, Boolean(origin) && config.corsOrigins.includes(origin)),
    methods: ['GET', 'POST', 'DELETE'],
    allowedHeaders: ['Authorization', 'Content-Type', 'X-File-Name'],
    exposedHeaders: ['X-Request-Id', 'Retry-After'],
    credentials: false,
    maxAge: 600,
    strictPreflight: true,
  });

  // ---------- rate limit global (por IP) ----------
  await app.register(rateLimit, {
    global: true, max: config.limits.globalPerMin, timeWindow: '1 minute',
    errorResponseBuilder: (req, ctx) => {
      const e = new HttpError(429, 'rate_limited', 'Muitas requisições. Tente novamente mais tarde.');
      e.retryAfter = Math.ceil(ctx.ttl / 1000);
      return e;
    },
  });

  // ---------- autenticação por sessão ----------
  app.decorateRequest('user', null);
  app.decorateRequest('session', null);
  app.decorate('authenticate', async (req) => {
    const h = req.headers.authorization;
    let token = null;
    let viaCookie = false;
    if (h !== undefined) {
      token = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(h)?.[1] ?? null;
    } else {
      const c = readCookie(req.headers.cookie, app.sessionCookie.name);
      if (c && /^[A-Za-z0-9_-]{43}$/.test(c)) { token = c; viaCookie = true; }
    }
    if (!token) throw new HttpError(401, 'unauthenticated', 'Não autenticado');
    // CSRF: com cookie, só requisições "seguras" dispensam a prova de mesma origem.
    if (viaCookie && !SAFE_METHODS.has(req.method)) {
      const site = req.headers['sec-fetch-site'];
      if (req.headers[WEB_HEADER] !== '1' || (site !== undefined && site !== 'same-origin')) {
        throw new HttpError(403, 'csrf_rejected', 'Requisição recusada');
      }
    }
    const now = Date.now();
    const s = db.prepare(`SELECT s.*, u.email, u.role, u.status, u.mfa_enabled, u.session_epoch FROM sessions s
                          JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`).get(sha256(token));
    if (!s || s.revoked || s.epoch !== s.session_epoch || s.expires_at <= now
        || s.last_seen + config.session.idleMs <= now || s.status !== 'active') {
      throw new HttpError(401, 'unauthenticated', 'Não autenticado');
    }
    if (now - s.last_seen > 60_000) db.prepare('UPDATE sessions SET last_seen = ? WHERE id = ?').run(now, s.id);
    req.session = { id: s.id, viaCookie };
    req.user = { id: s.user_id, email: s.email, role: s.role, mfaEnabled: Boolean(s.mfa_enabled) };
  });
  app.decorate('requireAdmin', async (req) => {
    await app.authenticate(req);
    // Administração exige papel admin E MFA ativo (separação de privilégio + defesa contra senha vazada).
    if (req.user.role !== 'admin' || !req.user.mfaEnabled) {
      app.audit(req, { actor: req.user.id, action: 'admin.access', outcome: 'denied', target: req.url });
      throw new HttpError(403, 'forbidden', 'Acesso negado');
    }
  });

  // ---------- erros: nunca vazar stack trace ou detalhes internos ----------
  app.setErrorHandler((err, req, reply) => {
    if (err.retryAfter) reply.header('Retry-After', String(err.retryAfter));
    if (err.validation) {
      return reply.code(400).send({ error: 'invalid_request', message: 'Requisição inválida', field: err.validation[0]?.instancePath || err.validation[0]?.params?.missingProperty || undefined });
    }
    const status = err.statusCode >= 400 && err.statusCode < 500 ? err.statusCode : 500;
    if (status === 500) req.log.error({ err }, 'erro interno');
    return reply.code(status).send({
      error: err.expose ? err.code : (status === 500 ? 'internal_error' : 'request_error'),
      message: err.expose ? err.message : (GENERIC[status] ?? 'Erro interno'),
      ...(err.details ? { details: err.details } : {}),
    });
  });
  app.setNotFoundHandler({ preHandler: app.rateLimit() }, (req, reply) => {
    reply.code(404).send({ error: 'not_found', message: 'Não encontrado' });
  });

  await app.register(healthRoutes);
  await app.register(webRoutes);
  await app.register(authRoutes, { prefix: '/api/v1' });
  await app.register(fileRoutes, { prefix: '/api/v1' });
  await app.register(adminRoutes, { prefix: '/api/v1/admin' });
  return app;
}
