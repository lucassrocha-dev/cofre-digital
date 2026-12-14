// Health checks e métricas (Prometheus). /metrics exige token de operador.
import { migrationStatus } from '../db.js';
import { safeEqual } from '../crypto.js';
import { HttpError } from '../http.js';

export default async function healthRoutes(app) {
  const { db, config, metrics } = app;

  app.get('/healthz', async () => ({ status: 'ok' }));

  app.get('/readyz', async (req, reply) => {
    try {
      db.prepare('SELECT 1').get();
      const pending = migrationStatus(db).filter((m) => !m.applied || m.drift);
      if (pending.length) return reply.code(503).send({ status: 'migrations_pending' });
      return { status: 'ready' };
    } catch {
      return reply.code(503).send({ status: 'db_unavailable' });
    }
  });

  app.get('/metrics', async (req, reply) => {
    const token = /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1];
    if (!config.metricsToken || !token || !safeEqual(token, config.metricsToken)) throw new HttpError(404, 'not_found', 'Não encontrado');
    const lines = ['# TYPE http_requests_total counter'];
    for (const [k, v] of metrics.requests) {
      const [method, route, status] = k.split(' ');
      lines.push(`http_requests_total{method="${method}",route="${route.replace(/"/g, '')}",status="${status}"} ${v}`);
    }
    lines.push('# TYPE http_request_duration_seconds histogram');
    let acc = 0;
    metrics.latencyBuckets.forEach((b, i) => { acc += metrics.latency[i]; lines.push(`http_request_duration_seconds_bucket{le="${b}"} ${acc}`); });
    lines.push(`http_request_duration_seconds_bucket{le="+Inf"} ${metrics.latencyCount}`);
    lines.push(`http_request_duration_seconds_sum ${metrics.latencySum.toFixed(6)}`);
    lines.push(`http_request_duration_seconds_count ${metrics.latencyCount}`);
    const failed = db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'auth.login' AND outcome != 'success' AND ts > ?").get(Date.now() - 300_000).n;
    lines.push('# TYPE auth_login_failures_5m gauge', `auth_login_failures_5m ${failed}`);
    const mem = process.memoryUsage();
    lines.push('# TYPE process_resident_memory_bytes gauge', `process_resident_memory_bytes ${mem.rss}`);
    reply.header('Content-Type', 'text/plain; version=0.0.4');
    return lines.join('\n') + '\n';
  });
}
