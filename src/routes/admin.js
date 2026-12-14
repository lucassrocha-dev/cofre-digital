// Administração: exige papel admin + MFA ativo (ver app.requireAdmin).
import { HttpError, idParams } from '../http.js';
import { verifyAudit } from '../security.js';

export default async function adminRoutes(app) {
  const { db, config } = app;
  app.addHook('onRequest', app.requireAdmin);

  app.get('/users', async () => db.prepare(
    'SELECT id, email, role, status, mfa_enabled, created_at FROM users ORDER BY created_at').all()
    .map((u) => ({ id: u.id, email: u.email, role: u.role, status: u.status, mfaEnabled: Boolean(u.mfa_enabled), createdAt: new Date(u.created_at).toISOString() })));

  app.post('/users/:id/status', {
    schema: { params: idParams, body: { type: 'object', required: ['status'], additionalProperties: false, properties: { status: { enum: ['active', 'disabled'] } } } },
  }, async (req, reply) => {
    if (req.params.id === req.user.id) throw new HttpError(400, 'self_change', 'Um admin não pode alterar o próprio status');
    const r = db.prepare('UPDATE users SET status = ? WHERE id = ?').run(req.body.status, req.params.id);
    if (!r.changes) throw new HttpError(404, 'not_found', 'Não encontrado');
    if (req.body.status === 'disabled') db.prepare('UPDATE sessions SET revoked = 1 WHERE user_id = ?').run(req.params.id);
    app.audit(req, { actor: req.user.id, action: 'admin.user_status', target: req.params.id, outcome: 'success', details: { status: req.body.status } });
    return reply.code(204).send();
  });

  app.get('/audit', {
    schema: { querystring: { type: 'object', additionalProperties: false, properties: { limit: { type: 'string', pattern: '^[0-9]{1,4}$' } } } },
  }, async (req) => {
    const limit = Math.min(Number(req.query.limit ?? 100), 1000);
    return db.prepare('SELECT seq, ts, actor_id, action, target, outcome, ip, request_id, details FROM audit_log ORDER BY seq DESC LIMIT ?').all(limit)
      .map((r) => ({ ...r, ts: new Date(r.ts).toISOString(), details: r.details ? JSON.parse(r.details) : null }));
  });

  app.get('/audit/verify', async () => verifyAudit(db, config.auditKey));
}
