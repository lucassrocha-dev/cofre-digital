// Administração: exige papel admin + MFA ativo (ver app.requireAdmin).
import { HttpError, idParams } from '../http.js';
import { verifyAudit } from '../security.js';

export default async function adminRoutes(app) {
  const { db, config } = app;
  app.addHook('onRequest', app.requireAdmin);

  const target = (req) => {
    if (req.params.id === req.user.id) throw new HttpError(400, 'self_change', 'Um admin não pode alterar a própria conta por aqui');
    const u = db.prepare('SELECT id FROM users WHERE id = ?').get(req.params.id);
    if (!u) throw new HttpError(404, 'not_found', 'Não encontrado');
    return u;
  };

  app.get('/users', async () => db.prepare(
    'SELECT id, email, role, status, mfa_enabled, locked_until, created_at FROM users ORDER BY created_at').all()
    .map((u) => ({ id: u.id, email: u.email, role: u.role, status: u.status, mfaEnabled: Boolean(u.mfa_enabled),
      locked: u.locked_until > Date.now(), createdAt: new Date(u.created_at).toISOString() })));

  app.post('/users/:id/status', {
    schema: { params: idParams, body: { type: 'object', required: ['status'], additionalProperties: false, properties: { status: { enum: ['active', 'disabled'] } } } },
  }, async (req, reply) => {
    const u = target(req);
    db.prepare('UPDATE users SET status = ? WHERE id = ?').run(req.body.status, u.id);
    if (req.body.status === 'disabled') app.bumpSessionEpoch(u.id);
    app.audit(req, { actor: req.user.id, action: 'admin.user_status', target: u.id, outcome: 'success', details: { status: req.body.status } });
    return reply.code(204).send();
  });

  // Desbloqueio manual (resposta ao uso do bloqueio como negação de serviço).
  app.post('/users/:id/unlock', { schema: { params: idParams } }, async (req, reply) => {
    const u = target(req);
    db.prepare('UPDATE users SET locked_until = 0, failed_logins = 0 WHERE id = ?').run(u.id);
    db.prepare('DELETE FROM login_failures WHERE user_id = ?').run(u.id);
    app.audit(req, { actor: req.user.id, action: 'admin.user_unlock', target: u.id, outcome: 'success' });
    return reply.code(204).send();
  });

  // Recuperação de conta quando o usuário perdeu o autenticador E os códigos: remove MFA e derruba sessões.
  // A verificação de identidade do usuário é processo fora do sistema (registrado na auditoria).
  app.post('/users/:id/mfa-reset', { schema: { params: idParams } }, async (req, reply) => {
    const u = target(req);
    db.prepare('UPDATE users SET mfa_enabled = 0, mfa_secret = NULL, mfa_pending = NULL WHERE id = ?').run(u.id);
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(u.id);
    app.bumpSessionEpoch(u.id);
    app.audit(req, { actor: req.user.id, action: 'admin.mfa_reset', target: u.id, outcome: 'success' });
    return reply.code(204).send();
  });

  app.get('/audit', {
    schema: { querystring: { type: 'object', additionalProperties: false, properties: { limit: { type: 'string', pattern: '^[0-9]{1,4}$' } } } },
  }, async (req) => {
    const limit = Math.min(Number(req.query.limit ?? 100), 1000);
    return db.prepare('SELECT seq, ts, actor_id, action, target, outcome, ip, request_id, details FROM audit_log ORDER BY seq DESC LIMIT ?').all(limit)
      .map((r) => ({ ...r, ts: new Date(r.ts).toISOString(), details: r.details ? JSON.parse(r.details) : null }));
  });

  app.get('/audit/verify', async () => verifyAudit(db, config.auditKey, app.auditAnchor));
}
